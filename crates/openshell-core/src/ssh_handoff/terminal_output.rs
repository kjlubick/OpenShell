// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::terminal::TerminalOutput;
use miette::{IntoDiagnostic, Result, WrapErr};
use std::io::{self, IsTerminal};
#[cfg(windows)]
use std::os::windows::io::AsHandle;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command as TokioCommand;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

// A descendant may still own a pipe after SSH exits. Drain buffered output
// without waiting indefinitely for its EOF or unbounded additional output.
const EXIT_DRAIN_IDLE: Duration = Duration::from_secs(1);
const EXIT_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_EXIT_DRAIN_BYTES: usize = 1024 * 1024;

/// Relay the display streams of an OpenSSH child through the local terminal policy.
///
/// Keep redirected streams on their original handles. Interactive Windows
/// sessions use a pseudoconsole to preserve the SSH terminal dimensions.
/// The caller owns the timing, signals, and interpretation of the child's exit.
/// This is for commands whose output reaches the operator, after SSH decoding.
pub async fn run_ssh_with_terminal_output<T>(
    command: Command,
    request_pty: bool,
    wait_for_exit: impl AsyncFnOnce(&mut SshChild) -> Result<T>,
) -> Result<T> {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let stdout_is_terminal = stdout.is_terminal();
    let stderr_is_terminal = stderr.is_terminal();
    // Win32 OpenSSH restores its saved output mode before our pipe has
    // necessarily drained. Keep VT enabled until the parent finishes writing.
    #[cfg(windows)]
    let _stdout_vt = windows::VtOutputMode::enable(stdout.as_handle());
    #[cfg(windows)]
    let _stderr_vt = windows::VtOutputMode::enable(stderr.as_handle());
    #[cfg(windows)]
    if request_pty && stdout_is_terminal && windows::console_mode(stdout.as_handle()).is_some() {
        return windows::run(command, stdout.as_handle(), wait_for_exit).await;
    }
    #[cfg(not(windows))]
    let _ = request_pty;
    let writer = (stdout_is_terminal || stderr_is_terminal)
        .then(|| TerminalWriter::start(stdout_is_terminal, stderr_is_terminal))
        .transpose()
        .into_diagnostic()
        .wrap_err("failed to start SSH terminal writer")?;
    let mut command = TokioCommand::from(command);
    command.kill_on_drop(true);
    if stdout_is_terminal {
        command.stdout(Stdio::piped());
    }
    if stderr_is_terminal {
        command.stderr(Stdio::piped());
    }

    let mut child = command.spawn().into_diagnostic()?;
    // Release the command's handles before waiting on EOF.
    drop(command);
    let stdout = if stdout_is_terminal {
        child.stdout.take()
    } else {
        None
    };
    let stderr = if stderr_is_terminal {
        child.stderr.take()
    } else {
        None
    };
    #[cfg(windows)]
    let mut child = SshChild::from(child);
    let (exited, child_exit) = watch::channel(None);
    let stdout_exit = child_exit.clone();
    let result = tokio::try_join!(
        async {
            let status = wait_for_exit(&mut child).await;
            if status.is_err() {
                reap_failed_child(&mut child).await;
            }
            exited.send_replace(Some(Instant::now() + EXIT_DRAIN_TIMEOUT));
            Ok(status)
        },
        async {
            relay(
                stdout,
                async |bytes| {
                    writer
                        .as_ref()
                        .expect("display stream has a terminal writer")
                        .write(TerminalStream::Stdout, bytes)
                        .await
                },
                stdout_exit,
            )
            .await
            .into_diagnostic()
            .wrap_err("failed to render SSH stdout")
        },
        async {
            relay(
                stderr,
                async |bytes| {
                    writer
                        .as_ref()
                        .expect("display stream has a terminal writer")
                        .write(TerminalStream::Stderr, bytes)
                        .await
                },
                child_exit,
            )
            .await
            .into_diagnostic()
            .wrap_err("failed to render SSH stderr")
        }
    );
    match result {
        Ok((status, (), ())) => status,
        Err(error) => {
            reap_failed_child(&mut child).await;
            Err(error)
        }
    }
}

async fn reap_failed_child(child: &mut SshChild) {
    if let Err(error) = child.kill().await {
        tracing::debug!(%error, "failed to reap SSH child");
    }
}

async fn relay(
    reader: Option<impl AsyncRead + Unpin>,
    mut write: impl AsyncFnMut(&mut Vec<u8>) -> io::Result<()>,
    mut child_exit: watch::Receiver<Option<Instant>>,
) -> io::Result<()> {
    let Some(mut reader) = reader else {
        return Ok(());
    };
    let mut filter = TerminalOutput::new(true);
    let mut input = [0; 8192];
    let mut output = Vec::new();
    let mut remaining_tail = MAX_EXIT_DRAIN_BYTES;

    loop {
        let exit_deadline = *child_exit.borrow_and_update();
        let read = if let Some(deadline) = exit_deadline {
            if remaining_tail == 0 {
                return Ok(());
            }
            let size = remaining_tail.min(input.len());
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline.min(Instant::now() + EXIT_DRAIN_IDLE)) => {
                    return Ok(());
                }
                read = reader.read(&mut input[..size]) => read,
            }
        } else {
            tokio::select! {
                biased;
                changed = child_exit.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    continue;
                }
                read = reader.read(&mut input) => read,
            }
        };
        let count = match read {
            Ok(0) => return Ok(()),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if exit_deadline.is_some() {
            remaining_tail -= count;
        }
        output.clear();
        filter.write(&mut output, &input[..count])?;
        if !output.is_empty() {
            match finish_terminal_write(write(&mut output), &mut child_exit).await {
                Some(result) => result?,
                None => return Ok(()),
            }
        }
    }
}

async fn finish_terminal_write(
    write: impl Future<Output = io::Result<()>>,
    child_exit: &mut watch::Receiver<Option<Instant>>,
) -> Option<io::Result<()>> {
    tokio::pin!(write);
    let deadline = tokio::select! {
        biased;
        exit = child_exit.wait_for(Option::is_some) => exit.ok().and_then(|deadline| *deadline)?,
        result = &mut write => return Some(result),
    };
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline) => None,
        result = &mut write => Some(result),
    }
}

#[derive(Clone, Copy)]
enum TerminalStream {
    Stdout,
    Stderr,
}

type WriteToTerminal = dyn Fn(TerminalStream, &[u8]) -> io::Result<()> + Send + Sync;

struct TerminalWrite {
    output: Arc<WriteToTerminal>,
    stream: TerminalStream,
    bytes: Vec<u8>,
    completed: oneshot::Sender<(Vec<u8>, io::Result<()>)>,
}

struct TerminalWriter {
    requests: mpsc::Sender<TerminalWrite>,
    output: Arc<WriteToTerminal>,
}

impl TerminalWriter {
    fn start(stdout_is_terminal: bool, stderr_is_terminal: bool) -> io::Result<Self> {
        static WRITER: Mutex<Option<mpsc::Sender<TerminalWrite>>> = Mutex::new(None);

        let stdout = stdout_is_terminal
            .then(|| display_handle::duplicate(io::stdout()))
            .transpose()?;
        let stderr = stderr_is_terminal
            .then(|| display_handle::duplicate(io::stderr()))
            .transpose()?;
        let mut worker = WRITER
            .lock()
            .map_err(|_| io::Error::other("terminal writer lock is poisoned"))?;
        if worker.as_ref().is_none_or(mpsc::Sender::is_closed) {
            *worker = Some(Self::spawn_worker()?);
        }
        let requests = worker
            .as_ref()
            .expect("terminal worker was started")
            .clone();
        drop(worker);

        Ok(Self {
            requests,
            output: Arc::new(move |stream, bytes| {
                let handle = match stream {
                    TerminalStream::Stdout => stdout.as_ref(),
                    TerminalStream::Stderr => stderr.as_ref(),
                };
                display_handle::write(handle.ok_or(io::ErrorKind::NotConnected)?, bytes)
            }),
        })
    }

    #[cfg(test)]
    fn with_writer(
        write: impl FnMut(TerminalStream, &[u8]) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        let write = Mutex::new(write);
        Ok(Self {
            requests: Self::spawn_worker()?,
            output: Arc::new(move |stream, bytes| write.lock().unwrap()(stream, bytes)),
        })
    }

    fn spawn_worker() -> io::Result<mpsc::Sender<TerminalWrite>> {
        let (sender, mut receiver) = mpsc::channel::<TerminalWrite>(1);
        // A live console write may block in the OS. Keep one process-wide
        // writer on a separate thread so that a blocked write cannot stall
        // Tokio shutdown or strand another worker on each SSH retry. Use
        // duplicated handles so the worker never holds Rust's stdio locks.
        // Serializing writes also keeps shared-terminal controls together.
        std::thread::Builder::new()
            .name("openshell-ssh-output".to_owned())
            .spawn(move || {
                while let Some(request) = receiver.blocking_recv() {
                    if !request.completed.is_closed() {
                        let result = (request.output)(request.stream, &request.bytes);
                        let _ = request.completed.send((request.bytes, result));
                    }
                }
            })?;
        Ok(sender)
    }

    async fn write(&self, stream: TerminalStream, bytes: &mut Vec<u8>) -> io::Result<()> {
        let (completed, result) = oneshot::channel();
        self.requests
            .send(TerminalWrite {
                output: Arc::clone(&self.output),
                stream,
                bytes: std::mem::take(bytes),
                completed,
            })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let (buffer, result) = result.await.map_err(io::Error::other)?;
        *bytes = buffer;
        result
    }
}

#[cfg(not(windows))]
mod display_handle {
    use std::fs::File;
    use std::io::{self, Write};
    use std::os::fd::AsFd;

    pub(super) fn duplicate(stream: impl AsFd) -> io::Result<File> {
        Ok(File::from(stream.as_fd().try_clone_to_owned()?))
    }

    pub(super) fn write(mut handle: &File, bytes: &[u8]) -> io::Result<()> {
        // The owned descriptor has no userspace buffering.
        handle.write_all(bytes)
    }
}

#[cfg(windows)]
mod display_handle {
    use std::fs::File;
    use std::io::{self, Write};
    use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
    use windows_sys::Win32::System::Console::{GetConsoleMode, WriteConsoleW};

    pub(super) enum Handle {
        Console(OwnedHandle),
        File(File),
    }

    #[allow(unsafe_code)]
    pub(super) fn duplicate(stream: impl AsHandle) -> io::Result<Handle> {
        let handle = stream.as_handle().try_clone_to_owned()?;
        let mut mode = 0;
        // SAFETY: the handle is live and mode is writable.
        if unsafe { GetConsoleMode(handle.as_raw_handle(), &raw mut mode) } == 0 {
            // is_terminal can also identify an MSYS/Cygwin PTY pipe.
            Ok(Handle::File(File::from(handle)))
        } else {
            Ok(Handle::Console(handle))
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn write(handle: &Handle, bytes: &[u8]) -> io::Result<()> {
        let handle = match handle {
            Handle::Console(handle) => handle,
            Handle::File(file) => {
                let mut file = file;
                return file.write_all(bytes);
            }
        };
        // Bypass the process console code page, as std's console writer does.
        let utf16: Vec<_> = String::from_utf8_lossy(bytes).encode_utf16().collect();
        let mut remaining = utf16.as_slice();
        while !remaining.is_empty() {
            let count = u32::try_from(remaining.len()).map_err(io::Error::other)?;
            let mut written = 0;
            // SAFETY: the duplicated console handle and the input slice stay
            // live for the call, and written is writable.
            let result = unsafe {
                WriteConsoleW(
                    handle.as_raw_handle(),
                    remaining.as_ptr(),
                    count,
                    &raw mut written,
                    std::ptr::null(),
                )
            };
            if result == 0 {
                return Err(io::Error::last_os_error());
            }
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            remaining = &remaining[written as usize..];
        }
        Ok(())
    }
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::SshChild;
#[cfg(not(windows))]
pub type SshChild = tokio::process::Child;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tokio::io::{AsyncWrite, AsyncWriteExt};

    struct ShortWriter<'a> {
        bytes: &'a mut Vec<u8>,
        interrupt_write: bool,
    }

    impl Write for ShortWriter<'_> {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            if !self.bytes.is_empty() && std::mem::take(&mut self.interrupt_write) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.bytes.push(input[0]);
            Ok(1)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn write_to(
        mut writer: impl AsyncWrite + Unpin,
    ) -> impl AsyncFnMut(&mut Vec<u8>) -> io::Result<()> {
        async move |bytes: &mut Vec<u8>| {
            writer.write_all(bytes).await?;
            writer.flush().await
        }
    }

    #[tokio::test]
    async fn relays_split_controls_and_visible_output_on_both_streams() {
        const STDOUT: &[u8] = b"retained\x1b]52;c;cHJvYmU=\x07live\x1b]52;c;";
        const STDERR: &[u8] = "error\x1b]52;c;cHJvYmU=\x1b\\雪\x1b[0m".as_bytes();
        let (mut child_stdout, stdout) = tokio::io::duplex(1);
        let (mut child_stderr, stderr) = tokio::io::duplex(1);
        let mut rendered_stdout = Vec::new();
        let mut rendered_stderr = Vec::new();
        let (_exited, child_exit) = watch::channel(None);

        tokio::try_join!(
            relay(
                Some(stdout),
                write_to(&mut rendered_stdout),
                child_exit.clone(),
            ),
            relay(Some(stderr), write_to(&mut rendered_stderr), child_exit,),
            async {
                for (&out, &err) in STDOUT.iter().zip(STDERR) {
                    child_stdout.write_all(&[out]).await?;
                    child_stderr.write_all(&[err]).await?;
                }
                let common_length = STDOUT.len().min(STDERR.len());
                child_stdout.write_all(&STDOUT[common_length..]).await?;
                child_stderr.write_all(&STDERR[common_length..]).await?;
                child_stdout.shutdown().await?;
                child_stderr.shutdown().await
            },
        )
        .unwrap();
        assert_eq!(rendered_stdout, b"retainedlive");
        assert_eq!(rendered_stderr, "error雪\x1b[0m".as_bytes());
    }

    #[tokio::test(start_paused = true)]
    async fn drains_available_tail_and_finishes_when_a_descendant_keeps_the_pipe_open() {
        let (mut descendant, child_stderr) = tokio::io::duplex(64);
        let mut stderr = Vec::new();
        let (_exited, child_exit) = watch::channel(Some(Instant::now() + EXIT_DRAIN_TIMEOUT));
        descendant.write_all(b"tail\x1b]52;c;").await.unwrap();

        // The writer stays open, so the idle read must time out. Drop the
        // partial control with the parser.
        relay(Some(child_stderr), write_to(&mut stderr), child_exit)
            .await
            .unwrap();
        assert_eq!(stderr, b"tail");
        assert!(descendant.write_all(b"late").await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn exit_deadline_caps_tail_that_never_goes_idle() {
        const INTERVAL: Duration = Duration::from_millis(250);
        let (mut descendant, stdout) = tokio::io::duplex(1);
        let mut rendered = Vec::new();
        let (_exited, child_exit) = watch::channel(Some(Instant::now() + EXIT_DRAIN_TIMEOUT));

        tokio::try_join!(
            relay(Some(stdout), write_to(&mut rendered), child_exit),
            async {
                // Write more than the deadline allows, without ever reaching
                // the idle timeout on the other end.
                for _ in 0..20 {
                    if descendant.write_all(b"x").await.is_err() {
                        break;
                    }
                    tokio::time::sleep(INTERVAL).await;
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(rendered, b"xxxxxxxxxxxx");
    }

    #[tokio::test]
    async fn shared_terminal_writes_stay_together_across_short_writes() {
        let stdout = b"\x1b[32mout\x1b[0m".as_slice();
        let stderr = b"\x1b[31merr\x1b[0m".as_slice();
        let bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = bytes.clone();
        let writer = TerminalWriter::with_writer(move |_, input| {
            ShortWriter {
                bytes: &mut recorded.lock().unwrap(),
                interrupt_write: true,
            }
            .write_all(input)
        })
        .unwrap();
        let (_exited, child_exit) = watch::channel(None);
        tokio::try_join!(
            relay(
                Some(stdout),
                async |bytes| writer.write(TerminalStream::Stdout, bytes).await,
                child_exit.clone(),
            ),
            relay(
                Some(stderr),
                async |bytes| writer.write(TerminalStream::Stderr, bytes).await,
                child_exit,
            ),
        )
        .unwrap();

        let rendered = &*bytes.lock().unwrap();
        assert!(
            *rendered == [stdout, stderr].concat() || *rendered == [stderr, stdout].concat(),
            "terminal writes interleaved"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn slow_terminal_can_receive_buffered_tail_after_ssh_exits() {
        let (mut child, stdout) = tokio::io::duplex(32);
        let (terminal_writer, mut terminal_reader) = tokio::io::duplex(1);
        let (exited, child_exit) = watch::channel(None);
        child.write_all(b"first").await.unwrap();

        let ((), rendered) = tokio::try_join!(
            relay(Some(stdout), write_to(terminal_writer), child_exit),
            async {
                let mut rendered = vec![terminal_reader.read_u8().await?];
                // Let the first write encounter backpressure while another
                // chunk and EOF arrive from the child.
                child.write_all(b"tail").await?;
                child.shutdown().await?;
                exited.send_replace(Some(Instant::now() + EXIT_DRAIN_TIMEOUT));
                tokio::time::advance(EXIT_DRAIN_IDLE * 2).await;
                terminal_reader.read_to_end(&mut rendered).await?;
                Ok(rendered)
            },
        )
        .unwrap();
        assert_eq!(rendered, b"firsttail");
    }

    #[tokio::test]
    async fn exit_deadline_stops_pending_and_queued_terminal_writes() {
        let (started, write_started) = oneshot::channel();
        let (resume, blocked) = std::sync::mpsc::channel();
        let (attempted, mut writes) = mpsc::unbounded_channel();
        let mut started = Some(started);
        let writer = TerminalWriter::with_writer(move |_, bytes| {
            attempted.send(bytes.to_vec()).unwrap();
            if let Some(started) = started.take() {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            }
            Ok(())
        })
        .unwrap();
        let (exited, child_exit) = watch::channel(None);
        let (pending_sender, pending_receiver) = oneshot::channel();
        let mut pending_sender = Some(pending_sender);

        let drain = async {
            tokio::try_join!(
                relay(
                    Some(b"first".as_slice()),
                    async |bytes| writer.write(TerminalStream::Stdout, bytes).await,
                    child_exit.clone(),
                ),
                relay(
                    Some(b"second".as_slice()),
                    async |bytes| {
                        // Report once this second request has occupied the
                        // queue while the first request still blocks.
                        let (completed, result) = oneshot::channel();
                        writer
                            .requests
                            .send(TerminalWrite {
                                output: Arc::clone(&writer.output),
                                stream: TerminalStream::Stderr,
                                bytes: std::mem::take(bytes),
                                completed,
                            })
                            .await
                            .unwrap();
                        pending_sender.take().unwrap().send(()).unwrap();
                        result.await.unwrap().1
                    },
                    child_exit,
                ),
            )
        };
        tokio::pin!(drain);
        tokio::select! {
            result = &mut drain => panic!("relay completed before the terminal stalled: {result:?}"),
            () = async {
                write_started.await.unwrap();
                pending_receiver.await.unwrap();
            } => {}
        }
        // The terminal writer is an OS thread. Pause time after it has reached
        // backpressure so the test clock does not race its startup.
        tokio::time::pause();
        exited.send_replace(Some(Instant::now() + EXIT_DRAIN_TIMEOUT));
        let result =
            tokio::time::timeout(EXIT_DRAIN_TIMEOUT + Duration::from_secs(1), &mut drain).await;
        resume.send(()).unwrap();
        result
            .expect("relay waited past the exit deadline")
            .unwrap();
        // Wait for the writer to process the queue after releasing its first
        // write. The expired second write must never reach the terminal.
        writer
            .write(TerminalStream::Stdout, &mut b"sentinel".to_vec())
            .await
            .unwrap();
        assert_eq!(writes.try_recv().unwrap(), b"first");
        assert_eq!(writes.try_recv().unwrap(), b"sentinel");
        assert!(writes.try_recv().is_err());
    }
}
