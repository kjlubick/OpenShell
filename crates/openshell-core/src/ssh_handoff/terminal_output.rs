// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::terminal::TerminalOutput;
use miette::{IntoDiagnostic, Result, WrapErr};
use std::io::{self, IsTerminal};
#[cfg(windows)]
use std::os::windows::io::AsHandle;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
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
const WRITER_CANCEL_GRACE: Duration = Duration::from_millis(100);
const WRITE_TIMEOUT_NOTICE: &str =
    "SSH terminal output may be incomplete because a terminal write timed out.";
static TERMINAL_WORKER: Mutex<Option<Arc<WriterWorker>>> = Mutex::new(None);

/// How a relayed SSH display stream finished.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SshStreamDelivery {
    /// The stream reached EOF, or bypassed the relay because it was redirected.
    Complete,
    /// The pipe stayed open without delivering data after SSH exited.
    DrainIdle,
    /// The stream did not reach EOF within the total drain deadline.
    DrainDeadline,
    /// The relay reached its post-exit byte limit before EOF.
    DrainByteLimit,
    /// A terminal write did not finish within the total drain deadline.
    WriteDeadline,
    /// A stream operation failed after the child exited.
    IoError,
    /// The child-exit watcher closed without an exit deadline.
    Cancelled,
}

/// The SSH child's result and the delivery status of its local display streams.
#[derive(Debug)]
pub struct SshTerminalOutput<T> {
    pub exit: T,
    pub stdout: SshStreamDelivery,
    pub stderr: SshStreamDelivery,
    /// An expired OS write had not retired after bounded cancellation.
    pub writer_pending: bool,
}

impl<T> SshTerminalOutput<T> {
    /// A trusted status message suitable for CLI diagnostics or the TUI.
    #[must_use]
    pub fn notice(&self) -> Option<&'static str> {
        let streams = [self.stdout, self.stderr];
        if streams.contains(&SshStreamDelivery::WriteDeadline) {
            Some(WRITE_TIMEOUT_NOTICE)
        } else if streams
            .iter()
            .any(|end| *end != SshStreamDelivery::Complete)
        {
            Some("SSH terminal output may be incomplete because a stream did not reach EOF.")
        } else {
            None
        }
    }

    /// Try to report an incomplete display on stderr without waiting on a
    /// stalled SSH terminal writer or modifying the child's exit result.
    /// The warning can be appended to redirected stderr.
    pub fn report_incomplete(&self) -> impl Future<Output = ()> + Send + use<T> {
        let notice = self.notice();
        async move {
            if let Some(notice) = notice {
                report_delivery_notice(notice).await;
            }
        }
    }
}

/// Report an expired write that still owns the display after an SSH handoff
/// returned an unrelated error, such as a failure cleaning up its proxy.
pub async fn report_pending_ssh_terminal_write() -> bool {
    let pending = TERMINAL_WORKER
        .lock()
        .expect("terminal worker slot")
        .as_ref()
        .is_some_and(|worker| worker.check_available().is_err());
    if pending {
        report_delivery_notice(WRITE_TIMEOUT_NOTICE).await;
    }
    pending
}

async fn report_delivery_notice(notice: &str) {
    if let Ok(writer) = TerminalWriter::diagnostic() {
        let mut message = format!("openshell: warning: {notice}\n").into_bytes();
        let _ = tokio::time::timeout(
            WRITER_CANCEL_GRACE,
            writer.write(TerminalStream::Stderr, &mut message),
        )
        .await;
    }
}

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
) -> Result<SshTerminalOutput<T>> {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let stdout_is_terminal = stdout.is_terminal();
    let stderr_is_terminal = stderr.is_terminal();
    #[cfg(windows)]
    if stdout_is_terminal || stderr_is_terminal {
        TerminalWriter::check_windows_console_available()
            .into_diagnostic()
            .wrap_err("failed to start SSH terminal writer")?;
    }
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
    let writer_pending = match &writer {
        Some(writer) => writer.worker.finish_cancellation().await,
        None => false,
    };
    match result {
        Ok((status, stdout, stderr)) => status.map(|exit| SshTerminalOutput {
            exit,
            stdout,
            stderr,
            writer_pending,
        }),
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
) -> io::Result<SshStreamDelivery> {
    let Some(mut reader) = reader else {
        return Ok(SshStreamDelivery::Complete);
    };
    let mut filter = TerminalOutput::new(true);
    let mut input = [0; 8192];
    let mut output = Vec::new();
    let mut remaining_tail = MAX_EXIT_DRAIN_BYTES;

    loop {
        let exit_deadline = *child_exit.borrow_and_update();
        let read = if let Some(deadline) = exit_deadline {
            if remaining_tail == 0 {
                return Ok(SshStreamDelivery::DrainByteLimit);
            }
            let size = remaining_tail.min(input.len());
            let idle_deadline = Instant::now() + EXIT_DRAIN_IDLE;
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline.min(idle_deadline)) => {
                    return Ok(if deadline <= idle_deadline {
                        SshStreamDelivery::DrainDeadline
                    } else {
                        SshStreamDelivery::DrainIdle
                    });
                }
                read = reader.read(&mut input[..size]) => read,
            }
        } else {
            tokio::select! {
                biased;
                changed = child_exit.changed() => {
                    if changed.is_err() {
                        return Ok(SshStreamDelivery::Cancelled);
                    }
                    continue;
                }
                read = reader.read(&mut input) => read,
            }
        };
        let count = match read {
            Ok(0) => return Ok(SshStreamDelivery::Complete),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) if child_exit.borrow().is_some() => return Ok(SshStreamDelivery::IoError),
            Err(error) => return Err(error),
        };
        if exit_deadline.is_some() {
            remaining_tail -= count;
        }
        output.clear();
        filter.write(&mut output, &input[..count])?;
        if !output.is_empty() {
            match finish_terminal_write(write(&mut output), &mut child_exit).await {
                Some(Ok(())) => {}
                Some(Err(_)) if child_exit.borrow().is_some() => {
                    return Ok(SshStreamDelivery::IoError);
                }
                Some(Err(error)) => return Err(error),
                None => {
                    return Ok(if child_exit.borrow().is_some() {
                        SshStreamDelivery::WriteDeadline
                    } else {
                        SshStreamDelivery::Cancelled
                    });
                }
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

type WriteToTerminal = dyn Fn(TerminalStream, &[u8], &AtomicBool) -> io::Result<()> + Send + Sync;

struct TerminalWrite {
    output: Arc<WriteToTerminal>,
    stream: TerminalStream,
    bytes: Vec<u8>,
    cancelled: Arc<AtomicBool>,
    completed: oneshot::Sender<(Vec<u8>, io::Result<()>)>,
}

struct TerminalWriter {
    worker: Arc<WriterWorker>,
    output: Arc<WriteToTerminal>,
}

struct WriterWorker {
    requests: mpsc::Sender<TerminalWrite>,
    active: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    thread: JoinHandle<()>,
}

impl TerminalWriter {
    fn start(stdout_is_terminal: bool, stderr_is_terminal: bool) -> io::Result<Self> {
        let worker = Self::get_worker(&TERMINAL_WORKER)?;
        let stdout = stdout_is_terminal
            .then(|| display_handle::duplicate(io::stdout(), true))
            .transpose()?;
        let stderr = stderr_is_terminal
            .then(|| display_handle::duplicate(io::stderr(), true))
            .transpose()?;
        Ok(Self {
            worker,
            output: Arc::new(move |stream, bytes, cancelled| {
                let handle = match stream {
                    TerminalStream::Stdout => stdout.as_ref(),
                    TerminalStream::Stderr => stderr.as_ref(),
                };
                display_handle::write(handle.ok_or(io::ErrorKind::NotConnected)?, bytes, cancelled)
            }),
        })
    }

    fn diagnostic() -> io::Result<Self> {
        // A redirected stderr can still accept a diagnostic when the separate
        // SSH display worker is stuck writing to stdout.
        static WRITER: Mutex<Option<Arc<WriterWorker>>> = Mutex::new(None);
        Ok(Self {
            worker: Self::get_worker(&WRITER)?,
            output: Arc::new(|_, bytes, cancelled| {
                let stderr = display_handle::duplicate(io::stderr(), false)?;
                display_handle::write(&stderr, bytes, cancelled)
            }),
        })
    }

    #[cfg(windows)]
    fn check_windows_console_available() -> io::Result<()> {
        // Destination classification has already run. Avoid the subsequent
        // viewport and VT mode setup while an expired write owns the console.
        if let Some(worker) = TERMINAL_WORKER
            .lock()
            .expect("terminal worker slot")
            .as_ref()
        {
            worker.check_available()?;
        }
        Ok(())
    }

    fn get_worker(slot: &Mutex<Option<Arc<WriterWorker>>>) -> io::Result<Arc<WriterWorker>> {
        let mut slot = slot
            .lock()
            .map_err(|_| io::Error::other("terminal writer lock is poisoned"))?;
        if slot
            .as_ref()
            .is_none_or(|worker| worker.requests.is_closed())
        {
            *slot = Some(Arc::new(WriterWorker::start()?));
        }
        let worker = Arc::clone(slot.as_ref().expect("terminal worker was started"));
        drop(slot);
        worker.check_available()?;
        Ok(worker)
    }

    #[cfg(test)]
    fn with_writer(
        write: impl FnMut(TerminalStream, &[u8]) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        let write = Mutex::new(write);
        Ok(Self {
            worker: Arc::new(WriterWorker::start()?),
            output: Arc::new(move |stream, bytes, _| write.lock().unwrap()(stream, bytes)),
        })
    }

    async fn write(&self, stream: TerminalStream, bytes: &mut Vec<u8>) -> io::Result<()> {
        let (completed, result) = oneshot::channel();
        let write = WriteCancellation {
            worker: &self.worker,
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        self.worker
            .requests
            .send(TerminalWrite {
                output: Arc::clone(&self.output),
                stream,
                bytes: std::mem::take(bytes),
                cancelled: Arc::clone(&write.cancelled),
                completed,
            })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let (buffer, result) = result.await.map_err(io::Error::other)?;
        *bytes = buffer;
        result
    }
}

impl WriterWorker {
    fn start() -> io::Result<Self> {
        let (sender, mut receiver) = mpsc::channel::<TerminalWrite>(1);
        let active = Arc::new(Mutex::new(None));
        let current = Arc::clone(&active);
        // A live console write may block in the OS. Keep one process-wide
        // writer on a separate thread so that a blocked write cannot stall
        // Tokio shutdown or strand another worker on each SSH retry. Use
        // duplicated handles so the worker never holds Rust's stdio locks.
        // Serializing writes also keeps shared-terminal controls together.
        let thread = std::thread::Builder::new()
            .name("openshell-ssh-output".to_owned())
            .spawn(move || {
                while let Some(request) = receiver.blocking_recv() {
                    {
                        let mut current = current.lock().expect("terminal writer state");
                        if request.cancelled.load(Ordering::Acquire) {
                            continue;
                        }
                        *current = Some(Arc::clone(&request.cancelled));
                    }
                    let result =
                        (request.output)(request.stream, &request.bytes, &request.cancelled);
                    // An expired request may own the last reference to its
                    // console mode guard. Restore the mode before releasing
                    // terminal ownership to the next session.
                    drop(request.output);
                    *current.lock().expect("terminal writer state") = None;
                    let _ = request.completed.send((request.bytes, result));
                }
            })?;
        Ok(Self {
            requests: sender,
            active,
            thread,
        })
    }

    fn check_available(&self) -> io::Result<()> {
        // A kernel write already in progress can outlive cancellation.
        // Do not admit the next SSH session until it has retired.
        if self
            .active
            .lock()
            .expect("terminal writer state")
            .as_ref()
            .is_some_and(|active| active.load(Ordering::Acquire))
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "an expired SSH write is still using the terminal",
            ));
        }
        Ok(())
    }

    fn interrupt(&self) {
        self.thread.thread().unpark();
        #[cfg(windows)]
        display_handle::cancel(&self.thread);
    }

    async fn finish_cancellation(&self) -> bool {
        let deadline = Instant::now() + WRITER_CANCEL_GRACE;
        loop {
            {
                let current = self.active.lock().expect("terminal writer state");
                if !current
                    .as_ref()
                    .is_some_and(|active| active.load(Ordering::Acquire))
                {
                    return false;
                }
                // Retry in case the expired write was entering the syscall
                // when cancellation first tried to interrupt it.
                self.interrupt();
            }
            if Instant::now() >= deadline {
                return true;
            }
            tokio::time::sleep_until(deadline.min(Instant::now() + Duration::from_millis(10)))
                .await;
        }
    }
}

struct WriteCancellation<'a> {
    worker: &'a WriterWorker,
    cancelled: Arc<AtomicBool>,
}

impl Drop for WriteCancellation<'_> {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        let current = self.worker.active.lock().expect("terminal writer state");
        if current
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &self.cancelled))
        {
            self.worker.interrupt();
        }
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> io::Result<()> {
    if cancelled.load(Ordering::Acquire) {
        Err(io::ErrorKind::Interrupted.into())
    } else {
        Ok(())
    }
}

fn write_bytes(
    mut handle: impl io::Write,
    mut bytes: &[u8],
    cancelled: &AtomicBool,
) -> io::Result<()> {
    while !bytes.is_empty() {
        check_cancelled(cancelled)?;
        match handle.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::park_timeout(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(not(windows))]
mod display_handle {
    use super::{AtomicBool, write_bytes};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::fd::AsFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    pub(super) fn duplicate(stream: impl AsFd, _enable_vt: bool) -> io::Result<File> {
        let original = File::from(stream.as_fd().try_clone_to_owned()?);
        // O_NONBLOCK on a dup would change the original stream as well.
        // Reopen the same TTY with its own status flags where possible.
        Ok(reopen_tty(&original).unwrap_or(original))
    }

    fn reopen_tty(original: &File) -> io::Result<File> {
        let terminal = nix::unistd::ttyname(original)?;
        let reopened = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(terminal)?;
        let before = original.metadata()?;
        let after = reopened.metadata()?;
        if (before.dev(), before.ino(), before.rdev()) != (after.dev(), after.ino(), after.rdev()) {
            return Err(io::Error::other(
                "the reopened SSH terminal refers to a different device",
            ));
        }
        Ok(reopened)
    }

    pub(super) fn write(handle: &File, bytes: &[u8], cancelled: &AtomicBool) -> io::Result<()> {
        write_bytes(handle, bytes, cancelled)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        use nix::pty::openpty;
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering;

        #[test]
        fn tty_output_can_be_cancelled_without_changing_the_inherited_flags() {
            struct ObserveBackpressure<'a> {
                file: &'a File,
                blocked: Option<std::sync::mpsc::Sender<()>>,
            }

            impl Write for ObserveBackpressure<'_> {
                fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                    let result = self.file.write(bytes);
                    if matches!(&result, Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                        && let Some(blocked) = self.blocked.take()
                    {
                        blocked.send(()).unwrap();
                    }
                    result
                }

                fn flush(&mut self) -> io::Result<()> {
                    self.file.flush()
                }
            }

            let pty = openpty(None, None).unwrap();
            let original = File::from(pty.slave);
            let reopened = duplicate(&original, true).unwrap();
            let flags = |file: &File| {
                OFlag::from_bits_truncate(fcntl(file.as_raw_fd(), FcntlArg::F_GETFL).unwrap())
            };
            assert!(!flags(&original).contains(OFlag::O_NONBLOCK));
            assert!(flags(&reopened).contains(OFlag::O_NONBLOCK));

            // Nobody reads the private PTY master, creating output backpressure.
            let mut full = false;
            for _ in 0..256 {
                match (&reopened).write(&[b'x'; 4096]) {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        full = true;
                        break;
                    }
                    Err(error) => panic!("private PTY write: {error}"),
                }
            }
            assert!(full);
            let cancelled = AtomicBool::new(false);
            let error = std::thread::scope(|scope| {
                let (blocked, observed) = std::sync::mpsc::channel();
                let pending = scope.spawn(|| {
                    write_bytes(
                        ObserveBackpressure {
                            file: &reopened,
                            blocked: Some(blocked),
                        },
                        &[b'y'; 4096],
                        &cancelled,
                    )
                });
                let backpressure = observed.recv_timeout(std::time::Duration::from_secs(1));
                cancelled.store(true, Ordering::Release);
                pending.thread().unpark();
                let result = pending.join().unwrap();
                backpressure.expect("write must encounter backpressure before cancellation");
                result.unwrap_err()
            });
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        }
    }
}

#[cfg(windows)]
mod display_handle {
    use super::windows::VtOutputMode;
    use super::{AtomicBool, JoinHandle, check_cancelled, write_bytes};
    use std::fs::File;
    use std::io;
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use windows_sys::Win32::System::Console::{GetConsoleMode, WriteConsoleW};
    use windows_sys::Win32::System::IO::CancelSynchronousIo;

    pub(super) enum Handle {
        Console(VtOutputMode),
        File(File),
    }

    #[allow(unsafe_code)]
    pub(super) fn duplicate(stream: impl AsHandle, enable_vt: bool) -> io::Result<Handle> {
        let handle = stream.as_handle().try_clone_to_owned()?;
        let mut mode = 0;
        // SAFETY: the handle is live and mode is writable.
        if unsafe { GetConsoleMode(handle.as_raw_handle(), &raw mut mode) } == 0 {
            // is_terminal can also identify an MSYS/Cygwin PTY pipe.
            Ok(Handle::File(File::from(handle)))
        } else {
            // Retain VT mode through the final write, even when the caller
            // has already returned after a bounded drain.
            Ok(Handle::Console(VtOutputMode::new(
                handle,
                enable_vt.then_some(mode),
            )))
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn write(handle: &Handle, bytes: &[u8], cancelled: &AtomicBool) -> io::Result<()> {
        let handle = match handle {
            Handle::Console(handle) => handle,
            Handle::File(file) => return write_bytes(file, bytes, cancelled),
        };
        // Bypass the process console code page, as std's console writer does.
        let utf16: Vec<_> = String::from_utf8_lossy(bytes).encode_utf16().collect();
        let mut remaining = utf16.as_slice();
        while !remaining.is_empty() {
            check_cancelled(cancelled)?;
            let count = u32::try_from(remaining.len()).map_err(io::Error::other)?;
            let mut written = 0;
            // SAFETY: the duplicated console handle and the input slice stay
            // live for the call, and written is writable.
            let result = unsafe {
                WriteConsoleW(
                    handle.as_handle().as_raw_handle(),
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

    #[allow(unsafe_code)]
    pub(super) fn cancel(thread: &JoinHandle<()>) {
        // SAFETY: the JoinHandle keeps the OS thread handle live throughout
        // this call. Cancellation is a request and may race I/O completion.
        unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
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
        const STDOUT: &[u8] = concat!(
            "retained\x1b]52;c;cHJvYmU=\x07live",
            "\x1b]5522;type=write\x1b\\",
            "\x1b]5522;type=wdata:mime=dGV4dC9wbGFpbg==;cHJvYmU=\x07",
            "\x1b]5522;type=wdata\x1b\\",
            "\x1b]52;c;",
        )
        .as_bytes();
        const STDERR: &[u8] = "error\x1b]52;c;cHJvYmU=\x1b\\雪\x1b[0m".as_bytes();
        let (mut child_stdout, stdout) = tokio::io::duplex(1);
        let (mut child_stderr, stderr) = tokio::io::duplex(1);
        let mut rendered_stdout = Vec::new();
        let mut rendered_stderr = Vec::new();
        let (_exited, child_exit) = watch::channel(None);

        let (stdout, stderr, ()) = tokio::try_join!(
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
        assert_eq!(stdout, SshStreamDelivery::Complete);
        assert_eq!(stderr, SshStreamDelivery::Complete);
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
        let result = relay(Some(child_stderr), write_to(&mut stderr), child_exit)
            .await
            .unwrap();
        assert_eq!(result, SshStreamDelivery::DrainIdle);
        assert_eq!(stderr, b"tail");
        assert!(descendant.write_all(b"late").await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn exit_deadline_caps_tail_that_never_goes_idle() {
        const INTERVAL: Duration = Duration::from_millis(250);
        let (mut descendant, stdout) = tokio::io::duplex(1);
        let mut rendered = Vec::new();
        let (_exited, child_exit) = watch::channel(Some(Instant::now() + EXIT_DRAIN_TIMEOUT));

        let (result, ()) = tokio::try_join!(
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
        assert_eq!(result, SshStreamDelivery::DrainDeadline);
        assert_eq!(rendered, b"xxxxxxxxxxxx");
    }

    #[tokio::test(start_paused = true)]
    async fn exit_byte_limit_marks_unread_tail() {
        let tail = vec![b'x'; MAX_EXIT_DRAIN_BYTES + 1];
        let mut rendered = Vec::new();
        let (_exited, child_exit) = watch::channel(Some(Instant::now() + EXIT_DRAIN_TIMEOUT));
        let result = relay(Some(tail.as_slice()), write_to(&mut rendered), child_exit)
            .await
            .unwrap();
        assert_eq!(result, SshStreamDelivery::DrainByteLimit);
        assert_eq!(rendered.len(), MAX_EXIT_DRAIN_BYTES);
    }

    #[tokio::test]
    async fn closed_child_watcher_marks_delivery_cancelled() {
        let (_child, stdout) = tokio::io::duplex(1);
        let mut rendered = Vec::new();
        let (exited, child_exit) = watch::channel(None);
        drop(exited);
        assert_eq!(
            relay(Some(stdout), write_to(&mut rendered), child_exit)
                .await
                .unwrap(),
            SshStreamDelivery::Cancelled
        );
    }

    #[tokio::test]
    async fn shared_terminal_writes_stay_together_across_short_writes() {
        let stdout = b"\x1b[32mout\x1b[0m".as_slice();
        let stderr = b"\x1b[31merr\x1b[0m".as_slice();
        let bytes = Arc::new(Mutex::new(Vec::new()));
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

        let (result, rendered) = tokio::try_join!(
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
        assert_eq!(result, SshStreamDelivery::Complete);
        assert_eq!(rendered, b"firsttail");
    }

    #[tokio::test]
    async fn incomplete_terminal_delivery_appends_warning_to_redirected_stderr() {
        const MODE: &str = "OPENSHELL_TEST_SSH_DELIVERY_CHILD";
        const SSH_STDERR: &[u8] = b"remote stderr: \0\xff\r\n";

        fn fixture(mode: &str) -> Command {
            let name = concat!(
                module_path!(),
                "::incomplete_terminal_delivery_appends_warning_to_redirected_stderr"
            )
            .split_once("::")
            .unwrap()
            .1;
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", name, "--nocapture"])
                .env(MODE, mode);
            command
        }

        match std::env::var(MODE).as_deref() {
            Ok("ssh") => {
                io::stderr().write_all(SSH_STDERR).unwrap();
                std::process::exit(17);
            }
            Ok("report") => {
                assert!(!io::stderr().is_terminal());
                let mut command = fixture("ssh");
                command.stdout(Stdio::null());
                let mut output = run_ssh_with_terminal_output(command, false, async |child| {
                    child.wait().await.into_diagnostic()
                })
                .await
                .unwrap();
                assert_eq!(output.stderr, SshStreamDelivery::Complete);
                output.report_incomplete().await;

                // Supply the terminal side of a mixed-output session using a
                // stalled writer and a simulated clock instead of a console.
                tokio::time::pause();
                let (_exited, child_exit) =
                    watch::channel(Some(Instant::now() + EXIT_DRAIN_TIMEOUT));
                output.stdout = relay(
                    Some(b"terminal output".as_slice()),
                    async |_| std::future::pending::<io::Result<()>>().await,
                    child_exit,
                )
                .await
                .unwrap();
                assert_eq!(output.stdout, SshStreamDelivery::WriteDeadline);
                tokio::time::resume();
                output.report_incomplete().await;
                std::process::exit(output.exit.code().unwrap());
            }
            Ok(mode) => panic!("unexpected SSH delivery fixture mode {mode:?}"),
            Err(_) => {}
        }

        let output = tokio::time::timeout(
            Duration::from_secs(10),
            TokioCommand::from(fixture("report"))
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        let warning = b"openshell: warning: SSH terminal output may be incomplete because a terminal write timed out.\n";
        assert_eq!(output.status.code(), Some(17), "{:?}", output.stderr);
        assert_eq!(output.stderr, [SSH_STDERR, warning.as_slice()].concat());
        assert!(
            !output
                .stdout
                .windows(warning.len())
                .any(|bytes| bytes == warning)
        );
    }

    #[tokio::test]
    async fn exit_deadline_stops_pending_and_queued_terminal_writes() {
        let (started, write_started) = oneshot::channel();
        let (resume, blocked) = std::sync::mpsc::channel();
        let (attempted, mut recorded) = mpsc::unbounded_channel();
        let mut started = Some(started);
        let writer = TerminalWriter::with_writer(move |_, bytes| {
            if let Some(started) = started.take() {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            }
            attempted.send(bytes.to_vec()).unwrap();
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
                        let write = WriteCancellation {
                            worker: &writer.worker,
                            cancelled: Arc::new(AtomicBool::new(false)),
                        };
                        writer
                            .worker
                            .requests
                            .send(TerminalWrite {
                                output: Arc::clone(&writer.output),
                                stream: TerminalStream::Stderr,
                                bytes: std::mem::take(bytes),
                                cancelled: Arc::clone(&write.cancelled),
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
        let (stdout, stderr) = result
            .expect("relay waited past the exit deadline")
            .unwrap();
        let output = SshTerminalOutput {
            exit: 17,
            stdout,
            stderr,
            writer_pending: true,
        };
        assert_eq!(output.exit, 17);
        assert_eq!(output.stdout, SshStreamDelivery::WriteDeadline);
        assert_eq!(output.stderr, SshStreamDelivery::WriteDeadline);
        assert!(output.notice().unwrap().contains("write timed out"));
        assert_eq!(
            writer.worker.check_available().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(writer.worker.finish_cancellation().await);

        // Simulate an OS call that can only complete after cancellation. A
        // new SSH session cannot use the writer until that call returns.
        resume.send(()).unwrap();
        tokio::time::resume();
        assert_eq!(recorded.recv().await.unwrap(), b"first");
        tokio::time::timeout(WRITER_CANCEL_GRACE, async {
            while writer.worker.check_available().is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // The expired queued stderr request must never reach the terminal.
        let next = TerminalWriter {
            worker: Arc::clone(&writer.worker),
            output: Arc::clone(&writer.output),
        };
        next.write(TerminalStream::Stdout, &mut b"sentinel".to_vec())
            .await
            .unwrap();
        assert_eq!(recorded.try_recv().unwrap(), b"sentinel");
        assert!(recorded.try_recv().is_err());
    }
}
