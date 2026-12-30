// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::terminal::TerminalOutput;
use miette::{IntoDiagnostic, Result, WrapErr};
use std::io::{self, IsTerminal};
#[cfg(windows)]
use std::os::windows::io::AsHandle;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::{Mutex, watch};

// A descendant may still own a pipe after SSH exits. Drain buffered output
// without waiting indefinitely for its EOF or unbounded additional output.
const EXIT_DRAIN_IDLE: Duration = Duration::from_secs(1);
const MAX_EXIT_DRAIN_BYTES: usize = 1024 * 1024;

/// Relay the display streams of an OpenSSH child through the local terminal policy.
///
/// Keep the child's stdin and any redirected output on their original handles.
/// The caller owns the timing, signals, and interpretation of the child's exit.
/// This is for commands whose output reaches the operator, after SSH decoding.
pub async fn run_ssh_with_terminal_output<T>(
    command: Command,
    wait_for_exit: impl AsyncFnOnce(&mut Child) -> Result<T>,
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
    let terminal_write = Mutex::new(());
    let (exited, child_exit) = watch::channel(false);
    let stdout_exit = child_exit.clone();
    let result = tokio::try_join!(
        async {
            let status = wait_for_exit(&mut child).await;
            if status.is_err() {
                reap_failed_child(&mut child).await;
            }
            exited.send_replace(true);
            // Let any active terminal write finish even if waiting failed.
            Ok(status)
        },
        async {
            relay(stdout, tokio::io::stdout(), &terminal_write, stdout_exit)
                .await
                .into_diagnostic()
                .wrap_err("failed to render SSH stdout")
        },
        async {
            relay(stderr, tokio::io::stderr(), &terminal_write, child_exit)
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

async fn reap_failed_child(child: &mut Child) {
    if let Err(error) = child.kill().await {
        tracing::debug!(%error, "failed to reap SSH child");
    }
}

async fn relay(
    reader: Option<impl AsyncRead + Unpin>,
    mut writer: impl AsyncWrite + Unpin,
    terminal_write: &Mutex<()>,
    mut child_exit: watch::Receiver<bool>,
) -> io::Result<()> {
    let Some(mut reader) = reader else {
        return Ok(());
    };
    let mut filter = TerminalOutput::new(true);
    let mut input = [0; 8192];
    let mut output = Vec::new();
    let mut exited = *child_exit.borrow_and_update();
    let mut remaining_tail = MAX_EXIT_DRAIN_BYTES;

    loop {
        let read = if exited {
            if remaining_tail == 0 {
                return Ok(());
            }
            let size = remaining_tail.min(input.len());
            // Time the idle read only. A terminal that takes longer to
            // finish the preceding write can still receive the buffered tail.
            match tokio::time::timeout(EXIT_DRAIN_IDLE, reader.read(&mut input[..size])).await {
                Ok(read) => read,
                Err(_) => return Ok(()),
            }
        } else {
            tokio::select! {
                biased;
                _ = child_exit.changed() => {
                    exited = true;
                    continue;
                }
                read = reader.read(&mut input) => read,
            }
        };
        let count = match read {
            Ok(0) => return Ok(()),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                // Let an in-flight write on the other stream finish before
                // returning an error that stops its relay.
                let _guard = terminal_write.lock().await;
                return Err(error);
            }
        };
        if exited {
            remaining_tail -= count;
        }
        output.clear();
        filter.write(&mut output, &input[..count])?;
        if !output.is_empty() {
            // stdout and stderr may name the same terminal. Keep a rendered
            // write together even when the OS accepts only part of it.
            let _guard = terminal_write.lock().await;
            write_rendered(&mut writer, &output).await?;
        }
    }
}

async fn write_rendered(
    writer: &mut (impl AsyncWrite + Unpin),
    mut bytes: &[u8],
) -> io::Result<()> {
    // Retry interruptions without replaying a partial write's prefix.
    while !bytes.is_empty() {
        match writer.write(bytes).await {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    loop {
        match writer.flush().await {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::io;
    use std::os::windows::io::{AsRawHandle, BorrowedHandle};
    use windows_sys::Win32::System::Console::{
        ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, SetConsoleMode,
    };

    pub(super) struct VtOutputMode<'a> {
        console: BorrowedHandle<'a>,
        enabled: u32,
    }

    impl<'a> VtOutputMode<'a> {
        #[allow(unsafe_code)]
        pub(super) fn enable(console: BorrowedHandle<'a>) -> Option<Self> {
            let mut mode = 0;
            // SAFETY: the console handle stays live under the borrow and the
            // mode pointer is writable. Pipes and files fail this operation.
            if unsafe { GetConsoleMode(console.as_raw_handle(), &raw mut mode) } == 0 {
                return None;
            }
            let enabled = (ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING) & !mode;
            if enabled == 0 {
                return None;
            }
            // SAFETY: GetConsoleMode confirmed the borrowed handle is a console.
            if unsafe { SetConsoleMode(console.as_raw_handle(), mode | enabled) } == 0 {
                let error = io::Error::last_os_error();
                tracing::debug!(%error, "could not enable VT output for the SSH relay");
                return None;
            }
            Some(Self { console, enabled })
        }
    }

    impl Drop for VtOutputMode<'_> {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            let mut mode = 0;
            let console = self.console.as_raw_handle();
            // SAFETY: the borrowed console stays live and mode is writable.
            let restore_failed = unsafe {
                GetConsoleMode(console, &raw mut mode) != 0
                    && SetConsoleMode(console, mode & !self.enabled) == 0
            };
            if restore_failed {
                let error = io::Error::last_os_error();
                tracing::debug!(%error, "could not restore the SSH relay console mode");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct ShortWriter<'a> {
        bytes: &'a RefCell<Vec<u8>>,
        yield_next: bool,
        interrupt_write: bool,
        interrupt_flush: bool,
    }

    impl AsyncWrite for ShortWriter<'_> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.yield_next {
                self.yield_next = false;
                context.waker().wake_by_ref();
                return Poll::Pending;
            }
            if !self.bytes.borrow().is_empty() && std::mem::take(&mut self.interrupt_write) {
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            self.bytes.borrow_mut().push(input[0]);
            self.yield_next = true;
            Poll::Ready(Ok(1))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if std::mem::take(&mut self.interrupt_flush) {
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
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
        let terminal_write = Mutex::new(());
        let (_exited, child_exit) = watch::channel(false);

        tokio::try_join!(
            relay(
                Some(stdout),
                &mut rendered_stdout,
                &terminal_write,
                child_exit.clone(),
            ),
            relay(
                Some(stderr),
                &mut rendered_stderr,
                &terminal_write,
                child_exit,
            ),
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
        let terminal_write = Mutex::new(());
        let (_exited, child_exit) = watch::channel(true);
        descendant.write_all(b"tail\x1b]52;c;").await.unwrap();

        // The writer stays open, so the idle read must time out. Drop the
        // partial control with the parser.
        relay(Some(child_stderr), &mut stderr, &terminal_write, child_exit)
            .await
            .unwrap();
        assert_eq!(stderr, b"tail");
        assert!(descendant.write_all(b"late").await.is_err());
    }

    #[tokio::test]
    async fn shared_terminal_writes_stay_together_across_short_writes() {
        let stdout = b"\x1b[32mout\x1b[0m".as_slice();
        let stderr = b"\x1b[31merr\x1b[0m".as_slice();
        let bytes = RefCell::new(Vec::new());
        let writer = || ShortWriter {
            bytes: &bytes,
            yield_next: false,
            interrupt_write: true,
            interrupt_flush: true,
        };
        let terminal_write = Mutex::new(());
        let (_exited, child_exit) = watch::channel(false);
        tokio::try_join!(
            relay(Some(stdout), writer(), &terminal_write, child_exit.clone(),),
            relay(Some(stderr), writer(), &terminal_write, child_exit),
        )
        .unwrap();

        let rendered = bytes.into_inner();
        assert!(
            rendered == [stdout, stderr].concat() || rendered == [stderr, stdout].concat(),
            "terminal writes interleaved"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn slow_terminal_can_receive_buffered_tail_after_ssh_exits() {
        let (mut child, stdout) = tokio::io::duplex(32);
        let (terminal_writer, mut terminal_reader) = tokio::io::duplex(1);
        let terminal_write = Mutex::new(());
        let (exited, child_exit) = watch::channel(false);
        child.write_all(b"first").await.unwrap();

        let ((), rendered) = tokio::try_join!(
            relay(Some(stdout), terminal_writer, &terminal_write, child_exit),
            async {
                let mut rendered = vec![terminal_reader.read_u8().await?];
                // Let the first write encounter backpressure while another
                // chunk and EOF arrive from the child.
                child.write_all(b"tail").await?;
                child.shutdown().await?;
                exited.send_replace(true);
                tokio::time::advance(EXIT_DRAIN_IDLE * 2).await;
                terminal_reader.read_to_end(&mut rendered).await?;
                Ok(rendered)
            },
        )
        .unwrap();
        assert_eq!(rendered, b"firsttail");
    }
}
