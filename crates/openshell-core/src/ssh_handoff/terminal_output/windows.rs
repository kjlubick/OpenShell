// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod process;

use super::{
    EXIT_DRAIN_TIMEOUT, SshTerminalOutput, TerminalStream, TerminalWriter, reap_failed_child, relay,
};
use crate::ssh_handoff::windows::private_pipe;
use miette::{IntoDiagnostic, Result, WrapErr};
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::process::{Command, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use uuid::Uuid;
use windows_sys::Win32::System::Console::{
    CONSOLE_SCREEN_BUFFER_INFO, COORD, ClosePseudoConsole, CreatePseudoConsole, ENABLE_ECHO_INPUT,
    ENABLE_EXTENDED_FLAGS, ENABLE_LINE_INPUT, ENABLE_MOUSE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_PROCESSED_OUTPUT, ENABLE_QUICK_EDIT_MODE, ENABLE_VIRTUAL_TERMINAL_INPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, ENABLE_WINDOW_INPUT, GetConsoleMode,
    GetConsoleScreenBufferInfo, HPCON, ReadConsoleW, ResizePseudoConsole, SetConsoleMode,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

const SIZE_POLL_INTERVAL: Duration = Duration::from_millis(50);
const INPUT_CANCEL_TIMEOUT: Duration = Duration::from_millis(100);

pub struct SshChild(Child);

enum Child {
    Piped(Box<tokio::process::Child>),
    Console(process::Process),
}

impl From<tokio::process::Child> for SshChild {
    fn from(child: tokio::process::Child) -> Self {
        Self(Child::Piped(Box::new(child)))
    }
}

impl SshChild {
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        match &mut self.0 {
            Child::Piped(child) => child.wait().await,
            Child::Console(child) => child.wait().await,
        }
    }

    pub(super) async fn kill(&mut self) -> io::Result<()> {
        match &mut self.0 {
            Child::Piped(child) => child.kill().await,
            Child::Console(child) => child.kill().await,
        }
    }
}

#[allow(unsafe_code)]
pub(super) fn console_mode(console: BorrowedHandle<'_>) -> Option<u32> {
    let mut mode = 0;
    // SAFETY: the console handle stays live under the borrow and mode is writable.
    (unsafe { GetConsoleMode(console.as_raw_handle(), &raw mut mode) } != 0).then_some(mode)
}

#[allow(unsafe_code)]
fn window_size(console: BorrowedHandle<'_>) -> io::Result<COORD> {
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: the handle stays live and info is a writable out buffer.
    if unsafe { GetConsoleScreenBufferInfo(console.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // The display may be smaller than the console's backing buffer.
    let width = info.srWindow.Right - info.srWindow.Left + 1;
    let height = info.srWindow.Bottom - info.srWindow.Top + 1;
    Ok(COORD {
        X: width,
        Y: height,
    })
}

pub(super) async fn run<T>(
    command: Command,
    stdout: BorrowedHandle<'_>,
    wait_for_exit: impl AsyncFnOnce(&mut SshChild) -> Result<T>,
) -> Result<SshTerminalOutput<T>> {
    let stdin = io::stdin();
    let stderr = io::stderr();
    let input_terminal = console_mode(stdin.as_handle());
    let redirect_stderr = console_mode(stderr.as_handle()).is_none();
    let (stderr_relay, stderr_pipe) = if redirect_stderr && stderr.is_terminal() {
        // MSYS and Cygwin terminal pipes are display sinks but are not Win32
        // console handles. A separate filtered relay preserves their routing.
        let (relay, pipe) = console_pipe(true)
            .await
            .into_diagnostic()
            .wrap_err("failed to create SSH stderr relay pipe")?;
        (Some(relay), Some(pipe))
    } else {
        (None, None)
    };
    let initial_size = window_size(stdout)
        .into_diagnostic()
        .wrap_err("failed to read the SSH terminal size")?;
    let writer = TerminalWriter::start(true, stderr_relay.is_some())
        .into_diagnostic()
        .wrap_err("failed to start SSH terminal writer")?;
    let (start_console, controller) = start_controller(stdout, initial_size)
        .into_diagnostic()
        .wrap_err("failed to start SSH pseudoconsole controller")?;
    let console = Console::new(initial_size)
        .await
        .into_diagnostic()
        .wrap_err("failed to create SSH pseudoconsole")?;
    let child = process::Process::spawn(
        &command,
        console.pty.0,
        input_terminal.is_none().then(|| stdin.as_handle()),
        stderr_pipe
            .as_ref()
            .map(AsHandle::as_handle)
            .or_else(|| redirect_stderr.then(|| stderr.as_handle())),
    )
    .into_diagnostic()
    .wrap_err("failed to spawn SSH with a pseudoconsole")?;
    drop(command);
    drop(stderr_pipe);
    let mut child = SshChild(Child::Console(child));

    let Console { input, output, pty } = console;
    if let Err(error) = start_console.send(pty) {
        drop(output);
        drop(input);
        drop(error);
        return Err(miette::miette!("SSH pseudoconsole controller stopped"));
    }
    let (exited, child_exit) = watch::channel(None);
    let mut controls_exit = child_exit.clone();
    let mut controller_exit = child_exit.clone();
    let stderr_exit = child_exit.clone();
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
                stderr_relay,
                async |bytes| writer.write(TerminalStream::Stderr, bytes).await,
                stderr_exit,
            )
            .await
            .into_diagnostic()
            .wrap_err("failed to render SSH stderr")
        },
        async {
            relay(
                Some(output),
                async |bytes| writer.write(TerminalStream::Stdout, bytes).await,
                child_exit,
            )
            .await
            .into_diagnostic()
            .wrap_err("failed to render SSH pseudoconsole output")
        },
        async {
            tokio::select! {
                biased;
                _ = controls_exit.changed() => Ok(()),
                result = forward_input(input, stdin.as_handle(), input_terminal) => result,
            }
            .into_diagnostic()
            .wrap_err("failed to forward SSH console input")
        },
        async move {
            // Close ConPTY while the output relay is draining its final frame.
            let _controller = controller;
            let _ = controller_exit.changed().await;
            Ok(())
        },
    );
    let writer_pending = writer.worker.finish_cancellation().await;
    match result {
        Ok((status, stderr, stdout, (), ())) => status.map(|exit| SshTerminalOutput {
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

struct Console {
    input: NamedPipeServer,
    output: NamedPipeServer,
    // Drop both pipes before the pseudoconsole if startup fails.
    pty: PseudoConsole,
}

impl Console {
    #[allow(unsafe_code)]
    async fn new(size: COORD) -> io::Result<Self> {
        // ConPTY uses synchronous pipe I/O. The relay owns the opposite,
        // overlapped ends so cancelling it closes pending operations.
        let (input, console_input) = console_pipe(false).await?;
        let (output, console_output) = console_pipe(true).await?;
        let mut console = 0;
        // SAFETY: the connected pipe handles stay live for the call and
        // console is a writable HPCON. ConPTY duplicates the handles.
        let status = unsafe {
            CreatePseudoConsole(
                size,
                console_input.as_raw_handle(),
                console_output.as_raw_handle(),
                0,
                &raw mut console,
            )
        };
        check_status(status)?;
        Ok(Self {
            input,
            output,
            pty: PseudoConsole(console),
        })
    }
}

#[allow(unsafe_code)]
async fn console_pipe(read_from_console: bool) -> io::Result<(NamedPipeServer, File)> {
    let name = format!(r"\\.\pipe\openshell-conpty-{}", Uuid::new_v4());
    let relay = private_pipe(&name, |options| {
        options
            .access_inbound(read_from_console)
            .access_outbound(!read_from_console);
    })?;
    let console = OpenOptions::new()
        .read(!read_from_console)
        .write(read_from_console)
        .open(name)?;
    relay.connect().await?;
    let mut client = 0;
    // SAFETY: relay is a live connected pipe and client is a writable DWORD.
    if unsafe { GetNamedPipeClientProcessId(relay.as_raw_handle(), &raw mut client) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if client != std::process::id() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((relay, console))
}

struct PseudoConsole(HPCON);

fn start_controller(
    stdout: BorrowedHandle<'_>,
    mut last_size: COORD,
) -> io::Result<(SyncSender<PseudoConsole>, Sender<()>)> {
    let stdout = stdout.try_clone_to_owned()?;
    let (start, console) = sync_channel::<PseudoConsole>(1);
    let (controller, stop) = channel();
    thread::Builder::new()
        .name("openshell-ssh-resize".into())
        .spawn(move || {
            let Ok(console) = console.recv() else {
                return;
            };
            // Both Win32 console calls are synchronous. Keep them off the
            // async relay so terminal backpressure cannot stall its deadline.
            while stop.recv_timeout(SIZE_POLL_INTERVAL) == Err(RecvTimeoutError::Timeout) {
                let Ok(size) = window_size(stdout.as_handle()) else {
                    continue;
                };
                if size.X != last_size.X || size.Y != last_size.Y {
                    match console.resize(size) {
                        Ok(()) => last_size = size,
                        Err(error) => tracing::debug!(%error, "failed to resize SSH pseudoconsole"),
                    }
                }
            }
        })?;
    Ok((start, controller))
}

impl PseudoConsole {
    #[allow(unsafe_code)]
    fn resize(&self, size: COORD) -> io::Result<()> {
        // SAFETY: this worker owns the live HPCON.
        check_status(unsafe { ResizePseudoConsole(self.0, size) })
    }
}

impl Drop for PseudoConsole {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: this is the sole owner of the live HPCON. The output end is
        // closed or being drained independently before the controller exits.
        unsafe { ClosePseudoConsole(self.0) };
    }
}

fn check_status(status: i32) -> io::Result<()> {
    if status < 0 {
        return Err(io::Error::other(format!(
            "pseudoconsole error {status:#010x}"
        )));
    }
    Ok(())
}

async fn forward_input(
    mut pipe: NamedPipeServer,
    console: BorrowedHandle<'_>,
    mode: Option<u32>,
) -> io::Result<()> {
    let Some(mode) = mode else {
        // The child reads its inherited redirected stdin directly. Keep the
        // ConPTY input pipe open until child exit so console input sees no EOF.
        return std::future::pending().await;
    };
    let _mode = InputMode::enable(console, mode)?;
    let mut reader = ConsoleReader::start(console)?;
    while let Some(next) = reader.bytes.recv().await {
        if let Err(error) = pipe.write_all(&next?).await {
            return match error.kind() {
                io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected => Ok(()),
                _ => Err(error),
            };
        }
    }
    Ok(())
}

struct ConsoleReader {
    thread: JoinHandle<()>,
    stopped: Arc<AtomicBool>,
    bytes: mpsc::Receiver<io::Result<Vec<u8>>>,
}

impl ConsoleReader {
    fn start(console: BorrowedHandle<'_>) -> io::Result<Self> {
        let console = console.try_clone_to_owned()?;
        let (sender, bytes) = mpsc::channel(1);
        let stopped = Arc::new(AtomicBool::new(false));
        let reader_stopped = stopped.clone();
        let thread = thread::Builder::new()
            .name("openshell-ssh-input".into())
            .spawn(move || {
                let mut buffer = [0; 2048];
                let mut high_surrogate = None;
                while !reader_stopped.load(Ordering::Acquire) {
                    let start = high_surrogate.map_or(0, |high| {
                        buffer[0] = high;
                        1
                    });
                    let result = match read_console(console.as_handle(), &mut buffer[start..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            let mut end = start + n;
                            // A console read may finish in the middle of a UTF-16 pair.
                            high_surrogate = None;
                            if (0xd800..=0xdbff).contains(&buffer[end - 1]) {
                                end -= 1;
                                high_surrogate = Some(buffer[end]);
                            }
                            if end == 0 {
                                continue;
                            }
                            Ok(String::from_utf16_lossy(&buffer[..end]).into_bytes())
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => Err(error),
                    };
                    if reader_stopped.load(Ordering::Acquire) {
                        break;
                    }
                    let done = result.is_err();
                    if sender.blocking_send(result).is_err() || done {
                        break;
                    }
                }
            })?;
        Ok(Self {
            thread,
            stopped,
            bytes,
        })
    }
}

#[allow(unsafe_code)]
fn read_console(console: BorrowedHandle<'_>, output: &mut [u16]) -> io::Result<usize> {
    let mut count = 0;
    // SAFETY: this thread owns a duplicate of the live console input handle.
    // The UTF-16 output buffer and count are writable through the call.
    if unsafe {
        ReadConsoleW(
            console.as_raw_handle(),
            output.as_mut_ptr().cast(),
            u32::try_from(output.len()).map_err(io::Error::other)?,
            &raw mut count,
            std::ptr::null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(count as usize)
}

impl Drop for ConsoleReader {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        self.bytes.close();
        let deadline = std::time::Instant::now() + INPUT_CANCEL_TIMEOUT;
        // Retry cancellation in case the reader had checked stopped, but had
        // yet to enter the synchronous console read on the first attempt.
        while !self.thread.is_finished() && std::time::Instant::now() < deadline {
            // SAFETY: JoinHandle keeps the thread handle live during the call.
            unsafe { CancelSynchronousIo(self.thread.as_raw_handle()) };
            thread::park_timeout(Duration::from_millis(2));
        }
    }
}

struct InputMode<'a> {
    console: BorrowedHandle<'a>,
    original: u32,
}

impl<'a> InputMode<'a> {
    #[allow(unsafe_code)]
    fn enable(console: BorrowedHandle<'a>, original: u32) -> io::Result<Self> {
        // Disable cooked input so Ctrl-C, escape keys and paste go to SSH's
        // console. The pseudoconsole handles line editing for non-raw children.
        let raw = (original | ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_EXTENDED_FLAGS)
            & !(ENABLE_ECHO_INPUT
                | ENABLE_LINE_INPUT
                | ENABLE_MOUSE_INPUT
                | ENABLE_PROCESSED_INPUT
                | ENABLE_QUICK_EDIT_MODE
                | ENABLE_WINDOW_INPUT);
        // SAFETY: console is a valid borrowed console input handle.
        if unsafe { SetConsoleMode(console.as_raw_handle(), raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { console, original })
    }
}

impl Drop for InputMode<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: console is the same live console input handle we configured.
        if unsafe { SetConsoleMode(self.console.as_raw_handle(), self.original) } == 0 {
            let error = io::Error::last_os_error();
            tracing::debug!(%error, "could not restore the SSH relay input mode");
        }
    }
}

pub(super) struct VtOutputMode {
    console: OwnedHandle,
    enabled: u32,
}

impl VtOutputMode {
    #[allow(unsafe_code)]
    pub(super) fn new(console: OwnedHandle, original_mode: Option<u32>) -> Self {
        let mut guard = Self {
            console,
            enabled: 0,
        };
        if let Some(mode) = original_mode {
            let enabled = (ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING) & !mode;
            // SAFETY: GetConsoleMode confirmed the owned handle is a console.
            if enabled != 0 {
                if unsafe { SetConsoleMode(guard.console.as_raw_handle(), mode | enabled) } == 0 {
                    let error = io::Error::last_os_error();
                    tracing::debug!(%error, "could not enable VT output for the SSH relay");
                } else {
                    guard.enabled = enabled;
                }
            }
        }
        guard
    }

    pub(super) fn as_handle(&self) -> BorrowedHandle<'_> {
        self.console.as_handle()
    }
}

impl Drop for VtOutputMode {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.enabled != 0
            && let Some(mode) = console_mode(self.console.as_handle())
        {
            // SAFETY: the owned console stays live and mode is writable.
            if unsafe { SetConsoleMode(self.console.as_raw_handle(), mode & !self.enabled) } == 0 {
                let error = io::Error::last_os_error();
                tracing::debug!(%error, "could not restore the SSH relay console mode");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Read, Seek, Write};
    use tokio::io::AsyncReadExt;

    const PROBE: &str = "OPENSHELL_TEST_CONPTY_CHILD";
    const TIMEOUT: Duration = Duration::from_secs(10);

    #[test]
    fn pseudoconsole_child_probe() {
        let Ok(mode) = std::env::var(PROBE) else {
            return;
        };
        if mode == "relay" {
            let stdin = io::stdin();
            let original_mode = console_mode(stdin.as_handle()).unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let output = runtime
                .block_on(super::super::run_ssh_with_terminal_output(
                    probe("console"),
                    true,
                    async |child| Ok(child.wait().await.into_diagnostic()?),
                ))
                .unwrap();
            assert_eq!(output.notice(), None);
            assert_eq!(console_mode(stdin.as_handle()), Some(original_mode));
            println!("input-mode-restored");
            std::process::exit(output.exit.code().unwrap());
        }
        let stdout = io::stdout();
        let size = window_size(stdout.as_handle()).unwrap();
        println!("first-size={}x{}", size.X, size.Y);
        if mode == "console" {
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line).unwrap();
            assert_eq!(line.trim_end(), "ready 雪🙂");
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let size = loop {
                let size = window_size(stdout.as_handle()).unwrap();
                if size.X == 101 && size.Y == 34 || std::time::Instant::now() >= deadline {
                    break size;
                }
                thread::sleep(SIZE_POLL_INTERVAL);
            };
            println!("second-size={}x{}", size.X, size.Y);
            let stdin = io::stdin();
            let console = stdin.as_handle();
            let mode = console_mode(console).unwrap();
            let _input = InputMode::enable(console, mode).unwrap();
            println!("ready-for-interrupt");
            let mut interrupt = [0];
            stdin.lock().read_exact(&mut interrupt).unwrap();
            assert_eq!(interrupt, [3]);
        } else {
            assert_eq!(
                std::env::current_dir().unwrap().canonicalize().unwrap(),
                std::env::temp_dir().canonicalize().unwrap()
            );
            let mut input = Vec::new();
            io::stdin().read_to_end(&mut input).unwrap();
            assert_eq!(input, [0, 255, 3, 10]);
            io::stderr().write_all(&input).unwrap();
        }
        stdout.lock().flush().unwrap();
        std::process::exit(47);
    }

    fn probe(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        let name = concat!(module_path!(), "::pseudoconsole_child_probe")
            .split_once("::")
            .unwrap()
            .1;
        command
            .arg("--exact")
            .arg(name)
            .arg("--nocapture")
            .env(PROBE, mode);
        command
    }

    async fn read_through(output: &mut NamedPipeServer, marker: &[u8]) -> Vec<u8> {
        tokio::time::timeout(TIMEOUT, async {
            let mut rendered = Vec::new();
            let mut bytes = [0; 2048];
            loop {
                let count = output.read(&mut bytes).await.unwrap();
                assert!(count > 0 && rendered.len() < 16_384, "{rendered:?}");
                rendered.extend_from_slice(&bytes[..count]);
                if rendered.windows(marker.len()).any(|part| part == marker) {
                    return rendered;
                }
            }
        })
        .await
        .unwrap()
    }

    async fn assert_interactive_probe(mode: &str) {
        const RESIZED: &[u8] = b"second-size=101x34";
        let mut session = Console::new(COORD { X: 79, Y: 27 }).await.unwrap();
        let mut child = process::Process::spawn(&probe(mode), session.pty.0, None, None).unwrap();

        read_through(&mut session.output, b"first-size=79x27").await;
        session.pty.resize(COORD { X: 101, Y: 34 }).unwrap();
        session
            .input
            .write_all("ready 雪🙂\r".as_bytes())
            .await
            .unwrap();
        let resized = read_through(&mut session.output, b"ready-for-interrupt").await;

        assert!(resized.windows(RESIZED.len()).any(|part| part == RESIZED));
        session.input.write_all(&[3]).await.unwrap();
        if mode == "relay" {
            read_through(&mut session.output, b"input-mode-restored").await;
        }
        assert_eq!(
            tokio::time::timeout(TIMEOUT, child.wait())
                .await
                .unwrap()
                .unwrap()
                .code(),
            Some(47),
        );
    }

    #[tokio::test]
    async fn windows_child_reads_initial_size_and_resize_from_its_stdout_console() {
        assert_interactive_probe("console").await;
    }

    #[tokio::test]
    async fn windows_terminal_relay_preserves_input_resize_and_console_mode() {
        assert_interactive_probe("relay").await;
    }

    #[tokio::test]
    async fn windows_pseudoconsole_preserves_redirected_input_and_error_bytes() {
        let mut input = tempfile::tempfile().unwrap();
        input.write_all(&[0, 255, 3, 10]).unwrap();
        input.rewind().unwrap();
        let mut stderr = tempfile::tempfile().unwrap();
        let mut probe = probe("redirected");
        probe.current_dir(std::env::temp_dir());

        let mut session = Console::new(COORD { X: 80, Y: 25 }).await.unwrap();
        let mut child = process::Process::spawn(
            &probe,
            session.pty.0,
            Some(input.as_handle()),
            Some(stderr.as_handle()),
        )
        .unwrap();
        read_through(&mut session.output, b"first-size=80x25").await;
        assert_eq!(
            tokio::time::timeout(TIMEOUT, child.wait())
                .await
                .unwrap()
                .unwrap()
                .code(),
            Some(47),
        );
        stderr.rewind().unwrap();
        let mut redirected = Vec::new();
        stderr.read_to_end(&mut redirected).unwrap();
        assert_eq!(redirected, [0, 255, 3, 10]);
    }
}
