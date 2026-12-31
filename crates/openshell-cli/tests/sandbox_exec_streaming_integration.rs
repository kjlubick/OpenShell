// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

mod helpers;

use std::fs::File;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use helpers::{build_ca, build_client_cert, build_server_cert};
use nix::errno::Errno;
use nix::pty::{Winsize, openpty};
use openshell_core::proto::{self, exec_sandbox_event, exec_sandbox_input};
use openshell_core::replica_routing::{OWNER_REPLICA_HEADER, ROUTE_REPLICA_HEADER};
use openshell_server::test_support::grpc::open_shell_server::{OpenShell, OpenShellServer};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};

const DEADLINE: Duration = Duration::from_secs(10);
const STDIN_LIMIT: usize = 4 * 1024 * 1024;
type EventStream = tonic::codegen::BoxStream<proto::ExecSandboxEvent>;

#[derive(Clone, Copy)]
enum Scenario {
    Echo,
    EarlyExit,
    ErrorAfterExit,
    ErrorAfterInput,
    TerminalOutput {
        expect_keyboard_input: bool,
    },
    /// The gateway's readiness gate rejects the first interactive attempt,
    /// then the edge proxy answers the routed resend as unavailable.
    ReadinessThenRoutedUnavailable,
    /// The rewait's entry read meets a transient unavailable, then the routed
    /// resend succeeds.
    RewaitTransientLookup,
}

#[derive(Default)]
struct Calls {
    lookups: usize,
    unary: usize,
    interactive: usize,
    starts: Vec<proto::ExecSandboxRequest>,
    terminal_unary_tty: Option<bool>,
    input_bytes: usize,
}

#[derive(Clone)]
struct MockGateway {
    scenario: Scenario,
    calls: Arc<Mutex<Calls>>,
}

fn stdout(data: impl Into<Vec<u8>>) -> proto::ExecSandboxEvent {
    proto::ExecSandboxEvent {
        payload: Some(exec_sandbox_event::Payload::Stdout(
            proto::ExecSandboxStdout { data: data.into() },
        )),
    }
}

fn stderr(data: impl Into<Vec<u8>>) -> proto::ExecSandboxEvent {
    proto::ExecSandboxEvent {
        payload: Some(exec_sandbox_event::Payload::Stderr(
            proto::ExecSandboxStderr { data: data.into() },
        )),
    }
}

const CLIPBOARD_PAYLOAD: &[u8] = b"b3BlbnNoZWxsLXRlc3Q=";
const KITTY_WRITE_FRAMES: [&[u8]; 3] = [
    b"\x1b]5522;type=write\x07",
    b"\x1b]5522;type=wdata:mime=dGV4dC9wbGFpbg==;bWFya2Vy\x1b\\",
    b"\x1b]5522;type=wdata\x07",
];
const STDOUT_FRAMES: [&[u8]; 7] = [
    b"stdout:\x1b[?1049h\x1b[31m",
    b"\x1b]52;",
    b"c;b3BlbnNoZWxsLXRlc3Q=\x07",
    KITTY_WRITE_FRAMES[0],
    KITTY_WRITE_FRAMES[1],
    KITTY_WRITE_FRAMES[2],
    "雪\x1b[0m\x1b[?1049l\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\".as_bytes(),
];
const STDERR_FRAMES: [&[u8]; 6] = [
    b"\x1b]52;c;b3BlbnNoZWxsLXRlc3Q=\x1b",
    b"\\",
    KITTY_WRITE_FRAMES[0],
    KITTY_WRITE_FRAMES[1],
    KITTY_WRITE_FRAMES[2],
    "stderr:\x1b[2J\x1b[H☃".as_bytes(),
];
const STDOUT_VISIBLE: &[u8] = "stdout:\x1b[?1049h\x1b[31m雪\x1b[0m\x1b[?1049llink".as_bytes();
const STDERR_VISIBLE: &[u8] = "stderr:\x1b[2J\x1b[H☃".as_bytes();
const KEYBOARD_READY: &[u8] = b"keyboard-ready";
const KEYBOARD_INPUT: &[u8] = b"q";
const KEYBOARD_RECEIVED: &[u8] = b"keyboard-received";

fn terminal_output_events() -> impl Iterator<Item = Result<proto::ExecSandboxEvent, Status>> {
    let [
        stdout_prefix,
        stdout_osc_start,
        stdout_osc_end,
        ..,
        stdout_suffix,
    ] = STDOUT_FRAMES;
    let [stderr_osc_start, stderr_osc_end, .., stderr_text] = STDERR_FRAMES;
    let [kitty_start, kitty_data, kitty_end] = KITTY_WRITE_FRAMES;
    // Start stderr's OSC while stdout is still holding its own selector.
    [
        stdout(stdout_prefix),
        stdout(stdout_osc_start),
        stderr(stderr_osc_start),
        stderr(stderr_osc_end),
        stdout(stdout_osc_end),
        stdout(kitty_start),
        stdout(kitty_data),
        stdout(kitty_end),
        stderr(kitty_start),
        stderr(kitty_data),
        stderr(kitty_end),
        stdout(stdout_suffix),
        stderr(stderr_text),
    ]
    .into_iter()
    .map(Ok)
}

fn exit(code: i32) -> proto::ExecSandboxEvent {
    proto::ExecSandboxEvent {
        payload: Some(exec_sandbox_event::Payload::Exit(proto::ExecSandboxExit {
            exit_code: code,
            ..Default::default()
        })),
    }
}

impl MockGateway {
    async fn exchange(
        self,
        mut input: tonic::Streaming<proto::ExecSandboxInput>,
        output: mpsc::Sender<Result<proto::ExecSandboxEvent, Status>>,
    ) {
        let Some(exec_sandbox_input::Payload::Start(start)) = input
            .message()
            .await
            .expect("read start frame")
            .expect("start frame")
            .payload
        else {
            panic!("first frame must start the command");
        };
        if !matches!(self.scenario, Scenario::TerminalOutput { .. }) {
            assert!(!start.tty, "streaming pipes must not allocate a TTY");
        }
        assert!(start.stdin.is_empty(), "stdin must follow the start frame");
        self.calls.lock().unwrap().starts.push(start);

        match self.scenario {
            Scenario::EarlyExit | Scenario::ErrorAfterExit => {
                let _ = output.send(Ok(stdout(b"before-exit\n".to_vec()))).await;
                let _ = output.send(Ok(exit(0))).await;
                if matches!(self.scenario, Scenario::ErrorAfterExit) {
                    send_trailer_error(&output).await;
                }
                return;
            }
            Scenario::ReadinessThenRoutedUnavailable | Scenario::RewaitTransientLookup => {
                let _ = output.send(Ok(exit(0))).await;
                return;
            }
            Scenario::TerminalOutput {
                expect_keyboard_input,
            } => {
                for event in terminal_output_events() {
                    output.send(event).await.unwrap();
                }
                if expect_keyboard_input {
                    output.send(Ok(stdout(KEYBOARD_READY))).await.unwrap();
                    let Some(exec_sandbox_input::Payload::Stdin(keys)) =
                        input.message().await.unwrap().unwrap().payload
                    else {
                        panic!("expected keyboard input");
                    };
                    assert_eq!(keys, KEYBOARD_INPUT);
                    output.send(Ok(stdout(KEYBOARD_RECEIVED))).await.unwrap();
                }
                output.send(Ok(exit(0))).await.unwrap();
                return;
            }
            Scenario::Echo | Scenario::ErrorAfterInput => {}
        }

        loop {
            let message = tokio::select! {
                biased;
                () = output.closed() => return,
                message = input.message() => message,
            };
            match message {
                Ok(Some(frame)) => match frame.payload {
                    Some(exec_sandbox_input::Payload::Stdin(bytes)) => {
                        self.calls.lock().unwrap().input_bytes += bytes.len();
                        if matches!(self.scenario, Scenario::Echo)
                            && output.send(Ok(stdout(bytes))).await.is_err()
                        {
                            return;
                        }
                    }
                    None => return,
                    unexpected => panic!("unexpected input after start: {unexpected:?}"),
                },
                Ok(None) => break,
                Err(_) => return,
            }
        }

        match self.scenario {
            Scenario::Echo => {
                let _ = output.send(Ok(stdout(b"after-eof\n".to_vec()))).await;
                let _ = output.send(Ok(stderr(b"remote-stderr\n".as_slice()))).await;
                let _ = output.send(Ok(exit(7))).await;
            }
            Scenario::ErrorAfterInput => {
                let _ = output.send(Ok(exit(0))).await;
                send_trailer_error(&output).await;
            }
            _ => unreachable!(),
        }
    }
}

async fn send_trailer_error(output: &mpsc::Sender<Result<proto::ExecSandboxEvent, Status>>) {
    // Separate the Exit message from the failing final gRPC status. A client
    // that stops at Exit reports success before this failure arrives.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = output
        .send(Err(Status::internal("failure after exit")))
        .await;
}

#[tonic::async_trait]
impl OpenShell for MockGateway {
    async fn get_sandbox(
        &self,
        _: Request<proto::GetSandboxRequest>,
    ) -> Result<Response<proto::SandboxResponse>, Status> {
        let lookup = {
            let mut calls = self.calls.lock().unwrap();
            calls.lookups += 1;
            calls.lookups
        };
        if matches!(self.scenario, Scenario::RewaitTransientLookup) && lookup == 2 {
            // The edge proxy answers `unavailable` while gateway replicas
            // roll, which is exactly when the rewait re-reads the sandbox.
            return Err(Status::unavailable("no healthy upstream"));
        }
        let mut response = Response::new(proto::SandboxResponse {
            sandbox: Some(proto::Sandbox {
                metadata: Some(proto::datamodel::v1::ObjectMeta {
                    id: "test-id".to_string(),
                    name: "test-sandbox".to_string(),
                    workspace: "default".to_string(),
                    ..Default::default()
                }),
                status: Some(proto::SandboxStatus {
                    phase: proto::SandboxPhase::Ready.into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        response.metadata_mut().insert(
            OWNER_REPLICA_HEADER,
            tonic::metadata::AsciiMetadataValue::from_static("gateway-test"),
        );
        Ok(response)
    }

    async fn exec_sandbox(
        &self,
        request: Request<proto::ExecSandboxRequest>,
    ) -> Result<Response<EventStream>, Status> {
        let mut calls = self.calls.lock().unwrap();
        calls.unary += 1;
        if matches!(
            self.scenario,
            Scenario::TerminalOutput {
                expect_keyboard_input: false
            }
        ) {
            calls.terminal_unary_tty = Some(request.into_inner().tty);
            let events = terminal_output_events().chain(std::iter::once(Ok(exit(0))));
            return Ok(Response::new(Box::pin(tokio_stream::iter(events))));
        }
        Err(Status::unimplemented("test requires streaming exec"))
    }

    async fn exec_sandbox_interactive(
        &self,
        request: Request<tonic::Streaming<proto::ExecSandboxInput>>,
    ) -> Result<Response<EventStream>, Status> {
        let routed = request.metadata().contains_key(ROUTE_REPLICA_HEADER);
        if matches!(
            self.scenario,
            Scenario::ReadinessThenRoutedUnavailable | Scenario::RewaitTransientLookup
        ) {
            let attempt = {
                let mut calls = self.calls.lock().unwrap();
                calls.interactive += 1;
                calls.interactive
            };
            match (self.scenario, attempt) {
                (_, 1) => {
                    assert!(routed, "the first attempt targets the owner");
                    // The gateway's readiness gate, before any relay opens.
                    return Err(Status::failed_precondition("sandbox is not ready"));
                }
                (Scenario::ReadinessThenRoutedUnavailable, 2) => {
                    assert!(routed, "the resend targets the owner the rewait re-learned");
                    return Err(Status::unavailable("no healthy upstream"));
                }
                (Scenario::ReadinessThenRoutedUnavailable, 3) => {
                    assert!(!routed, "the fallback must retry without routing");
                }
                (Scenario::RewaitTransientLookup, 2) => {
                    assert!(routed, "the resend targets the owner the rewait re-learned");
                }
                _ => panic!("unexpected interactive attempt {attempt}"),
            }
        }
        let (sender, receiver) = mpsc::channel(1);
        let service = self.clone();
        tokio::spawn(async move {
            service.exchange(request.into_inner(), sender).await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }
}

struct TestGateway {
    endpoint: String,
    config: tempfile::TempDir,
    calls: Arc<Mutex<Calls>>,
    task: JoinHandle<()>,
}

impl Drop for TestGateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestGateway {
    async fn start(scenario: Scenario) -> Self {
        let (ca, ca_key) = build_ca();
        let (server_cert, server_key) = build_server_cert(&ca, &ca_key);
        let (client_cert, client_key) = build_client_cert(&ca, &ca_key);
        let config = tempfile::tempdir().unwrap();
        let certs = config.path().join("openshell/gateways/test-gateway/mtls");
        std::fs::create_dir_all(&certs).unwrap();
        std::fs::write(certs.join("ca.crt"), ca.pem()).unwrap();
        std::fs::write(certs.join("tls.crt"), client_cert).unwrap();
        std::fs::write(certs.join("tls.key"), client_key).unwrap();
        let tls = ServerTlsConfig::new()
            .identity(Identity::from_pem(server_cert, server_key))
            .client_ca_root(Certificate::from_pem(ca.pem()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let calls = Arc::new(Mutex::new(Calls::default()));
        let service = MockGateway {
            scenario,
            calls: Arc::clone(&calls),
        };
        let task = tokio::spawn(async move {
            Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(OpenShellServer::new(service))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        Self {
            endpoint,
            config,
            calls,
            task,
        }
    }

    fn base_command(&self) -> Command {
        // Run the same subprocess regression against an official CLI when
        // establishing that the unfixed version reports the wrong result.
        let baseline = std::env::var_os("OPENSHELL_STREAMING_TEST_BASELINE_CLI");
        let executable = baseline
            .as_deref()
            .map_or_else(|| Path::new(env!("CARGO_BIN_EXE_openshell")), Path::new);
        let mut command = Command::new(executable);
        command.args([
            "--gateway",
            "test-gateway",
            "--gateway-endpoint",
            &self.endpoint,
            "--workspace",
            "default",
            "--color",
            "never",
            "sandbox",
            "exec",
            "--name",
            "test-sandbox",
            // Opt into the readiness wait the retry scenarios exercise.
            "--exec-wait-timeout",
            "30",
        ]);
        command
            .env("XDG_CONFIG_HOME", self.config.path())
            .env(
                "OPENSHELL_SYSTEM_GATEWAY_DIR",
                self.config.path().join("system"),
            )
            .env_remove("OPENSHELL_GATEWAY")
            .env_remove("OPENSHELL_GATEWAY_ENDPOINT")
            .env_remove("OPENSHELL_GATEWAY_INSECURE")
            .env_remove("RUST_LOG")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    fn command(&self) -> Command {
        let mut command = self.base_command();
        command.args(["--no-tty", "--no-login-shell", "--", "test-command"]);
        command
    }

    fn spawn(&self) -> Child {
        self.command().spawn().unwrap()
    }

    fn assert_one_stream(&self) {
        let calls = self.calls.lock().unwrap();
        assert_eq!(calls.lookups, 1);
        assert_eq!(calls.starts.len(), 1, "a command must not be relaunched");
        assert_eq!(calls.unary, 0, "test input must select streaming exec");
    }
}

async fn finish(child: Child) -> Output {
    timeout(DEADLINE, child.wait_with_output())
        .await
        .expect("CLI did not terminate before the deadline")
        .unwrap()
}

#[derive(Clone, Copy)]
enum ExecStdin {
    Closed,
    OpenPipe,
    Terminal,
}

#[derive(Clone, Copy)]
enum TerminalOutputs {
    Neither,
    Stdout,
    Stderr,
    Both,
}

fn contains_bytes(bytes: &[u8], marker: &[u8]) -> bool {
    bytes.windows(marker.len()).any(|window| window == marker)
}

// Model the clipboard action for the synthetic payload. The PTY is just a
// byte recorder and has no connection to a terminal emulator or clipboard.
fn would_set_clipboard(recording: &[u8]) -> bool {
    const SET_CLIPBOARD: &[u8] = b"\x1b]52;c;";
    recording
        .windows(SET_CLIPBOARD.len())
        .enumerate()
        .filter(|(_, prefix)| *prefix == SET_CLIPBOARD)
        .any(|(offset, _)| {
            recording[offset + SET_CLIPBOARD.len()..]
                .strip_prefix(CLIPBOARD_PAYLOAD)
                .is_some_and(|rest| rest.starts_with(b"\x07") || rest.starts_with(b"\x1b\\"))
        })
}

async fn record_terminal(master: File, send_keyboard_input: bool) -> Vec<u8> {
    let mut master = tokio::fs::File::from_std(master);
    let mut recording = Vec::new();
    let mut keyboard_sent = false;
    let mut buffer = [0; 256];
    loop {
        let count = match master.read(&mut buffer).await {
            Ok(0) => break,
            Ok(count) => count,
            // Linux reports EIO when the last slave descriptor is closed.
            Err(error) if error.raw_os_error() == Some(Errno::EIO as i32) => break,
            Err(error) => panic!("read recording PTY: {error}"),
        };
        recording.extend_from_slice(&buffer[..count]);
        if send_keyboard_input && !keyboard_sent && contains_bytes(&recording, KEYBOARD_READY) {
            master.write_all(KEYBOARD_INPUT).await.unwrap();
            master.flush().await.unwrap();
            keyboard_sent = true;
        }
    }
    recording
}

async fn check_terminal_output(
    name: &str,
    tty_flag: Option<&str>,
    stdin: ExecStdin,
    outputs: TerminalOutputs,
    expected_tty: bool,
    expected_streaming: bool,
) {
    let stdout_terminal = matches!(outputs, TerminalOutputs::Stdout | TerminalOutputs::Both);
    let stderr_terminal = matches!(outputs, TerminalOutputs::Stderr | TerminalOutputs::Both);
    let expect_keyboard_input = matches!(stdin, ExecStdin::Terminal) && expected_tty;
    let gateway = TestGateway::start(Scenario::TerminalOutput {
        expect_keyboard_input,
    })
    .await;
    let mut command = gateway.base_command();
    if let Some(tty_flag) = tty_flag {
        command.arg(tty_flag);
    }
    command.args(["--no-login-shell", "--", "test-command"]);

    let size = Winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pty = openpty(Some(&size), None).unwrap();
    let slave = File::from(pty.slave);
    match stdin {
        ExecStdin::Closed => command.stdin(Stdio::null()),
        ExecStdin::OpenPipe => command.stdin(Stdio::piped()),
        ExecStdin::Terminal => command.stdin(Stdio::from(slave.try_clone().unwrap())),
    };
    if stdout_terminal {
        command.stdout(Stdio::from(slave.try_clone().unwrap()));
    }
    if stderr_terminal {
        command.stderr(Stdio::from(slave.try_clone().unwrap()));
    }
    let mut child = command.spawn().unwrap();
    drop(command);
    drop(slave);
    // Holding this pipe open forces the streaming RPC without a local TTY.
    let _held_open = child.stdin.take();
    let record = async {
        if stdout_terminal || stderr_terminal {
            record_terminal(File::from(pty.master), expect_keyboard_input).await
        } else {
            Vec::new()
        }
    };
    let (output, recording) = tokio::join!(finish(child), timeout(DEADLINE, record));
    let recording = recording.expect("PTY recording did not finish before the deadline");
    assert!(
        output.status.success(),
        "{name}: unexpected CLI status {}",
        output.status
    );
    assert!(
        !would_set_clipboard(&recording),
        "{name}: simulated clipboard write"
    );
    let kitty_write = KITTY_WRITE_FRAMES.concat();
    assert!(
        !contains_bytes(&recording, &kitty_write),
        "{name}: simulated multipart clipboard write"
    );

    let mut expected_recording = Vec::new();
    for (on_terminal, visible, original, redirected) in [
        (
            stdout_terminal,
            STDOUT_VISIBLE,
            STDOUT_FRAMES.concat(),
            output.stdout,
        ),
        (
            stderr_terminal,
            STDERR_VISIBLE,
            STDERR_FRAMES.concat(),
            output.stderr,
        ),
    ] {
        // Feed each original fixture through the same recording model, so a
        // malformed fixture cannot make omission of the filter pass.
        assert!(would_set_clipboard(&original));
        assert!(contains_bytes(&original, &kitty_write));
        if on_terminal {
            expected_recording.extend_from_slice(visible);
            assert!(redirected.is_empty(), "{name}: duplicate redirected bytes");
        } else {
            assert_eq!(redirected, original, "{name}: redirected bytes changed");
        }
    }
    if expect_keyboard_input {
        expected_recording.extend_from_slice(KEYBOARD_READY);
        expected_recording.extend_from_slice(KEYBOARD_RECEIVED);
    }
    assert_eq!(
        recording, expected_recording,
        "{name}: display bytes changed"
    );

    let calls = gateway.calls.lock().unwrap();
    if expected_streaming {
        assert_eq!(calls.unary, 0, "{name}: expected the interactive RPC");
        assert_eq!(
            calls.starts.len(),
            1,
            "{name}: expected one streaming start"
        );
        assert_eq!(
            calls.starts[0].tty, expected_tty,
            "{name}: incorrect remote TTY mode"
        );
    } else {
        assert_eq!(calls.unary, 1, "{name}: expected one single-request RPC");
        assert!(
            calls.starts.is_empty(),
            "{name}: unexpected streaming start"
        );
        assert_eq!(
            calls.terminal_unary_tty,
            Some(expected_tty),
            "{name}: incorrect remote TTY mode"
        );
    }
}

#[tokio::test]
async fn sandbox_exec_filters_terminal_output_per_destination() {
    check_terminal_output(
        "auto mode with a terminal on stdout",
        None,
        ExecStdin::Closed,
        TerminalOutputs::Stdout,
        false,
        false,
    )
    .await;
    check_terminal_output(
        "auto mode with a terminal on stderr",
        None,
        ExecStdin::Closed,
        TerminalOutputs::Stderr,
        false,
        false,
    )
    .await;
    check_terminal_output(
        "forced non-TTY mode with terminal output",
        Some("--no-tty"),
        ExecStdin::Terminal,
        TerminalOutputs::Both,
        false,
        false,
    )
    .await;
    check_terminal_output(
        "forced TTY mode with terminal output",
        Some("--tty"),
        ExecStdin::Closed,
        TerminalOutputs::Both,
        true,
        false,
    )
    .await;
    check_terminal_output(
        "forced TTY mode with redirected output",
        Some("--tty"),
        ExecStdin::Closed,
        TerminalOutputs::Neither,
        true,
        false,
    )
    .await;
    check_terminal_output(
        "streaming pipe input with only stderr on a terminal",
        Some("--no-tty"),
        ExecStdin::OpenPipe,
        TerminalOutputs::Stderr,
        false,
        true,
    )
    .await;
    check_terminal_output(
        "streaming pipe input with redirected output",
        Some("--no-tty"),
        ExecStdin::OpenPipe,
        TerminalOutputs::Neither,
        false,
        true,
    )
    .await;
}

#[tokio::test]
async fn interactive_exec_preserves_rendering_and_keyboard_input() {
    check_terminal_output(
        "automatic TTY mode with both streams on one terminal",
        None,
        ExecStdin::Terminal,
        TerminalOutputs::Both,
        true,
        true,
    )
    .await;
}

async fn send_input(child: &mut Child, input: &[u8]) {
    let mut stdin = child.stdin.take().unwrap();
    // An oversized input or failed relay may close the pipe before all bytes
    // are written. The subprocess status and RPC observations decide success.
    let _ = timeout(DEADLINE, stdin.write_all(input))
        .await
        .expect("stdin write timed out");
}

#[tokio::test]
async fn default_open_pipe_exchanges_input_after_grace_and_closes_cleanly() {
    let gateway = TestGateway::start(Scenario::Echo).await;
    let mut child = gateway.spawn();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    for request in ["before grace\n", "after grace\n"] {
        stdin.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        timeout(DEADLINE, stdout.read_line(&mut response))
            .await
            .expect("default exec must respond before stdin EOF")
            .unwrap();
        assert_eq!(response, request);
    }
    drop(stdin);
    let mut final_stdout = String::new();
    timeout(DEADLINE, stdout.read_to_string(&mut final_stdout))
        .await
        .unwrap()
        .unwrap();
    let output = finish(child).await;
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(final_stdout, "after-eof\n");
    assert_eq!(output.stderr, b"remote-stderr\n");
    gateway.assert_one_stream();
}

#[tokio::test]
async fn default_remote_exit_does_not_wait_for_idle_open_stdin() {
    let gateway = TestGateway::start(Scenario::EarlyExit).await;
    let mut child = gateway.spawn();
    let held_open = child.stdin.take().unwrap();
    let output = finish(child).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"before-exit\n");
    assert!(output.stderr.is_empty());
    gateway.assert_one_stream();
    drop(held_open);
}

#[tokio::test]
async fn default_open_pipe_checks_trailer_error_after_exit() {
    let gateway = TestGateway::start(Scenario::ErrorAfterExit).await;
    let mut child = gateway.spawn();
    let held_open = child.stdin.take().unwrap();
    let output = finish(child).await;
    gateway.assert_one_stream();
    assert!(
        !output.status.success(),
        "Exit must not hide a failing trailer"
    );
    assert_eq!(output.stdout, b"before-exit\n");
    assert!(String::from_utf8_lossy(&output.stderr).contains("failure after exit"));
    drop(held_open);
}

#[tokio::test]
async fn default_large_finite_input_checks_trailer_error_after_exit() {
    let gateway = TestGateway::start(Scenario::ErrorAfterInput).await;
    // All bytes and EOF are available before launch, so collection need not
    // wait for a pipe writer. Metadata pushes this request above 1 MiB and
    // selects streaming exec even when input finishes within the grace period.
    let input_size = 1024 * 1024;
    let input_path = gateway.config.path().join("stdin");
    std::fs::write(&input_path, vec![b'x'; input_size]).unwrap();
    let child = gateway
        .command()
        .stdin(Stdio::from(File::open(input_path).unwrap()))
        .spawn()
        .unwrap();
    let output = finish(child).await;
    gateway.assert_one_stream();
    assert_eq!(gateway.calls.lock().unwrap().input_bytes, input_size);
    assert!(
        !output.status.success(),
        "Exit must not hide a failing trailer"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("failure after exit"));
}

#[tokio::test]
async fn default_open_pipe_overflow_warns_after_forwarding_prefix() {
    let gateway = TestGateway::start(Scenario::Echo).await;
    let mut child = gateway.spawn();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"prefix\n")
        .await
        .unwrap();
    let mut response = String::new();
    timeout(DEADLINE, stdout.read_line(&mut response))
        .await
        .expect("prefix must reach the command before sending overflow")
        .unwrap();
    assert_eq!(response, "prefix\n");
    // Drain echo output concurrently so stdout backpressure cannot prevent
    // the input writer from reaching the cumulative prefix-and-remainder cap.
    let drain = tokio::spawn(async move {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).await.unwrap();
    });
    send_input(&mut child, &vec![b'x'; STDIN_LIMIT]).await;
    let output = finish(child).await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("streamed stdin exceeds the 4 MiB limit"),
        "{stderr}"
    );
    assert!(stderr.contains("partial input"), "{stderr}");
    timeout(DEADLINE, drain).await.unwrap().unwrap();
    gateway.assert_one_stream();
    assert!(gateway.calls.lock().unwrap().input_bytes <= STDIN_LIMIT);
}

/// Run an exec whose collected stdin forces the interactive streaming path,
/// then closes so the request is replayable.
async fn run_large_pipe_exec(gateway: &TestGateway) -> Output {
    let input_path = gateway.config.path().join("stdin");
    std::fs::write(&input_path, vec![b'x'; 1024 * 1024]).unwrap();
    let child = gateway
        .command()
        .stdin(Stdio::from(File::open(input_path).unwrap()))
        .spawn()
        .unwrap();
    finish(child).await
}

/// The interactive resend after a readiness-gate rejection has the same
/// unrouted fallback as the first attempt: the edge proxy can answer the
/// re-learned owner with `unavailable` while replicas roll, and no gateway
/// received the command, so replaying the start message is safe.
#[tokio::test]
async fn interactive_resend_retries_unrouted_after_readiness_rejection() {
    let gateway = TestGateway::start(Scenario::ReadinessThenRoutedUnavailable).await;
    let output = run_large_pipe_exec(&gateway).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let calls = gateway.calls.lock().unwrap();
    assert_eq!(calls.interactive, 3, "the resend must fall back unrouted");
    assert_eq!(calls.starts.len(), 1, "a command must not be relaunched");
}

/// The rewait's entry read tolerates the edge proxy's transient `unavailable`
/// the way the main wait loop does, instead of failing the exec.
#[tokio::test]
async fn rewait_entry_read_tolerates_unavailable() {
    let gateway = TestGateway::start(Scenario::RewaitTransientLookup).await;
    let output = run_large_pipe_exec(&gateway).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let calls = gateway.calls.lock().unwrap();
    assert_eq!(calls.lookups, 3, "the rewait must retry the transient read");
    assert_eq!(calls.interactive, 2);
    assert_eq!(calls.starts.len(), 1, "a command must not be relaunched");
}
