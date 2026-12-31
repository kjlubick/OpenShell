// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Drive the Windows SSH handler over in-memory streams and control boundary
//! replies to exercise resize ordering and teardown deterministically.

use super::*;
use openshell_core::ssh_exec::{ARGV_PREFIX, SshExecArgv};
use openshell_isolation_interface::contract::{
    BackendError, BoundaryDuplexStream, BoundaryExitStatus, BoundaryOutput, BoundarySignal,
    ExecSpec, LoopbackTarget,
};
use openshell_sandbox_backend::test_support as rpc_test;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncReadExt as _;
use tokio::sync::{mpsc, watch};

#[derive(Clone)]
enum TerminalState {
    Open,
    Closed {
        exit_status: watch::Receiver<Option<BoundaryExitStatus>>,
    },
}

#[derive(Clone)]
struct TerminalResizeProbe {
    resize_tx: mpsc::UnboundedSender<((u16, u16), bool)>,
    state: TerminalState,
}

#[async_trait::async_trait]
impl rpc_test::BoundaryExec for TerminalResizeProbe {
    async fn exec(&self, spec: ExecSpec) -> Result<rpc_test::ExecSession, BackendError> {
        assert!(spec.pty, "boundary exec requests a PTY");
        let runtime = Arc::new(self.clone());
        let stdout: BoundaryOutput = match &self.state {
            TerminalState::Open => Box::new(tokio::io::empty()),
            TerminalState::Closed { .. } => Box::new(&b"hello"[..]),
        };
        Ok(rpc_test::ExecSession {
            process: runtime.clone(),
            stdin: None,
            stdout,
            stderr: None,
            terminal: Some(runtime),
            output_status: None,
        })
    }
}

#[async_trait::async_trait]
impl rpc_test::BoundaryTerminal for TerminalResizeProbe {
    async fn resize(&self, cols: u16, rows: u16) -> Result<(), BackendError> {
        let result = match &self.state {
            TerminalState::Open => Ok(()),
            TerminalState::Closed { .. } => Err(BackendError::Terminated(
                "resize MXC terminal: ConPTY closed".into(),
            )),
        };
        self.resize_tx
            .send(((cols, rows), result.is_ok()))
            .expect("record terminal resize");
        result
    }
}

#[async_trait::async_trait]
impl rpc_test::BoundaryProcess for TerminalResizeProbe {
    async fn wait(&self) -> Result<BoundaryExitStatus, BackendError> {
        match &self.state {
            TerminalState::Open => std::future::pending().await,
            TerminalState::Closed { exit_status } => {
                let mut exit_status = exit_status.clone();
                let status = exit_status
                    .wait_for(Option::is_some)
                    .await
                    .expect("publish terminal exit status");
                Ok(status.expect("terminal exit status is available"))
            }
        }
    }

    async fn signal(&self, _signal: BoundarySignal) -> Result<(), BackendError> {
        Ok(())
    }

    async fn terminate(&self) -> Result<(), BackendError> {
        Ok(())
    }
}

struct UnusedLoopback;

#[async_trait::async_trait]
impl rpc_test::BoundaryLoopbackConnector for UnusedLoopback {
    async fn connect(&self, _target: LoopbackTarget) -> Result<BoundaryDuplexStream, BackendError> {
        Err(BackendError::Unsupported(
            "test does not forward ports".into(),
        ))
    }
}

#[derive(Clone)]
struct PipeBackedExec {
    requested_pty: bool,
    terminated: mpsc::UnboundedSender<()>,
    exit_status: watch::Sender<Option<BoundaryExitStatus>>,
}

#[async_trait::async_trait]
impl rpc_test::BoundaryExec for PipeBackedExec {
    async fn exec(&self, spec: ExecSpec) -> Result<rpc_test::ExecSession, BackendError> {
        assert_eq!(
            spec.pty, self.requested_pty,
            "PTY request reaching boundary"
        );
        Ok(rpc_test::ExecSession {
            process: Arc::new(self.clone()),
            stdin: Some(Box::new(tokio::io::sink())),
            stdout: Box::new(&b"pipe output"[..]),
            stderr: Some(Box::new(tokio::io::empty())),
            terminal: None,
            output_status: None,
        })
    }
}

#[async_trait::async_trait]
impl rpc_test::BoundaryProcess for PipeBackedExec {
    async fn wait(&self) -> Result<BoundaryExitStatus, BackendError> {
        let mut exit_status = self.exit_status.subscribe();
        let status = exit_status
            .wait_for(Option::is_some)
            .await
            .expect("publish pipe process status");
        Ok(status.expect("pipe process status is available"))
    }

    async fn signal(&self, _signal: BoundarySignal) -> Result<(), BackendError> {
        Ok(())
    }

    async fn terminate(&self) -> Result<(), BackendError> {
        self.terminated
            .send(())
            .expect("record pipe process termination");
        self.exit_status
            .send_replace(Some(BoundaryExitStatus::Exited(91)));
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ResizeEvent {
    Started(u16, u16),
    Applied(u16, u16),
}

/// Distinguishes a resize reaching the boundary from its effect so tests can
/// drive the SSH session while the chosen call is still pending.
struct GatedResize {
    fail_start: bool,
    held_call: usize,
    calls: AtomicUsize,
    release: tokio::sync::Semaphore,
    events: mpsc::UnboundedSender<ResizeEvent>,
    stdin: mpsc::UnboundedSender<tokio::io::DuplexStream>,
    terminated: mpsc::UnboundedSender<()>,
}

struct GatedExec(Arc<GatedResize>);

#[async_trait::async_trait]
impl rpc_test::BoundaryExec for GatedExec {
    async fn exec(&self, spec: ExecSpec) -> Result<rpc_test::ExecSession, BackendError> {
        assert!(spec.pty);
        let (input, stdin) = tokio::io::duplex(64);
        self.0.stdin.send(input).expect("publish boundary stdin");
        Ok(rpc_test::ExecSession {
            process: self.0.clone(),
            stdin: Some(Box::new(stdin)),
            stdout: Box::new(tokio::io::empty()),
            stderr: None,
            terminal: Some(self.0.clone()),
            output_status: None,
        })
    }
}

#[async_trait::async_trait]
impl rpc_test::BoundaryTerminal for GatedResize {
    async fn resize(&self, cols: u16, rows: u16) -> Result<(), BackendError> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.send(ResizeEvent::Started(cols, rows)).unwrap();
        if call == self.held_call {
            self.release.acquire().await.unwrap().forget();
        }
        if call == 0 && self.fail_start {
            return Err(BackendError::Process(
                "controlled startup resize failure".into(),
            ));
        }
        self.events.send(ResizeEvent::Applied(cols, rows)).unwrap();
        Ok(())
    }
}

#[async_trait::async_trait]
impl rpc_test::BoundaryProcess for GatedResize {
    async fn wait(&self) -> Result<BoundaryExitStatus, BackendError> {
        std::future::pending().await
    }

    async fn signal(&self, _signal: BoundarySignal) -> Result<(), BackendError> {
        Ok(())
    }

    async fn terminate(&self) -> Result<(), BackendError> {
        let _ = self.terminated.send(());
        Ok(())
    }
}

struct GatedResizeFixture {
    probe: Arc<GatedResize>,
    events: mpsc::UnboundedReceiver<ResizeEvent>,
    stdin: tokio::io::DuplexStream,
    terminated: mpsc::UnboundedReceiver<()>,
    client: russh::client::Handle<TestClient>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
    channel: russh::Channel<russh::client::Msg>,
}

impl GatedResizeFixture {
    async fn start(fail_start: bool) -> Self {
        // Let the first attempt finish, then hold its retry or the first live resize.
        Self::start_with_held_call(fail_start, 1).await
    }

    async fn start_with_held_call(fail_start: bool, held_call: usize) -> Self {
        let (events_tx, events) = mpsc::unbounded_channel();
        let (stdin_tx, mut stdin) = mpsc::unbounded_channel();
        let (terminated_tx, terminated) = mpsc::unbounded_channel();
        let probe = Arc::new(GatedResize {
            fail_start,
            held_call,
            calls: AtomicUsize::new(0),
            release: tokio::sync::Semaphore::new(0),
            events: events_tx,
            stdin: stdin_tx,
            terminated: terminated_tx,
        });
        let (client, server) = connect_test_client(Arc::new(GatedExec(probe.clone()))).await;
        let mut channel = client.channel_open_session().await.unwrap();
        channel
            .request_pty(true, "xterm", 93, 31, 0, 0, &[])
            .await
            .unwrap();
        assert!(matches!(
            channel.wait().await,
            Some(russh::ChannelMsg::Success)
        ));
        channel.exec(true, exec_payload()).await.unwrap();
        assert!(matches!(
            channel.wait().await,
            Some(russh::ChannelMsg::Success)
        ));
        let stdin = stdin.recv().await.unwrap();
        Self {
            probe,
            events,
            stdin,
            terminated,
            client,
            server,
            channel,
        }
    }

    async fn expect_resize(&mut self, event: ResizeEvent) {
        assert_eq!(self.events.recv().await, Some(event));
    }

    async fn prove_input_after_window_changes(&mut self) {
        // The SSH handler receives data only after processing earlier window changes.
        self.channel.data(&b"sync"[..]).await.unwrap();
        let mut input = [0; 4];
        tokio::time::timeout(Duration::from_secs(2), self.stdin.read_exact(&mut input))
            .await
            .expect("exec stdin stayed responsive while resize was blocked")
            .unwrap();
        assert_eq!(&input, b"sync");
    }

    async fn close_channel(&mut self) {
        self.channel.close().await.unwrap();
        self.expect_termination().await;
    }

    async fn expect_termination(&mut self) {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), self.terminated.recv())
                .await
                .expect("exec teardown stayed responsive while resize was blocked"),
            Some(())
        );
    }

    async fn request_disconnect(&self) {
        self.client
            .disconnect(russh::Disconnect::ByApplication, "fixture done", "")
            .await
            .unwrap();
    }

    async fn disconnect(self) {
        self.request_disconnect().await;
        let _ = self.server.await.expect("join SSH server after disconnect");
    }
}

struct TestClient;

impl russh::client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn connect_test_client(
    probe: Arc<dyn rpc_test::BoundaryExec>,
) -> (
    russh::client::Handle<TestClient>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let handler = SshHandler::new(
        rpc_test::loopback(Arc::new(UnusedLoopback)),
        rpc_test::exec(probe),
        None,
        Arc::new(ssh_server_endpoint(Path::new("windows-exec-test"))),
    );
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("test host key");
    let (server_stream, client_stream) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        russh::server::run_stream(ssh_server_config(host_key), server_stream, handler)
            .await
            .expect("start test SSH server")
            .await
    });
    let mut client = russh::client::connect_stream(
        Arc::new(russh::client::Config::default()),
        client_stream,
        TestClient,
    )
    .await
    .expect("connect test SSH client");
    assert!(matches!(
        client.authenticate_none("sandbox").await.unwrap(),
        russh::client::AuthResult::Success
    ));
    (client, server)
}

fn exec_payload() -> String {
    let request = SshExecArgv {
        command: vec!["console-test.exe".into()],
        environment: HashMap::new(),
        workdir: String::new(),
    };
    format!("{ARGV_PREFIX}{}", serde_json::to_string(&request).unwrap())
}

#[tokio::test]
async fn windows_exec_applies_pending_and_live_terminal_sizes() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (resize_tx, mut resized) = mpsc::unbounded_channel();
        let probe = Arc::new(TerminalResizeProbe {
            resize_tx,
            state: TerminalState::Open,
        });
        let (client, server) = connect_test_client(probe).await;

        let mut channel = client.channel_open_session().await.unwrap();
        channel
            .request_pty(true, "xterm", 93, 31, 0, 0, &[])
            .await
            .unwrap();
        assert!(matches!(
            channel.wait().await,
            Some(russh::ChannelMsg::Success)
        ));
        channel.window_change(101, 37, 0, 0).await.unwrap();
        channel.exec(true, exec_payload()).await.unwrap();
        assert!(matches!(
            channel.wait().await,
            Some(russh::ChannelMsg::Success)
        ));
        assert_eq!(
            resized
                .recv()
                .await
                .expect("startup resizes the returned terminal"),
            ((101, 37), true)
        );

        channel.window_change(1024, 512, 0, 0).await.unwrap();
        assert_eq!(resized.recv().await, Some(((1024, 512), true)));
        channel.close().await.unwrap();
        server.abort();
    })
    .await
    .expect("Windows SSH terminal resize test finishes");
}

#[tokio::test]
async fn windows_exec_coalesces_blocked_normal_resizes() {
    use ResizeEvent::{Applied, Started};

    tokio::time::timeout(Duration::from_secs(10), async {
        let mut fixture = GatedResizeFixture::start(false).await;
        fixture.expect_resize(Started(93, 31)).await;
        fixture.expect_resize(Applied(93, 31)).await;

        fixture.channel.window_change(96, 32, 0, 0).await.unwrap();
        fixture.expect_resize(Started(96, 32)).await;
        for cols in 102..=140 {
            fixture.channel.window_change(cols, 37, 0, 0).await.unwrap();
        }
        fixture.channel.window_change(101, 37, 0, 0).await.unwrap();
        for (cols, rows) in [(1025, 37), (101, 513), (0, 37), (u32::MAX, u32::MAX)] {
            fixture
                .channel
                .window_change(cols, rows, 0, 0)
                .await
                .unwrap();
        }
        fixture.prove_input_after_window_changes().await;
        fixture.probe.release.add_permits(1);

        fixture.expect_resize(Applied(96, 32)).await;
        fixture.expect_resize(Started(101, 37)).await;
        fixture.expect_resize(Applied(101, 37)).await;
        fixture.close_channel().await;
        fixture.disconnect().await;
    })
    .await
    .expect("ordinary Windows resize burst test finishes");
}

#[tokio::test]
async fn windows_exec_skips_startup_retry_when_size_was_superseded() {
    use ResizeEvent::{Applied, Started};

    tokio::time::timeout(Duration::from_secs(10), async {
        let mut fixture = GatedResizeFixture::start_with_held_call(true, 0).await;
        fixture.expect_resize(Started(93, 31)).await;

        fixture.channel.window_change(101, 37, 0, 0).await.unwrap();
        fixture.prove_input_after_window_changes().await;
        fixture.probe.release.add_permits(1);

        fixture.expect_resize(Started(101, 37)).await;
        fixture.expect_resize(Applied(101, 37)).await;
        fixture.close_channel().await;
        fixture.disconnect().await;
    })
    .await
    .expect("Windows startup resize supersession test finishes");
}

#[tokio::test]
async fn windows_exec_orders_window_change_after_in_flight_startup_retry() {
    use ResizeEvent::{Applied, Started};

    tokio::time::timeout(Duration::from_secs(10), async {
        let mut fixture = GatedResizeFixture::start(true).await;
        fixture.expect_resize(Started(93, 31)).await;
        fixture.expect_resize(Started(93, 31)).await;

        fixture.channel.window_change(101, 37, 0, 0).await.unwrap();
        fixture.prove_input_after_window_changes().await;
        fixture.probe.release.add_permits(1);

        fixture.expect_resize(Applied(93, 31)).await;
        fixture.expect_resize(Started(101, 37)).await;
        fixture.expect_resize(Applied(101, 37)).await;
        fixture.close_channel().await;
        fixture.disconnect().await;
    })
    .await
    .expect("Windows window change during startup retry test finishes");
}

#[tokio::test]
async fn windows_exec_closes_during_in_flight_resize() {
    use ResizeEvent::{Applied, Started};

    tokio::time::timeout(Duration::from_secs(10), async {
        for fail_start in [true, false] {
            let mut fixture = GatedResizeFixture::start(fail_start).await;
            fixture.expect_resize(Started(93, 31)).await;
            if fail_start {
                fixture.expect_resize(Started(93, 31)).await;
            } else {
                fixture.expect_resize(Applied(93, 31)).await;
                fixture.channel.window_change(96, 32, 0, 0).await.unwrap();
                fixture.expect_resize(Started(96, 32)).await;
            }

            fixture.channel.window_change(101, 37, 0, 0).await.unwrap();
            fixture.prove_input_after_window_changes().await;
            let channel_id = fixture.channel.id();
            if fail_start {
                fixture.close_channel().await;
                fixture.probe.release.add_permits(1);
                fixture.disconnect().await;
            } else {
                fixture.request_disconnect().await;
                fixture.expect_termination().await;
                fixture.probe.release.add_permits(1);
                let _ = fixture.server.await.expect("join disconnected SSH server");
            }
            assert_resize_worker_stops_at_channel_drop(channel_id, fail_start).await;
        }
    })
    .await
    .expect("Windows close during a blocked resize test finishes");
}

/// Join the worker directly to verify that it discards the queued size when the
/// in-flight resize finishes after the channel is dropped.
async fn assert_resize_worker_stops_at_channel_drop(channel_id: ChannelId, fail_start: bool) {
    use ResizeEvent::{Applied, Started};

    let (events_tx, mut events) = mpsc::unbounded_channel();
    let probe = Arc::new(GatedResize {
        fail_start,
        held_call: 1,
        calls: AtomicUsize::new(0),
        release: tokio::sync::Semaphore::new(0),
        events: events_tx,
        stdin: mpsc::unbounded_channel().0,
        terminated: mpsc::unbounded_channel().0,
    });
    let mut channel = ChannelState {
        process: Some(rpc_test::process(probe.clone())),
        terminal: Some(rpc_test::terminal(probe.clone())),
        ..ChannelState::default()
    };
    let worker = channel
        .start_resize_worker(channel_id, PtyDimensions { cols: 93, rows: 31 })
        .expect("start resize worker");
    assert_eq!(events.recv().await, Some(Started(93, 31)));
    let held_size = if fail_start {
        (93, 31)
    } else {
        assert_eq!(events.recv().await, Some(Applied(93, 31)));
        channel
            .resize_updates
            .as_ref()
            .unwrap()
            .send_replace(PtyDimensions { cols: 96, rows: 32 });
        (96, 32)
    };
    assert_eq!(events.recv().await, Some(Started(held_size.0, held_size.1)));
    channel
        .resize_updates
        .as_ref()
        .unwrap()
        .send_replace(PtyDimensions {
            cols: 101,
            rows: 37,
        });
    drop(channel);
    probe.release.add_permits(1);
    worker
        .await
        .expect("worker exits once the in-flight resize completes");
    assert_eq!(events.recv().await, Some(Applied(held_size.0, held_size.1)));
    assert_eq!(
        probe.calls.load(Ordering::Relaxed),
        2,
        "no queued resize reached the boundary after close"
    );
}

#[tokio::test]
async fn windows_exec_rejects_invalid_pty_before_launch() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (terminated, mut terminations) = mpsc::unbounded_channel();
        let probe = Arc::new(PipeBackedExec {
            requested_pty: true,
            terminated,
            exit_status: watch::channel(None).0,
        });
        let (client, server) = connect_test_client(probe).await;
        for (cols, rows) in [(1025, 31), (93, 513), (u32::MAX, u32::MAX)] {
            let mut channel = client.channel_open_session().await.unwrap();
            channel
                .request_pty(true, "xterm", cols, rows, 0, 0, &[])
                .await
                .unwrap();
            assert!(matches!(
                channel.wait().await,
                Some(russh::ChannelMsg::Success)
            ));
            channel.exec(true, exec_payload()).await.unwrap();
            let (stdout, stderr, statuses) = collect_pipe_exec_result(&mut channel).await;
            assert!(stdout.is_empty());
            let diagnostic = String::from_utf8(stderr).unwrap();
            assert!(
                diagnostic.contains("invalid MXC terminal dimensions"),
                "{cols}x{rows}: {diagnostic:?}"
            );
            assert_eq!(statuses, [1]);
            assert!(
                terminations.try_recv().is_err(),
                "invalid dimensions must be rejected before launching"
            );
        }
        server.abort();
    })
    .await
    .expect("Windows SSH invalid PTY startup test finishes");
}

#[tokio::test]
async fn windows_exec_preserves_output_and_status_when_startup_resize_fails() {
    use russh::ChannelMsg;

    tokio::time::timeout(Duration::from_secs(10), async {
        let (resize_tx, mut resized) = mpsc::unbounded_channel();
        let (publish_status, exit_status) = watch::channel(None);
        let probe = Arc::new(TerminalResizeProbe {
            resize_tx,
            state: TerminalState::Closed { exit_status },
        });
        let (client, server) = connect_test_client(probe).await;
        let mut channel = client.channel_open_session().await.unwrap();
        channel
            .request_pty(true, "xterm", 93, 31, 0, 0, &[])
            .await
            .unwrap();
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));

        channel.exec(true, exec_payload()).await.unwrap();
        let mut acknowledgments = 0;
        let mut output = Vec::new();
        let mut exit_statuses = Vec::new();
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Success => {
                    acknowledgments += 1;
                    assert_eq!(
                        resized.recv().await.expect("startup resize was attempted"),
                        ((93, 31), false)
                    );
                    // Delay publishing the exit status until the supervisor
                    // proves it kept the terminal attached after resize failed.
                    channel.window_change(101, 37, 0, 0).await.unwrap();
                    let later_resize = tokio::time::timeout(Duration::from_secs(3), resized.recv())
                        .await
                        .expect("channel stayed attached after the failed startup resize");
                    assert_eq!(later_resize, Some(((101, 37), false)));
                    publish_status.send_replace(Some(BoundaryExitStatus::Exited(37)));
                }
                ChannelMsg::Data { data } => output.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => exit_statuses.push(exit_status),
                ChannelMsg::Close => break,
                ChannelMsg::WindowAdjusted { .. } | ChannelMsg::Eof => {}
                message => panic!("unexpected exec response: {message:?}"),
            }
        }
        assert_eq!(acknowledgments, 1, "exec request is acknowledged");
        assert_eq!(output, b"hello", "child output survives a closed terminal");
        assert_eq!(exit_statuses, [37], "child exit status is preserved");
        server.abort();
    })
    .await
    .expect("Windows SSH startup resize failure test finishes");
}

async fn collect_pipe_exec_result(
    channel: &mut russh::Channel<russh::client::Msg>,
) -> (Vec<u8>, Vec<u8>, Vec<u32>) {
    use russh::ChannelMsg;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut statuses = Vec::new();
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => statuses.push(exit_status),
            ChannelMsg::Close => break,
            ChannelMsg::Success | ChannelMsg::WindowAdjusted { .. } | ChannelMsg::Eof => {}
            message => panic!("unexpected pipe-backed exec response: {message:?}"),
        }
    }
    (stdout, stderr, statuses)
}

#[tokio::test]
async fn windows_exec_rejects_missing_requested_terminal() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (terminated, mut terminations) = mpsc::unbounded_channel();
        let probe = Arc::new(PipeBackedExec {
            requested_pty: true,
            terminated,
            exit_status: watch::channel(None).0,
        });
        let (client, server) = connect_test_client(probe).await;
        let mut channel = client.channel_open_session().await.unwrap();
        channel
            .request_pty(true, "xterm", 93, 31, 0, 0, &[])
            .await
            .unwrap();
        assert!(matches!(
            channel.wait().await,
            Some(russh::ChannelMsg::Success)
        ));
        channel.exec(true, exec_payload()).await.unwrap();

        let (stdout, stderr, statuses) = tokio::time::timeout(
            Duration::from_secs(2),
            collect_pipe_exec_result(&mut channel),
        )
        .await
        .expect("a pipe-backed session for a requested PTY must fail promptly");
        assert!(
            stdout.is_empty(),
            "incompatible child output was forwarded: {stdout:?}"
        );
        let diagnostic = String::from_utf8(stderr).unwrap();
        assert!(
            diagnostic.contains("boundary returned no terminal for the requested PTY"),
            "launch diagnostic: {diagnostic:?}"
        );
        assert_eq!(statuses, [1]);
        assert_eq!(
            terminations.recv().await,
            Some(()),
            "rejected exec was terminated"
        );
        assert!(
            terminations.try_recv().is_err(),
            "only one cleanup path terminates the rejected child"
        );
        server.abort();
    })
    .await
    .expect("Windows SSH missing terminal test finishes");
}

#[tokio::test]
async fn windows_exec_accepts_pipes_without_requesting_terminal() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (terminated, _terminations) = mpsc::unbounded_channel();
        let (exit_status, _) = watch::channel(None);
        let probe = Arc::new(PipeBackedExec {
            requested_pty: false,
            terminated,
            exit_status: exit_status.clone(),
        });
        let (client, server) = connect_test_client(probe).await;
        let mut channel = client.channel_open_session().await.unwrap();
        channel.exec(true, exec_payload()).await.unwrap();
        exit_status.send_replace(Some(BoundaryExitStatus::Exited(37)));

        let (stdout, stderr, statuses) = collect_pipe_exec_result(&mut channel).await;
        assert_eq!(stdout, b"pipe output");
        assert!(
            stderr.is_empty(),
            "pipe-backed command emitted a diagnostic: {stderr:?}"
        );
        assert_eq!(statuses, [37]);
        server.abort();
    })
    .await
    .expect("Windows SSH pipe exec control test finishes");
}
