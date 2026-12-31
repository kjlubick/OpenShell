// SPDX-License-Identifier: Apache-2.0

//! Shared boundary and listener for the Windows main attachment tests.

use crate::{main_session::MainSession, ssh};
use openshell_isolation_interface::contract::{
    BackendError, BoundaryDuplexStream, BoundaryExitStatus, BoundaryOutput, BoundarySignal,
    ExecSpec, LoopbackTarget,
};
use openshell_sandbox_backend::{ProcessAttachment, test_support as rpc_test};
use russh::ChannelMsg;
use russh::keys::{Algorithm, PrivateKey, PublicKey, PublicKeyOrCertificate};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt as _, DuplexStream};
use tokio::sync::{mpsc, oneshot};

struct BoundaryProbe {
    resizes: mpsc::UnboundedSender<(u16, u16)>,
    first_resize: Mutex<Option<FirstResize>>,
    exec_calls: AtomicUsize,
    signal_calls: AtomicUsize,
    terminate_calls: AtomicUsize,
    loopback_calls: AtomicUsize,
}

struct FirstResize {
    gate: Option<oneshot::Receiver<()>>,
    error: Option<BackendError>,
}

#[async_trait::async_trait]
impl rpc_test::BoundaryProcess for BoundaryProbe {
    async fn wait(&self) -> Result<BoundaryExitStatus, BackendError> {
        std::future::pending().await
    }

    async fn signal(&self, signal: BoundarySignal) -> Result<(), BackendError> {
        self.signal_calls.fetch_add(1, Ordering::Relaxed);
        Err(BackendError::Unsupported(format!(
            "the main attachment fixture does not send boundary signal {signal:?}"
        )))
    }

    async fn terminate(&self) -> Result<(), BackendError> {
        self.terminate_calls.fetch_add(1, Ordering::Relaxed);
        Err(BackendError::Unsupported(
            "the main attachment fixture does not terminate processes".to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl rpc_test::BoundaryTerminal for BoundaryProbe {
    async fn resize(&self, columns: u16, rows: u16) -> Result<(), BackendError> {
        self.resizes.send((columns, rows)).expect("record resize");
        let first_resize = self.first_resize.lock().unwrap().take();
        if let Some(FirstResize { gate, error }) = first_resize {
            if let Some(gate) = gate {
                gate.await.expect("test releases the held resize");
            }
            if let Some(error) = error {
                return Err(error);
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl rpc_test::BoundaryExec for BoundaryProbe {
    async fn exec(&self, _spec: ExecSpec) -> Result<rpc_test::ExecSession, BackendError> {
        self.exec_calls.fetch_add(1, Ordering::Relaxed);
        Err(BackendError::Unsupported(
            "the main attachment fixture does not start processes".to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl rpc_test::BoundaryLoopbackConnector for BoundaryProbe {
    async fn connect(&self, _target: LoopbackTarget) -> Result<BoundaryDuplexStream, BackendError> {
        self.loopback_calls.fetch_add(1, Ordering::Relaxed);
        Err(BackendError::Unsupported(
            "the main attachment fixture does not forward ports".to_string(),
        ))
    }
}

pub(crate) struct VerifyHostKey {
    key: PublicKey,
    first_data_gate: Option<oneshot::Receiver<()>>,
}

impl russh::client::Handler for VerifyHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(matches!(
            server_public_key,
            PublicKeyOrCertificate::PublicKey { key, .. } if key == &self.key
        ))
    }

    async fn data(
        &mut self,
        _channel: russh::ChannelId,
        _data: &[u8],
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        // The first packet has reached the channel reader. Hold SSH's client
        // loop here so it cannot send the queued window adjustment yet.
        if let Some(gate) = self.first_data_gate.take() {
            gate.await.expect("test releases the first SSH data packet");
        }
        Ok(())
    }
}

pub(crate) type Client = russh::client::Handle<VerifyHostKey>;
pub(crate) type ClientChannel = russh::Channel<russh::client::Msg>;

pub(crate) struct Listener {
    pub(crate) path: PathBuf,
    pub(crate) key: PublicKey,
    pub(crate) session: Arc<MainSession>,
    pub(crate) output: DuplexStream,
    pub(crate) resizes: mpsc::UnboundedReceiver<(u16, u16)>,
    input: DuplexStream,
    task: tokio::task::JoinHandle<miette::Result<()>>,
    boundary: Arc<BoundaryProbe>,
}

impl Listener {
    pub(crate) async fn start(terminal: bool) -> Self {
        Self::start_with_boundary(terminal, None).await
    }

    pub(crate) async fn start_with_first_resize_gate(gate: oneshot::Receiver<()>) -> Self {
        Self::start_with_boundary(
            true,
            Some(FirstResize {
                gate: Some(gate),
                error: None,
            }),
        )
        .await
    }

    pub(crate) async fn start_with_first_resize_failure(
        gate: Option<oneshot::Receiver<()>>,
    ) -> Self {
        Self::start_with_boundary(
            true,
            Some(FirstResize {
                gate,
                error: Some(BackendError::Process(
                    "injected startup resize failure".into(),
                )),
            }),
        )
        .await
    }

    async fn start_with_boundary(terminal: bool, first_resize: Option<FirstResize>) -> Self {
        let path = PathBuf::from(format!("openshell-main-test-{}", uuid::Uuid::new_v4()));
        let (resize, resizes) = mpsc::unbounded_channel();
        let boundary = Arc::new(BoundaryProbe {
            resizes: resize,
            first_resize: Mutex::new(first_resize),
            exec_calls: AtomicUsize::new(0),
            signal_calls: AtomicUsize::new(0),
            terminate_calls: AtomicUsize::new(0),
            loopback_calls: AtomicUsize::new(0),
        });
        let (stdin, input) = tokio::io::duplex(1024);
        let (stdout, output) = tokio::io::duplex(1024);
        let session = MainSession::from_boundary(
            ProcessAttachment {
                stdin: Box::new(stdin),
                stdout: Box::new(stdout),
                stderr: (!terminal).then(|| -> BoundaryOutput { Box::new(tokio::io::empty()) }),
                terminal: terminal.then(|| rpc_test::terminal(boundary.clone())),
            },
            rpc_test::process(boundary.clone()),
        );
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let public_key = key.public_key().clone();
        let (ready_tx, ready) = oneshot::channel();
        let task = tokio::spawn(ssh::run_ssh_server(
            path.clone(),
            ready_tx,
            None,
            false,
            rpc_test::loopback(boundary.clone()),
            rpc_test::exec(boundary.clone()),
            Some(session.clone()),
            key,
        ));
        ready.await.unwrap().unwrap();
        Self {
            path,
            key: public_key,
            session,
            output,
            resizes,
            input,
            task,
            boundary,
        }
    }

    pub(crate) async fn expect_input(&mut self, bytes: &[u8]) {
        let mut received = vec![0; bytes.len()];
        self.input.read_exact(&mut received).await.unwrap();
        assert_eq!(received, bytes);
    }

    pub(crate) fn exec_calls(&self) -> usize {
        self.boundary.exec_calls.load(Ordering::Relaxed)
    }

    pub(crate) fn loopback(&self) -> Arc<openshell_sandbox_backend::BoundaryLoopbackConnector> {
        rpc_test::loopback(self.boundary.clone())
    }

    pub(crate) fn signal_calls(&self) -> usize {
        self.boundary.signal_calls.load(Ordering::Relaxed)
    }

    pub(crate) fn terminate_calls(&self) -> usize {
        self.boundary.terminate_calls.load(Ordering::Relaxed)
    }

    pub(crate) fn loopback_calls(&self) -> usize {
        self.boundary.loopback_calls.load(Ordering::Relaxed)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) async fn connect_pinned(
    stream: DuplexStream,
    host_key: &PublicKey,
    config: russh::client::Config,
    first_data_gate: Option<oneshot::Receiver<()>>,
) -> Client {
    let mut client = russh::client::connect_stream(
        Arc::new(config),
        stream,
        VerifyHostKey {
            key: host_key.clone(),
            first_data_gate,
        },
    )
    .await
    .unwrap();
    assert!(
        client.authenticate_none("sandbox").await.unwrap().success(),
        "SSH admission follows the trusted relay"
    );
    client
}

pub(crate) async fn attach(client: &Client, columns: u32, rows: u32) -> ClientChannel {
    let mut channel = client.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", columns, rows, 0, 0, &[])
        .await
        .unwrap();
    assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
    channel
        .request_subsystem(true, "openshell-main")
        .await
        .unwrap();
    assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
    channel
}

pub(crate) async fn read_through(channel: &mut ClientChannel, suffix: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => {
                output.extend_from_slice(&data);
                if output.ends_with(suffix) {
                    return output;
                }
            }
            ChannelMsg::WindowAdjusted { .. } => {}
            other => panic!("expected main output, got {other:?}"),
        }
    }
    panic!("main channel closed before receiving the expected output");
}
