// SPDX-License-Identifier: Apache-2.0

//! Drive the Windows listener through the supervisor's production frame bridge.

use super::{bridge_relay, open_target};
use crate::main_test_support::{Client, Listener, attach, connect_pinned, read_through};
use openshell_core::proto::{MainSshRelayTarget, RelayFrame, RelayOpen, relay_frame, relay_open};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, JoinSet};
use tokio_stream::wrappers::ReceiverStream;

struct Connection {
    client: Client,
    // Dropping the gateway request stream models an abrupt transport loss.
    gateway_input: AbortHandle,
    bridge_result: oneshot::Receiver<Result<(), String>>,
    _tasks: JoinSet<()>,
}

impl Connection {
    async fn connect(listener: &Listener) -> Self {
        let open = RelayOpen {
            channel_id: "main-attach-test".into(),
            target: Some(relay_open::Target::MainSsh(MainSshRelayTarget {})),
            service_id: String::new(),
        };
        let target = open_target(&open, &listener.path, &listener.loopback(), None)
            .await
            .unwrap();
        let (gateway_tx, supervisor_rx) = mpsc::channel(4);
        let (supervisor_tx, mut gateway_rx) = mpsc::channel::<RelayFrame>(4);
        let (result_tx, bridge_result) = oneshot::channel();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let result = bridge_relay(
                target,
                ReceiverStream::new(supervisor_rx),
                supervisor_tx,
                open.channel_id,
                Arc::new(AtomicBool::new(false)),
                false,
            )
            .await
            .map_err(|error| error.to_string());
            let _ = result_tx.send(result);
        });

        let (client, gateway) = tokio::io::duplex(64 * 1024);
        let (mut gateway_read, mut gateway_write) = tokio::io::split(gateway);
        let gateway_input = tasks.spawn(async move {
            let mut data = [0; 4096];
            while let Ok(len @ 1..) = gateway_read.read(&mut data).await {
                if gateway_tx
                    .send(Ok(RelayFrame {
                        payload: Some(relay_frame::Payload::Data(data[..len].to_vec())),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        tasks.spawn(async move {
            while let Some(frame) = gateway_rx.recv().await {
                let Some(relay_frame::Payload::Data(data)) = frame.payload else {
                    panic!("expected relay data")
                };
                if gateway_write.write_all(&data).await.is_err() {
                    break;
                }
            }
        });

        let client = connect_pinned(client, &listener.key, Default::default(), None).await;
        Self {
            client,
            gateway_input,
            bridge_result,
            _tasks: tasks,
        }
    }
}

#[tokio::test]
async fn disconnected_relay_releases_main_attachment_and_reconnects_to_same_streams() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut server = Listener::start(true).await;

        let mut first = Connection::connect(&server).await;
        let mut channel = attach(&first.client, 93, 31).await;
        server.output.write_all(b"original\n").await.unwrap();
        assert_eq!(
            read_through(&mut channel, b"original\n").await,
            b"original\n"
        );
        channel.data(&b"first"[..]).await.unwrap();
        server.expect_input(b"first").await;

        first.gateway_input.abort();
        (&mut first.bridge_result).await.unwrap().unwrap();
        server.output.write_all(b"while detached\n").await.unwrap();
        // The old SSH handler releases the attachment asynchronously. The
        // relay must cause that release even while the old client is alive.
        server.session.wait_for_terminal_attachments().await;

        let second = Connection::connect(&server).await;
        let mut channel = attach(&second.client, 105, 31).await;
        assert_eq!(
            read_through(&mut channel, b"while detached\n").await,
            b"original\nwhile detached\n",
        );
        channel.data(&b"again"[..]).await.unwrap();
        server.expect_input(b"again").await;
        server.output.write_all(b"live\n").await.unwrap();
        assert_eq!(read_through(&mut channel, b"live\n").await, b"live\n");
        assert!(!server.session.finished());
        assert_eq!(
            server.exec_calls(),
            0,
            "reconnect must never launch a process"
        );
    })
    .await
    .expect("main relay reconnect test timed out");
}
