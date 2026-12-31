// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::main_session::MainOutputCursor;
use crate::main_test_support::{
    Client, ClientChannel, Listener, attach, connect_pinned, read_through,
};
use openshell_core::ssh_exec::{ARGV_PREFIX, SshExecArgv};
use russh::ChannelMsg;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::oneshot;
use tokio::time::Instant;

type BridgeTask = tokio::task::JoinHandle<std::io::Result<()>>;
const REPLAY_LIMIT: usize = 1024 * 1024;
const GATED_WINDOW: u32 = 32 * 1024;

impl Listener {
    async fn connect(&self, access: RelayAccess) -> (Client, BridgeTask) {
        self.connect_with_config(access, russh::client::Config::default(), None, None)
            .await
    }

    async fn connect_with_config(
        &self,
        access: RelayAccess,
        config: russh::client::Config,
        discard_replies: Option<Arc<AtomicBool>>,
        first_data_gate: Option<oneshot::Receiver<()>>,
    ) -> (Client, BridgeTask) {
        let server_end = match access {
            RelayAccess::ExecOnly => connect_in_process(&self.path).await.unwrap(),
            RelayAccess::MainOnly => connect_main_in_process(&self.path).await.unwrap(),
        };
        let (client_end, bridge_end) = tokio::io::duplex(64 * 1024);
        let (mut from_server, mut to_server) = tokio::io::split(server_end);
        let (mut from_client, mut to_client) = tokio::io::split(bridge_end);
        let bridge = tokio::spawn(async move {
            let forward_client = async {
                let mut buffer = [0; 4096];
                loop {
                    let count = from_client.read(&mut buffer).await?;
                    if count == 0 {
                        return Ok(());
                    }
                    if !discard_replies
                        .as_ref()
                        .is_some_and(|discard| discard.load(Ordering::Relaxed))
                    {
                        to_server.write_all(&buffer[..count]).await?;
                    }
                }
            };
            tokio::select! {
                result = forward_client => result,
                result = tokio::io::copy(&mut from_server, &mut to_client) => result.map(|_| ()),
            }
        });
        let client = connect_pinned(client_end, &self.key, config, first_data_gate).await;
        (client, bridge)
    }

    async fn connect_without_output_credit(&self) -> (Client, BridgeTask) {
        self.connect_with_config(
            RelayAccess::MainOnly,
            russh::client::Config {
                window_size: 0,
                ..Default::default()
            },
            None,
            None,
        )
        .await
    }

    async fn connect_with_gated_output(&self, gate: oneshot::Receiver<()>) -> (Client, BridgeTask) {
        self.connect_with_config(
            RelayAccess::MainOnly,
            russh::client::Config {
                window_size: GATED_WINDOW,
                ..Default::default()
            },
            None,
            Some(gate),
        )
        .await
    }
}

async fn phase<T>(description: &str, operation: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), operation)
        .await
        .unwrap_or_else(|_| panic!("timed out {description}"))
}

async fn read_buffered(cursor: &mut MainOutputCursor, marker: &[u8], allow_lag: bool) -> Vec<u8> {
    let mut received = Vec::new();
    while !received.ends_with(marker) {
        match cursor.recv().await {
            Ok(MainOutput::Stdout(bytes)) => received.extend_from_slice(&bytes),
            Err(_) if allow_lag => received.clear(),
            other => panic!("unexpected detached output {other:?}"),
        }
    }
    received
}

fn assert_exact_output(actual: &[u8], expected: &[u8], source: &str) {
    assert_eq!(actual.len(), expected.len(), "{source} length");
    if let Some(offset) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        panic!(
            "{source} differs at byte {offset}, got {:#04x} and expected {:#04x}",
            actual[offset], expected[offset]
        );
    }
}

fn numbered_output(numbers: std::ops::Range<u32>, marker: &[u8]) -> Vec<u8> {
    let mut bytes: Vec<_> = numbers.flat_map(u32::to_le_bytes).collect();
    bytes.extend_from_slice(marker);
    bytes
}

async fn first_stdout(channel: &mut ClientChannel) -> Vec<u8> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => return data.to_vec(),
            Some(ChannelMsg::WindowAdjusted { .. }) => {}
            other => panic!("expected the first output packet, got {other:?}"),
        }
    }
}

async fn expect_exit(channel: &mut ClientChannel, wanted_status: u32, diagnostic: &str) {
    let mut text = String::new();
    let mut status = None;
    let mut eof = false;
    loop {
        let message = channel
            .wait()
            .await
            .expect("expected an explicit SSH channel close");
        match message {
            ChannelMsg::ExitStatus { exit_status } => {
                assert!(
                    status.replace(exit_status).is_none(),
                    "duplicate SSH exit status"
                );
            }
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                text.push_str(std::str::from_utf8(&data).unwrap())
            }
            ChannelMsg::WindowAdjusted { .. } => {}
            ChannelMsg::Eof => {
                assert!(!eof, "duplicate SSH channel EOF");
                eof = true;
            }
            ChannelMsg::Close => break,
            other => panic!("unexpected channel event {other:?}"),
        }
    }
    assert_eq!(status, Some(wanted_status));
    assert!(eof, "SSH channel closed without EOF");
    assert!(text.contains(diagnostic), "{text:?}");
    if diagnostic.is_empty() {
        assert!(text.is_empty(), "{text:?}");
    }
}

async fn expect_second_session_refused(client: &Client) {
    assert!(matches!(
        client.channel_open_session().await,
        Err(russh::Error::ChannelOpenFailure(
            ChannelOpenFailure::AdministrativelyProhibited
        ))
    ));
}

async fn send_eof_and_confirm_delivery(client: &Client, channel: &ClientChannel) {
    channel.eof().await.unwrap();
    // The refusal proves that the same SSH connection has processed EOF
    // before the test acknowledges the exit.
    expect_second_session_refused(client).await;
}

async fn expect_exit_waiting_for_report(channel: &mut ClientChannel) {
    assert!(
        tokio::time::timeout(Duration::from_millis(1), channel.wait())
            .await
            .is_err(),
        "the finished attachment must keep waiting for the terminal report"
    );
}

#[tokio::test]
async fn windows_main_listener_rejects_a_second_client_and_reconnects() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut server = Listener::start(true).await;
        server.output.write_all(b"main is ready\n").await.unwrap();
        let (first, _) = server.connect(RelayAccess::MainOnly).await;
        let mut channel = attach(&first, 93, 31).await;
        assert_eq!(
            read_through(&mut channel, b"main is ready\n").await,
            b"main is ready\n"
        );
        assert_eq!(server.resizes.recv().await, Some((93, 31)));
        expect_second_session_refused(&first).await;
        channel.signal(Sig::INT).await.unwrap();
        channel.signal(Sig::KILL).await.unwrap();
        channel.data(&b"first\x03"[..]).await.unwrap();
        server.expect_input(b"first\x03").await;
        assert_eq!(
            server.signal_calls(),
            0,
            "INT is delivered only as terminal input"
        );
        assert_eq!(
            server.terminate_calls(),
            0,
            "the SSH client cannot terminate the main process"
        );

        let (second, _) = server.connect(RelayAccess::MainOnly).await;
        let mut rejected = attach(&second, 120, 40).await;
        expect_exit(&mut rejected, 1, "main terminal is already attached").await;
        assert!(server.resizes.try_recv().is_err());

        channel.data(&b"still active"[..]).await.unwrap();
        server.expect_input(b"still active").await;
        channel.data(&[MAIN_DETACH_PREFIX][..]).await.unwrap();
        channel.data(&[MAIN_DETACH_KEY][..]).await.unwrap();
        expect_exit(&mut channel, 0, "").await;
        expect_second_session_refused(&first).await;

        const REPLAY_MARKER: &[u8] = b"<end of detached output>\n";
        const LIVE: &[u8] = b"<start of live output>\n";
        // Each block contains 256 distinct sequence numbers, so omissions,
        // reordering, and duplicated blocks change the retained suffix.
        let original = numbered_output(0..512 * 1024, REPLAY_MARKER);
        server.output.write_all(&original).await.unwrap();

        // The first cursor just waits for publication. Start again after the
        // terminal is quiet to measure exactly what a fresh attachment sees.
        read_buffered(&mut server.session.subscribe(), REPLAY_MARKER, true).await;
        let mut cursor = server.session.subscribe();
        let snapshot = read_buffered(&mut cursor, REPLAY_MARKER, false).await;
        assert!(
            (REPLAY_LIMIT - 1024..=REPLAY_LIMIT).contains(&snapshot.len()),
            "expected a full replay window, allowing one evicted chunk"
        );
        assert_exact_output(
            &snapshot,
            &original[original.len() - snapshot.len()..],
            "retained output suffix",
        );

        let (release_credit, hold_credit) = oneshot::channel();
        let (next, _) = server.connect_with_gated_output(hold_credit).await;
        let mut channel = attach(&next, 121, 41).await;
        assert_eq!(server.resizes.recv().await, Some((121, 41)));
        let mut received = first_stdout(&mut channel).await;
        assert!(
            !received.is_empty()
                && received.len() <= GATED_WINDOW as usize
                && (GATED_WINDOW as usize) < snapshot.len()
        );

        // The pinned client holds its first window adjustment, so the server
        // cannot have queued the whole replay before this record is published.
        server.output.write_all(LIVE).await.unwrap();
        assert_eq!(read_buffered(&mut cursor, LIVE, false).await, LIVE);
        release_credit.send(()).unwrap();
        received.extend_from_slice(&read_through(&mut channel, LIVE).await);
        let mut expected = snapshot;
        expected.extend_from_slice(LIVE);
        assert_exact_output(&received, &expected, "SSH replay and live output");

        channel.window_change(122, 42, 0, 0).await.unwrap();
        assert_eq!(server.resizes.recv().await, Some((122, 42)));
        channel.data(&b"next client"[..]).await.unwrap();
        server.expect_input(b"next client").await;
        channel.eof().await.unwrap();
        expect_exit(&mut channel, 0, "").await;

        let (final_client, _) = server.connect(RelayAccess::MainOnly).await;
        let mut channel = attach(&final_client, 132, 43).await;
        assert_eq!(server.resizes.recv().await, Some((132, 43)));
        let _ = read_through(&mut channel, LIVE).await;
        channel.data(&b"after EOF"[..]).await.unwrap();
        server.expect_input(b"after EOF").await;
    })
    .await
    .expect("exclusive attach, replay, and reconnect complete");
}

#[tokio::test]
async fn windows_main_listener_closes_a_lagging_reader_and_replays_on_reconnect() {
    tokio::time::timeout(Duration::from_secs(15), async {
        const START: &[u8] = b"<end of initial output>\n";
        const END: &[u8] = b"<end of output burst>\n";
        let mut server = Listener::start(true).await;
        let initial = numbered_output(0..16 * 1024, START);
        server.output.write_all(&initial).await.unwrap();
        read_buffered(&mut server.session.subscribe(), START, false).await;

        let (release_credit, hold_credit) = oneshot::channel();
        let (old_client, old_bridge) = server.connect_with_gated_output(hold_credit).await;
        let mut old_channel = attach(&old_client, 93, 31).await;
        assert_eq!(server.resizes.recv().await, Some((93, 31)));
        let mut queued = first_stdout(&mut old_channel).await;

        // More than a replay window arrives while the initial SSH window is
        // still outstanding. The active cursor now points into evicted data.
        let burst = numbered_output(16 * 1024..512 * 1024, END);
        server.output.write_all(&burst).await.unwrap();
        read_buffered(&mut server.session.subscribe(), END, true).await;
        release_credit.send(()).unwrap();

        let mut diagnostic = Vec::new();
        loop {
            let event = old_channel
                .wait()
                .await
                .expect("the lagging channel must close explicitly");
            match event {
                ChannelMsg::Data { data } if diagnostic.is_empty() => {
                    queued.extend_from_slice(&data)
                }
                ChannelMsg::ExtendedData { ext: 1, data } => diagnostic.extend_from_slice(&data),
                ChannelMsg::Eof | ChannelMsg::WindowAdjusted { .. } => {}
                ChannelMsg::Close => break,
                other => panic!("unexpected lagging channel event {other:?}"),
            }
        }
        assert!(!queued.is_empty() && queued.len() < initial.len());
        assert_exact_output(
            &queued,
            &initial[..queued.len()],
            "output queued before lag",
        );
        let diagnostic = String::from_utf8(diagnostic).unwrap();
        assert!(
            diagnostic.contains("attachment fell behind by "),
            "{diagnostic:?}"
        );
        assert!(
            diagnostic.contains("reconnect for buffered output"),
            "{diagnostic:?}"
        );
        phase(
            "releasing the lagging attachment while its SSH connection stays open",
            server.session.wait_for_terminal_attachments(),
        )
        .await;

        let (next, _) = server.connect(RelayAccess::MainOnly).await;
        let mut channel = attach(&next, 94, 32).await;
        assert_eq!(server.resizes.recv().await, Some((94, 32)));
        let replay = read_through(&mut channel, END).await;
        assert!((REPLAY_LIMIT - 1024..=REPLAY_LIMIT).contains(&replay.len()));
        assert_exact_output(
            &replay,
            &burst[burst.len() - replay.len()..],
            "replay after lag",
        );
        old_channel.data_bytes(&b"stale input"[..]).await.unwrap();
        old_channel.window_change(123, 48, 0, 0).await.unwrap();
        // A server refusal confirms that the old connection is still live
        // after the stale writes were attempted.
        expect_second_session_refused(&old_client).await;
        assert!(!old_bridge.is_finished());
        channel.data(&b"after lag"[..]).await.unwrap();
        server.expect_input(b"after lag").await;
        channel.window_change(95, 33, 0, 0).await.unwrap();
        assert_eq!(server.resizes.recv().await, Some((95, 33)));
        assert!(server.resizes.try_recv().is_err());
    })
    .await
    .expect("a lagging reader closes and a new reader reattaches before the output stall deadline");
}

#[tokio::test(start_paused = true)]
async fn windows_main_listener_preserves_exit_after_finished_output_lags() {
    tokio::time::timeout(Duration::from_secs(15), async {
        const START: &[u8] = b"<end of initial output>\n";
        const END: &[u8] = b"<last output before exit 23>\n";
        let mut server = Listener::start(true).await;
        let initial = numbered_output(0..16 * 1024, START);
        server.output.write_all(&initial).await.unwrap();
        read_buffered(&mut server.session.subscribe(), START, false).await;

        let (release_credit, hold_credit) = oneshot::channel();
        let (client, _) = server.connect_with_gated_output(hold_credit).await;
        let mut channel = attach(&client, 93, 31).await;
        let mut queued = first_stdout(&mut channel).await;

        // Evict the outstanding cursor, then finish before the SSH window can
        // reopen and let the output worker observe the gap.
        let burst = numbered_output(16 * 1024..512 * 1024, END);
        server.output.write_all(&burst).await.unwrap();
        server.output.shutdown().await.unwrap();
        assert!(server.session.finish(23, false).await);
        let expected_tail = read_buffered(&mut server.session.subscribe(), END, false).await;
        assert!((REPLAY_LIMIT - 1024..=REPLAY_LIMIT).contains(&expected_tail.len()));
        assert_exact_output(
            &expected_tail,
            &burst[burst.len() - expected_tail.len()..],
            "retained output after exit",
        );
        release_credit.send(()).unwrap();

        let mut diagnostic = Vec::new();
        let mut tail = Vec::new();
        while !tail.ends_with(END) {
            let event = channel
                .wait()
                .await
                .expect("the lagging channel must deliver final output before closing");
            match event {
                ChannelMsg::Data { data } if diagnostic.is_empty() => {
                    queued.extend_from_slice(&data)
                }
                ChannelMsg::Data { data } => tail.extend_from_slice(&data),
                ChannelMsg::ExtendedData { ext: 1, data } if tail.is_empty() => {
                    diagnostic.extend_from_slice(&data)
                }
                ChannelMsg::WindowAdjusted { .. } => {}
                other => panic!("unexpected finished lagging channel event {other:?}"),
            }
        }
        assert!(!queued.is_empty() && queued.len() < initial.len());
        assert_exact_output(
            &queued,
            &initial[..queued.len()],
            "output queued before lag",
        );
        assert_exact_output(&tail, &expected_tail, "output retained after lag");
        let diagnostic = String::from_utf8(diagnostic).unwrap();
        assert!(
            diagnostic.contains("attachment fell behind by "),
            "{diagnostic:?}"
        );
        assert!(
            diagnostic.contains("showing retained output before exit"),
            "{diagnostic:?}"
        );
        assert!(!diagnostic.contains("reconnect"), "{diagnostic:?}");

        expect_exit_waiting_for_report(&mut channel).await;
        server.session.mark_terminal_reported();
        expect_exit(&mut channel, 23, "").await;
    })
    .await
    .expect(
        "a lagging reader receives the retained tail and recorded exit on its original channel",
    );
}

#[tokio::test]
async fn windows_main_listener_releases_on_lost_transport_and_reports_exit() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut server = Listener::start(true).await;
        let (first, bridge) = server.connect(RelayAccess::MainOnly).await;
        let channel = attach(&first, 93, 31).await;
        assert_eq!(server.resizes.recv().await, Some((93, 31)));
        bridge.abort();
        let _ = bridge.await;
        // Hold the client and channel handles. The severed byte stream, rather
        // than an SSH close or a drop of either handle, releases the lease.
        phase(
            "waiting for transport loss to release the main attachment",
            server.session.wait_for_terminal_attachments(),
        )
        .await;
        let (next, _) = server.connect(RelayAccess::MainOnly).await;
        let mut next_channel = attach(&next, 121, 41).await;
        assert_eq!(server.resizes.recv().await, Some((121, 41)));
        drop(channel);
        drop(first);
        next_channel.data(&b"after reconnect"[..]).await.unwrap();
        server.expect_input(b"after reconnect").await;

        server.output.shutdown().await.unwrap();
        let status = 0xC000_0005_u32;
        assert!(server.session.finish(status.cast_signed(), false).await);
        server.session.mark_terminal_reported();
        expect_exit(&mut next_channel, status, "").await;
        let (later, _) = server.connect(RelayAccess::MainOnly).await;
        let mut rejected = attach(&later, 100, 30).await;
        expect_exit(&mut rejected, 1, "canonical main process already finished").await;
    })
    .await
    .expect("transport loss, reattachment, and exit reporting complete");
}

#[tokio::test(start_paused = true)]
async fn windows_main_listener_releases_a_silent_peer() {
    let mut server = phase("starting the main listener", Listener::start(true)).await;
    let discard = Arc::new(AtomicBool::new(false));
    let (client, bridge) = phase(
        "connecting the original client",
        server.connect_with_config(
            RelayAccess::MainOnly,
            russh::client::Config::default(),
            Some(discard.clone()),
            None,
        ),
    )
    .await;
    let channel = phase("attaching the original client", attach(&client, 93, 31)).await;
    phase("verifying original input", async {
        channel.data(&b"original"[..]).await.unwrap();
        server.expect_input(b"original").await;
    })
    .await;
    // Drain the client's packets without delivering them. Neither end of the
    // bridge is closed, and the idle terminal has no output to stall.
    discard.store(true, Ordering::Relaxed);
    tokio::time::timeout(
        SSH_KEEPALIVE_INTERVAL * 5,
        server.session.wait_for_terminal_attachments(),
    )
    .await
    .expect("silent peer must lose the attachment within the keepalive deadline");
    phase("waiting for the silent relay to close", bridge)
        .await
        .expect("silent bridge task finishes")
        .expect("silent bridge observes transport closure");

    let (next, _) = phase(
        "reconnecting after peer timeout",
        server.connect(RelayAccess::MainOnly),
    )
    .await;
    let channel = phase("reattaching after peer timeout", attach(&next, 94, 32)).await;
    phase("verifying input after peer timeout", async {
        channel.data(&b"after silence"[..]).await.unwrap();
        server.expect_input(b"after silence").await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn windows_main_listener_keeps_a_healthy_idle_owner() {
    let mut server = phase("starting the main listener", Listener::start(true)).await;
    let (owner, _) = phase(
        "connecting the owner",
        server.connect(RelayAccess::MainOnly),
    )
    .await;
    let channel = phase("attaching the owner", attach(&owner, 93, 31)).await;

    // Let the runtime process each reply before moving into the next
    // interval. Keep the terminal idle for longer than a silent peer can last.
    for _ in 0..5 {
        tokio::time::sleep(SSH_KEEPALIVE_INTERVAL).await;
    }

    let (contender, _) = phase(
        "connecting a contender",
        server.connect(RelayAccess::MainOnly),
    )
    .await;
    let mut rejected = phase(
        "requesting the retained attachment",
        attach(&contender, 94, 32),
    )
    .await;
    phase(
        "checking that the idle owner still holds the terminal",
        expect_exit(&mut rejected, 1, "main terminal is already attached"),
    )
    .await;
    phase("verifying input from the idle owner", async {
        channel.data(&b"after idle"[..]).await.unwrap();
        server.expect_input(b"after idle").await;
    })
    .await;
}

#[tokio::test]
async fn windows_main_listener_serializes_resize_across_handoff() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (release_resize, hold_resize) = oneshot::channel();
        let mut server = Listener::start_with_first_resize_gate(hold_resize).await;
        let (first, _) = server.connect(RelayAccess::MainOnly).await;
        let mut first_channel = attach(&first, 93, 31).await;
        assert_eq!(server.resizes.recv().await, Some((93, 31)));
        first_channel.window_change(101, 37, 0, 0).await.unwrap();
        first_channel.data(&b"resize queued"[..]).await.unwrap();
        server.expect_input(b"resize queued").await;

        first_channel
            .data(&[MAIN_DETACH_PREFIX, MAIN_DETACH_KEY][..])
            .await
            .unwrap();
        expect_exit(&mut first_channel, 0, "").await;

        let (next, _) = server.connect(RelayAccess::MainOnly).await;
        let next_channel = attach(&next, 121, 41).await;
        next_channel
            .data(&b"input before resize"[..])
            .await
            .unwrap();
        server.expect_input(b"input before resize").await;
        assert!(
            server.resizes.try_recv().is_err(),
            "neither queued resize may pass the in-flight resize"
        );

        release_resize.send(()).unwrap();
        assert_eq!(server.resizes.recv().await, Some((121, 41)));
        assert!(
            server.resizes.try_recv().is_err(),
            "the detached owner's queued resize must be discarded"
        );
    })
    .await
    .expect("resize handoff completes across two Windows SSH attachments");
}

#[tokio::test]
async fn windows_main_listener_retries_a_transient_startup_resize_failure() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut server = Listener::start_with_first_resize_failure(None).await;
        let (client, _) = server.connect(RelayAccess::MainOnly).await;
        let channel = attach(&client, 93, 31).await;

        assert_eq!(server.resizes.recv().await, Some((93, 31)));
        assert_eq!(server.resizes.recv().await, Some((93, 31)));
        channel.window_change(121, 41, 0, 0).await.unwrap();
        assert_eq!(server.resizes.recv().await, Some((121, 41)));
    })
    .await
    .expect("retry the original size before applying later resizes");
}

#[tokio::test]
async fn windows_main_listener_skips_a_startup_resize_retry_when_a_new_size_is_queued() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (release_resize, hold_resize) = oneshot::channel();
        let mut server = Listener::start_with_first_resize_failure(Some(hold_resize)).await;
        let (client, _) = server.connect(RelayAccess::MainOnly).await;
        let channel = attach(&client, 93, 31).await;

        assert_eq!(server.resizes.recv().await, Some((93, 31)));
        channel.window_change(121, 41, 0, 0).await.unwrap();
        channel.data(&b"resize queued"[..]).await.unwrap();
        server.expect_input(b"resize queued").await;
        release_resize.send(()).unwrap();
        assert_eq!(server.resizes.recv().await, Some((121, 41)));
    })
    .await
    .expect("apply the latest size after the startup failure");
}

#[tokio::test]
async fn windows_main_session_rejects_a_stale_resize_owner() {
    let mut server = phase("starting the main listener", Listener::start(true)).await;
    let (first, _) = server
        .session
        .begin_exclusive_terminal_attachment()
        .unwrap();
    let stale_owner = first.owner();
    drop(first);
    let (next, _) = server
        .session
        .begin_exclusive_terminal_attachment()
        .unwrap();

    phase(
        "rejecting a stale resize after handoff",
        server
            .session
            .resize_exclusive_terminal(stale_owner, 101, 37),
    )
    .await
    .expect("discard the stale resize");
    phase(
        "applying the new owner's resize",
        server
            .session
            .resize_exclusive_terminal(next.owner(), 121, 41),
    )
    .await
    .expect("apply the replacement resize");
    assert_eq!(server.resizes.try_recv(), Ok((121, 41)));
    assert!(server.resizes.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn windows_main_listener_releases_stalled_output_despite_responsive_peer() {
    let mut server = phase("starting the main listener", Listener::start(true)).await;
    let (client, bridge) = phase(
        "connecting a client with no output credit",
        server.connect_without_output_credit(),
    )
    .await;
    let channel = phase("attaching with no output credit", attach(&client, 93, 31)).await;
    let deadline = Instant::now() + MAIN_OUTPUT_STALL_TIMEOUT;
    phase(
        "publishing output with no SSH credit",
        server.output.write_all(b"buffered output\n"),
    )
    .await
    .unwrap();

    assert!(
        tokio::time::timeout_at(
            deadline - Duration::from_secs(1),
            server.session.wait_for_terminal_attachments()
        )
        .await
        .is_err(),
        "the lease must stay active until just before the output stall deadline"
    );

    tokio::time::timeout_at(deadline, async {
        channel
            .data(&b"input during output stall"[..])
            .await
            .unwrap();
        server.expect_input(b"input during output stall").await;
    })
    .await
    .expect("the peer can still send input just before the output deadline");

    tokio::time::timeout_at(deadline + Duration::from_secs(1), bridge)
        .await
        .expect("stalled output must close the relay at the output stall deadline")
        .expect("bridge task completes")
        .expect("bridge observes transport closure");

    let (reconnected, _) = phase(
        "reconnecting after output stall",
        server.connect(RelayAccess::MainOnly),
    )
    .await;
    let mut channel = phase(
        "reattaching after output stall",
        attach(&reconnected, 93, 31),
    )
    .await;
    assert_eq!(
        phase(
            "reading the retained output after stall",
            read_through(&mut channel, b"buffered output\n"),
        )
        .await,
        b"buffered output\n"
    );
    phase("verifying input after output stall", async {
        channel.data(&b"after output stall"[..]).await.unwrap();
        server.expect_input(b"after output stall").await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn windows_main_listener_completes_exit_with_stalled_output() {
    let mut server = phase("starting the main listener", Listener::start(true)).await;
    let (client, _bridge) = phase(
        "connecting a client with no output credit",
        server.connect_without_output_credit(),
    )
    .await;
    let _channel = phase("attaching with no output credit", attach(&client, 93, 31)).await;
    phase(
        "publishing final output with no SSH credit",
        server.output.write_all(b"remaining output\n"),
    )
    .await
    .unwrap();

    phase("finishing the canonical main process", async {
        server.output.shutdown().await.unwrap();
        assert!(server.session.finish(23, false).await);
        server.session.mark_terminal_reported();
    })
    .await;
    tokio::time::timeout(
        MAIN_OUTPUT_STALL_TIMEOUT + Duration::from_secs(1),
        server.session.wait_for_terminal_attachments(),
    )
    .await
    .expect("an exit must not wait indefinitely for SSH output credit");

    let (later, _) = phase(
        "connecting after the main process exits",
        server.connect(RelayAccess::MainOnly),
    )
    .await;
    let mut rejected = phase("requesting attachment after exit", attach(&later, 93, 31)).await;
    phase(
        "reading the finished-process diagnostic",
        expect_exit(&mut rejected, 1, "canonical main process already finished"),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn windows_main_listener_preserves_a_finished_workloads_status_after_client_eof() {
    const OUTPUT: &[u8] = b"last output before failure\n";
    let mut server = phase("starting the main listener", Listener::start(true)).await;
    let (client, _) = phase(
        "connecting before finish",
        server.connect(RelayAccess::MainOnly),
    )
    .await;
    let mut channel = phase("attaching before finish", attach(&client, 93, 31)).await;

    phase("finishing the attached workload", async {
        server.output.write_all(OUTPUT).await.unwrap();
        server.output.shutdown().await.unwrap();
        assert!(server.session.finish(23, false).await);
    })
    .await;
    phase(
        "processing client EOF before the terminal report",
        send_eof_and_confirm_delivery(&client, &channel),
    )
    .await;
    let output = phase(
        "reading output after client EOF",
        read_through(&mut channel, OUTPUT),
    )
    .await;
    assert_eq!(output, OUTPUT);
    expect_exit_waiting_for_report(&mut channel).await;

    server.session.mark_terminal_reported();
    phase(
        "receiving the recorded nonzero exit",
        expect_exit(&mut channel, 23, ""),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn windows_main_listener_releases_an_exit_without_close_acknowledgement() {
    let mut server = phase("starting the main listener", Listener::start(true)).await;
    let discard = Arc::new(AtomicBool::new(false));
    let (client, bridge) = phase(
        "connecting with normal output credit",
        server.connect_with_config(
            RelayAccess::MainOnly,
            russh::client::Config::default(),
            Some(discard.clone()),
            None,
        ),
    )
    .await;
    let mut channel = phase("attaching before exit", attach(&client, 93, 31)).await;
    phase(
        "shutting down the workload output",
        server.output.shutdown(),
    )
    .await
    .unwrap();
    let status = 0xC000_0005_u32;
    assert!(
        phase(
            "finishing the attached process",
            server.session.finish(status.cast_signed(), false)
        )
        .await
    );

    // The client receives the exit and close normally. Keep draining its
    // replies so the server sees neither a close acknowledgement nor EOF.
    discard.store(true, Ordering::Relaxed);
    let deadline = Instant::now() + MAIN_OUTPUT_STALL_TIMEOUT;
    server.session.mark_terminal_reported();
    phase(
        "receiving exit and close without replying",
        expect_exit(&mut channel, status, ""),
    )
    .await;

    assert!(
        tokio::time::timeout_at(
            deadline - Duration::from_secs(1),
            server.session.wait_for_terminal_attachments()
        )
        .await
        .is_err(),
        "the server still holds the lease while awaiting acknowledgement"
    );
    assert!(
        !bridge.is_finished(),
        "the transport must still be open before the fallback deadline"
    );
    tokio::time::timeout_at(deadline + Duration::from_secs(1), async {
        server.session.wait_for_terminal_attachments().await;
        bridge
            .await
            .expect("bridge task completes")
            .expect("bridge observes transport closure");
    })
    .await
    .expect("the close fallback releases the lease before the peer timeout");
}

#[tokio::test(start_paused = true)]
async fn windows_main_listener_accepts_one_declared_attachment_after_exit() {
    let mut server = phase("starting the main listener", Listener::start(true)).await;
    const OUTPUT: &[u8] = b"short-lived main output\n";
    const STATUS: i32 = 23;
    phase(
        "writing output before the foreground client attaches",
        async {
            server.output.write_all(OUTPUT).await.unwrap();
            server.output.shutdown().await.unwrap();
            assert!(server.session.finish(STATUS, true).await);
        },
    )
    .await;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(1),
            server.session.wait_for_terminal_attachments()
        )
        .await
        .is_err(),
        "delivery must wait for the declared foreground attachment"
    );

    let (client, _) = phase(
        "connecting after exit",
        server.connect(RelayAccess::MainOnly),
    )
    .await;
    let mut channel = phase(
        "attaching to the pending foreground session",
        attach(&client, 93, 31),
    )
    .await;
    phase(
        "processing the first client's EOF before the terminal report",
        send_eof_and_confirm_delivery(&client, &channel),
    )
    .await;
    let output = phase(
        "reading the finished session's retained output",
        read_through(&mut channel, OUTPUT),
    )
    .await;
    assert_eq!(output, OUTPUT);
    expect_exit_waiting_for_report(&mut channel).await;
    server.session.mark_terminal_reported();
    phase(
        "receiving the retained exit",
        expect_exit(&mut channel, STATUS.cast_unsigned(), ""),
    )
    .await;
    phase(
        "disconnecting after receiving the retained exit",
        client.disconnect(
            russh::Disconnect::ByApplication,
            "terminal delivery complete",
            "",
        ),
    )
    .await
    .unwrap();
    phase(
        "completing terminal delivery",
        server.session.wait_for_terminal_attachments(),
    )
    .await;

    let (later, _) = phase(
        "connecting after terminal delivery",
        server.connect(RelayAccess::MainOnly),
    )
    .await;
    let mut rejected = phase(
        "requesting a second attachment after exit",
        attach(&later, 94, 32),
    )
    .await;
    phase(
        "reading the finished-process diagnostic",
        expect_exit(&mut rejected, 1, "canonical main process already finished"),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn windows_main_output_deadline_refreshes_on_partial_writes() {
    let (mut reader, mut writer) = tokio::io::duplex(1);
    let mut received = [0; 4];
    let slow_reader = async {
        for byte in &mut received {
            tokio::time::sleep(MAIN_OUTPUT_STALL_TIMEOUT / 2).await;
            *byte = reader.read_u8().await.unwrap();
        }
    };
    let (delivery, reading) = tokio::join!(
        tokio::time::timeout(
            3 * MAIN_OUTPUT_STALL_TIMEOUT,
            write_main_terminal_output(&mut writer, b"abcd")
        ),
        tokio::time::timeout(3 * MAIN_OUTPUT_STALL_TIMEOUT, slow_reader),
    );
    delivery
        .expect("partial-write delivery finishes")
        .expect("each successful partial write renews the deadline");
    reading.expect("slow reader receives every byte before its deadline");
    assert_eq!(&received, b"abcd");
}

#[tokio::test]
async fn windows_main_listener_enforces_relay_purpose() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let server = Listener::start(true).await;
        let (exec, _) = server.connect(RelayAccess::ExecOnly).await;
        let mut channel = exec.channel_open_session().await.unwrap();
        channel
            .request_subsystem(true, "openshell-main")
            .await
            .unwrap();
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));

        let (main, _) = server.connect(RelayAccess::MainOnly).await;
        assert!(matches!(
            main.channel_open_direct_tcpip("127.0.0.1", 80, "127.0.0.1", 0)
                .await,
            Err(russh::Error::ChannelOpenFailure(
                ChannelOpenFailure::AdministrativelyProhibited
            ))
        ));
        assert_eq!(server.loopback_calls(), 0);
        let mut channel = main.channel_open_session().await.unwrap();
        channel.request_shell(true).await.unwrap();
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
        let request = SshExecArgv {
            command: vec!["console-test.exe".into()],
            environment: HashMap::new(),
            workdir: String::new(),
        };
        let payload = format!("{ARGV_PREFIX}{}", serde_json::to_string(&request).unwrap());
        channel.exec(true, payload).await.unwrap();
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
        assert_eq!(server.exec_calls(), 0);
        for subsystem in ["sftp", openshell_core::upload::SUBSYSTEM] {
            channel.request_subsystem(true, subsystem).await.unwrap();
            assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
        }
        channel
            .set_env(true, "OPENSHELL_MAIN_READ_ONLY", "1")
            .await
            .unwrap();
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
        channel
            .request_subsystem(true, "openshell-main")
            .await
            .unwrap();
        assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
        expect_exit(
            &mut channel,
            1,
            "read-only main terminal attachments are not supported",
        )
        .await;

        let server = Listener::start(false).await;
        let (client, _) = server.connect(RelayAccess::MainOnly).await;
        let mut channel = attach(&client, 93, 31).await;
        expect_exit(&mut channel, 1, "canonical main process has no terminal").await;
    })
    .await
    .expect("main-only and exec-only relay checks complete");
}
