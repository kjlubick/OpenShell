// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Main-only SSH attachment for the Windows supervisor.

mod input;

use super::{
    InputSender, MAIN_OUTPUT_STALL_TIMEOUT, PtyDimensions, PtyResizeReason, RelayAccess,
    SshHandler, log_pty_resize_failure, send_main_output,
};
use crate::main_session::{MainOutput, MainSession, MainTerminalLease};
use input::MainInputFilter;
use openshell_isolation_interface::contract::BackendError;
use russh::ChannelId;
use russh::server::{Handle, Session};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;
use tracing::warn;

type TerminalSize = Option<(u32, u32)>;
const PARTIAL_INPUT_TIMEOUT: Duration = Duration::from_millis(100);

struct TerminalInput {
    sender: Option<InputSender>,
    resize: Option<watch::Sender<TerminalSize>>,
    filter: MainInputFilter,
    // Drop input and resize authority before the lease becomes available.
    lease: MainTerminalLease,
}

// Serialize input retirement with EOF and keep the finished lease until its
// retained output and status are delivered. None means the channel already detached.
fn revoke_input(input: &mut Option<TerminalInput>) -> Option<bool> {
    let terminal = input.as_mut()?;
    terminal.sender.take();
    terminal.resize.take();
    let detached = terminal.lease.release_if_live();
    if detached {
        input.take();
    }
    Some(detached)
}

pub(super) struct MainAttachment {
    input: Arc<Mutex<Option<TerminalInput>>>,
    output: AbortHandle,
    partial_deadline: watch::Sender<Option<Instant>>,
}

impl MainAttachment {
    fn start(
        main: Arc<MainSession>,
        input: TerminalInput,
        channel: ChannelId,
        handle: Handle,
        writer: russh::ChannelWriteHalf<russh::server::Msg>,
        stop: oneshot::Sender<()>,
    ) -> Self {
        let input = Arc::new(Mutex::new(Some(input)));
        let (partial_deadline, deadlines) = watch::channel(None);
        let output_input = input.clone();
        let output = tokio::spawn(async move {
            let stop_relay = tokio::select! {
                close = forward_output(main, output_input.clone(), channel, handle, writer) => close,
                result = flush_partial_input(&output_input, deadlines) => {
                    if let Err(error) = result {
                        warn!(?channel, error, "main terminal input delivery stopped");
                        true
                    } else {
                        false
                    }
                }
            };
            if stop_relay {
                // Stop the transport directly even if lack of channel credit
                // has filled the outgoing queue.
                let _ = stop.send(());
            }
        });
        Self {
            input,
            output: output.abort_handle(),
            partial_deadline,
        }
    }

    pub(super) fn receive(&mut self, data: &[u8]) -> Result<bool, &'static str> {
        let mut input = self.input.lock().expect("main input lock poisoned");
        let Some(terminal) = input.as_mut() else {
            return Ok(false);
        };
        let Some(sender) = terminal.sender.as_ref() else {
            return Ok(false);
        };
        let (forward, detach) = terminal.filter.filter(data);
        self.partial_deadline.send_replace(
            terminal
                .filter
                .has_partial()
                .then(|| Instant::now() + PARTIAL_INPUT_TIMEOUT),
        );
        if !forward.is_empty() {
            sender.send(forward)?;
        }
        Ok(detach)
    }

    pub(super) fn resize(&self, columns: u32, rows: u32) {
        if openshell_core::ssh_exec::mxc_pty_dimensions_are_supported(columns, rows)
            && let Some(updates) = self
                .input
                .lock()
                .expect("main input lock poisoned")
                .as_ref()
                .and_then(|terminal| terminal.resize.as_ref())
        {
            updates.send_replace(Some((columns, rows)));
        }
    }

    fn end_input(&mut self) -> bool {
        self.partial_deadline.send_replace(None);
        revoke_input(&mut self.input.lock().expect("main input lock poisoned")).unwrap_or(false)
    }
}

impl Drop for MainAttachment {
    fn drop(&mut self) {
        self.output.abort();
        self.input.lock().expect("main input lock poisoned").take();
    }
}

impl SshHandler {
    pub(super) fn request_main_attachment(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        let Some(state) = self.channels.get_mut(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if self.relay_access != RelayAccess::MainOnly
            || name != "openshell-main"
            || state.has_main_attachment()
        {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let ending = if state.pty_request.is_some() {
            "\r\n"
        } else {
            "\n"
        };
        let main = self
            .main_session
            .clone()
            .ok_or("no main session is available");
        let admission = main.and_then(|main| {
            if state.main_read_only {
                return Err("read-only main terminal attachments are not supported");
            }
            let (lease, input) = main.begin_exclusive_terminal_attachment()?;
            Ok((main, lease, input))
        });
        let (main, lease, input) = match admission {
            Ok(attachment) => attachment,
            Err(error) => {
                self.channels.remove(&channel);
                // The subsystem is supported. Deliver the rejection as
                // diagnostic output so OpenSSH shows the reason.
                session.channel_success(channel)?;
                session.extended_data(
                    channel,
                    1,
                    format!(
                        "openshell: cannot connect to the canonical main process: {error}{ending}"
                    )
                    .into_bytes(),
                )?;
                session.exit_status_request(channel, 1)?;
                session.eof(channel)?;
                session.close(channel)?;
                return Ok(());
            }
        };
        let size = state.pty_request.take().and_then(|pty| {
            let (columns, rows) =
                openshell_core::ssh_exec::pty_dimensions(pty.col_width, pty.row_height);
            openshell_core::ssh_exec::mxc_pty_dimensions_are_supported(columns, rows)
                .then_some((columns, rows))
        });
        let writer = state
            .output
            .take()
            .expect("main session channel has a writer");
        let stop = self
            .stop_main_relay
            .take()
            .expect("main relay has a stop signal");
        session.channel_success(channel)?;
        let input = TerminalInput {
            sender: Some(InputSender::Main(input)),
            filter: MainInputFilter::default(),
            resize: Some(start_resize_worker(
                main.clone(),
                lease.owner(),
                channel,
                size,
            )),
            lease,
        };
        state.windows_main = Some(MainAttachment::start(
            main,
            input,
            channel,
            session.handle(),
            writer,
            stop,
        ));
        Ok(())
    }

    pub(super) fn end_main_input(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
        error: Option<&str>,
    ) -> anyhow::Result<()> {
        if !self
            .channels
            .get_mut(&channel)
            .and_then(|state| state.windows_main.as_mut())
            .is_some_and(MainAttachment::end_input)
        {
            return Ok(());
        }
        self.channels.remove(&channel);
        if let Some(error) = error {
            session.extended_data(
                channel,
                1,
                format!("openshell: {error}; closing attachment\r\n").into_bytes(),
            )?;
        }
        session.exit_status_request(channel, u32::from(error.is_some()))?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

fn start_resize_worker(
    main: Arc<MainSession>,
    owner: u64,
    channel: ChannelId,
    initial_size: TerminalSize,
) -> watch::Sender<TerminalSize> {
    let (updates, mut sizes) = watch::channel(initial_size);
    tokio::spawn(async move {
        let mut startup = true;
        loop {
            let Ok(changed) = sizes.has_changed() else {
                break;
            };
            let size = *sizes.borrow_and_update();
            let reason = if startup && !changed && size == initial_size {
                PtyResizeReason::Startup
            } else {
                PtyResizeReason::WindowChange
            };
            if let Some(size) = size
                && resize_main_terminal(&main, owner, channel, size, reason)
                    .await
                    .as_ref()
                    .is_err_and(|error| reason.should_retry(error))
                && matches!(sizes.has_changed(), Ok(false))
            {
                // A newer size or detach takes precedence over a startup retry.
                let _ = resize_main_terminal(
                    &main,
                    owner,
                    channel,
                    size,
                    PtyResizeReason::StartupRetry,
                )
                .await;
            }
            startup = false;
            if sizes.changed().await.is_err() {
                break;
            }
        }
    });
    updates
}

async fn resize_main_terminal(
    main: &MainSession,
    owner: u64,
    channel: ChannelId,
    (cols, rows): (u32, u32),
    reason: PtyResizeReason,
) -> Result<(), BackendError> {
    let result = main.resize_exclusive_terminal(owner, cols, rows).await;
    if let Err(error) = &result {
        log_pty_resize_failure(
            channel,
            main.boundary_process_id(),
            PtyDimensions { cols, rows },
            reason,
            error,
            "main PTY resize failed",
        );
    }
    result
}

async fn forward_output(
    main: Arc<MainSession>,
    input: Arc<Mutex<Option<TerminalInput>>>,
    channel: ChannelId,
    handle: Handle,
    writer: russh::ChannelWriteHalf<russh::server::Msg>,
) -> bool {
    let mut output = main.subscribe();
    let mut stdout = writer.make_writer();
    let mut stderr = writer.make_writer_ext(Some(1));
    let close_queued = loop {
        let result = match output.recv().await {
            Ok(MainOutput::Stdout(bytes)) => write_main_terminal_output(&mut stdout, &bytes).await,
            Ok(MainOutput::Stderr(bytes)) => write_main_terminal_output(&mut stderr, &bytes).await,
            Ok(MainOutput::Exit(code)) => {
                main.wait_for_terminal_reported().await;
                break tokio::time::timeout(
                    MAIN_OUTPUT_STALL_TIMEOUT,
                    send_main_output(&handle, channel, MainOutput::Exit(code)),
                )
                .await
                .unwrap_or(false);
            }
            Err(lag) => {
                let detached = revoke_input(&mut input.lock().expect("main input lock poisoned"));
                let Some(detached) = detached else {
                    // The input handler is already closing the channel.
                    return false;
                };
                let detail = if detached {
                    "reconnect for buffered output"
                } else {
                    "showing retained output before exit"
                };
                let diagnostic = format!(
                    "openshell: attachment fell behind by {} output chunks; {detail}\r\n",
                    lag.skipped,
                );
                let result = write_main_terminal_output(&mut stderr, diagnostic.as_bytes()).await;
                if detached && result.is_ok() {
                    break tokio::time::timeout(MAIN_OUTPUT_STALL_TIMEOUT, handle.close(channel))
                        .await
                        .is_ok_and(|result| result.is_ok());
                }
                // The cursor has advanced to the oldest retained event. If
                // finish won, continue through it to the recorded exit.
                result
            }
        };
        if let Err(error) = result {
            warn!(?channel, %error, "main terminal output delivery stopped");
            break false;
        }
    };
    if close_queued {
        // The pinned russh can ignore an acknowledgement after removing its
        // channel on close. Bound the lifetime of an old transport left open.
        tokio::time::sleep(MAIN_OUTPUT_STALL_TIMEOUT).await;
    }
    true
}

async fn flush_partial_input(
    input: &Mutex<Option<TerminalInput>>,
    mut deadlines: watch::Receiver<Option<Instant>>,
) -> Result<(), &'static str> {
    loop {
        let deadline = *deadlines.borrow_and_update();
        if let Some(deadline) = deadline {
            tokio::select! {
                biased;
                changed = deadlines.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    continue;
                }
                () = tokio::time::sleep_until(deadline) => {}
            }
            let mut input = input.lock().expect("main input lock poisoned");
            // A solitary Escape is valid input. Give a split Win32 record
            // time to arrive, then deliver the unfinished bytes unchanged.
            if *deadlines.borrow() == Some(deadline)
                && let Some(terminal) = input.as_mut()
                && let Some(sender) = terminal.sender.as_ref()
                && terminal.filter.has_partial()
            {
                sender.send(terminal.filter.flush_partial())?;
            }
        }
        if deadlines.changed().await.is_err() {
            return Ok(());
        }
    }
}

pub(super) async fn write_main_terminal_output(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    mut bytes: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    while !bytes.is_empty() {
        // Successful partial writes renew the deadline.
        let written =
            tokio::time::timeout(MAIN_OUTPUT_STALL_TIMEOUT, writer.write(bytes)).await??;
        if written == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
    }
    Ok(())
}
