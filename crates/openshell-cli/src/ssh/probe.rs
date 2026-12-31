// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use miette::{IntoDiagnostic, Report, Result};
use openshell_core::ssh_handoff::SshCleanup;
use tokio::io::{self, AsyncRead, AsyncReadExt};
use tokio::process::Command as TokioCommand;
use tokio::sync::oneshot;
use tokio::time::Instant;

/// Allow one long UTF-8 path and its line ending.
const PATH_REPLY_LIMIT: usize = 64 * 1024;
/// Bound the subprocess and both pipes, including a descendant holding a pipe open.
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_mins(1);
const REAP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, thiserror::Error, miette::Diagnostic)]
pub(super) enum ProbeError {
    #[error("ssh probe response exceeded {limit} bytes")]
    OutputLimit { limit: usize },
    #[error("ssh probe timed out")]
    TimedOut,
    #[error("ssh probe exited with status {0}")]
    Exited(ExitStatus),
}

#[derive(Clone, Copy)]
pub(super) enum Reply {
    FileType,
    Path,
    ResolvedPath,
}

impl Reply {
    fn limit(self) -> usize {
        match self {
            Self::FileType => 16,
            Self::Path => PATH_REPLY_LIMIT,
            Self::ResolvedPath => 2 * PATH_REPLY_LIMIT,
        }
    }

    pub(super) fn decode(self, stdout: Vec<u8>) -> Result<String> {
        let mut stdout = String::from_utf8(stdout)
            .map_err(|error| miette::miette!("ssh probe returned non-UTF-8 output: {error}"))?;
        let without_lf = stdout.strip_suffix('\n').unwrap_or(&stdout);
        let reply = match self {
            Self::FileType => without_lf.strip_suffix('\r').unwrap_or(without_lf),
            // POSIX pwd and realpath terminate each path with LF. A trailing
            // carriage return can be part of the path itself.
            Self::Path | Self::ResolvedPath => without_lf,
        };
        stdout.truncate(reply.len());
        Ok(stdout)
    }
}

pub(super) async fn capture(
    mut command: Command,
    response: Reply,
    timeout: Duration,
    cleanup: &SshCleanup,
) -> Result<String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut command = TokioCommand::from(command);
    let deadline = Instant::now() + timeout;
    let mut child = command.kill_on_drop(true).spawn().into_diagnostic()?;
    drop(command);
    let stdout = child.stdout.take().expect("piped probe stdout");
    let mut stderr = child.stderr.take().expect("piped probe stderr");

    // The cleanup tracker retains the worker if the caller drops the probe.
    // Dropping the cancellation sender closes both readers and kills the child.
    let (cancel, cancelled) = oneshot::channel::<()>();
    let worker = cleanup.spawn(async move {
        let reply = async {
            let (status, stdout, _) = tokio::try_join!(
                async { child.wait().await.into_diagnostic() },
                read_reply(stdout, response.limit()),
                // Stderr was previously discarded. Drain it with a fixed
                // scratch buffer so a noisy probe cannot block on its pipe.
                async move {
                    io::copy(&mut stderr, &mut io::sink())
                        .await
                        .into_diagnostic()
                },
            )?;
            if !status.success() {
                return Err(Report::new(ProbeError::Exited(status)));
            }
            response.decode(stdout)
        };
        let result = tokio::select! {
            biased;
            _ = cancelled => Err(miette::miette!("ssh probe cancelled")),
            timed = tokio::time::timeout_at(deadline, reply) => {
                timed.unwrap_or_else(|_| Err(Report::new(ProbeError::TimedOut)))
            }
        };
        if result.is_err() {
            match tokio::time::timeout(REAP_TIMEOUT, child.kill()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(%error, "failed to stop SSH probe"),
                Err(_) => tracing::debug!("timed out waiting for SSH probe to exit"),
            }
        }
        result
    });
    let result = worker.await.into_diagnostic()?;
    drop(cancel);
    result
}

async fn read_reply(mut stdout: impl AsyncRead + Unpin, limit: usize) -> Result<Vec<u8>> {
    let mut reply = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let remaining = limit - reply.len();
        // Read at most one byte beyond the limit to distinguish exact length
        // from overflow. Never retain or parse a partial response.
        let chunk = buffer.len().min(remaining.saturating_add(1));
        let count = stdout.read(&mut buffer[..chunk]).await.into_diagnostic()?;
        if count == 0 {
            return Ok(reply);
        }
        if count > remaining {
            return Err(Report::new(ProbeError::OutputLimit { limit }));
        }
        reply.extend_from_slice(&buffer[..count]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probe_reads_an_exact_limit_reply_but_never_parses_a_prefix() {
        for response in [Reply::FileType, Reply::Path, Reply::ResolvedPath] {
            let limit = response.limit();
            let mut bytes = vec![b'x'; limit];
            let reply = read_reply(bytes.as_slice(), limit).await.unwrap();
            assert_eq!(reply, bytes);

            bytes.push(b'x');
            let error = read_reply(bytes.as_slice(), limit).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("ssh probe response exceeded {limit} bytes")
            );
        }
    }

    #[test]
    fn probe_decoder_keeps_path_whitespace_and_rejects_non_utf8() {
        assert_eq!(
            Reply::Path
                .decode("/workspace/雪 \r\n".as_bytes().to_vec())
                .unwrap(),
            "/workspace/雪 \r"
        );
        assert_eq!(
            Reply::ResolvedPath
                .decode(b"/workspace/root\r\n/workspace/root\r/file\r\n".to_vec())
                .unwrap(),
            "/workspace/root\r\n/workspace/root\r/file\r"
        );
        assert_eq!(
            Reply::FileType.decode(b"file\r\n".to_vec()).unwrap(),
            "file"
        );
        assert!(Reply::Path.decode(vec![0xff]).is_err());
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::path::Path;

        const TEST_BUDGET: Duration = Duration::from_secs(5);

        fn shell(script: &str) -> Command {
            let mut command = Command::new("sh");
            command.args(["-c", script, "probe"]);
            command
        }

        fn shell_with_pid(script: &str, marker: &Path) -> Command {
            let mut command = shell(&format!("printf '%s' \"$$\" > \"$1\"; {script}"));
            command.arg(marker);
            command
        }

        fn assert_reaped(marker: &Path) {
            let pid = std::fs::read_to_string(marker).unwrap().parse().unwrap();
            assert_eq!(
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
                Err(nix::errno::Errno::ESRCH)
            );
        }

        #[tokio::test]
        async fn probe_drains_large_stderr_and_preserves_utf8_stdout() {
            let command = shell("head -c 524288 /dev/zero >&2 && printf '/workspace/雪 \\n'");
            let reply = capture(command, Reply::Path, TEST_BUDGET, &SshCleanup::default())
                .await
                .unwrap();
            assert_eq!(reply, "/workspace/雪 ");
        }

        #[tokio::test]
        async fn probe_kills_and_reaps_a_child_that_exceeds_the_stdout_limit() {
            let temp = tempfile::tempdir().unwrap();
            let marker = temp.path().join("pid");
            let command = shell_with_pid("printf 12345678901234567; exec sleep 60", &marker);
            let error = capture(
                command,
                Reply::FileType,
                TEST_BUDGET,
                &SshCleanup::default(),
            )
            .await
            .unwrap_err();
            assert_eq!(error.to_string(), "ssh probe response exceeded 16 bytes");
            assert_reaped(&marker);
        }

        #[tokio::test]
        async fn probe_times_out_and_reaps_a_child_that_keeps_the_pipes_open() {
            let temp = tempfile::tempdir().unwrap();
            let marker = temp.path().join("pid");
            let command = shell_with_pid("printf file; exec sleep 60", &marker);
            let error = capture(
                command,
                Reply::FileType,
                Duration::from_secs(2),
                &SshCleanup::default(),
            )
            .await
            .unwrap_err();
            assert_eq!(error.to_string(), "ssh probe timed out");
            assert_reaped(&marker);
        }

        #[tokio::test]
        async fn probe_cancellation_reaps_the_child_before_cleanup_completes() {
            let temp = tempfile::tempdir().unwrap();
            let marker = temp.path().join("pid");
            let command = shell_with_pid("exec sleep 60", &marker);
            let cleanup = SshCleanup::default();
            let worker_cleanup = cleanup.clone();
            let worker = tokio::spawn(async move {
                capture(command, Reply::FileType, TEST_BUDGET, &worker_cleanup).await
            });
            tokio::time::timeout(TEST_BUDGET, async {
                while !std::fs::read_to_string(&marker).is_ok_and(|pid| !pid.is_empty()) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            worker.abort();
            assert!(worker.await.unwrap_err().is_cancelled());
            tokio::time::timeout(TEST_BUDGET, cleanup.drain())
                .await
                .unwrap();
            assert_reaped(&marker);
        }

        #[tokio::test]
        async fn probe_preserves_exit_status_for_transport_retry() {
            let error = capture(
                shell("printf file; exit 255"),
                Reply::FileType,
                TEST_BUDGET,
                &SshCleanup::default(),
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "ssh probe exited with status exit status: 255"
            );
            assert!(super::super::super::sync_error_is_retryable(&error));
        }
    }
}
