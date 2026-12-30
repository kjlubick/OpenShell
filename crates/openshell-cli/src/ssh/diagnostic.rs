// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use openshell_core::terminal::escape_text;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::task::JoinHandle;

const MAX_DIAGNOSTIC_BYTES: usize = 16 * 1024;
const DIAGNOSTIC_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Drain SSH stderr concurrently with the transfer, retaining the last diagnostic bytes.
pub(super) struct SshDiagnostic(JoinHandle<Vec<u8>>);

impl SshDiagnostic {
    pub(super) fn capture(mut stderr: impl AsyncRead + Unpin + Send + 'static) -> Self {
        Self(tokio::spawn(async move {
            let mut tail = Vec::new();
            let mut chunk = [0; 4096];
            while let Ok(bytes) = stderr.read(&mut chunk).await {
                if bytes == 0 {
                    break;
                }
                tail.extend_from_slice(&chunk[..bytes]);
                if tail.len() > MAX_DIAGNOSTIC_BYTES {
                    tail.drain(..tail.len() - MAX_DIAGNOSTIC_BYTES);
                }
            }
            tail
        }))
    }

    /// Render captured stderr as one field after the SSH process exits.
    pub(super) async fn finish(mut self) -> String {
        let Ok(Ok(bytes)) = tokio::time::timeout(DIAGNOSTIC_DRAIN_TIMEOUT, &mut self.0).await
        else {
            return String::new();
        };
        escape_text(String::from_utf8_lossy(&bytes).trim()).into_owned()
    }
}

impl Drop for SshDiagnostic {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn diagnostic_escapes_terminal_controls() {
        const STDERR: &[u8] = b"extraction failed\x1b]52;c;b3BlbnNoZWxsLXRlc3Q=\x07\nmore detail\n";
        let diagnostic = SshDiagnostic::capture(STDERR).finish().await;
        assert!(
            diagnostic == r"extraction failed\u{1b}]52;c;b3BlbnNoZWxsLXRlc3Q=\u{7}\nmore detail",
            "the extractor diagnostic should be rendered on one line",
        );
    }

    #[tokio::test]
    async fn diagnostic_keeps_only_the_bounded_tail() {
        let mut stderr = vec![b'a'; MAX_DIAGNOSTIC_BYTES];
        stderr.extend_from_slice(&[b'b'; MAX_DIAGNOSTIC_BYTES]);
        let diagnostic = SshDiagnostic::capture(std::io::Cursor::new(stderr))
            .finish()
            .await;
        assert_eq!(diagnostic.len(), MAX_DIAGNOSTIC_BYTES);
        assert!(diagnostic.bytes().all(|byte| byte == b'b'));
    }
}
