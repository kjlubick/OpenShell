// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use russh::server::{Config, Handler, RunningSession};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

pub(super) fn without_idle_timeouts(config: Config) -> Config {
    // A connected exec reader can fill the output queues and stall SSH
    // packets in either direction. The authenticated HTTP/2 relay detects
    // peer loss independently of those queues.
    Config {
        inactivity_timeout: None,
        keepalive_interval: None,
        ..config
    }
}

pub(super) async fn start<H, S>(
    config: Arc<Config>,
    stream: S,
    handler: H,
    identification_timeout: Duration,
) -> Result<RunningSession<H>, H::Error>
where
    H: Handler + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Bound the initial SSH identification exchange.
    tokio::time::timeout(
        identification_timeout,
        russh::server::run_stream(config, stream, handler),
    )
    .await
    .map_err(|_| russh::Error::ConnectionTimeout)?
}
