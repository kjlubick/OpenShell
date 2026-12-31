// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Gateway-to-supervisor SSH exec request for the Windows MXC runtime.

use std::collections::HashMap;

const DEFAULT_PTY_COLS: u32 = 80;
const DEFAULT_PTY_ROWS: u32 = 24;
pub const MXC_MAX_PTY_COLS: u32 = 1024;
pub const MXC_MAX_PTY_ROWS: u32 = 512;

/// Fill missing dimensions independently on the initial terminal request.
pub fn pty_dimensions(cols: u32, rows: u32) -> (u32, u32) {
    (
        if cols == 0 { DEFAULT_PTY_COLS } else { cols },
        if rows == 0 { DEFAULT_PTY_ROWS } else { rows },
    )
}

/// Check SSH dimensions before narrowing them to Windows console coordinates.
pub fn mxc_pty_dimensions_are_supported(cols: u32, rows: u32) -> bool {
    (1..=MXC_MAX_PTY_COLS).contains(&cols) && (1..=MXC_MAX_PTY_ROWS).contains(&rows)
}

/// A leading ASCII record separator distinguishes the frame from native shell text.
pub const ARGV_PREFIX: &str = "\x1eopenshell-exec-argv-v1\n";

/// The argv, environment, and working directory from an MXC `ExecSandbox` RPC.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshExecArgv {
    pub command: Vec<String>,
    pub environment: HashMap<String, String>,
    pub workdir: String,
}
