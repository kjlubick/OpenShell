// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(windows)]

use openshell_core::terminal::TerminalOutput;
use std::fs::File;
use std::io::IsTerminal;
use std::os::windows::io::AsHandle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

#[tokio::test]
async fn msys_style_terminal_pipe_filters_while_ordinary_pipe_preserves_bytes() {
    const OUTPUT: &[u8] = b"visible\x1b]52;c;YQ==\x07";
    let id = std::process::id();
    let test = |name: String, is_terminal| async move {
        let path = format!(r"\\.\pipe\{name}");
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&path)
            .unwrap();
        let mut client = ClientOptions::new().open(&path).unwrap();
        server.connect().await.unwrap();

        let handle = File::from(client.as_handle().try_clone_to_owned().unwrap());
        assert_eq!(handle.is_terminal(), is_terminal);
        let mut rendered = Vec::new();
        TerminalOutput::new(handle.is_terminal())
            .write(&mut rendered, OUTPUT)
            .unwrap();
        drop(handle);
        client.write_all(&rendered).await.unwrap();
        drop(client);

        let mut recorded = Vec::new();
        server.read_to_end(&mut recorded).await.unwrap();
        recorded
    };

    assert_eq!(
        test(format!("msys-{id:x}-pty0-to-master"), true).await,
        b"visible"
    );
    assert_eq!(
        test(format!("openshell-terminal-test-{id:x}"), false).await,
        OUTPUT
    );
}
