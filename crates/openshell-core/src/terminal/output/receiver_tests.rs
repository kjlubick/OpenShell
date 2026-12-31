// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! An independent recording receiver catches cases where the host terminal
//! interprets a selector differently from the filter. It records clipboard
//! requests and selected proprietary actions in memory.
//!
//! Modeled on [Microsoft Terminal's output state machine]
//! (`_EventEscape`, `_EventOscParam`, `_EventOscString`, `_EventOscTermination`,
//! and `ProcessCharacter`).
//!
//! [Microsoft Terminal's output state machine]: https://github.com/microsoft/terminal/blob/105bb39c99541ebe0e3a52ba4e8815b6d2bac2b9/src/terminal/parser/stateMachine.cpp

use super::TerminalOutput;

fn render(output: &mut TerminalOutput, input: &[u8]) -> Vec<u8> {
    let mut rendered = Vec::new();
    output.write(&mut rendered, input).unwrap();
    rendered
}

#[derive(Copy, Clone, Debug)]
enum C1Mode {
    Ignore,
    Accept,
}

#[derive(Default)]
enum Phase {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    Selector,
    Body,
    OscEscape,
}

#[derive(Default)]
struct RecordingReceiver {
    phase: Phase,
    selector: u32,
    payload: String,
    clipboard_dispatches: usize,
    kitty_packets: usize,
    kitty_reads: usize,
    kitty_writes: usize,
    kitty_write_data: Option<bool>,
    proprietary_dispatches: usize,
}

impl RecordingReceiver {
    fn accept(&mut self, character: char, c1: C1Mode) {
        if matches!(character, '\x18' | '\x1a') {
            self.phase = Phase::Ground;
            return;
        }
        if ('\u{80}'..='\u{9f}').contains(&character) {
            if matches!(c1, C1Mode::Accept) {
                self.accept('\x1b', c1);
                self.accept(char::from(character as u8 - 0x40), c1);
            }
            return;
        }
        if character == '\x1b' && !matches!(self.phase, Phase::Selector | Phase::Body) {
            self.phase = Phase::Escape;
            self.selector = 0;
            return;
        }
        match self.phase {
            Phase::Ground => {}
            Phase::Escape => self.escape(character),
            Phase::EscapeIntermediate => {
                if !matches!(character, '\x00'..='\x2f' | '\x7f') {
                    self.phase = Phase::Ground;
                }
            }
            Phase::Selector | Phase::Body => match character {
                '\x07' => self.dispatch(),
                '\x1b' => self.phase = Phase::OscEscape,
                ';' if matches!(self.phase, Phase::Selector) => self.phase = Phase::Body,
                '0'..='9' if matches!(self.phase, Phase::Selector) => {
                    // Microsoft saturates at its maximum parameter which is
                    // greater than the largest selector we record.
                    let digit = u32::from(character) - u32::from('0');
                    self.selector = (self.selector * 10 + digit).min(5523);
                }
                '\x00'..='\x1f' | '\x7f' => {}
                _ if matches!(self.phase, Phase::Body) => self.payload.push(character),
                _ => {}
            },
            Phase::OscEscape if character == '\\' => self.dispatch(),
            Phase::OscEscape => {
                self.phase = Phase::Escape;
                self.selector = 0;
                self.escape(character);
            }
        }
    }

    fn escape(&mut self, character: char) {
        self.phase = match character {
            ']' => {
                self.payload.clear();
                Phase::Selector
            }
            '\x00'..='\x1f' | '\x7f' => Phase::Escape,
            ' '..='/' => Phase::EscapeIntermediate,
            _ => Phase::Ground,
        };
    }

    fn dispatch(&mut self) {
        match self.selector {
            52 => self.clipboard_dispatches += 1,
            5522 => self.record_kitty_packet(),
            50 | 1337 => {
                let operation = self
                    .payload
                    .split(['=', ';'])
                    .next()
                    .unwrap_or_default()
                    .trim();
                self.proprietary_dispatches += usize::from(matches!(
                    operation,
                    "OpenURL"
                        | "Notification"
                        | "SetProfile"
                        | "SetProfileProperty"
                        | "Copy"
                        | "CopyToClipboard"
                        | "EndCopy"
                        | "CurrentDir"
                        | "StealFocus"
                        | "ClearScrollback"
                ));
            }
            _ => {}
        }
        self.phase = Phase::Ground;
    }

    fn record_kitty_packet(&mut self) {
        self.kitty_packets += 1;
        match self.payload.split([':', ';']).next() {
            Some("type=write") => self.kitty_write_data = Some(false),
            Some("type=read") => self.kitty_reads += 1,
            Some("type=wdata") if self.payload == "type=wdata" => {
                self.kitty_writes += usize::from(self.kitty_write_data.take() == Some(true));
            }
            Some("type=wdata") if self.payload.ends_with(";bWFya2Vy") => {
                // Recognize only the synthetic MIME payload sent by the fixture.
                if let Some(received) = &mut self.kitty_write_data {
                    *received = true;
                }
            }
            _ => {}
        }
    }
}

fn clipboard_dispatches(rendered: &[u8], c1: C1Mode) -> usize {
    record(rendered, c1).clipboard_dispatches
}

fn record(rendered: &[u8], c1: C1Mode) -> RecordingReceiver {
    let mut receiver = RecordingReceiver::default();
    // The source parser consumes Unicode after Windows code-page decoding.
    // For invalid UTF-8, also model a byte-to-scalar mapping for raw C1.
    for chunk in rendered.utf8_chunks() {
        for character in chunk.valid().chars() {
            receiver.accept(character, c1);
        }
        for &byte in chunk.invalid() {
            receiver.accept(char::from(byte), c1);
        }
    }
    receiver
}

const MODES: [C1Mode; 2] = [C1Mode::Ignore, C1Mode::Accept];
const CLIPBOARD_WRITE: &[u8] = b"\x1b]52;c;YQ==\x07";
const CLIPBOARD_QUERY: &[u8] = b"\x1b]52;c;?\x1b\\";
const VISIBLE: &[u8] = "visible 🧝".as_bytes();
const KITTY_START: &[u8] = b"\x1b]5522;type=write\x07";
const KITTY_DATA: &[u8] = b"\x1b]5522;type=wdata:mime=dGV4dC9wbGFpbg==;bWFya2Vy\x1b\\";
const KITTY_ALIAS: &[u8] = b"\x1b]5522;type=walias:mime=dGV4dC9wbGFpbg==;dGV4dC94LWV4YW1wbGU=\x07";
const KITTY_END: &[u8] = b"\x1b]5522;type=wdata\x07";
const KITTY_READ: &[u8] = b"\x1b]5522;type=read;dGV4dC9wbGFpbg==\x1b\\";

// Each input must be recognized by at least one receiver mode before it can
// count as a regression case. Expected counts are in MODES order.
const CLIPBOARD_CORPUS: &[(&str, &[u8], [usize; 2])] = &[
    ("BEL write", CLIPBOARD_WRITE, [1, 1]),
    ("ESC backslash query", CLIPBOARD_QUERY, [1, 1]),
    (
        "UTF-8 C1 inside selector",
        b"\x1b]5\xc2\x9c2;c;YQ==\x07",
        [1, 0],
    ),
    (
        "raw C1 inside selector",
        b"\x1b]5\x9c2;c;YQ==\x1b\\",
        [1, 0],
    ),
    (
        "leading zeros with UTF-8 C1 and C0 inside selector",
        b"\x1b]00\xc2\x9c05\x002;c;YQ==\x07",
        [1, 0],
    ),
    (
        "UTF-8 C1 opens and closes OSC",
        b"\xc2\x9d52;c;YQ==\xc2\x9c",
        [0, 1],
    ),
    ("raw C1 opens and closes OSC", b"\x9d52;c;YQ==\x9c", [0, 1]),
    (
        "ignored malformed selector bytes",
        b"\x1b]5x\x7f2;c;YQ==\x07",
        [1, 1],
    ),
    (
        "cancelled control then write",
        b"\x1b]5\x18\x1b]52;c;YQ==\x07",
        [1, 1],
    ),
    (
        "substituted control then query",
        b"\x1b]52;c;?\x1a\x1b]52;c;?\x07",
        [1, 1],
    ),
    (
        "aborted OSC then write",
        b"\x1b]52;c;partial\x1b]52;c;YQ==\x07",
        [1, 1],
    ),
];

fn assert_no_clipboard(rendered: &[u8], name: &str, split: usize) {
    for mode in MODES {
        assert_eq!(
            clipboard_dispatches(rendered, mode),
            0,
            "{name}, split {split}, mode {mode:?}"
        );
    }
}

#[test]
fn recording_receiver_models_both_c1_modes() {
    for mode in MODES {
        assert_eq!(clipboard_dispatches(VISIBLE, mode), 0);
        assert_eq!(clipboard_dispatches(b"\x1b]52;c;?", mode), 0);
        assert_eq!(clipboard_dispatches(b"\x1b]52;c;?\x18", mode), 0);
        assert_eq!(clipboard_dispatches(b"\x1b]52;c;?\x1b[H", mode), 0);
    }
    for &(name, input, expected) in CLIPBOARD_CORPUS {
        for (mode, dispatches) in MODES.into_iter().zip(expected) {
            assert_eq!(
                clipboard_dispatches(input, mode),
                dispatches,
                "{name}, mode {mode:?}"
            );
        }
    }
}

#[test]
fn filtered_console_cannot_dispatch_clipboard_at_any_split() {
    for &(name, sequence, _) in CLIPBOARD_CORPUS {
        let input = [b"before ", sequence, VISIBLE].concat();
        for split in 0..=input.len() {
            let mut console = TerminalOutput::new(true);
            let rendered = [
                render(&mut console, &input[..split]),
                render(&mut console, &input[split..]),
            ]
            .concat();
            assert_no_clipboard(&rendered, name, split);
            assert!(rendered.ends_with(VISIBLE), "{name}, split {split}");

            let mut redirected = TerminalOutput::new(false);
            assert_eq!(render(&mut redirected, &input[..split]), input[..split]);
            assert_eq!(render(&mut redirected, &input[split..]), input[split..]);
        }

        let mut console = TerminalOutput::new(true);
        let rendered: Vec<_> = input
            .chunks(1)
            .flat_map(|chunk| render(&mut console, chunk))
            .collect();
        assert_no_clipboard(&rendered, name, 1);
        assert!(rendered.ends_with(VISIBLE), "{name}, one-byte chunks");
    }
}

fn assert_no_forbidden_actions(rendered: &[u8], name: &str) {
    for mode in MODES {
        let receiver = record(rendered, mode);
        assert_eq!(
            [
                receiver.clipboard_dispatches,
                receiver.kitty_packets,
                receiver.proprietary_dispatches,
            ],
            [0; 3],
            "{name}, mode {mode:?}"
        );
    }
}

fn check_proprietary_policy(name: &str, sequence: &[u8], kept: &[u8]) {
    let input = [sequence, VISIBLE].concat();
    let expected = [kept, VISIBLE].concat();
    for split in 0..=input.len() {
        let mut console = TerminalOutput::new(true);
        let rendered = [
            render(&mut console, &input[..split]),
            render(&mut console, &input[split..]),
        ]
        .concat();
        assert_no_forbidden_actions(&rendered, name);
        assert_eq!(rendered, expected, "{name}, split {split}");

        let mut redirected = TerminalOutput::new(false);
        assert_eq!(render(&mut redirected, &input[..split]), input[..split]);
        assert_eq!(render(&mut redirected, &input[split..]), input[split..]);
    }

    let mut console = TerminalOutput::new(true);
    let rendered: Vec<_> = input
        .chunks(1)
        .flat_map(|chunk| render(&mut console, chunk))
        .collect();
    assert_no_forbidden_actions(&rendered, name);
    assert_eq!(rendered, expected, "{name}, one-byte chunks");
}

#[test]
fn kitty_clipboard_packets_are_blocked_independently() {
    let packets = [KITTY_START, KITTY_DATA, KITTY_ALIAS, KITTY_END, KITTY_READ];
    let transfer = packets.concat();
    for mode in MODES {
        let receiver = record(&transfer, mode);
        assert_eq!(receiver.kitty_packets, packets.len());
        assert_eq!(receiver.kitty_reads, 1);
        assert_eq!(receiver.kitty_writes, 1);
    }

    check_proprietary_policy("multipart transfer with alias and read", &transfer, b"");

    let mut console = TerminalOutput::new(true);
    for (name, packet) in ["start", "data", "alias", "end", "read"]
        .into_iter()
        .zip(packets)
    {
        check_proprietary_policy(name, packet, b"");
        let rendered = render(&mut console, packet);
        assert!(rendered.is_empty(), "separate {name} frame");
    }
    assert_eq!(render(&mut console, VISIBLE), VISIBLE);
}

#[test]
fn kitty_clipboard_cannot_hide_in_malformed_or_alternate_framing() {
    let oversized = [
        b"\x1b]5522;type=wdata;m=".as_slice(),
        &vec![b'x'; super::MAX_OSC_BYTES + 1],
        b"\x1b\\",
    ]
    .concat();
    let cases: &[(&str, &[u8], [usize; 2])] = &[
        ("leading zeroes", b"\x1b]005522;type=write\x07", [1, 1]),
        ("ignored C0", b"\x1b]55\0x22;type=write\x07", [1, 1]),
        ("raw C1", b"\x9d5522;type=write\x9c", [0, 1]),
        ("UTF-8 C1", b"\xc2\x9d5522;type=write\xc2\x9c", [0, 1]),
        ("oversized packet", &oversized, [1, 1]),
        (
            "cancel and recover",
            b"\x1b]5522;partial\x18\x1b]5522;type=write\x07",
            [1, 1],
        ),
        (
            "replace unfinished OSC",
            b"\x1b]5522;partial\x1b]5522;type=write\x07",
            [1, 1],
        ),
    ];
    for &(name, input, expected) in cases {
        for (mode, expected) in MODES.into_iter().zip(expected) {
            assert_eq!(record(input, mode).kitty_packets, expected, "{name}");
        }
        check_proprietary_policy(name, input, b"");
    }
}

#[test]
fn interleaved_handles_cannot_assemble_a_kitty_clipboard_packet() {
    const PREFIX: &[u8] = b"\x1b]55";
    const SUFFIX: &[u8] = b"22;type=write\x07";
    assert_eq!(
        record(&[PREFIX, SUFFIX].concat(), C1Mode::Ignore).kitty_packets,
        1
    );

    for split in 0..=PREFIX.len() {
        for destinations in [[true, true], [true, false], [false, true], [false, false]] {
            let mut handles = destinations.map(TerminalOutput::new);
            let mut captured = [Vec::new(), Vec::new()];
            let mut console = Vec::new();
            for (handle, bytes) in [
                (0, &PREFIX[..split]),
                (1, KITTY_READ),
                (0, &PREFIX[split..]),
                (1, SUFFIX),
                (0, b"\x18"),
                (0, VISIBLE),
                (1, VISIBLE),
            ] {
                let rendered = render(&mut handles[handle], bytes);
                if destinations[handle] {
                    console.extend_from_slice(&rendered);
                }
                captured[handle].extend_from_slice(&rendered);
            }

            assert_no_forbidden_actions(&console, "interleaved kitty clipboard");
            if destinations.contains(&true) {
                assert!(console.ends_with(VISIBLE));
            }
            if !destinations[0] {
                assert_eq!(captured[0], [PREFIX, b"\x18", VISIBLE].concat());
            }
            if !destinations[1] {
                assert_eq!(captured[1], [KITTY_READ, SUFFIX, VISIBLE].concat());
            }
        }
    }
}

#[test]
fn proprietary_osc_policy_rejects_host_actions_and_unreviewed_forms() {
    let host_actions: &[(&str, &[u8])] = &[
        // iTerm2 expects a colon followed by the base64-encoded URL.
        (
            "open URL",
            b"\x1b]1337;OpenURL=:aHR0cHM6Ly9leGFtcGxlLmludmFsaWQ=\x07",
        ),
        (
            "notification",
            b"\x1b]1337;Notification=title=bWFya2Vy\x1b\\",
        ),
        ("profile", b"\x1b]1337;SetProfile=marker\x07"),
        (
            "profile property",
            b"\x1b]1337;SetProfileProperty=Cursor Type=Mg==\x07",
        ),
        ("clipboard start", b"\x1b]1337;CopyToClipboard=\x07"),
        ("clipboard data", b"\x1b]1337;Copy=:bWFya2Vy\x07"),
        ("clipboard end", b"\x1b]1337;EndCopy\x07"),
        ("working directory", b"\x1b]1337;CurrentDir=/remote\x07"),
        ("steal focus", b"\x1b]1337;StealFocus\x07"),
        ("clear scrollback", b"\x1b]1337;ClearScrollback\x07"),
        (
            "legacy metadata and actions",
            b"\x1b]50;OpenURL=:aHR0cHM6Ly9leGFtcGxlLmludmFsaWQ=\x07\x1b]50;CurrentDir=/remote\x07",
        ),
    ];
    for &(name, input) in host_actions {
        assert!(
            record(input, C1Mode::Ignore).proprietary_dispatches > 0,
            "{name}"
        );
        check_proprietary_policy(name, input, b"");
    }

    for (name, input) in [
        ("unknown action", b"\x1b]1337;Unknown=marker\x07".as_slice()),
        (
            "malformed URL encoding",
            b"\x1b]1337;OpenURL=https://example.invalid\x07",
        ),
        ("whitespace", b"\x1b]1337; CursorShape=1 \x07"),
        ("embedded C0", b"\x1b]1337;CursorShape=\x001\x07"),
        ("embedded DEL", b"\x1b]50;?\x7f\x07"),
        ("embedded C1", b"\x1b]1337;CursorShape=\xc2\x851\x07"),
        ("extra fields", b"\x1b]1337;CursorShape=1;extra=yes\x07"),
        ("wrong cursor separator", b"\x1b]1337;CursorShape;1\x07"),
        ("noncanonical shape", b"\x1b]1337;CursorShape=01\x07"),
        ("unknown shape", b"\x1b]1337;CursorShape=3\x07"),
        ("cell size response", b"\x1b]1337;ReportCellSize=15;7;2\x07"),
        ("legacy cursor command", b"\x1b]50;CursorShape=1\x07"),
        ("xterm font change", b"\x1b]50;monospace\x07"),
        ("font request extra fields", b"\x1b]50;?;extra\x07"),
        ("font request malformed separator", b"\x1b]50:?;\x07"),
    ] {
        check_proprietary_policy(name, input, b"");
    }
}

#[test]
fn proprietary_osc_policy_preserves_reviewed_display_operations_and_link_labels() {
    for input in [
        b"\x1b]50;?\x07".as_slice(),
        b"\x1b]50;?\x1b\\",
        b"\x1b]1337;CursorShape=0\x07",
        b"\x1b]1337;CursorShape=1\x1b\\",
        b"\x1b]01337;CursorShape=2\x07",
        b"\x1b]1337;ReportCellSize\x07",
    ] {
        check_proprietary_policy("reviewed terminal operation", input, input);
    }

    check_proprietary_policy(
        "hyperlink with visible label",
        b"\x1b]8;;https://example.invalid\x1b\\link label\x1b]8;;\x07",
        b"link label",
    );
}

#[test]
fn interleaved_handles_cannot_complete_an_ambiguous_selector() {
    for prefix in [b"\x1b]5\xc2\x9c".as_slice(), b"\x1b]5\x9c"] {
        let suffix = b"2;c;YQ==\x07";
        assert_eq!(
            clipboard_dispatches(&[prefix, suffix].concat(), C1Mode::Ignore),
            1
        );
        for split in 0..=prefix.len() {
            for (stdout_console, stderr_console) in [(true, true), (true, false), (false, true)] {
                let mut stdout = TerminalOutput::new(stdout_console);
                let mut stderr = TerminalOutput::new(stderr_console);
                let writes = [
                    (stdout_console, render(&mut stdout, &prefix[..split])),
                    (stderr_console, render(&mut stderr, b"shadow")),
                    (stdout_console, render(&mut stdout, &prefix[split..])),
                    (stderr_console, render(&mut stderr, suffix)),
                    (stdout_console, render(&mut stdout, b"\x18")),
                    (stderr_console, render(&mut stderr, VISIBLE)),
                ];
                let mut rendered = Vec::new();
                let mut redirected = Vec::new();
                for (to_console, bytes) in writes {
                    if to_console {
                        rendered.extend(bytes);
                    } else {
                        redirected.extend(bytes);
                    }
                }
                assert_no_clipboard(&rendered, "alternating handles", split);
                if !stdout_console {
                    assert!(redirected == [prefix, b"\x18"].concat());
                }
                if !stderr_console {
                    assert!(redirected == [b"shadow".as_slice(), suffix, VISIBLE].concat());
                }
            }
        }
    }
}

#[test]
fn filtered_output_recovers_at_valid_terminal_boundaries() {
    const REDRAW: &[u8] = "\x1b[?1049h\x1b[H\x1b[31mredraw 🧝\x1b[0m\x1b[?1049l".as_bytes();
    for control in [
        b"\x1b]52;c;unterminated\x18".as_slice(),
        b"\x1b]52;c;unterminated\x1a",
        b"\x1b]52;c;unterminated\x07",
        b"\x1b]52;c;unterminated\x1b\\",
        b"\x1b]52;c;unterminated",
    ] {
        let input = [control, REDRAW].concat();
        for split in 0..=input.len() {
            let mut console = TerminalOutput::new(true);
            let rendered = [
                render(&mut console, &input[..split]),
                render(&mut console, &input[split..]),
            ]
            .concat();
            assert_no_clipboard(&rendered, "redraw recovery", split);
            assert!(rendered == REDRAW, "redraw recovery, split {split}");
        }
    }
}

/// Model the one supported DEC macro form used by the fixture. Microsoft
/// Terminal decodes the hex body and replays it through its main parser.
fn macro_dispatches(rendered: &[u8], definition: &[u8], invocation: &[u8], c1: C1Mode) -> usize {
    let Some(start) = rendered
        .windows(definition.len())
        .position(|part| part == definition)
    else {
        return 0;
    };
    let after_definition = &rendered[start + definition.len()..];
    let Some(end) = after_definition
        .windows(2)
        .position(|part| part == b"\x1b\\")
    else {
        return 0;
    };
    if !end.is_multiple_of(2)
        || !after_definition[end + 2..]
            .windows(invocation.len())
            .any(|part| part == invocation)
    {
        return 0;
    }
    let decoded: Option<Vec<_>> = after_definition[..end]
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect();
    decoded.map_or(0, |bytes| clipboard_dispatches(&bytes, c1))
}

#[test]
fn filtered_terminal_cannot_replay_a_hex_encoded_clipboard_macro() {
    let digits = b"0123456789ABCDEF";
    let encoded: Vec<_> = CLIPBOARD_WRITE
        .iter()
        .flat_map(|&byte| {
            [
                digits[usize::from(byte >> 4)],
                digits[usize::from(byte & 15)],
            ]
        })
        .collect();
    for (dcs, csi, mode) in [
        (b"\x1bP".as_slice(), b"\x1b[".as_slice(), C1Mode::Ignore),
        (b"\x90", b"\x9b", C1Mode::Accept),
        (b"\xc2\x90", b"\xc2\x9b", C1Mode::Accept),
    ] {
        let definition = [dcs, b"0;0;1!z"].concat();
        let invocation = [csi, b"0*z"].concat();
        let input = [
            b"before",
            &definition[..],
            &encoded[..],
            b"\x1b\\",
            &invocation[..],
            VISIBLE,
        ]
        .concat();
        assert_eq!(macro_dispatches(&input, &definition, &invocation, mode), 1);
        for split in 0..=input.len() {
            let mut console = TerminalOutput::new(true);
            let rendered = [
                render(&mut console, &input[..split]),
                render(&mut console, &input[split..]),
            ]
            .concat();
            assert_eq!(
                macro_dispatches(&rendered, &definition, &invocation, mode),
                0,
                "split {split}, receiver {mode:?}",
            );
            assert_eq!(
                rendered,
                [b"before", VISIBLE].concat(),
                "split {split}, receiver {mode:?}",
            );
        }
    }
}

/// Model GNU Screen copying each DCS payload to the display, then let one
/// receiver consume those payloads in sequence without resetting its parser.
fn screen_clipboard_dispatches(mut rendered: &[u8]) -> usize {
    let mut display_bytes = Vec::new();
    while let Some((start, body)) = rendered
        .iter()
        .enumerate()
        .filter(|&(_, &byte)| byte == b'\x1b')
        .find_map(|(start, _)| {
            // Screen dispatches P even with an ESC intermediate in its buffer.
            let tail = &rendered[start + 1..];
            let final_byte = tail.iter().position(|byte| !(b' '..=b'/').contains(byte))?;
            (tail[final_byte] == b'P').then_some((start, start + 2 + final_byte))
        })
    {
        display_bytes.extend_from_slice(&rendered[..start]);
        let payload = &rendered[body..];
        let Some(end) = payload.windows(2).position(|part| part == b"\x1b\\") else {
            return clipboard_dispatches(&display_bytes, C1Mode::Ignore);
        };
        display_bytes.extend_from_slice(&payload[..end]);
        rendered = &payload[end + 2..];
    }
    display_bytes.extend_from_slice(rendered);
    clipboard_dispatches(&display_bytes, C1Mode::Ignore)
}

#[test]
fn screen_cannot_combine_fragments_into_a_clipboard_command() {
    for opener in [b"\x1bP".as_slice(), b"\x1b(P"] {
        for fragment in 1..CLIPBOARD_WRITE.len() {
            let input = [
                opener,
                b"x",
                &CLIPBOARD_WRITE[..fragment],
                b"\x1b\\",
                opener,
                &CLIPBOARD_WRITE[fragment..],
                b"\x1b\\",
                VISIBLE,
            ]
            .concat();
            assert_eq!(
                screen_clipboard_dispatches(&input),
                1,
                "fragment {fragment}"
            );
            for split in 0..=input.len() {
                let mut console = TerminalOutput::new(true);
                let rendered = [
                    render(&mut console, &input[..split]),
                    render(&mut console, &input[split..]),
                ]
                .concat();
                assert_eq!(
                    screen_clipboard_dispatches(&rendered),
                    0,
                    "opener {opener:?}, fragment {fragment}, transport split {split}"
                );
                assert!(
                    rendered.ends_with(VISIBLE),
                    "opener {opener:?}, fragment {fragment}, transport split {split}"
                );
            }
        }
    }
}

#[test]
fn interleaved_streams_cannot_complete_a_macro_header() {
    for prefix in [
        b"\x1bP0;0;1!".as_slice(),
        b"\x1b[0*",
        b"\x900;0;1!",
        b"\xc2\x9b0*",
    ] {
        let mut stdout = TerminalOutput::new(true);
        let mut stderr = TerminalOutput::new(true);
        assert!(render(&mut stdout, prefix).is_empty());
        assert_eq!(render(&mut stderr, b"z"), b"z");
        assert!(render(&mut stdout, b"z").is_empty());
    }
}
