// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::io::{self, Write};

#[cfg(test)]
#[path = "output/receiver_tests.rs"]
mod receiver_tests;

const ESC: u8 = 0x1b;
const DCS: u8 = 0x90;
const CSI: u8 = 0x9b;
const OSC: u8 = 0x9d;
const ST: u8 = 0x9c;
const MAX_OSC_BYTES: usize = 4096;
const MAX_OSC_HEADER_BYTES: usize = 32;
const MAX_CONTROL_HEADER_BYTES: usize = 256;
const MAX_OSC_SELECTOR: u16 = 9999;

/// Stateful output policy for one local handle. Keep separate instances for
/// stdout and stderr even when they share a terminal.
pub struct TerminalOutput(Option<TerminalFilter>);

impl TerminalOutput {
    /// Enable filtering based on the local handle, regardless of remote PTY use.
    #[must_use]
    pub fn new(is_terminal: bool) -> Self {
        Self(is_terminal.then(TerminalFilter::default))
    }

    /// Write available output and retain incomplete controls for the next call.
    /// Dropping the filter discards pending bytes without writing them.
    ///
    /// # Errors
    ///
    /// Returns any error writing or flushing the destination.
    pub fn write(&mut self, mut writer: impl Write, data: &[u8]) -> io::Result<()> {
        match &mut self.0 {
            Some(filter) => filter.write(&mut writer, data)?,
            None => writer.write_all(data)?,
        }
        writer.flush()
    }
}

#[derive(Clone, Copy, Default)]
enum State {
    #[default]
    Text,
    Escape,
    CsiHeader,
    Dcs {
        tmux: bool,
    },
    DcsEscape {
        tmux: bool,
    },
    OscSelector,
    OscBody,
    OscEscape,
}

/// Holds control headers and control strings until they can be classified. Keeping
/// incomplete prefixes prevents another handle from completing a forbidden
/// command on the same terminal.
#[derive(Default)]
struct TerminalFilter {
    state: State,
    pending: Vec<u8>,
    selector: u16,
    utf8: [u8; 4],
    utf8_len: usize,
    output: Vec<u8>,
}

impl TerminalFilter {
    fn write(&mut self, writer: &mut impl Write, data: &[u8]) -> io::Result<()> {
        // The ordinary ASCII path writes the original slice without copying.
        if matches!(self.state, State::Text)
            && self.utf8_len == 0
            && data.is_ascii()
            && !data.contains(&ESC)
        {
            return writer.write_all(data);
        }

        // Batch writes with memory bounded independently of the RPC frame size.
        let mut output = std::mem::take(&mut self.output);
        for chunk in data.chunks(MAX_OSC_BYTES) {
            for &byte in chunk {
                self.filter_byte(byte, &mut output);
            }
            writer.write_all(&output)?;
            output.clear();
        }
        self.output = output;
        Ok(())
    }

    fn filter_byte(&mut self, byte: u8, output: &mut Vec<u8>) {
        if self.utf8_len > 0 {
            self.utf8[self.utf8_len] = byte;
            let utf8 = self.utf8;
            let bytes = &utf8[..=self.utf8_len];
            match std::str::from_utf8(bytes) {
                Ok(_) => {
                    self.utf8_len = 0;
                    self.filter_unit(bytes, output);
                    return;
                }
                Err(error) if error.error_len().is_none() => {
                    self.utf8_len += 1;
                    return;
                }
                // The current byte may itself start a control or a valid character.
                Err(_) => self.utf8_len = 0,
            }
        }
        if matches!(byte, 0xc2..=0xf4) {
            self.utf8[0] = byte;
            self.utf8_len = 1;
        } else {
            self.filter_unit(&[byte], output);
        }
    }

    fn filter_unit(&mut self, bytes: &[u8], output: &mut Vec<u8>) {
        let code = match bytes {
            [0xc2, code @ (DCS | CSI | ST | OSC)] | [code] => *code,
            _ => 0xff,
        };

        if matches!(self.state, State::OscEscape) {
            if code == b'\\' {
                self.finish_osc(b"\x1b\\", output);
                return;
            }
            // ESC followed by anything other than ST starts a fresh escape.
            self.start_escape();
        }

        match (self.state, code) {
            (State::DcsEscape { .. }, b'\\') | (State::Dcs { .. }, ST) => self.finish_dcs(output),
            (State::Dcs { .. } | State::DcsEscape { .. }, 0x18 | 0x1a)
            | (State::DcsEscape { .. }, ST) => self.reset(),
            (State::Dcs { tmux }, ESC) => self.state = State::DcsEscape { tmux },
            // A plain DCS can end at the second ESC; tmux quotes literal ESC
            // by doubling it, so that pair belongs to the discarded payload.
            (State::DcsEscape { tmux: false }, ESC) => self.pending.clear(),
            (State::DcsEscape { tmux }, _) => {
                self.pending.clear();
                self.state = State::Dcs { tmux };
            }
            (State::Dcs { tmux: false }, _) => {
                self.extend_pending(bytes, MAX_CONTROL_HEADER_BYTES);
                if self.pending == b"\x1bPtmux;" {
                    self.pending.clear();
                    self.state = State::Dcs { tmux: true };
                }
            }
            (State::Dcs { tmux: true }, _) => {}
            (_, OSC) => {
                self.pending.clear();
                self.pending.extend_from_slice(bytes);
                self.start_osc();
            }
            (_, DCS) => self.start_dcs(),
            (_, CSI) => {
                self.pending.clear();
                self.pending.extend_from_slice(bytes);
                self.state = State::CsiHeader;
            }
            (State::CsiHeader | State::Text, ESC) => self.start_escape(),
            (State::CsiHeader, ST | 0x18 | 0x1a) => self.reset(),
            (State::CsiHeader, 0x40..=0x7e) => {
                self.finish_csi(bytes, output);
            }
            (State::CsiHeader, 0x00..=0x3f | 0x7f) => {
                self.extend_pending(bytes, MAX_CONTROL_HEADER_BYTES);
            }
            (State::CsiHeader, _) => self.pending.clear(),
            (State::Text, _) => output.extend_from_slice(bytes),
            (State::Escape, ESC) if self.pending.last() != Some(&ESC) => self.start_escape(),
            (State::Escape, ESC | 0x20..=0x2f) => {
                self.extend_pending(bytes, MAX_OSC_HEADER_BYTES);
            }
            (State::Escape, b'P') => {
                if self.pending.last() == Some(&ESC) {
                    self.start_dcs();
                } else {
                    // GNU Screen recognizes DCS even after ESC intermediates.
                    self.pending.clear();
                    self.state = State::Dcs { tmux: false };
                }
            }
            (State::Escape, b'[')
                if self.pending.is_empty() || self.pending.last() == Some(&ESC) =>
            {
                self.extend_pending(bytes, MAX_CONTROL_HEADER_BYTES);
                self.state = State::CsiHeader;
            }
            (State::Escape, b']') => {
                // Discard malformed OSC openers on receivers that ignore intermediates.
                if self.pending.last() == Some(&ESC) {
                    self.extend_pending(bytes, MAX_OSC_HEADER_BYTES);
                } else {
                    self.pending.clear();
                }
                self.start_osc();
            }
            // In a terminal that supports legacy encoding switches, ESC % @
            // would let UTF-8 continuation bytes act as standalone C1 controls.
            (State::Escape, b'@') if self.pending.ends_with(b"\x1b%") => self.reset(),
            (State::Escape, 0x30..=0x7e) => {
                if !self.pending.is_empty() {
                    output.extend_from_slice(&self.pending);
                    output.extend_from_slice(bytes);
                }
                self.reset();
            }
            (State::Escape, 0x00..=0x17 | 0x19 | 0x1c..=0x1f | 0x7f) => {
                output.extend_from_slice(bytes);
            }
            (State::Escape, _) => {
                self.reset();
                output.extend_from_slice(bytes);
            }
            (State::OscSelector | State::OscBody, 0x07) => self.finish_osc(bytes, output),
            // Some receivers ignore C1 ST. Releasing the buffered prefix here
            // would let following digits turn it into a different selector.
            (State::OscSelector | State::OscBody, 0x18 | 0x1a | ST) => self.reset(),
            (State::OscSelector | State::OscBody, ESC) => self.state = State::OscEscape,
            (State::OscSelector, b'0'..=b'9') => {
                self.selector = self
                    .selector
                    .saturating_mul(10)
                    .saturating_add(u16::from(code - b'0'));
                // Reject oversized selectors before a terminal can reinterpret them.
                if self.selector > MAX_OSC_SELECTOR {
                    self.pending.clear();
                    self.state = State::OscBody;
                } else {
                    self.extend_pending(bytes, MAX_OSC_HEADER_BYTES);
                    if self.pending.is_empty() {
                        self.state = State::OscBody;
                    }
                }
            }
            (State::OscSelector, b';') => {
                if blocked_osc_selector(self.selector) {
                    self.pending.clear();
                } else {
                    self.extend_pending(bytes, MAX_OSC_HEADER_BYTES);
                }
                self.state = State::OscBody;
            }
            (State::OscSelector, _) => {
                // Some terminals skip non-digits and could dispatch a malformed
                // selector as 52. Only forward decimal selectors.
                self.pending.clear();
                self.state = State::OscBody;
            }
            (State::OscBody, _) => self.extend_pending(bytes, MAX_OSC_BYTES),
            (State::OscEscape, _) => {
                unreachable!("handled before applying the next unit")
            }
        }
    }

    fn finish_csi(&mut self, final_byte: &[u8], output: &mut Vec<u8>) {
        // Reject invocation of DEC macros, including headers padded with ignored controls.
        let is_macro = final_byte == b"z" && self.pending.contains(&b'*');
        self.extend_pending(final_byte, MAX_CONTROL_HEADER_BYTES);
        if !is_macro {
            output.extend_from_slice(&self.pending);
        }
        self.reset();
    }

    fn start_dcs(&mut self) {
        self.pending.clear();
        self.pending.extend_from_slice(b"\x1bP");
        self.state = State::Dcs { tmux: false };
    }

    fn finish_dcs(&mut self, output: &mut Vec<u8>) {
        // GNU Screen can concatenate the contents of separate DCS wrappers,
        // and DEC macros can replay encoded controls. Only emit complete,
        // ASCII-only display queries using the portable seven-bit framing.
        if allowed_dcs_query(&self.pending) {
            output.extend_from_slice(&self.pending);
            output.extend_from_slice(b"\x1b\\");
        }
        self.reset();
    }

    fn start_escape(&mut self) {
        self.pending.clear();
        self.pending.push(ESC);
        self.state = State::Escape;
    }

    fn start_osc(&mut self) {
        self.selector = 0;
        self.state = State::OscSelector;
    }

    fn extend_pending(&mut self, bytes: &[u8], limit: usize) {
        if !self.pending.is_empty() {
            if self.pending.len() + bytes.len() <= limit {
                self.pending.extend_from_slice(bytes);
            } else {
                self.pending.clear();
            }
        }
    }

    fn finish_osc(&mut self, terminator: &[u8], output: &mut Vec<u8>) {
        if !self.pending.is_empty()
            && !blocked_osc_selector(self.selector)
            && allowed_osc_payload(self.selector, &self.pending)
        {
            self.extend_pending(terminator, MAX_OSC_BYTES);
            output.extend_from_slice(&self.pending);
        }
        self.reset();
    }

    fn reset(&mut self) {
        self.pending.clear();
        self.state = State::Text;
    }
}

fn blocked_osc_selector(selector: u16) -> bool {
    // Window and icon titles, working directory, hyperlinks, clipboard
    // (including kitty's multipart protocol), and kitty notifications.
    matches!(selector, 0 | 1 | 2 | 7 | 8 | 21 | 52 | 99 | 5522)
}

fn allowed_osc_payload(selector: u16, sequence: &[u8]) -> bool {
    if !matches!(selector, 9 | 50 | 633 | 777 | 1337 | 9001) {
        return true;
    }
    let payload = sequence
        .splitn(2, |&byte| byte == b';')
        .nth(1)
        .unwrap_or_default();
    match selector {
        // xterm assigns OSC 50 to font operations, while legacy iTerm2
        // assigns it to proprietary operations. Forward only the font query.
        50 => return payload == b"?",
        // Validate the entire argument. Extra fields, controls, or padding
        // in these proprietary sequences may change what the receiver executes.
        1337 => {
            return matches!(
                payload,
                b"CursorShape=0" | b"CursorShape=1" | b"CursorShape=2" | b"ReportCellSize"
            );
        }
        _ => {}
    }
    let action = payload
        .split(|&byte| byte == b';')
        .next()
        .unwrap_or_default();
    // A receiver can discard embedded control characters before comparing an action.
    if action
        .iter()
        .any(|byte| !byte.is_ascii() || byte.is_ascii_control())
    {
        return false;
    }
    match selector {
        // Only the progress form of OSC 9 is safe across Windows Terminal and iTerm2.
        9 => action == b"4",
        // VS Code decodes the property name before applying terminal metadata
        // such as Cwd. Preserve its prompt and command markers.
        633 => action != b"P",
        777 => action != b"notify",
        9001 => action != b"CmdNotFound",
        _ => unreachable!("handled selectors checked above"),
    }
}

fn allowed_dcs_query(sequence: &[u8]) -> bool {
    if let Some(query) = sequence.strip_prefix(b"\x1bP$q") {
        // DECRQSS requests settings such as colors and cursor style.
        return matches!(
            query,
            [params @ .., 0x40..=0x7e] if params.iter().all(|byte| matches!(byte, 0x20..=0x3f))
        );
    }
    if let Some(query) = sequence.strip_prefix(b"\x1bP+q") {
        // XTGETTCAP accepts semicolon-separated hex capability names.
        return query.split(|&byte| byte == b';').all(|name| {
            !name.is_empty()
                && name.len().is_multiple_of(2)
                && name.iter().all(u8::is_ascii_hexdigit)
        });
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIPBOARD: &[u8] = b"\x1b]52;c;bWFya2Vy\x07";

    #[derive(Default)]
    struct RecordingTerminal {
        bytes: Vec<u8>,
        clipboard_writes: usize,
    }

    impl Write for RecordingTerminal {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(bytes);
            // Model the effect of the one well-formed command this fixture sends.
            self.clipboard_writes = self
                .bytes
                .windows(CLIPBOARD.len())
                .filter(|window| *window == CLIPBOARD)
                .count();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn clipboard_command_split_at_every_boundary_has_no_effect() {
        for split in 0..=CLIPBOARD.len() {
            let mut terminal = RecordingTerminal::default();
            let mut output = TerminalOutput::new(true);
            output.write(&mut terminal, b"before").unwrap();
            output.write(&mut terminal, &CLIPBOARD[..split]).unwrap();
            output.write(&mut terminal, &CLIPBOARD[split..]).unwrap();
            output
                .write(&mut terminal, "after 世界".as_bytes())
                .unwrap();
            assert_eq!(terminal.clipboard_writes, 0, "split at {split}");
            assert_eq!(
                terminal.bytes,
                "beforeafter 世界".as_bytes(),
                "split at {split}"
            );
        }
    }

    #[test]
    fn clipboard_selectors_are_filtered_with_each_osc_framing() {
        let check = |intro: &[u8], selector: &[u8], terminator: &[u8]| {
            let suffix = "МН 😝".as_bytes();
            let data = [intro, selector, b";c;bWFya2Vy", terminator, suffix].concat();
            for split in 0..=data.len() {
                let mut output = TerminalOutput::new(true);
                let mut bytes = Vec::new();
                output.write(&mut bytes, &data[..split]).unwrap();
                output.write(&mut bytes, &data[split..]).unwrap();
                assert_eq!(bytes, suffix, "split at {split}");
            }
        };

        check(b"\x1b]", b"52", b"\x1b\\");
        check(b"\x1b]", b"00052", b"\x07");
        check(b"\x1b]", b"5x2", b"\x07");
        check(b"\x1b]", b"5\x002", b"\x07");
        check(b"\x1b]", b"65588", b"\x07");
        check(b"\x9d", b"52", b"\x9c");
        check(b"\xc2\x9d", b"52", b"\xc2\x9c");
    }

    #[test]
    fn kitty_clipboard_does_not_buffer_an_unterminated_payload() {
        let mut terminal = TerminalOutput::new(true);
        let mut captured = Vec::new();
        terminal.write(&mut captured, b"\x1b]005522;").unwrap();
        let capacity = terminal.0.as_ref().unwrap().pending.capacity();
        let data = [b'a'; MAX_OSC_BYTES];
        for _ in 0..64 {
            terminal.write(&mut captured, &data).unwrap();
        }
        let pending = &terminal.0.as_ref().unwrap().pending;
        assert!(pending.is_empty());
        assert_eq!(pending.capacity(), capacity);
        assert!(captured.is_empty());

        terminal.write(&mut captured, b"\x1a\x1b[Hready").unwrap();
        assert_eq!(captured, b"\x1b[Hready");
    }

    #[test]
    fn preserves_rendering_and_other_well_formed_terminal_controls() {
        // Alternate screen, cursor movement, color, charset, color and
        // cursor queries, and return to the main screen.
        let data = concat!(
            "\x1b[?1049h\x1b[3;5H\x1b[32mМН 😝\x1b[0m\x1b(B",
            "\x1b]10;?\x07\x1b]104\x1b\\\x1b]9;4;1;10\x07",
            "\x1b[6n\x1b[?1049l"
        )
        .as_bytes();
        let mut output = TerminalOutput::new(true);
        let mut bytes = Vec::new();
        for byte in data {
            output.write(&mut bytes, &[*byte]).unwrap();
        }
        assert_eq!(bytes, data);
    }

    #[test]
    fn suppresses_remote_metadata_and_keeps_hyperlink_label() {
        let input = concat!(
            "\x1b]0;window-and-icon\x07\x1b]1;icon\x07\x1b]2;window\x07",
            "\x1b]21;DEC-window\x07",
            "\x1b(]0;window-and-icon\x07",
            "\x1b]7;file:///workspace\x07\x1b]9;009;C:/workspace\x1b\\\x1b]9;notice\x07",
            "\x1b]8;;https://example.invalid\x1b\\label\x1b]8;;\x1b\\"
        )
        .as_bytes();
        for split in 0..=input.len() {
            let mut output = TerminalOutput::new(true);
            let mut bytes = Vec::new();
            output.write(&mut bytes, &input[..split]).unwrap();
            output.write(&mut bytes, &input[split..]).unwrap();
            assert_eq!(bytes, b"label", "split at {split}");
        }
    }

    #[test]
    fn suppresses_osc_operation_aliases_without_blocking_other_display_features() {
        let input = concat!(
            "\x1b]777;notify;title;body\x07\x1b]777;not\0ify;title;body\x07",
            "\x1b]9001;CmdNotFound;example\x1b\\",
            "\x1b]1337;CurrentDir=/remote\x07\x1b]50;CurrentDir=/remote\x07",
            "\x1b]1337;Copy=:YQ==\x07\x1b]1337;CopyToClipboard=\x1b\\text\x1b]1337;EndCopy\x07",
            "\x1b]50;Copy=:YQ==\x07\x1b]50;CopyToClipboard=\x1b\\\x1b]50;EndCopy\x07",
            "\x1b]50;?\x07\x1b]1337;CursorShape=1\x1b\\",
        )
        .as_bytes();
        let expected = "text\x1b]50;?\x07\x1b]1337;CursorShape=1\x1b\\".as_bytes();
        for split in 0..=input.len() {
            let mut output = TerminalOutput::new(true);
            let mut bytes = Vec::new();
            output.write(&mut bytes, &input[..split]).unwrap();
            output.write(&mut bytes, &input[split..]).unwrap();
            assert_eq!(bytes, expected, "split at {split}");
        }
    }

    #[test]
    fn suppresses_vscode_properties_and_kitty_notifications() {
        let input = concat!(
            "\x1b]633;P;Cwd=/remote\x1b\\",
            "\x1b]0633;P;C\\x77d=/remote;nonce\x07",
            "\x1b]633;P\0;Cwd=/remote\x07",
            "\x1b]99;i=probe:d=0;title\x1b\\",
            "\x1b]099;i=probe:p=body;body\x07",
            "\x1b]633;A\x07prompt\x1b]633;B\x1b\\",
        )
        .as_bytes();
        let expected = b"\x1b]633;A\x07prompt\x1b]633;B\x1b\\";
        for split in 0..=input.len() {
            let mut output = TerminalOutput::new(true);
            let mut bytes = Vec::new();
            output.write(&mut bytes, &input[..split]).unwrap();
            output.write(&mut bytes, &input[split..]).unwrap();
            assert_eq!(bytes, expected, "split at {split}");
        }
    }

    #[test]
    fn ambiguous_c1_terminators_never_expose_a_partial_selector() {
        for (input, suffix) in [
            (
                b"\x1b]5\x9c2;c;YQ==\x07".as_slice(),
                b"2;c;YQ==\x07".as_slice(),
            ),
            (b"\x1b]104\xc2\x9chello".as_slice(), b"hello".as_slice()),
        ] {
            for split in 0..=input.len() {
                let mut output = TerminalOutput::new(true);
                let mut bytes = Vec::new();
                output.write(&mut bytes, &input[..split]).unwrap();
                output.write(&mut bytes, &input[split..]).unwrap();
                assert_eq!(bytes, suffix, "split at {split}");
            }
        }
    }

    #[test]
    fn wrapped_escape_cannot_hide_a_blocked_osc() {
        // tmux doubles both ESC bytes of the inner OSC, including its ST.
        let data = concat!(
            "\x1bPtmux;\x1b\x1b]52;c;YQ==\x1b\x1b\\wrapped\x1b\\",
            "\x1bP\x1b]8;;https://example.invalid\x07\x1b\\",
            "\x1b[32mvisible\x1b[0m",
        )
        .as_bytes();
        for split in 0..=data.len() {
            let mut output = TerminalOutput::new(true);
            let mut bytes = Vec::new();
            output.write(&mut bytes, &data[..split]).unwrap();
            output.write(&mut bytes, &data[split..]).unwrap();
            assert_eq!(bytes, b"\x1b[32mvisible\x1b[0m", "split at {split}");
        }
    }

    #[test]
    fn preserves_complete_display_and_query_headers_including_c1_forms() {
        let check = |data: &[u8], expected: &[u8]| {
            for split in 0..=data.len() {
                let mut output = TerminalOutput::new(true);
                let mut bytes = Vec::new();
                output.write(&mut bytes, &data[..split]).unwrap();
                output.write(&mut bytes, &data[split..]).unwrap();
                assert_eq!(bytes, expected, "split at {split}");
            }
        };
        for data in [
            b"\x1b[38;2;255;255;255;48;2;123;123;123;4;1;5m".as_slice(),
            b"\x1bP$qm\x1b\\",
            b"\x1bP+q524742;436f\x1b\\",
            b"\xc2\x9b6n",
            b"\x9b6n",
        ] {
            check(data, data);
        }
        check(b"\xc2\x90$qm\xc2\x9c", b"\x1bP$qm\x1b\\");
        check(b"\x90$qm\x9c", b"\x1bP$qm\x1b\\");
    }

    #[test]
    fn dcs_queries_are_only_emitted_after_validation_and_termination() {
        let mut terminal = TerminalOutput::new(true);
        let mut bytes = Vec::new();
        terminal.write(&mut bytes, b"\x1bP$qm").unwrap();
        assert!(bytes.is_empty());
        terminal.write(&mut bytes, b"\x1b\\").unwrap();
        assert_eq!(bytes, b"\x1bP$qm\x1b\\");
        bytes.clear();
        for data in [
            b"\x1bP$qm\x00\x1b\\".as_slice(),
            b"\x1bP$qm\x1b]52;c;YQ==\x07\x1b\\",
            b"\x1bP+q524742;4\x1b\\",
            b"\x1bP+q524742;\x1b\\",
            b"\x1bP$qm\x18",
        ] {
            terminal.write(&mut bytes, data).unwrap();
            assert!(bytes.is_empty());
        }
        terminal.write(&mut bytes, b"visible").unwrap();
        assert_eq!(bytes, b"visible");
    }

    #[test]
    fn incomplete_or_oversized_control_headers_are_never_released() {
        let mut output = TerminalOutput::new(true);
        let mut bytes = Vec::new();
        output.write(&mut bytes, b"\x1b[31").unwrap();
        assert!(bytes.is_empty());
        output.write(&mut bytes, b"m").unwrap();
        assert_eq!(bytes, b"\x1b[31m");
        output.write(&mut bytes, b"\x1b[0*").unwrap();
        assert_eq!(bytes, b"\x1b[31m");
        drop(output);

        let mut output = TerminalOutput::new(true);
        let mut bytes = Vec::new();
        output.write(&mut bytes, b"\x1bP").unwrap();
        for _ in 0..16 {
            output
                .write(&mut bytes, &[b'0'; MAX_CONTROL_HEADER_BYTES])
                .unwrap();
            assert!(bytes.is_empty());
        }
        output.write(&mut bytes, b"!zpayload").unwrap();
        assert!(bytes.is_empty());
        output.write(&mut bytes, b"\x1b\\visible").unwrap();
        assert_eq!(bytes, b"visible");
    }

    #[test]
    fn blocks_switching_the_terminal_out_of_utf8() {
        let mut output = TerminalOutput::new(true);
        let mut bytes = Vec::new();
        for byte in "\x1b%@МН\x1b%G".bytes() {
            output.write(&mut bytes, &[byte]).unwrap();
        }
        assert_eq!(bytes, "МН\x1b%G".as_bytes());
    }

    #[test]
    fn bounded_osc_buffer_recovers_after_oversized_or_interrupted_strings() {
        let mut filter = TerminalFilter::default();
        let mut bytes = Vec::new();
        let limit = MAX_OSC_BYTES - b"\x1b]10;\x07".len();
        filter.write(&mut bytes, b"\x1b]10;").unwrap();
        filter.write(&mut bytes, &vec![b'a'; limit]).unwrap();
        filter.write(&mut bytes, b"\x07").unwrap();
        assert_eq!(bytes.len(), MAX_OSC_BYTES);
        bytes.clear();

        filter.write(&mut bytes, b"\x1b]10;").unwrap();
        filter.write(&mut bytes, &vec![b'x'; limit + 1]).unwrap();
        filter.write(&mut bytes, b"\x07").unwrap();
        filter.write(&mut bytes, b"\x1b]52;c;unfinished").unwrap();
        filter.write(&mut bytes, b"\x1b[32m").unwrap();
        filter
            .write(&mut bytes, b"\x1b]52;c;unfinished\x18")
            .unwrap();
        filter.write(&mut bytes, "世界".as_bytes()).unwrap();
        filter.write(&mut bytes, b"\x1b]52;c;").unwrap();
        for _ in 0..16 {
            filter.write(&mut bytes, &[b'x'; MAX_OSC_BYTES]).unwrap();
            assert!(filter.pending.is_empty());
        }
        // EOF discards the unfinished OSC without sending any part of it.
        drop(filter);
        assert_eq!(bytes, "\x1b[32m世界".as_bytes());
    }

    #[test]
    fn terminal_handles_do_not_expose_partial_osc_prefixes_to_each_other() {
        let mut terminal = RecordingTerminal::default();
        let mut stdout = TerminalOutput::new(true);
        let mut stderr = TerminalOutput::new(true);

        // The handles share a terminal, and the writes reproduce the complete
        // clipboard command only if stdout exposes its pending escape prefix.
        stdout.write(&mut terminal, &CLIPBOARD[..1]).unwrap();
        stderr.write(&mut terminal, &CLIPBOARD[1..]).unwrap();
        stdout.write(&mut terminal, b"[32m").unwrap();
        assert_eq!(terminal.clipboard_writes, 0);
        assert!(terminal.bytes.ends_with(b"\x1b[32m"));
    }

    #[test]
    fn redirected_output_is_byte_exact() {
        let mut redirected = TerminalOutput::new(false);
        let mut bytes = Vec::new();
        let data = [CLIPBOARD, b"\x00\xff\x9d", "МН".as_bytes(), b"\x1b]"].concat();
        for byte in &data {
            redirected.write(&mut bytes, &[*byte]).unwrap();
        }
        assert_eq!(bytes, data);
    }
}
