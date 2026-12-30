// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Render untrusted data at the point where OpenShell displays it.

use std::borrow::Cow;
use std::fmt::Write;

mod output;
pub use output::TerminalOutput;

/// Render an untrusted field on one physical line before adding layout or styling.
///
/// Preserve printable Unicode and path separators. Callers should retain the
/// original value for storage, machine output, or later operations.
#[must_use]
pub fn escape_text(value: &str) -> Cow<'_, str> {
    escape_with(value, |text, c| text.extend(c.escape_default()))
}

/// Encode controls in compact serialized JSON for a console without changing
/// its decoded values. Compact JSON has no unescaped whitespace outside strings.
#[must_use]
pub fn escape_compact_json(json: &str) -> Cow<'_, str> {
    escape_with(json, |text, c| {
        write!(text, "\\u{:04x}", u32::from(c)).expect("writing to String cannot fail");
    })
}

fn escape_with(value: &str, encode: impl Fn(&mut String, char)) -> Cow<'_, str> {
    let Some((offset, _)) = value.char_indices().find(|&(_, c)| needs_escaping(c)) else {
        return Cow::Borrowed(value);
    };

    let mut text = String::with_capacity(value.len());
    text.push_str(&value[..offset]);
    for c in value[offset..].chars() {
        if needs_escaping(c) {
            encode(&mut text, c);
        } else {
            text.push(c);
        }
    }
    Cow::Owned(text)
}

fn needs_escaping(c: char) -> bool {
    // Unicode line separators and bidi controls are outside the C0/C1 sets.
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_terminal_controls_and_embedded_line_breaks() {
        assert_eq!(
            escape_text("before\0\n\r\t\x1b\x7f\u{009d}\u{009c}after"),
            "before\\u{0}\\n\\r\\t\\u{1b}\\u{7f}\\u{9d}\\u{9c}after"
        );
    }

    #[test]
    fn escapes_unicode_line_separators_and_bidi_controls() {
        assert_eq!(
            escape_text("前\u{061c}\u{200e}\u{200f}\u{2028}\u{2029}\u{202e}\u{2066}\u{2069}後"),
            "前\\u{61c}\\u{200e}\\u{200f}\\u{2028}\\u{2029}\\u{202e}\\u{2066}\\u{2069}後"
        );
    }

    #[test]
    fn borrows_printable_text_including_unicode_and_paths() {
        let value = r"C:\work\雪\résumé.txt";
        assert!(matches!(escape_text(value), Cow::Borrowed(text) if text == value));
    }

    #[test]
    fn console_json_keeps_json_escape_syntax_and_printable_unicode() {
        assert_eq!(
            escape_compact_json("{\"message\":\"雪\\n\u{009d}\u{009c}\u{202e}\"}"),
            r#"{"message":"雪\n\u009d\u009c\u202e"}"#
        );
    }
}
