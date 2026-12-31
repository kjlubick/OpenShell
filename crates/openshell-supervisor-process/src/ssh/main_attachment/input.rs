// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Recognize the detach keys in both byte input and Win32 key records.

use super::super::{
    MAIN_DETACH_EOF as CTRL_D, MAIN_DETACH_KEY as CTRL_Q, MAIN_DETACH_PREFIX as CTRL_P,
};

const ESC: u8 = 0x1b;
const MAX_RECORD_BYTES: usize = 2 + 6 * 10 + 5 + 1;

#[derive(Default)]
pub(super) struct MainInputFilter {
    partial: Vec<u8>,
    prefix: Option<PendingPrefix>,
}

struct PendingPrefix {
    bytes: Vec<u8>,
    expects_release: bool,
}

enum Key {
    Detach,
    Prefix { expects_release: bool },
    Suffix,
    PrefixRelease,
    Other,
}

impl MainInputFilter {
    pub(super) fn filter(&mut self, input: &[u8]) -> (Vec<u8>, bool) {
        let mut forwarded = Vec::with_capacity(input.len());
        for &byte in input {
            match self.partial.as_slice() {
                [ESC] if byte == b'[' => {
                    self.partial.push(byte);
                    continue;
                }
                [ESC, b'[', ..] if self.partial.len() < MAX_RECORD_BYTES => {
                    if byte.is_ascii_digit() || byte == b';' {
                        self.partial.push(byte);
                        continue;
                    }
                    if byte == b'_' {
                        self.partial.push(byte);
                        let record = std::mem::take(&mut self.partial);
                        if self.forward(win32_key(&record), &record, &mut forwarded) {
                            return (forwarded, true);
                        }
                        continue;
                    }
                }
                _ => {}
            }
            if !self.partial.is_empty() {
                forwarded.extend(self.flush_partial());
            }
            if byte == ESC {
                self.partial.push(byte);
                continue;
            }
            let key = match byte {
                CTRL_D => Key::Detach,
                CTRL_P => Key::Prefix {
                    expects_release: false,
                },
                CTRL_Q => Key::Suffix,
                _ => Key::Other,
            };
            if self.forward(key, &[byte], &mut forwarded) {
                return (forwarded, true);
            }
        }
        (forwarded, false)
    }

    pub(super) fn has_partial(&self) -> bool {
        !self.partial.is_empty()
    }

    pub(super) fn flush_partial(&mut self) -> Vec<u8> {
        if self.partial.is_empty() {
            return Vec::new();
        }
        let mut bytes = self
            .prefix
            .take()
            .map_or_else(Vec::new, |prefix| prefix.bytes);
        bytes.append(&mut self.partial);
        bytes
    }

    fn forward(&mut self, key: Key, bytes: &[u8], forwarded: &mut Vec<u8>) -> bool {
        if let Some(prefix) = self.prefix.as_mut()
            && prefix.expects_release
            && matches!(key, Key::PrefixRelease)
        {
            prefix.bytes.extend_from_slice(bytes);
            prefix.expects_release = false;
            return false;
        }
        if let Some(prefix) = self.prefix.take() {
            if matches!(key, Key::Suffix) {
                return true;
            }
            forwarded.extend(prefix.bytes);
        }
        match key {
            Key::Detach => return true,
            Key::Prefix { expects_release } => {
                self.prefix = Some(PendingPrefix {
                    bytes: bytes.to_vec(),
                    expects_release,
                });
            }
            _ => forwarded.extend_from_slice(bytes),
        }
        false
    }
}

fn win32_key(record: &[u8]) -> Key {
    // Win32 input mode sends CSI Vk;Sc;Uc;Kd;Cs;Rc _. Keep the original
    // bytes unless all six fields describe a detach key or its release.
    let mut fields = record[2..record.len() - 1].split(|&byte| byte == b';');
    let mut values = [0; 6];
    for slot in &mut values {
        let Some(value) = fields
            .next()
            .and_then(|field| std::str::from_utf8(field).ok())
            .and_then(|field| field.parse::<u32>().ok())
        else {
            return Key::Other;
        };
        *slot = value;
    }
    if fields.next().is_some() {
        return Key::Other;
    }
    let [virtual_key, _, character, down, state, repeat] = values;
    let ctrl_without_alt = state & 0x0c != 0 && state & 0x03 == 0;
    match (virtual_key, character, down) {
        (0x50, 0 | 0x10, 0) => Key::PrefixRelease,
        (0x44, 0x04, 1) if ctrl_without_alt && repeat != 0 => Key::Detach,
        (0x50, 0x10, 1) if ctrl_without_alt && repeat != 0 => Key::Prefix {
            expects_release: true,
        },
        (0x51, 0x11, 1) if ctrl_without_alt && repeat != 0 => Key::Suffix,
        _ => Key::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIN32_D: &[u8] = b"\x1b[68;32;4;1;8;1_";
    const WIN32_P: &[u8] = b"\x1b[80;25;16;1;8;1_";
    const WIN32_P_UP: &[u8] = b"\x1b[80;25;0;0;8;1_";
    const WIN32_Q: &[u8] = b"\x1b[81;16;17;1;8;1_";

    #[test]
    fn windows_ctrl_d_detaches_across_every_record_split() {
        let mut final_chunk = WIN32_D.to_vec();
        final_chunk.extend_from_slice(b"discarded");
        for split in 0..WIN32_D.len() {
            let mut filter = MainInputFilter::default();
            let mut start = b"kept".to_vec();
            start.extend_from_slice(&WIN32_D[..split]);
            assert_eq!(filter.filter(&start), (b"kept".to_vec(), false));
            assert_eq!(filter.filter(&final_chunk[split..]), (vec![], true));
        }
    }

    #[test]
    fn windows_ctrl_p_and_q_detach_with_a_split_key_release_between() {
        let mut filter = MainInputFilter::default();
        let chord = [WIN32_P, WIN32_P_UP, WIN32_Q].concat();
        let (last, earlier) = chord.split_last().unwrap();
        for byte in earlier {
            assert_eq!(filter.filter(&[*byte]), (vec![], false));
        }
        assert_eq!(filter.filter(&[*last]), (vec![], true));
    }

    #[test]
    fn bytes_outside_a_detach_chord_are_preserved() {
        let mut filter = MainInputFilter::default();
        let other = b"\x1b[67;46;3;1;8;1_\x1b[A\x1b[68;32;4;0;8;1_\x1b[68;32;4;1;9;1_a";
        let input = [WIN32_P, WIN32_P_UP, other].concat();
        let mut forwarded = Vec::new();
        for byte in &input {
            let (bytes, detach) = filter.filter(&[*byte]);
            assert!(!detach);
            forwarded.extend(bytes);
        }
        assert_eq!(forwarded, input);
    }

    #[test]
    fn raw_shortcuts_keep_their_existing_behavior() {
        let mut filter = MainInputFilter::default();
        assert_eq!(filter.filter(b"a\x10"), (b"a".to_vec(), false));
        assert_eq!(filter.filter(b"\x04ignored"), (vec![CTRL_P], true));
        assert_eq!(filter.filter(b"\x10\x11"), (vec![], true));
    }

    #[test]
    fn incomplete_and_oversized_records_pass_through() {
        let mut filter = MainInputFilter::default();
        assert_eq!(filter.filter(b"\x1b"), (vec![], false));
        assert!(filter.has_partial());
        assert_eq!(filter.flush_partial(), b"\x1b");
        assert!(!filter.has_partial());

        let mut oversized = b"\x1b[".to_vec();
        oversized.extend(std::iter::repeat_n(b'1', MAX_RECORD_BYTES));
        oversized.push(b'_');
        assert_eq!(filter.filter(&oversized), (oversized, false));
        assert_eq!(filter.filter(WIN32_D), (vec![], true));
    }
}
