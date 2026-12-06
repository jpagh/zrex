use crate::config::DetachKey;

use super::replies::split_replies;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum KeyAction {
    /// Detach the current zrex client.
    Detach,
    /// `Alt` + detach key: forward the literal control byte to the remote block
    /// so a nested zrex (or program expecting the key) receives it.
    PassThrough(u8),
    /// Kitty release event for `Alt` + detach key: consume without forwarding.
    Ignore,
}

/// Finds the earliest detach or `Alt`-pass-through sequence for `key` in
/// `bytes`, returning `(start, byte_len, action)`.
pub(super) fn find_next_key_action(
    bytes: &[u8],
    key: DetachKey,
) -> Option<(usize, usize, KeyAction)> {
    let ctrl_byte = key.ctrl_byte()?;
    let mut i = 0;
    while i < bytes.len() {
        if let Some((len, action)) = match_key_action_at(&bytes[i..], ctrl_byte) {
            return Some((i, len, action));
        }
        i += 1;
    }
    None
}

fn match_key_action_at(slice: &[u8], ctrl_byte: u8) -> Option<(usize, KeyAction)> {
    if slice.first() == Some(&0x1b) {
        if slice.get(1) == Some(&ctrl_byte) {
            return Some((2, KeyAction::PassThrough(ctrl_byte)));
        }
        if let Some((len, cp, shifted, mods, event_type)) = parse_csi_u(slice)
            && let Some(is_alt) = key_matches_ctrl(ctrl_byte, cp, shifted, mods)
        {
            return match (is_alt, event_type) {
                (false, 1 | 2) => Some((len, KeyAction::Detach)),
                (true, 1 | 2) => Some((len, KeyAction::PassThrough(ctrl_byte))),
                (true, 3) => Some((len, KeyAction::Ignore)),
                _ => None,
            };
        }
        if let Some((len, mods, cp)) = parse_modify_other_keys(slice)
            && let Some(is_alt) = key_matches_ctrl(ctrl_byte, cp, None, mods)
        {
            let action = if is_alt {
                KeyAction::PassThrough(ctrl_byte)
            } else {
                KeyAction::Detach
            };
            return Some((len, action));
        }
        return None;
    }
    if slice.first() == Some(&ctrl_byte) {
        return Some((1, KeyAction::Detach));
    }
    None
}

/// Parses a Kitty keyboard CSI-u sequence:
/// `ESC [ <cp>[:<shifted>[:<base>]] ; <mods>[:<event_type>] u`.
fn parse_csi_u(slice: &[u8]) -> Option<(usize, u32, Option<u32>, u32, u32)> {
    let rest = slice.strip_prefix(b"\x1b[")?;
    let mut pos = 0;
    let (cp, n) = parse_u32_prefix(&rest[pos..])?;
    pos += n;
    let mut shifted = None;
    if rest.get(pos) == Some(&b':') {
        pos += 1;
        if let Some((val, n)) = parse_u32_prefix(&rest[pos..]) {
            shifted = Some(val);
            pos += n;
        }
        if rest.get(pos) == Some(&b':') {
            pos += 1;
            if let Some((_, n)) = parse_u32_prefix(&rest[pos..]) {
                pos += n;
            }
        }
    }
    if rest.get(pos) != Some(&b';') {
        return None;
    }
    pos += 1;
    let (mods, n) = parse_u32_prefix(&rest[pos..])?;
    pos += n;
    let mut event_type = 1;
    if rest.get(pos) == Some(&b':') {
        pos += 1;
        let (val, n) = parse_u32_prefix(&rest[pos..])?;
        event_type = val;
        pos += n;
    }
    if rest.get(pos) != Some(&b'u') {
        return None;
    }
    Some((2 + pos + 1, cp, shifted, mods, event_type))
}

/// Parses an xterm `modifyOtherKeys` sequence: `ESC [ 27 ; <mods> ; <cp> ~`.
fn parse_modify_other_keys(slice: &[u8]) -> Option<(usize, u32, u32)> {
    let rest = slice.strip_prefix(b"\x1b[27;")?;
    let mut pos = 0;
    let (mods, n) = parse_u32_prefix(&rest[pos..])?;
    pos += n;
    if rest.get(pos) != Some(&b';') {
        return None;
    }
    pos += 1;
    let (cp, n) = parse_u32_prefix(&rest[pos..])?;
    pos += n;
    if rest.get(pos) != Some(&b'~') {
        return None;
    }
    Some((5 + pos + 1, mods, cp))
}

fn parse_u32_prefix(bytes: &[u8]) -> Option<(u32, usize)> {
    let len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 {
        return None;
    }
    let text = std::str::from_utf8(&bytes[..len]).ok()?;
    let value = text.parse::<u32>().ok()?;
    Some((value, len))
}

/// Returns `Some(has_alt)` when `(cp, shifted, mods)` encodes `ctrl_byte` with
/// Ctrl (and optionally Alt), or `None` otherwise.
fn key_matches_ctrl(ctrl_byte: u8, cp: u32, shifted: Option<u32>, mods: u32) -> Option<bool> {
    let bits = mods.checked_sub(1)?;
    // Ignore Lock/Super/Hyper/Meta bits beyond Shift(1) | Alt(2) | Ctrl(4).
    if bits & !7 != 0 || (bits & 4) == 0 {
        return None;
    }
    let has_shift = (bits & 1) != 0;
    let has_alt = (bits & 2) != 0;
    let matched = match ctrl_byte {
        0x00 => {
            cp == u32::from(b'@')
                || cp == u32::from(b'2')
                || cp == u32::from(b' ')
                || shifted == Some(u32::from(b'@'))
        }
        0x01..=0x1a => !has_shift && cp == u32::from(b'a' + ctrl_byte - 1),
        0x1c => !has_shift && cp == u32::from(b'\\'),
        0x1d => !has_shift && cp == u32::from(b']'),
        0x1e => cp == u32::from(b'^') || cp == u32::from(b'6') || shifted == Some(u32::from(b'^')),
        0x1f => {
            cp == u32::from(b'_')
                || cp == u32::from(b'-')
                || cp == u32::from(b'/')
                || shifted == Some(u32::from(b'_'))
        }
        _ => false,
    };
    matched.then_some(has_alt)
}

/// Splits `bytes` before the earliest detach sequence for `key`, skipping
/// `Alt` pass-through sequences so `\x1b<ctrl>` is never mistaken for detach.
pub(super) fn split_at_detach_for(bytes: &[u8], key: DetachKey) -> (&[u8], Option<&[u8]>) {
    let mut offset = 0;
    while let Some((rel, len, action)) = find_next_key_action(&bytes[offset..], key) {
        let pos = offset + rel;
        match action {
            KeyAction::Detach => return (&bytes[..pos], Some(&bytes[pos + len..])),
            KeyAction::PassThrough(_) | KeyAction::Ignore => offset = pos + len,
        }
    }
    (bytes, None)
}

pub(super) fn contains_detach_for(bytes: &[u8], key: DetachKey) -> bool {
    split_at_detach_for(bytes, key).1.is_some()
}

pub(super) fn detect_detach_in_input(bytes: &[u8], detach_key: DetachKey) -> Option<bool> {
    if detach_key == DetachKey::Ctrl(0x07) {
        let (_, typed) = split_replies(bytes);
        split_at_detach_for(&typed, detach_key)
            .1
            .map(|tail| contains_detach_for(tail, detach_key))
    } else {
        split_at_detach_for(bytes, detach_key)
            .1
            .map(|tail| contains_detach_for(tail, detach_key))
    }
}

#[cfg(test)]
fn split_at_detach(bytes: &[u8]) -> (&[u8], Option<&[u8]>) {
    split_at_detach_for(bytes, DetachKey::default())
}

#[cfg(test)]
fn contains_detach(bytes: &[u8]) -> bool {
    contains_detach_for(bytes, DetachKey::default())
}

#[cfg(test)]
mod tests {
    use super::{
        KeyAction, contains_detach, contains_detach_for, find_next_key_action, split_at_detach,
        split_at_detach_for,
    };
    use crate::config::DetachKey;

    #[test]
    fn recognizes_detach_key_in_legacy_kitty_and_xterm_modes_including_batched_reads() {
        for seq in [
            b"\x1c".as_slice(),
            b"\x1b[92;5u".as_slice(),
            b"\x1b[92;5:1u".as_slice(),
            b"\x1b[92;5:2u".as_slice(),
            b"\x1b[92:124;5u".as_slice(),
            b"\x1b[92:124;5:1u".as_slice(),
            b"\x1b[27;5;92~".as_slice(),
        ] {
            assert_eq!(split_at_detach(seq), (b"".as_slice(), Some(b"".as_slice())));
            assert!(contains_detach(seq));
        }

        assert_eq!(
            split_at_detach(b"abc\x1c"),
            (b"abc".as_slice(), Some(b"".as_slice()))
        );
        assert_eq!(
            split_at_detach(b"abc\x1b[92;5u"),
            (b"abc".as_slice(), Some(b"".as_slice()))
        );
        assert_eq!(
            split_at_detach(b"a\x1b[27;5;92~tail"),
            (b"a".as_slice(), Some(b"tail".as_slice()))
        );
        assert_eq!(
            split_at_detach(b"\x1ctail"),
            (b"".as_slice(), Some(b"tail".as_slice()))
        );

        // Double detach in a single read exposes the second sequence in the tail.
        for pair in [
            b"\x1c\x1c".as_slice(),
            b"abc\x1c\x1c".as_slice(),
            b"\x1b[92;5u\x1b[92;5u".as_slice(),
            b"\x1c\x1b[92;5u".as_slice(),
            b"\x1b[27;5;92~\x1c".as_slice(),
        ] {
            let (_, tail) = split_at_detach(pair);
            assert!(
                tail.is_some_and(contains_detach),
                "expected second detach in tail of {pair:?}"
            );
        }

        assert_eq!(split_at_detach(b"\\"), (b"\\".as_slice(), None));
        assert_eq!(
            split_at_detach(b"\x1b[92;1u"),
            (b"\x1b[92;1u".as_slice(), None)
        );
        assert_eq!(split_at_detach(b"hello"), (b"hello".as_slice(), None));
    }

    #[test]
    fn recognizes_custom_detach_keys_and_alt_passthrough_sequences() {
        let default_key = DetachKey::default();
        // Legacy, Kitty CSI-u, and xterm modifyOtherKeys Alt-Ctrl-\ map to PassThrough(0x1c)
        // and are never misclassified as detach.
        for seq in [
            b"\x1b\x1c".as_slice(),
            b"\x1b[92;7u".as_slice(),
            b"\x1b[92;7:1u".as_slice(),
            b"\x1b[92;7:2u".as_slice(),
            b"\x1b[92:124;7u".as_slice(),
            b"\x1b[27;7;92~".as_slice(),
        ] {
            assert_eq!(
                find_next_key_action(seq, default_key),
                Some((0, seq.len(), KeyAction::PassThrough(0x1c))),
                "expected pass-through for {seq:?}"
            );
            assert!(!contains_detach_for(seq, default_key));
        }
        // Kitty release event for Alt-Ctrl-\ is consumed without forwarding.
        assert_eq!(
            find_next_key_action(b"\x1b[92;7:3u", default_key),
            Some((0, 9, KeyAction::Ignore))
        );
        // Kitty release event for Ctrl-\ does not detach.
        assert_eq!(find_next_key_action(b"\x1b[92;5:3u", default_key), None);
        // Detach followed by Alt-Ctrl-\ is not a double-detach.
        assert_eq!(
            split_at_detach_for(b"\x1c\x1b\x1c", default_key),
            (b"".as_slice(), Some(b"\x1b\x1c".as_slice()))
        );
        assert!(!contains_detach_for(b"\x1b\x1c", default_key));

        // Custom detach key: Ctrl-] (0x1d). Ctrl-\ passes untouched.
        let ctrl_rbracket = DetachKey::Ctrl(0x1d);
        assert_eq!(find_next_key_action(b"\x1c", ctrl_rbracket), None);
        assert_eq!(
            find_next_key_action(b"\x1d", ctrl_rbracket),
            Some((0, 1, KeyAction::Detach))
        );
        assert_eq!(
            find_next_key_action(b"\x1b[93;5u", ctrl_rbracket),
            Some((0, 7, KeyAction::Detach))
        );
        assert_eq!(
            find_next_key_action(b"\x1b\x1d", ctrl_rbracket),
            Some((0, 2, KeyAction::PassThrough(0x1d)))
        );
        assert_eq!(
            find_next_key_action(b"\x1b[93;7u", ctrl_rbracket),
            Some((0, 7, KeyAction::PassThrough(0x1d)))
        );
        assert_eq!(
            find_next_key_action(b"\x1b[27;7;93~", ctrl_rbracket),
            Some((0, 10, KeyAction::PassThrough(0x1d)))
        );

        // Shifted symbol detach keys like Ctrl-^ (0x1e) match both Ctrl-^ and Ctrl-Shift-6.
        let ctrl_caret = DetachKey::Ctrl(0x1e);
        assert_eq!(
            find_next_key_action(b"\x1b[54:94;6u", ctrl_caret),
            Some((0, 10, KeyAction::Detach))
        );
        assert_eq!(
            find_next_key_action(b"\x1b[54:94;8u", ctrl_caret),
            Some((0, 10, KeyAction::PassThrough(0x1e)))
        );

        // DetachKey::None disables both detach and Alt pass-through.
        assert_eq!(find_next_key_action(b"\x1c\x1b\x1c", DetachKey::None), None);
    }
}
