use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// An unterminated local reply grows no larger than this before zrex stops
/// holding it and forwards the bytes as input. The longest reply a terminal
/// sends is a 256-color palette entry at 29 bytes.
const MAX_HELD_REPLY: usize = 64;
/// A terminal answers a query in one burst, so a bare opener held this long
/// was typing after all, and a reply this old is no longer a sign that more
/// are coming.
pub(super) const REPLY_HOLD: Duration = Duration::from_millis(50);
/// Definite partial host replies (such as a split `OSC 4` color entry) are
/// never user typing; hold them longer so slow terminals or buffered PTYs can
/// finish the sequence cleanly, and drop them rather than injecting garbage if
/// the host never completes the reply.
const REPLY_FRAGMENT_HOLD: Duration = Duration::from_secs(2);
/// DECSET 2031 asks the host terminal to report light and dark switches, which
/// the block's theme follows while attached.
const WATCH_SCHEME: &[u8] = b"\x1b[?2031h";

pub(super) const PALETTE_LEN: usize = 256;
pub(super) const PALETTE_BATCH: usize = 64;

const REPLY_CODES: [&[u8]; 4] = [b"4", b"10", b"11", b"12"];

/// Forwarded to `com.superlogical.terminal.set_theme` when taking block
/// ownership so server-side terminal queries report the host terminal's theme
/// instead of the server's built-in dark default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Theme {
    pub(super) foreground: Option<String>,
    pub(super) background: Option<String>,
    pub(super) cursor: Option<String>,
    pub(super) palette: Vec<String>,
    pub(super) scheme: Option<String>,
}

impl Theme {
    pub(super) fn is_empty(&self) -> bool {
        self.foreground.is_none()
            && self.background.is_none()
            && self.cursor.is_none()
            && self.palette.is_empty()
            && self.scheme.is_none()
    }

    pub(super) fn to_json(&self) -> Value {
        let mut args = json!({});
        if let Some(fg) = &self.foreground {
            args["foreground"] = json!(fg);
        }
        if let Some(bg) = &self.background {
            args["background"] = json!(bg);
        }
        if let Some(cursor) = &self.cursor {
            args["cursor"] = json!(cursor);
        }
        if !self.palette.is_empty() {
            args["palette"] = json!(self.palette);
        }
        if let Some(scheme) = &self.scheme {
            args["scheme"] = json!(scheme);
        }
        args
    }
}

/// Asks the host terminal for its default colors and its whole 256-color
/// palette in paced batches, each ending with a DA1 (`ESC [ c`) sentinel so
/// callers wait for each batch's replies (~1.8 KiB max, well below a 4 KiB
/// kernel PTY buffer) before writing the next batch. Uses ST (`ESC \`) rather
/// than BEL (`0x07`) so compliant terminals do not emit `Ctrl-G` bytes in
/// their replies. When `watch_scheme` is true, enables DECSET 2031 in batch 0
/// before its DA1 sentinel so any immediate `CSI ? 997 ; n` report is drained
/// with the probe rather than triggering a redundant refresh right after attach.
pub(super) fn theme_query_batches(watch_scheme: bool) -> Vec<String> {
    let mut batches = Vec::with_capacity(PALETTE_LEN.div_ceil(PALETTE_BATCH));
    for start in (0..PALETTE_LEN).step_by(PALETTE_BATCH) {
        let mut batch = String::new();
        if start == 0 {
            batch.push_str("\x1b]10;?\x1b\\\x1b]11;?\x1b\\\x1b]12;?\x1b\\");
            if watch_scheme {
                batch.push_str(std::str::from_utf8(WATCH_SCHEME).unwrap());
            }
        }
        for index in start..(start + PALETTE_BATCH).min(PALETTE_LEN) {
            batch.push_str(&format!("\x1b]4;{index};?\x1b\\"));
        }
        batch.push_str("\x1b[c");
        batches.push(batch);
    }
    batches
}

pub(super) struct ProbeDeadline {
    idle: Duration,
    idle_at: Instant,
    hard_at: Instant,
}

impl ProbeDeadline {
    pub(super) fn new(idle: Duration, max: Duration) -> Self {
        let now = Instant::now();
        Self {
            idle,
            idle_at: now + idle,
            hard_at: now + max,
        }
    }

    pub(super) fn remaining(&self) -> Option<Duration> {
        self.idle_at
            .min(self.hard_at)
            .checked_duration_since(Instant::now())
    }

    pub(super) fn bump(&mut self) {
        self.idle_at = Instant::now() + self.idle;
    }
}

/// The Rex server's `libghostty-vt` answers terminal queries on the server
/// side, so forwarding the local terminal's duplicate replies into
/// `com.superlogical.terminal.write` would inject unconsumed escape sequences
/// into the remote PTY. The replies still carry the host's colors, which is why
/// they are kept rather than dropped.
pub(super) fn split_replies(bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut replies = Vec::new();
    let mut typed = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            let end = match bytes[i + 1] {
                b']' => osc_reply_end(&bytes[i..]),
                b'[' => csi_reply_end(&bytes[i..]),
                _ => None,
            };
            if let Some(end) = end {
                replies.extend_from_slice(&bytes[i..i + end]);
                i += end;
                continue;
            }
        }
        typed.push(bytes[i]);
        i += 1;
    }
    (replies, typed)
}

/// Holds a reply that arrived only partly: one `theme_query` answer is larger
/// than the 4096-byte reads the input thread hands out, so replies regularly
/// straddle two of them. Half a reply looks like typed input on its own and
/// would be forwarded into the block's PTY, whose program echoes the bytes.
#[derive(Default)]
pub(super) struct Replies {
    held: Vec<u8>,
    /// True when `held` came from a startup probe tail or an active reply burst
    /// rather than standalone typing, so detaching drops it instead of writing
    /// a truncated host reply into the remote PTY.
    held_from_reply: bool,
    /// When the host has been silent long enough for `held` to be typing.
    until: Option<Instant>,
    /// Deadline until which incoming split openers are treated as part of an
    /// active host reply stream rather than standalone keypresses.
    answered_until: Option<Instant>,
}

impl Replies {
    fn is_definite_reply_fragment(fragment: &[u8], from_reply: bool) -> bool {
        from_reply && !bare_opener(fragment)
    }

    fn hold_duration(fragment: &[u8], from_reply: bool) -> Duration {
        if Self::is_definite_reply_fragment(fragment, from_reply) {
            REPLY_FRAGMENT_HOLD
        } else {
            REPLY_HOLD
        }
    }

    fn holding_definite_reply(&self) -> bool {
        Self::is_definite_reply_fragment(&self.held, self.held_from_reply)
    }

    pub(super) fn push(&mut self, bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let now = Instant::now();
        let resumed = !self.held.is_empty();
        let was_from_reply = self.held_from_reply;
        let answering = self.answered_until.is_some_and(|until| now < until);
        let mut pending = std::mem::take(&mut self.held);
        pending.extend_from_slice(bytes);
        let cut = reply_tail(&pending).unwrap_or(pending.len());
        let (replies, mut typed) = split_replies(&pending[..cut]);
        let mut fragment = pending.split_off(cut);
        // Nothing here answered a query, so an opener at the end is a keypress:
        // holding it would merge it with the next key into an Alt combination.
        // A reply burst never arrives as one or two bytes.
        if !resumed && !answering && replies.is_empty() && bare_opener(&fragment) {
            typed.extend_from_slice(&fragment);
            fragment.clear();
        }
        let from_reply = !replies.is_empty() || answering || (resumed && was_from_reply);
        self.hold_at(fragment, from_reply, now);
        self.answered_until = if !replies.is_empty() || (from_reply && !self.held.is_empty()) {
            Some(now + REPLY_HOLD)
        } else if answering {
            self.answered_until
        } else {
            None
        };
        (replies, typed)
    }

    /// Keeps a startup probe's unfinished tail (if any) and keeps expecting
    /// split host replies (longer when the probe did not finish all DA1
    /// batches, and briefly otherwise for any late scheme report).
    pub(super) fn hold_probe(&mut self, fragment: Vec<u8>, awaiting_more: bool) {
        let now = Instant::now();
        self.hold_at(fragment, true, now);
        let window = if awaiting_more || !self.held.is_empty() {
            REPLY_FRAGMENT_HOLD
        } else {
            REPLY_HOLD
        };
        self.answered_until = Some(now + window);
    }

    /// Marks that a host query was just sent so a split first chunk is treated
    /// as a reply fragment rather than typed input.
    pub(super) fn expect_reply(&mut self) {
        self.answered_until = Some(Instant::now() + REPLY_HOLD);
    }

    fn hold_at(&mut self, fragment: Vec<u8>, from_reply: bool, now: Instant) {
        let hold_for = Self::hold_duration(&fragment, from_reply);
        self.until = (!fragment.is_empty()).then(|| now + hold_for);
        self.held_from_reply = !fragment.is_empty() && from_reply;
        self.held = fragment;
    }

    /// When the host has been silent long enough for `held` to be typing.
    pub(super) fn due(&self) -> Option<Instant> {
        self.until
    }

    /// Postpones the clock while queued input can still finish the fragment.
    pub(super) fn defer(&mut self) {
        if !self.held.is_empty() {
            let hold_for = Self::hold_duration(&self.held, self.held_from_reply);
            self.until = Some(Instant::now() + hold_for);
        }
    }

    /// Hands back a fragment the host stopped sending, which was typing.
    fn give_up(&mut self) -> Vec<u8> {
        self.until = None;
        self.answered_until = None;
        self.held_from_reply = false;
        std::mem::take(&mut self.held)
    }

    /// Called when the stall timer expires: forwards standalone typing or an
    /// ambiguous bare opener (`Esc`, `Alt+[`, `Alt+]`), but drops a definite
    /// partial host reply so truncated escape sequences never enter the PTY
    /// while keeping reply-expectation active for any straggling sequence.
    pub(super) fn give_up_stalled(&mut self) -> Vec<u8> {
        if self.holding_definite_reply() {
            self.until = None;
            self.held_from_reply = false;
            self.held.clear();
            self.answered_until = Some(Instant::now() + REPLY_HOLD);
            Vec::new()
        } else {
            self.give_up()
        }
    }

    /// Like `give_up`, but drops fragments that originated from a host reply
    /// stream so detaching mid-reply does not inject escape garbage into the PTY.
    pub(super) fn give_up_typed(&mut self) -> Vec<u8> {
        let from_reply = self.held_from_reply;
        let held = self.give_up();
        if from_reply { Vec::new() } else { held }
    }
}

/// True for the fragments that are ambiguous on their own: the Escape key, Alt+[
/// and Alt+].
fn bare_opener(fragment: &[u8]) -> bool {
    matches!(fragment, [0x1b] | [0x1b, b'['] | [0x1b, b']'])
}

/// Where a reply that is still arriving starts, if the buffer ends inside one.
/// An unfinished reply runs to the end of the buffer, so its start is the first
/// ESC that opens a sequence which never closes: the terminator a reply waits
/// for can itself arrive split, as ESC then backslash.
pub(super) fn reply_tail(bytes: &[u8]) -> Option<usize> {
    bytes
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b == 0x1b)
        .map(|(start, _)| start)
        .find(|&start| tail_unfinished(&bytes[start..]))
}

/// True while the reply starting at tail has not finished arriving. Whether a
/// lone ESC or a bare opener really is one is up to `Replies`, which knows what
/// the rest of the read held.
fn tail_unfinished(tail: &[u8]) -> bool {
    if tail.len() > MAX_HELD_REPLY {
        return false;
    }
    match tail {
        [0x1b] => true,
        [0x1b, b']', rest @ ..] => osc_open(rest),
        [0x1b, b'[', rest @ ..] => csi_open(rest),
        _ => false,
    }
}

/// True while `rest` is the unfinished body of an `OSC 4` or `OSC 10`/`11`/`12`
/// reply.
fn osc_open(rest: &[u8]) -> bool {
    if rest.contains(&0x07) || rest.windows(2).any(|pair| pair == b"\x1b\\") {
        return false;
    }
    let end = rest
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    let code = &rest[..end];
    if end < rest.len() {
        // The code is complete, so both `;` and a reply code are required.
        return rest[end] == b';' && REPLY_CODES.contains(&code);
    }
    if code.is_empty() {
        // `ESC ]` alone is either Alt+] or an OSC reply starting up.
        return true;
    }
    REPLY_CODES.iter().any(|want| want.starts_with(code))
}

/// True while `rest` is the unfinished parameter bytes of a CSI reply. A
/// complete control sequence, and anything without the `?`/`>` that only
/// replies carry, is typing that has to reach the block untouched.
fn csi_open(rest: &[u8]) -> bool {
    if rest.iter().any(|&b| (0x40..=0x7e).contains(&b)) {
        return false;
    }
    match rest {
        [] => true,
        [b'?' | b'>', params @ ..] => params
            .iter()
            .all(|&b| b.is_ascii_digit() || b == b';' || b == b':' || b == b'$'),
        _ => false,
    }
}

/// DECSET 2031's report: `ESC [ ? 997 ; Ps n`, where Ps is 1 for dark and 2
/// for light.
pub(super) fn reports_scheme(replies: &[u8]) -> bool {
    replies.windows(7).any(|window| window == b"\x1b[?997;")
}

fn osc_reply_end(slice: &[u8]) -> Option<usize> {
    let rest = slice.strip_prefix(b"\x1b]")?;
    let semi = rest.iter().position(|&b| b == b';')?;
    let code = std::str::from_utf8(&rest[..semi]).ok()?;
    if !matches!(code, "4" | "10" | "11" | "12") {
        return None;
    }
    let body = &rest[semi + 1..];
    for (idx, &b) in body.iter().enumerate() {
        if b == 0x07 {
            return Some(2 + semi + 1 + idx + 1);
        }
        if b == 0x1b && body.get(idx + 1) == Some(&b'\\') {
            return Some(2 + semi + 1 + idx + 2);
        }
    }
    None
}

// Only `?`/`>`-prefixed CSI replies are stripped on stdin. Unprefixed CPR
// replies (`CSI <row>;<col> R`) share syntax with modified `F3` keys
// (`CSI 1;<mod> R`), so server-answered primary DSR queries (`CSI 5 n` /
// `CSI 6 n`) are suppressed on output in `rex::stream::Filter` instead.
// Private `CSI ? 5 n` / `CSI ? 6 n` queries are not universally answered by
// `libghostty-vt`, so both those queries and `CSI ? r;c R` pass through.
fn csi_reply_end(slice: &[u8]) -> Option<usize> {
    let rest = slice.strip_prefix(b"\x1b[")?;
    let (&prefix, params) = rest.split_first()?;
    if prefix != b'?' && prefix != b'>' {
        return None;
    }
    let end = params
        .iter()
        .position(|&b| !b.is_ascii_digit() && b != b';' && b != b':')?;
    let final_byte = params[end];
    if final_byte == b'c'
        || (prefix == b'?' && final_byte == b'n' && params.starts_with(b"997;"))
        || (prefix == b'?' && final_byte == b'u')
    {
        return Some(2 + 1 + end + 1);
    }
    if prefix == b'?' && final_byte == b'$' && params.get(end + 1) == Some(&b'y') {
        return Some(2 + 1 + end + 2);
    }
    None
}

pub(super) fn parse_theme_reply(bytes: &[u8]) -> Theme {
    let mut theme = Theme::default();
    let text = String::from_utf8_lossy(bytes);
    for part in text.split("\x1b]") {
        let Some(end) = part.find('\x07').or_else(|| part.find("\x1b\\")) else {
            continue;
        };
        let body = &part[..end];
        let Some((code, rest)) = body.split_once(';') else {
            continue;
        };
        match code {
            "10" => theme.foreground = parse_osc_rgb(rest).map(|(hex, _)| hex),
            "11" => {
                if let Some((hex, (r, g, b))) = parse_osc_rgb(rest) {
                    let luma =
                        (299 * u32::from(r) + 587 * u32::from(g) + 114 * u32::from(b)) / 1000;
                    theme.scheme = Some(if luma >= 128 { "light" } else { "dark" }.to_owned());
                    theme.background = Some(hex);
                }
            }
            "12" => theme.cursor = parse_osc_rgb(rest).map(|(hex, _)| hex),
            "4" => {
                if let Some((idx_str, color_str)) = rest.split_once(';')
                    && let Ok(idx) = idx_str.parse::<u8>()
                    && let Some((hex, _)) = parse_osc_rgb(color_str)
                {
                    theme.palette.push(format!("{idx}={hex}"));
                }
            }
            _ => {}
        }
    }
    theme
}

fn parse_osc_rgb(s: &str) -> Option<(String, (u8, u8, u8))> {
    let rgb = s.strip_prefix("rgb:")?;
    let mut parts = rgb.split('/');
    let r = parse_color_channel(parts.next()?)?;
    let g = parse_color_channel(parts.next()?)?;
    let b = parse_color_channel(parts.next()?)?;
    Some((format!("#{r:02x}{g:02x}{b:02x}"), (r, g, b)))
}

fn parse_color_channel(hex: &str) -> Option<u8> {
    if hex.len() >= 2 {
        u8::from_str_radix(&hex[..2], 16).ok()
    } else if hex.len() == 1 {
        let v = u8::from_str_radix(hex, 16).ok()?;
        Some((v << 4) | v)
    } else {
        None
    }
}

pub(super) fn has_da1_reply(bytes: &[u8]) -> bool {
    for (i, &b) in bytes.iter().enumerate() {
        if b == 0x1b
            && bytes.get(i + 1) == Some(&b'[')
            && bytes.get(i + 2) == Some(&b'?')
            && let Some(end) = bytes[i + 3..]
                .iter()
                .position(|&c| !c.is_ascii_digit() && c != b';')
            && bytes[i + 3 + end] == b'c'
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{
        PALETTE_BATCH, PALETTE_LEN, REPLY_FRAGMENT_HOLD, REPLY_HOLD, Replies, WATCH_SCHEME,
        has_da1_reply, parse_theme_reply, reports_scheme, split_replies, theme_query_batches,
    };

    #[test]
    fn parses_osc_theme_replies_and_detects_light_or_dark_scheme() {
        let reply = concat!(
            "\x1b]10;rgb:1111/2222/3333\x1b\\",
            "\x1b]11;rgb:f8f8/f9f9/fafa\x07",
            "\x1b]12;rgb:00/55/ff\x07",
            "\x1b]4;0;rgb:0000/0000/0000\x1b\\",
            "\x1b]4;1;rgb:a6a6/0000/0000\x07",
            "\x1b[?62;22c",
        )
        .as_bytes();
        assert!(has_da1_reply(reply));
        let theme = parse_theme_reply(reply);
        assert_eq!(theme.foreground.as_deref(), Some("#112233"));
        assert_eq!(theme.background.as_deref(), Some("#f8f9fa"));
        assert_eq!(theme.cursor.as_deref(), Some("#0055ff"));
        assert_eq!(theme.scheme.as_deref(), Some("light"));
        assert_eq!(theme.palette, vec!["0=#000000", "1=#a60000"]);
    }

    #[test]
    fn separates_host_query_replies_from_typed_input() {
        let mixed = concat!(
            "abc",
            "\x1b]4;232;rgb:0808/0808/0808\x07",
            "\x1b]11;rgb:ffff/ffff/ffff\x1b\\",
            "\x1b[?997;2n",
            "\x1b[?62;22c",
            "\x1b[>1;10;0c",
            "def\x1b[A",
        )
        .as_bytes();
        let (replies, typed) = split_replies(mixed);
        assert_eq!(typed, b"abcdef\x1b[A");
        assert_eq!(
            replies,
            concat!(
                "\x1b]4;232;rgb:0808/0808/0808\x07",
                "\x1b]11;rgb:ffff/ffff/ffff\x1b\\",
                "\x1b[?997;2n",
                "\x1b[?62;22c",
                "\x1b[>1;10;0c",
            )
            .as_bytes()
        );
    }

    fn palette_reply(terminator: &[u8], entries: usize) -> Vec<u8> {
        let mut stream = Vec::new();
        for code in ["10", "11", "12"] {
            stream.extend_from_slice(format!("\x1b]{code};rgb:cdcd/d6d6/f4f4").as_bytes());
            stream.extend_from_slice(terminator);
        }
        for index in 0..entries {
            stream.extend_from_slice(format!("\x1b]4;{index};rgb:0000/0000/0000").as_bytes());
            stream.extend_from_slice(terminator);
        }
        stream.extend_from_slice(b"\x1b[?62;22c");
        stream
    }

    #[test]
    fn holds_replies_split_across_reads_until_the_rest_arrives() {
        let mut replies = Replies::default();
        let (found, typed) = replies.push(b"ab\x1b]4;147;rgb:000");
        assert!(found.is_empty());
        assert_eq!(typed, b"ab");

        let (found, typed) = replies.push(b"0/0000/0000\x1b\\\x1b");
        assert!(typed.is_empty());
        assert_eq!(found, b"\x1b]4;147;rgb:0000/0000/0000\x1b\\");

        let (found, typed) = replies.push(b"[");
        assert!(found.is_empty());
        assert!(typed.is_empty());

        let (found, typed) = replies.push(b"?62;22c");
        assert!(typed.is_empty());
        assert_eq!(found, b"\x1b[?62;22c");
        assert!(replies.due().is_none());
    }

    #[test]
    fn forwards_nothing_when_a_read_splits_a_palette_reply() {
        for terminator in [b"\x07".as_slice(), b"\x1b\\".as_slice()] {
            let stream = palette_reply(terminator, 256);
            // A cut of one or two bytes is the Escape key or Alt+[ rather than
            // the start of a reply, so the burst starts at three.
            for cut in 3..stream.len() {
                let mut replies = Replies::default();
                let (mut found, typed) = replies.push(&stream[..cut]);
                assert_eq!(typed, b"", "typed before the split at {cut}");
                let (kept, typed) = replies.push(&stream[cut..]);
                assert_eq!(typed, b"", "typed after the split at {cut}");
                found.extend_from_slice(&kept);
                assert_eq!(found, stream, "replies around the split at {cut}");
                assert!(replies.due().is_none(), "held after the split at {cut}");
            }
        }
    }

    #[test]
    fn holds_a_lone_escape_that_arrives_right_after_a_reply() {
        let mut replies = Replies::default();
        let (found, typed) = replies.push(b"\x1b]11;rgb:ffff/ffff/ffff\x07\x1b");
        assert_eq!(found, b"\x1b]11;rgb:ffff/ffff/ffff\x07");
        assert!(typed.is_empty());
        assert!(replies.due().is_some());

        let (found, typed) = replies.push(b"]4;147;rgb:0000/0000/0000\x07");
        assert!(typed.is_empty());
        assert_eq!(found, b"\x1b]4;147;rgb:0000/0000/0000\x07");
        assert!(replies.due().is_none());
    }

    #[test]
    fn hands_a_lone_escape_back_when_the_host_stays_silent() {
        let mut replies = Replies::default();
        assert!(replies.push(b"\x1b]11;rgb:ffff/ffff/ffff\x07").1.is_empty());
        assert!(replies.push(b"\x1b").1.is_empty());
        assert!(replies.due().is_some());
        assert_eq!(replies.give_up(), b"\x1b");
        assert!(replies.due().is_none());
    }

    #[test]
    fn hands_a_half_reply_back_only_after_the_host_stops_sending() {
        let mut replies = Replies::default();
        let (found, typed) = replies.push(b"\x1b]4;147;rgb:000");
        assert!(found.is_empty());
        assert!(typed.is_empty());

        let (found, typed) = replies.push(b"0/0000/0000\x07");
        assert!(typed.is_empty());
        assert_eq!(found, b"\x1b]4;147;rgb:0000/0000/0000\x07");

        let (found, typed) = replies.push(b"\x1b]4;147;rgb:000");
        assert!(found.is_empty() && typed.is_empty());
        assert_eq!(replies.give_up(), b"\x1b]4;147;rgb:000");
    }

    #[test]
    fn finishes_a_reply_the_startup_probe_read_only_the_start_of() {
        let mut replies = Replies::default();
        replies.hold_probe(b"\x1b]11;rgb:ffff".to_vec(), true);
        let (found, typed) = replies.push(b"/ffff/ffff\x07");
        assert!(typed.is_empty());
        assert_eq!(found, b"\x1b]11;rgb:ffff/ffff/ffff\x07");
    }

    #[test]
    fn give_up_stalled_drops_definite_host_replies_but_forwards_bare_openers_and_typing() {
        // A bare ESC right after a reply burst could be the Escape key, so it
        // uses the short REPLY_HOLD and is forwarded on stall.
        let mut replies = Replies::default();
        assert!(replies.push(b"\x1b]11;rgb:ffff/ffff/ffff\x07").1.is_empty());
        assert!(replies.push(b"\x1b").1.is_empty());
        assert!(replies.due().unwrap() <= std::time::Instant::now() + REPLY_HOLD);
        assert_eq!(replies.give_up_stalled(), b"\x1b");

        // A definite partial OSC 4 reply (e.g. cut off before `5f\x07`) is held
        // much longer than REPLY_HOLD and dropped rather than injected on stall,
        // while keeping reply expectation active for any straggling sequence.
        let mut replies = Replies::default();
        replies.hold_probe(b"\x1b]4;149;rgb:afaf/d7d7/5f".to_vec(), true);
        let remaining = replies
            .due()
            .unwrap()
            .saturating_duration_since(std::time::Instant::now());
        assert!(remaining > REPLY_HOLD && remaining <= REPLY_FRAGMENT_HOLD);
        assert!(replies.give_up_stalled().is_empty());
        assert!(replies.push(b"\x1b").1.is_empty());
        assert_eq!(
            replies.push(b"]4;150;rgb:afaf/d7d7/8787\x07"),
            (b"\x1b]4;150;rgb:afaf/d7d7/8787\x07".to_vec(), Vec::new())
        );

        // Standalone typing without a prior reply is still forwarded on stall.
        let mut replies = Replies::default();
        assert!(replies.push(b"\x1b[?").1.is_empty());
        assert_eq!(replies.give_up_stalled(), b"\x1b[?");
    }

    #[test]
    fn hold_probe_keeps_expecting_split_replies_even_with_empty_tail() {
        for awaiting_more in [true, false] {
            let mut replies = Replies::default();
            replies.hold_probe(Vec::new(), awaiting_more);
            // A split first byte (`\x1b`) followed by either a Konsole OSC 4
            // reply or a late CSI ?997 scheme report must be held and stripped.
            let (found, typed) = replies.push(b"\x1b");
            assert!(found.is_empty());
            assert!(typed.is_empty());
            let (found, typed) = replies.push(b"[?997;1n");
            assert!(typed.is_empty());
            assert_eq!(found, b"\x1b[?997;1n");
        }
    }

    #[test]
    fn forwards_input_that_only_looks_like_the_start_of_a_reply() {
        let mut replies = Replies::default();
        // The Escape key, Alt+[ and Alt+] on their own are keypresses, not the
        // start of a reply.
        assert_eq!(replies.push(b"\x1b").1, b"\x1b");
        assert_eq!(replies.push(b"\x1b[").1, b"\x1b[");
        assert_eq!(replies.push(b"\x1b]").1, b"\x1b]");
        assert_eq!(replies.push(b"\x1b[A").1, b"\x1b[A");
        assert_eq!(replies.push(b"\x1b[<0;3;4M").1, b"\x1b[<0;3;4M");
        assert_eq!(replies.push(b"\x1b]0;title\x07").1, b"\x1b]0;title\x07");
        assert_eq!(replies.push(b"\x1b]abc\r").1, b"\x1b]abc\r");
        assert_eq!(replies.push(b"\x1b[?x").1, b"\x1b[?x");
        // OSC 1 is a title query, not a palette reply.
        assert_eq!(replies.push(b"\x1b]1;title\x07").1, b"\x1b]1;title\x07");
    }

    #[test]
    fn give_up_typed_flushes_standalone_typing_but_drops_host_reply_fragments() {
        // Standalone ambiguous input is flushed on detach.
        let mut replies = Replies::default();
        assert_eq!(replies.push(b"abc\x1b[?").1, b"abc");
        assert_eq!(replies.give_up_typed(), b"\x1b[?");

        // A startup probe tail is dropped on detach instead of entering the PTY.
        let mut replies = Replies::default();
        replies.hold_probe(b"\x1b]4;12;rgb:ffff/".to_vec(), true);
        assert!(replies.give_up_typed().is_empty());

        // A partial reply trailing a host reply burst is dropped on detach.
        let mut replies = Replies::default();
        let (found, typed) = replies.push(b"\x1b]10;rgb:1111/2222/3333\x07\x1b]4;12;rgb:ffff/");
        assert_eq!(found, b"\x1b]10;rgb:1111/2222/3333\x07");
        assert!(typed.is_empty());
        assert!(replies.give_up_typed().is_empty());

        // A split first chunk after `expect_reply` (e.g. `refresh_theme`) is dropped.
        let mut replies = Replies::default();
        replies.expect_reply();
        assert!(replies.push(b"\x1b]10;rgb:ffff/").1.is_empty());
        assert!(replies.give_up_typed().is_empty());
    }

    #[test]
    fn spots_color_scheme_reports_from_the_host() {
        let (replies, typed) = split_replies(b"\x1b[?997;2n");
        assert!(reports_scheme(&replies));
        assert!(typed.is_empty());

        let (replies, _) = split_replies(b"\x1b]11;rgb:0000/0000/0000\x07");
        assert!(!reports_scheme(&replies));
    }

    #[test]
    fn asks_the_host_for_its_whole_palette_and_a_da1_sentinel() {
        let batches = theme_query_batches(true);
        assert_eq!(batches.len(), PALETTE_LEN / PALETTE_BATCH);
        assert!(batches[0].starts_with("\x1b]10;?\x1b\\\x1b]11;?\x1b\\\x1b]12;?\x1b\\"));
        assert!(batches[0].contains(std::str::from_utf8(WATCH_SCHEME).unwrap()));
        for batch in &batches {
            assert!(!batch.contains('\x07'));
            assert!(batch.ends_with("\x1b[c"));
        }
        let query = batches.concat();
        assert!(query.contains("\x1b]4;0;?\x1b\\"));
        assert!(query.contains("\x1b]4;255;?\x1b\\"));
        assert!(!query.contains("\x1b]4;256;?"));

        let refresh_batches = theme_query_batches(false);
        assert!(!refresh_batches[0].contains(std::str::from_utf8(WATCH_SCHEME).unwrap()));
    }

    #[test]
    fn replies_strips_mixed_konsole_st_bel_and_scheme_stream_across_arbitrary_chunk_sizes() {
        let mut expected_replies = Vec::new();
        expected_replies.extend_from_slice(
            b"\x1b]10;rgb:cdcd/d6d6/f4f4\x1b\\\x1b]11;rgb:1e1e/1e1e/2e2e\x1b\\\x1b[?997;1n",
        );
        for index in 0..PALETTE_LEN {
            expected_replies
                .extend_from_slice(format!("\x1b]4;{index};rgb:afaf/d7d7/5f5f\x07").as_bytes());
        }
        expected_replies.extend_from_slice(b"\x1b[?1;2c");

        let mut stream = expected_replies.clone();
        stream.push(0x04); // User presses Ctrl-D right behind the replies.

        for chunk_size in [1, 2, 3, 5, 7, 13, 29, 64, 1024] {
            let mut replies = Replies::default();
            replies.hold_probe(Vec::new(), true);
            let mut found = Vec::new();
            let mut typed = Vec::new();
            for chunk in stream.chunks(chunk_size) {
                let (r, t) = replies.push(chunk);
                found.extend_from_slice(&r);
                typed.extend_from_slice(&t);
            }
            assert_eq!(
                typed, b"\x04",
                "only Ctrl-D should reach PTY for chunk size {chunk_size}"
            );
            assert_eq!(
                found, expected_replies,
                "all host replies must be captured for chunk size {chunk_size}"
            );
            assert!(
                replies.due().is_none(),
                "no trailing fragment should remain for chunk size {chunk_size}"
            );
        }
    }

    #[test]
    fn strips_decrpm_and_kitty_keyboard_query_replies() {
        let mixed = b"hi\x1b[?2026;2$y\x1b[?0u!";
        let (replies, typed) = split_replies(mixed);
        assert_eq!(replies, b"\x1b[?2026;2$y\x1b[?0u");
        assert_eq!(typed, b"hi!");

        let mut stateful = Replies::default();
        let (r1, t1) = stateful.push(b"\x1b[?2026;2$");
        assert!(r1.is_empty());
        assert!(t1.is_empty());
        let (r2, t2) = stateful.push(b"yok");
        assert_eq!(r2, b"\x1b[?2026;2$y");
        assert_eq!(t2, b"ok");
    }
}
