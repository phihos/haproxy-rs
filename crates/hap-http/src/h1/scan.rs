//! The syntax of a start line and a header block: a state machine that finds the
//! parts and hands headers to a [`Head`].
//!
//! A head that does not arrive at once is handled as C does: the bytes are first
//! only checked for syntax, from where the parser stopped, and once the end is
//! there the whole head is scanned again with a [`Head`]. So a byte is looked at
//! twice at most, and the result does not depend on how the input was split.
//! C: h1.c: h1_headers_to_hdr_list

use super::head::Head;
use super::options::{Hardening, Options, Violations};
use super::state::{MsgFlags, State};
use crate::chars::{is_crlf, is_lws, is_plain_name_char, is_spht, is_token, is_version_char};
use std::ops::Range;

/// Where to resume.
#[derive(Debug, Clone, Copy)]
pub(super) struct Cursor {
    pub state: State,
    pub next: usize,
    /// The header line in progress: its start and colon, the start and end of
    /// its value. Only a pass with a [`Head`] that is resumed needs them.
    pub marks: [usize; 4],
}

impl Cursor {
    pub fn new(state: State, next: usize) -> Cursor {
        Cursor {
            state,
            next,
            marks: [0; 4],
        }
    }
}

/// What both passes read and write.
#[derive(Debug, Clone)]
pub(super) struct Context {
    pub options: Options,
    pub flags: MsgFlags,
    /// Position of the first violation that was accepted.
    pub captured: Option<usize>,
    /// Bytes left of the content length or chunk, and of the whole body.
    pub curr_len: u64,
    pub body_len: u64,
    /// Hardening checks whose condition was met, and those that were applied.
    pub found: Hardening,
    pub fixed: Hardening,
}

impl Context {
    /// Notes that the condition of `check` is met and says whether to act on it.
    /// C: http_harden
    pub fn harden(&mut self, check: Hardening) -> bool {
        self.found.0 |= check.0;
        let enabled = self.options.hardening.has(check);
        if enabled {
            self.fixed.0 |= check.0;
        }
        enabled
    }

    /// Accepts a violation and records its position, if configured to.
    pub fn tolerate(&mut self, violation: Violations, position: usize) -> bool {
        let allowed = self.options.accept.allows(violation);
        if allowed {
            self.captured.get_or_insert(position);
        }
        allowed
    }

    fn response(&self) -> bool {
        self.flags.has(MsgFlags::RESP)
    }
}

/// An invalid byte or field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Invalid {
    pub state: State,
    pub position: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Scanned {
    NeedMore,
    /// The end is there; scan again from the start, with a [`Head`].
    Restart,
    /// Length of the head.
    Complete(usize),
}

/// The three parts of a start line: method, URI and version of a request, or
/// version, code and reason of a response.
#[derive(Debug, Clone, Default)]
pub(super) struct StartLine {
    pub first: Range<usize>,
    pub second: Range<usize>,
    pub third: Range<usize>,
    pub status: u16,
}

/// How many bytes from the start `of` holds for.
#[inline]
fn run(bytes: &[u8], of: impl Fn(u8) -> bool) -> usize {
    bytes.iter().position(|&c| !of(c)).unwrap_or(bytes.len())
}

/// How many bytes from the start are neither controls nor DEL, taken eight at
/// a time (C: `h1_headers_to_hdr_list` skips a header's value so).
#[inline]
fn printable_run(bytes: &[u8]) -> usize {
    const ONES: u64 = u64::from_ne_bytes([1; 8]);
    const HIGH: u64 = ONES * 0x80;
    let mut at = 0;
    while let Some(word) = bytes[at..].first_chunk::<8>() {
        let word = u64::from_le_bytes(*word);
        // Not 0 where a byte is below 0x20, or is 0x7f.
        let control = word.wrapping_sub(ONES * 0x20) & !word;
        let other = word ^ (ONES * 0x7f);
        let delete = other.wrapping_sub(ONES) & !other;
        // A borrow may flag bytes above the first one found, none below it.
        let found = (control | delete) & HIGH;
        if found != 0 {
            return at + found.trailing_zeros() as usize / 8;
        }
        at += 8;
    }
    at + run(&bytes[at..], |c| c >= 0x20 && c != 0x7f)
}

/// [`run`] of plain name bytes, asked four at a time.
#[inline]
fn name_run(bytes: &[u8]) -> usize {
    let mut at = 0;
    while let Some(&[a, b, c, d]) = bytes[at..].first_chunk::<4>() {
        if !(is_plain_name_char(a)
            & is_plain_name_char(b)
            & is_plain_name_char(c)
            & is_plain_name_char(d))
        {
            break;
        }
        at += 4;
    }
    at + run(&bytes[at..], is_plain_name_char)
}

/// A header line with nothing to ask about: its colon, and the start and end of
/// its value.
struct Line {
    colon: usize,
    value: Range<usize>,
}

/// The line at `start`, if it is a whole one of the plainest kind: token bytes
/// without `_`, a colon, blanks, printable bytes, CR LF, and then a byte which
/// does not fold it. [`scan`] takes any other line a byte at a time, and would
/// make the same of these.
#[inline]
fn plain_line(buf: &[u8], start: usize) -> Option<Line> {
    let colon = start + name_run(buf.get(start..)?);
    if colon == start || buf.get(colon) != Some(&b':') {
        return None;
    }
    let mut from = colon + 1;
    while is_spht(*buf.get(from)?) {
        from += 1;
    }
    let end = from + printable_run(&buf[from..]);
    match buf.get(end..end + 3)? {
        &[b'\r', b'\n', next] if end > from && !is_spht(next) => Some(Line {
            colon,
            value: from..end,
        }),
        _ => None,
    }
}

/// Scans `buf` from `cursor`. `head` is `None` in the syntax-only pass. A folded
/// header line is rewritten in place with spaces in the other one.
pub(super) fn scan(
    buf: &mut [u8],
    cursor: &mut Cursor,
    ctx: &mut Context,
    mut head: Option<&mut Head>,
) -> Result<Scanned, Invalid> {
    let trailers = ctx.flags.has(MsgFlags::HDRS_ONLY);
    let mut state = if cursor.state == State::Trailers {
        State::HdrFirst
    } else {
        cursor.state
    };
    let mut p = cursor.next;
    let mut line = StartLine::default();
    let [mut sol, mut col, mut sov, mut eol] = cursor.marks;

    macro_rules! invalid {
        ($state:expr) => {{
            return Err(Invalid {
                state: $state,
                position: p,
            });
        }};
    }
    // the header just ended: <sol, col> is its name, <sov, eol> its value
    macro_rules! end_of_header {
        () => {{
            if let Some(head) = head.as_deref_mut() {
                head.field(ctx, buf, sol..col, sov..eol, p)?;
            }
            sol = p;
            state = match buf[p] {
                b'\r' => {
                    p += 1;
                    State::LastLf
                }
                b'\n' => State::LastLf,
                _ => State::HdrName,
            };
        }};
    }
    // CR or LF at the end of a start line
    macro_rules! end_of_line {
        ($next:expr) => {{
            sol = p;
            if buf[p] == b'\r' {
                p += 1;
            }
            state = $next;
        }};
    }
    macro_rules! end_of_request_line {
        () => {{
            if let Some(head) = head.as_deref_mut() {
                let v = &buf[line.third.clone()];
                if v.len() == 8 && (v[5] > b'1' || (v[5] == b'1' && v[7] >= b'1')) {
                    ctx.flags.set(MsgFlags::VER_11);
                }
                head.line = line.clone();
            }
            end_of_line!(State::RqLineEnd);
        }};
    }
    macro_rules! end_of_status_line {
        () => {{
            if let Some(head) = head.as_deref_mut() {
                head.line = line.clone();
            }
            end_of_line!(State::RpLineEnd);
        }};
    }

    while p < buf.len() {
        let c = buf[p];
        match state {
            State::RqBefore | State::RpBefore => {
                let request = state == State::RqBefore;
                if is_token(c) {
                    line.first = p..p;
                    state = if request { State::RqMeth } else { State::RpVer };
                } else if c == b'\n' {
                    p += 1;
                } else if c == b'\r' {
                    p += 1;
                    state = if request {
                        State::RqBeforeCr
                    } else {
                        State::RpBeforeCr
                    };
                } else {
                    invalid!(state);
                }
            }
            State::RqBeforeCr | State::RpBeforeCr => {
                if c != b'\n' {
                    invalid!(state);
                }
                p += 1;
                state = if state == State::RqBeforeCr {
                    State::RqBefore
                } else {
                    State::RpBefore
                };
            }
            State::RqMeth => {
                if is_token(c) {
                    if c.is_ascii_lowercase() && ctx.harden(Hardening::REJ_LCASE_METHOD) {
                        invalid!(State::RqMeth);
                    }
                    p += 1;
                } else if is_spht(c) {
                    line.first.end = p;
                    p += 1;
                    state = State::RqMethSp;
                } else if is_crlf(c) {
                    // HTTP/0.9
                    line.first.end = p;
                    line.second = p..p;
                    line.third = p..p;
                    end_of_request_line!();
                } else {
                    invalid!(State::RqMeth);
                }
            }
            State::RqMethSp => {
                if !is_lws(c) {
                    line.second = p..p;
                    state = State::RqUri;
                } else if is_spht(c) {
                    p += 1;
                } else {
                    line.second = p..p;
                    line.third = p..p;
                    end_of_request_line!();
                }
            }
            State::RqUri => {
                if (33..=126).contains(&c) {
                    if c == b'#' && !ctx.tolerate(Violations::URL_FRAGMENT, p) {
                        invalid!(State::RqUri);
                    }
                    p += 1;
                    p += run(&buf[p..], |c| (33..=126).contains(&c) && c != b'#');
                } else if is_spht(c) {
                    line.second.end = p;
                    p += 1;
                    state = State::RqUriSp;
                } else if c >= 128 {
                    if !ctx.tolerate(Violations::URL_NON_ASCII, p) {
                        invalid!(State::RqUri);
                    }
                    p += 1;
                } else if is_crlf(c) {
                    line.second.end = p;
                    line.third = p..p;
                    end_of_request_line!();
                } else {
                    invalid!(State::RqUri);
                }
            }
            State::RqUriSp => {
                if !is_lws(c) {
                    line.third = p..p;
                    state = State::RqVer;
                } else if is_spht(c) {
                    p += 1;
                } else {
                    line.third = p..p;
                    end_of_request_line!();
                }
            }
            State::RqVer => {
                if is_version_char(c) {
                    p += 1;
                } else if is_crlf(c) {
                    line.third.end = p;
                    end_of_request_line!();
                } else {
                    invalid!(State::RqVer);
                }
            }
            State::RqLineEnd => {
                let Some(head) = head.as_deref_mut() else {
                    return Ok(Scanned::Restart);
                };
                if head.line.third.is_empty() {
                    state = State::LastLf;
                } else if c != b'\n' {
                    invalid!(State::RqLineEnd);
                } else {
                    p += 1;
                    state = State::HdrFirst;
                }
            }
            State::RpVer => {
                if is_version_char(c) {
                    p += 1;
                } else if is_spht(c) {
                    line.first.end = p;
                    let v = &buf[line.first.clone()];
                    if head.is_some()
                        && v.len() == 8
                        && (v[5] > b'1' || (v[5] == b'1' && v[7] >= b'1'))
                    {
                        ctx.flags.set(MsgFlags::VER_11);
                    }
                    p += 1;
                    state = State::RpVerSp;
                } else {
                    invalid!(State::RpVer);
                }
            }
            State::RpVerSp => {
                if !is_lws(c) {
                    line.status = 0;
                    line.second = p..p;
                    state = State::RpCode;
                } else if is_spht(c) {
                    p += 1;
                } else {
                    invalid!(State::RpVerSp);
                }
            }
            State::RpCode => {
                if c.is_ascii_digit() {
                    if head.is_some() && p - line.second.start >= 3 {
                        // strict checks or risk of overflow
                        if line.status >= (u16::MAX - 9) / 10
                            || !ctx.tolerate(Violations::STATUS_LONG, p)
                        {
                            invalid!(State::RpCode);
                        }
                    }
                    line.status = line
                        .status
                        .wrapping_mul(10)
                        .wrapping_add(u16::from(c - b'0'));
                    p += 1;
                } else if !is_lws(c) {
                    invalid!(State::RpCode);
                } else {
                    line.second.end = p;
                    if line.second.len() < 3 && !ctx.tolerate(Violations::STATUS_SHORT, p) {
                        invalid!(State::RpCode);
                    }
                    if is_spht(c) {
                        p += 1;
                        state = State::RpCodeSp;
                    } else {
                        line.third = p..p;
                        end_of_status_line!();
                    }
                }
            }
            State::RpCodeSp => {
                if !is_lws(c) {
                    line.third = p..p;
                    state = State::RpReason;
                } else if is_spht(c) {
                    p += 1;
                } else {
                    line.third = p..p;
                    end_of_status_line!();
                }
            }
            State::RpReason => {
                if is_crlf(c) {
                    line.third.end = p;
                    end_of_status_line!();
                } else {
                    p += 1;
                }
            }
            State::RpLineEnd => {
                if c != b'\n' {
                    invalid!(State::RpLineEnd);
                }
                p += 1;
                state = State::HdrFirst;
            }
            State::HdrFirst => {
                sol = p;
                state = match c {
                    b'\r' => {
                        p += 1;
                        State::LastLf
                    }
                    b'\n' => State::LastLf,
                    _ => State::HdrName,
                };
            }
            State::HdrName => {
                if p == sol {
                    let mut taken = false;
                    while let Some(line) = plain_line(buf, p) {
                        let next = line.value.end + 2;
                        if let Some(head) = head.as_deref_mut() {
                            head.field(ctx, buf, p..line.colon, line.value, next)?;
                        }
                        (p, sol, taken) = (next, next, true);
                    }
                    if taken {
                        state = match buf[p] {
                            b'\r' => {
                                p += 1;
                                State::LastLf
                            }
                            b'\n' => State::LastLf,
                            _ => State::HdrName,
                        };
                        // A line which is not plain goes on below.
                        if state != State::HdrName || p >= buf.len() {
                            continue;
                        }
                    }
                }
                let c = buf[p];
                if is_token(c) {
                    let check = if trailers {
                        Hardening::REJ_USCORE_TLR_NAM
                    } else {
                        Hardening::REJ_USCORE_HDR_NAM
                    };
                    if head.is_some() && c == b'_' && ctx.harden(check) {
                        invalid!(State::RqMeth);
                    }
                    p += 1;
                    p += run(&buf[p..], |c| is_token(c) && c != b'_');
                } else if c == b':' {
                    col = p;
                    if col <= sol {
                        invalid!(State::HdrName);
                    }
                    p += 1;
                    state = State::HdrL1Sp;
                } else {
                    if c == b'\n' || !ctx.tolerate(Violations::HEADER_NAME_NON_TOKEN, p) {
                        invalid!(State::HdrName);
                    }
                    p += 1;
                }
            }
            State::HdrL1Sp => {
                if is_spht(c) {
                    p += 1;
                    continue;
                }
                sov = p;
                state = match c {
                    b'\r' => {
                        p += 1;
                        State::HdrL1Lf
                    }
                    b'\n' => State::HdrL1Lf,
                    _ => State::HdrVal,
                };
            }
            State::HdrL1Lf => {
                if c != b'\n' {
                    invalid!(State::HdrL1Lf);
                }
                p += 1;
                state = State::HdrL1Lws;
            }
            State::HdrL1Lws => {
                if is_spht(c) {
                    if ctx.harden(Hardening::REJ_HDR_FOLD) {
                        invalid!(State::HdrL1Lws);
                    }
                    if head.is_some() {
                        buf[sov..p].fill(b' ');
                    }
                    state = State::HdrL1Sp;
                } else {
                    // nothing but spaces in the header
                    eol = sov;
                    end_of_header!();
                }
            }
            State::HdrVal => {
                if c >= 0x20 && c != 0x7f {
                    p += 1;
                    p += printable_run(&buf[p..]);
                    continue;
                }
                if c == 0 && !ctx.tolerate(Violations::HEADER_VALUE_NUL, p) {
                    invalid!(State::HdrVal);
                }
                if is_crlf(c) {
                    eol = p;
                    if c == b'\r' {
                        p += 1;
                    }
                    state = State::HdrL2Lf;
                } else {
                    if c != b'\t' && ctx.harden(Hardening::REJ_CTL_IN_HDR) {
                        invalid!(State::HdrVal);
                    }
                    p += 1;
                }
            }
            State::HdrL2Lf => {
                if c != b'\n' {
                    invalid!(State::HdrL2Lf);
                }
                p += 1;
                state = State::HdrL2Lws;
            }
            State::HdrL2Lws => {
                if is_spht(c) {
                    if ctx.harden(Hardening::REJ_HDR_FOLD) {
                        invalid!(State::HdrL2Lws);
                    }
                    if head.is_some() {
                        buf[eol..p].fill(b' ');
                    }
                    state = State::HdrVal;
                } else {
                    end_of_header!();
                }
            }
            State::LastLf => {
                if c != b'\n' {
                    invalid!(State::LastLf);
                }
                p += 1;
                let Some(head) = head.as_deref_mut() else {
                    return Ok(Scanned::Restart);
                };
                head.end_of_headers(ctx, p)?;
                let label = if trailers {
                    State::HdrFirst
                } else if ctx.response() {
                    State::RpVer
                } else {
                    State::RqMeth
                };
                head.finish(ctx, buf, label, p)?;
                return Ok(Scanned::Complete(p));
            }
            _ => invalid!(state),
        }
    }
    *cursor = Cursor {
        state,
        next: p,
        marks: [sol, col, sov, eol],
    };
    Ok(Scanned::NeedMore)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scan of the trailers `input` (which alone is resumed with a head) in one piece, or a byte at a time so that no line
    /// is taken whole, and what it made.
    fn scanned(input: &[u8], whole: bool) -> (String, Vec<u8>) {
        let mut ctx = Context {
            options: Options::default(),
            flags: MsgFlags(MsgFlags::NO_PHDR | MsgFlags::HDRS_ONLY),
            captured: None,
            curr_len: 0,
            body_len: 0,
            found: Hardening::NONE,
            fixed: Hardening::NONE,
        };
        let mut head = Head::default();
        let mut cursor = Cursor::new(State::Trailers, 0);
        let mut buf = input.to_vec();
        let ends = if whole {
            input.len()..=input.len()
        } else {
            1..=input.len()
        };
        let mut last = None;
        for end in ends {
            last = Some(scan(
                &mut buf[..end],
                &mut cursor,
                &mut ctx,
                Some(&mut head),
            ));
            if !matches!(last, Some(Ok(Scanned::NeedMore))) {
                break;
            }
        }
        let fields = &head.fields;
        (
            format!("{last:?} {cursor:?} {fields:?} {:?}", ctx.flags),
            buf,
        )
    }

    #[test]
    fn a_line_taken_whole_makes_what_its_bytes_do() {
        let lines: [&[u8]; 14] = [
            b"a: b",
            b"a:b",
            b"a:  \t b ",
            b"a:",
            b"a: ",
            b"a_b: c",
            b"a b: c",
            b": c",
            b"a: b\tc",
            b"a: b\x00c",
            b"a: b\r\n c",
            b"Host: h",
            b"content-length: 3",
            b"a: \xe9",
        ];
        for first in lines {
            for second in lines {
                for end in [&b"\r\n"[..], b"\n", b"\r", b""] {
                    let input = [first, end, second, b"\r\n\r\n"].concat();
                    let (whole, unfolded) = scanned(&input, true);
                    let (bytes, same) = scanned(&input, false);
                    // Where the scan stopped, and so what it kept, depends on the pieces.
                    if !whole.starts_with("Some(Ok(NeedMore))") {
                        let cut = |s: &str| s.split(" Cursor").next().map(str::to_owned);
                        assert_eq!(cut(&whole), cut(&bytes), "{input:?}");
                        assert_eq!(
                            whole.split("} ").nth(1),
                            bytes.split("} ").nth(1),
                            "{input:?}"
                        );
                        assert_eq!(unfolded, same, "{input:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_run_of_printable_bytes_ends_at_the_first_control() {
        let plain = |bytes: &[u8]| run(bytes, |c| c >= 0x20 && c != 0x7f);
        for length in 0..40 {
            for at in 0..length {
                for odd in 0..=u8::MAX {
                    let mut bytes = vec![b'a'; length];
                    bytes[at] = odd;
                    assert_eq!(
                        printable_run(&bytes),
                        plain(&bytes),
                        "{odd} at {at} of {length}"
                    );
                }
            }
        }
    }
}
