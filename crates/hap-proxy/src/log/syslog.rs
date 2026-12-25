//! The header of a received syslog message, of RFC 3164 or RFC 5424
//! (`parse_log_message()`). C: log.c

use super::Metadata;

/// The longest `<nnn>`: the first number which no facility has.
const PRIORITIES: u32 = 24 * 8;
/// `LOG_LEGACYTIME_LEN`
const LEGACY_TIME: usize = 15;
/// `LOG_ISOTIME_MINLEN`
const ISO_TIME_MIN: usize = 20;
const MONTHS: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// What a received message says of itself.
#[derive(Debug, Default)]
pub(super) struct Parsed<'a> {
    /// Facility and level, of a message with a priority.
    pub priority: Option<(u8, u8)>,
    pub meta: Metadata<'a>,
    /// What follows the header.
    pub message: &'a [u8],
}

pub(super) fn parse(buffer: &[u8]) -> Parsed<'_> {
    let mut parsed = Parsed {
        message: buffer,
        ..Parsed::default()
    };
    let Some((value, length)) = priority(buffer) else {
        return parsed;
    };
    parsed.priority = Some(((value >> 3) as u8, (value & 7) as u8));
    parsed.meta.prio = true;
    let rest = &buffer[length..];
    parsed.message = rest;
    if rest.len() > 2 && rest.starts_with(b"1 ") {
        match modern(rest) {
            Some((meta, at)) => {
                parsed.meta = meta;
                parsed.message = &rest[at..];
            }
            // The version and its space are gone from the length, not from
            // the start.
            None => parsed.message = &rest[..rest.len() - 2],
        }
    } else if rest.len() > LEGACY_TIME {
        legacy(rest, &mut parsed);
    }
    parsed
}

/// The number of `<nnn>` and how long it is with its brackets.
fn priority(buffer: &[u8]) -> Option<(u32, usize)> {
    if buffer.len() < 2 || buffer[0] != b'<' || buffer[1] == b'>' {
        return None;
    }
    let mut value = 0;
    for (at, &c) in buffer.iter().enumerate().skip(1) {
        if c == b'>' {
            return Some((value, at + 1));
        }
        if !c.is_ascii_digit() {
            return None;
        }
        value = 10 * value + u32::from(c - b'0');
        if value >= PRIORITIES {
            return None;
        }
    }
    None
}

/// Where the word at `at` ends, at the space which must follow it.
fn word(text: &[u8], at: usize) -> Option<usize> {
    if *text.get(at)? == b' ' {
        return None;
    }
    Some(at + text[at..].iter().position(|&c| c == b' ')?)
}

/// A field, where `-` stands for none.
fn field(text: &[u8]) -> &[u8] {
    if text == b"-" { b"" } else { text }
}

/// The header of RFC 5424 in `text`, which starts with its version, and
/// where the message after it begins.
fn modern(text: &[u8]) -> Option<(Metadata<'_>, usize)> {
    let mut meta = Metadata {
        prio: true,
        ..Metadata::default()
    };
    // What the lengths are compared with is without the version.
    let size = text.len() - 2;
    let mut at = 2;
    if size > 2 && text[at..].starts_with(b"- ") {
        meta.time = &text[at..at + 1];
        at += 1;
    } else if size > ISO_TIME_MIN {
        let start = at;
        at += 19;
        if *text.get(at)? == b'.' {
            at += 1;
            loop {
                match *text.get(at)? {
                    b'Z' | b'+' | b'-' => break,
                    b'0'..=b'9' => at += 1,
                    _ => return None,
                }
            }
        }
        at += if *text.get(at)? == b'Z' { 1 } else { 6 };
        if *text.get(at)? != b' ' {
            return None;
        }
        meta.time = &text[start..at];
    } else {
        return None;
    }
    at += 1;
    for target in [
        &mut meta.host,
        &mut meta.tag,
        &mut meta.pid,
        &mut meta.msgid,
    ] {
        let end = word(text, at)?;
        *target = field(&text[at..end]);
        at = end + 1;
    }
    // Structured data, after which a space must come.
    let start = at;
    match *text.get(at)? {
        b' ' => return None,
        b'[' => {
            let mut inside = false;
            loop {
                let c = *text.get(at)?;
                if inside {
                    if c == b']' && text[at - 1] != b'\\' {
                        inside = false;
                    }
                } else if c == b'[' {
                    inside = true;
                } else if c == b' ' {
                    break;
                } else {
                    return None;
                }
                at += 1;
            }
        }
        b'-' => {
            at += 1;
            if *text.get(at)? != b' ' {
                return None;
            }
        }
        _ => return None,
    }
    meta.structured = field(&text[start..at]);
    Some((meta, at + 1))
}

/// The header of RFC 3164: `Mmm dd hh:mm:ss HOST TAG[PID]: `, of which only
/// the date and the host must be there.
fn legacy<'a>(text: &'a [u8], parsed: &mut Parsed<'a>) {
    if !MONTHS.contains(&&text[..3]) || text[LEGACY_TIME] != b' ' {
        return;
    }
    let host = LEGACY_TIME + 1;
    let Some(end) = word(text, host) else {
        return;
    };
    parsed.meta.time = &text[..LEGACY_TIME];
    parsed.meta.host = &text[host..end];
    let rest = &text[end + 1..];
    parsed.message = rest;
    // A tag ends in a colon and a space.
    let Some(colon) = rest.iter().position(|&c| c == b' ' || c == b':') else {
        return;
    };
    if rest[colon] != b':' || rest.get(colon + 1) != Some(&b' ') {
        return;
    }
    let mut tag = None;
    let mut pid = None;
    for (at, &c) in rest[..colon].iter().enumerate() {
        if c == b'[' {
            tag = Some(at);
            pid = Some((at + 1, 0));
        } else if c == b']'
            && let Some((start, length)) = &mut pid
        {
            if rest[at + 1] != b':' {
                // What the tag is so far stays, and so does the message.
                parsed.meta.tag = &rest[..tag.unwrap_or(0)];
                return;
            }
            *length = at - *start;
        }
    }
    parsed.meta.tag = &rest[..tag.filter(|&at| at != 0).unwrap_or(colon)];
    parsed.meta.pid = pid.map_or(b"", |(start, length)| &rest[start..start + length]);
    parsed.message = &rest[colon + 2..];
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(text: &[u8]) -> (Vec<&[u8]>, &[u8]) {
        let parsed = parse(text);
        let meta = parsed.meta;
        let fields = vec![
            meta.time,
            meta.host,
            meta.tag,
            meta.pid,
            meta.msgid,
            meta.structured,
        ];
        (fields, parsed.message)
    }

    #[test]
    fn priorities() {
        assert_eq!(parse(b"<134>a").priority, Some((16, 6)));
        assert_eq!(parse(b"<>a").priority, None);
        assert_eq!(parse(b"<192>a").priority, None);
        assert_eq!(parse(b"<191>a").priority, Some((23, 7)));
        assert_eq!(parse(b"<13").priority, None);
        assert_eq!(parse(b"<1>").message, b"");
        assert_eq!(parse(b"x").message, b"x");
    }

    #[test]
    fn rfc5424() {
        let (fields_, message) =
            fields(b"<13>1 2026-10-06T01:02:03.5+02:00 h app 12 id [a b=\"\\]\"][c] msg");
        let expected: [&[u8]; 6] = [
            b"2026-10-06T01:02:03.5+02:00",
            b"h",
            b"app",
            b"12",
            b"id",
            b"[a b=\"\\]\"][c]",
        ];
        assert_eq!(fields_, expected);
        assert_eq!(message, b"msg");
        let (empty, message) = fields(b"<13>1 - - - - - - msg");
        assert_eq!(empty, [&b"-"[..], b"", b"", b"", b"", b""]);
        assert_eq!(message, b"msg");
        // A broken one loses its last two bytes.
        assert_eq!(fields(b"<13>1 - h a p i [x]").1, b"1 - h a p i [");
        assert_eq!(fields(b"<13>1 2026").1, b"1 20");
        assert_eq!(fields(b"<13>1 ").1, b"1 ");
    }

    #[test]
    fn rfc3164() {
        let (got, message) = fields(b"<13>Oct  6 01:02:03 host tag[12]: hello");
        assert_eq!(got[..4], [&b"Oct  6 01:02:03"[..], b"host", b"tag", b"12"]);
        assert_eq!(message, b"hello");
        let (got, message) = fields(b"<13>Oct  6 01:02:03 host hello there");
        assert_eq!(got[..3], [&b"Oct  6 01:02:03"[..], b"host", b""]);
        assert_eq!(message, b"hello there");
        assert_eq!(fields(b"<13>Oct  6 01:02:03 host ").1, b"");
        assert_eq!(
            fields(b"<13>Oct  6 01:02:03 host").1,
            b"Oct  6 01:02:03 host"
        );
        assert_eq!(
            fields(b"<13>Now  6 01:02:03 host x").1,
            b"Now  6 01:02:03 host x"
        );
    }
}
