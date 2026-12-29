//! The headers of the syslog formats. C: log.c: build_log_header

use std::cell::Cell;
use std::io::Write as _;

use hap_config::proxy::logging::WireFormat;
use hap_core::time::gmt_offset_bytes;
use hap_sample::LocalTime;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// What a header says besides the priority and the date: C's `metadata`. An
/// empty field is an absent one.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Metadata<'a> {
    /// The priority was read from a received message.
    pub prio: bool,
    /// The date of a received message, as it was written there.
    pub time: &'a [u8],
    /// `log-send-hostname`, or the sender's.
    pub host: &'a [u8],
    pub tag: &'a [u8],
    pub pid: &'a [u8],
    pub msgid: &'a [u8],
    /// The structured data of RFC 5424.
    pub structured: &'a [u8],
}

/// The current date as headers need it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clock {
    pub seconds: i64,
    pub micros: u32,
    pub local: fn(i64) -> LocalTime,
}

impl Clock {
    pub fn now(local: fn(i64) -> LocalTime) -> Clock {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Clock {
            seconds: now.as_secs() as i64,
            micros: now.subsec_micros(),
            local,
        }
    }
}

/// `LOG_LEGACYTIME_LEN` and `LOG_ISOTIME_MINLEN`
pub(super) const LEGACY_TIME: usize = 15;
pub(super) const ISO_TIME_MIN: usize = 20;

/// `timeofday_as_iso_us()`
fn iso(out: &mut Vec<u8>, date: &Clock) {
    hap_sample::date_converted(true, date.seconds);
    let local = (date.local)(date.seconds);
    let tm = &local.tm;
    let utc = hap_core::time::gmtime(local.seconds);
    let offset = gmt_offset_bytes(tm, &utc);
    match u32::try_from(tm.year) {
        Ok(year) => number(out, year, 4, b'0'),
        // writing to a `Vec` cannot fail
        Err(_) => {
            let _ = write!(out, "{:04}", tm.year);
        }
    }
    for (before, value) in [
        (b'-', tm.month + 1),
        (b'-', tm.day),
        (b'T', tm.hour),
        (b':', tm.minute),
        (b':', tm.second),
    ] {
        out.push(before);
        number(out, value, 2, b'0');
    }
    out.push(b'.');
    number(out, date.micros, 6, b'0');
    out.extend_from_slice(&offset[..3]);
    out.push(b':');
    out.extend_from_slice(&offset[3..]);
    out.push(b' ');
}

/// `value` in at least `width` digits, filled up with `fill`. Once or more for
/// every line: without the formatter.
fn number(out: &mut Vec<u8>, value: u32, width: usize, fill: u8) {
    let mut room = [0; 10];
    let mut at = room.len();
    let mut rest = value;
    loop {
        at -= 1;
        room[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    out.reserve(width.max(room.len() - at));
    for _ in room.len() - at..width {
        out.push(fill);
    }
    // a call to copy a few bytes costs more than they do
    for &digit in &room[at..] {
        out.push(digit);
    }
}

fn month_name(month: u32) -> &'static str {
    MONTHS.get(month as usize).copied().unwrap_or("Jan")
}

/// `Jan  1 00:00:00 `, from the date of the message if it has one.
fn legacy(out: &mut Vec<u8>, time: &[u8], date: &Clock, mark: &mut impl FnMut(usize)) {
    if time.len() == LEGACY_TIME {
        out.extend_from_slice(time);
        mark(out.len());
        out.push(b' ');
        return;
    }
    if time.len() >= ISO_TIME_MIN {
        // C computes with `char`, which is signed, into an unsigned month.
        let digit = |at: usize| i32::from(time[at] as i8) - i32::from(b'0');
        let month = (10 * digit(5) + digit(6)) as u32;
        let month = month.saturating_sub(1);
        if month <= 11 {
            out.extend_from_slice(month_name(month).as_bytes());
            let tens = if time[8] == b'0' { b' ' } else { time[8] };
            out.extend_from_slice(&[b' ', tens, time[9], b' ']);
            mark(out.len());
            out.extend_from_slice(&time[11..19]);
            mark(out.len());
            out.push(b' ');
            return;
        }
    }
    hap_sample::date_converted(true, date.seconds);
    now_legacy(out, date);
}

/// The last date [`now_legacy`] has made on this thread, and for when.
#[derive(Clone, Copy)]
struct Made {
    seconds: i64,
    local: fn(i64) -> LocalTime,
    text: [u8; LEGACY_TIME + 1],
}

thread_local! {
    static MADE: Cell<Option<Made>> = const { Cell::new(None) };
}

/// The date of `date` as `Jan  1 00:00:00 `, made once a second.
fn now_legacy(out: &mut Vec<u8>, date: &Clock) {
    let made = MADE.get().filter(|made| {
        made.seconds == date.seconds && std::ptr::fn_addr_eq(made.local, date.local)
    });
    if let Some(made) = made {
        out.extend_from_slice(&made.text);
        return;
    }
    let from = out.len();
    let local = (date.local)(date.seconds);
    let tm = &local.tm;
    out.extend_from_slice(month_name(tm.month).as_bytes());
    out.push(b' ');
    number(out, tm.day, 2, b' ');
    for (before, value) in [(b' ', tm.hour), (b':', tm.minute), (b':', tm.second)] {
        out.push(before);
        number(out, value, 2, b'0');
    }
    out.push(b' ');
    // A day of three digits would not be one.
    if let Ok(text) = out[from..].try_into() {
        MADE.set(Some(Made {
            seconds: date.seconds,
            local: date.local,
            text,
        }));
    }
}

/// The date of RFC 5424, from the date of the message if it has one.
fn timestamp(out: &mut Vec<u8>, time: &[u8], date: &Clock, mark: &mut impl FnMut(usize)) {
    if time.len() >= ISO_TIME_MIN {
        out.extend_from_slice(time);
        mark(out.len());
        out.push(b' ');
        return;
    }
    if time.len() == LEGACY_TIME
        && let Some(month) = MONTHS.iter().position(|m| m.as_bytes() == &time[..3])
    {
        hap_sample::date_converted(true, date.seconds);
        let local = (date.local)(date.seconds);
        let tm = &local.tm;
        // The year has changed since.
        let year = tm.year - i64::from((tm.month as usize) < month);
        // `%4d-%02d-%c%cT` must come to eleven bytes.
        if (0..=9999).contains(&year) {
            let tens = if time[4] == b' ' { b'0' } else { time[4] };
            let _ = write!(out, "{year:4}-{:02}-", month + 1);
            out.extend_from_slice(&[tens, time[5], b'T']);
            mark(out.len());
            out.extend_from_slice(&time[7..15]);
            mark(out.len());
            out.extend_from_slice(b"-00:00 ");
            return;
        }
    }
    iso(out, date);
}

/// Appends the header of a message of `level` from `facility` in `format` to
/// `out`. Without a format it is chosen by what the metadata have.
pub(crate) fn build(
    out: &mut Vec<u8>,
    format: WireFormat,
    (facility, level): (u8, u8),
    meta: &Metadata<'_>,
    date: &Clock,
) {
    build_marked(out, format, (facility, level), meta, date, &mut |_| {});
}

/// What C leaves of a header of which only `limit` bytes fit into a datagram,
/// or less: the part which reaches the limit is gone as a whole, the line
/// feed taking its place (`__do_send_log()`).
pub(crate) fn cut(
    out: &mut Vec<u8>,
    format: WireFormat,
    priority: (u8, u8),
    meta: &Metadata<'_>,
    date: &Clock,
    limit: usize,
) {
    let mut kept = 0;
    out.clear();
    build_marked(out, format, priority, meta, date, &mut |end| {
        if end < limit {
            kept = end;
        }
    });
    out.truncate(kept);
}

/// A field and the space after it, `-` for none.
fn word(out: &mut Vec<u8>, text: &[u8], mark: &mut impl FnMut(usize)) {
    if text.is_empty() {
        out.extend_from_slice(b"- ");
    } else {
        out.extend_from_slice(text);
        mark(out.len());
        out.push(b' ');
    }
    mark(out.len());
}

/// The tag, the process id in its brackets and the colon, if there is a tag.
fn tagged(out: &mut Vec<u8>, meta: &Metadata<'_>, mark: &mut impl FnMut(usize)) {
    if meta.tag.is_empty() {
        return;
    }
    out.extend_from_slice(meta.tag);
    mark(out.len());
    if !meta.pid.is_empty() {
        out.push(b'[');
        mark(out.len());
        out.extend_from_slice(meta.pid);
        mark(out.len());
        out.push(b']');
        mark(out.len());
    }
    out.extend_from_slice(b": ");
    mark(out.len());
}

/// [`build`], which tells `mark` where each of C's parts of the header ends.
fn build_marked(
    out: &mut Vec<u8>,
    format: WireFormat,
    (facility, level): (u8, u8),
    meta: &Metadata<'_>,
    date: &Clock,
    mark: &mut impl FnMut(usize),
) {
    let format = match format {
        WireFormat::Unset if !meta.host.is_empty() => {
            if meta.time == b"-" || meta.time.len() >= ISO_TIME_MIN {
                WireFormat::Rfc5424
            } else {
                WireFormat::Rfc3164
            }
        }
        WireFormat::Unset if !meta.tag.is_empty() => WireFormat::Local,
        WireFormat::Unset if meta.prio => WireFormat::Priority,
        WireFormat::Unset => WireFormat::Raw,
        other => other,
    };
    let priority = u32::from(facility) * 8 + u32::from(level);
    match format {
        WireFormat::Local | WireFormat::Rfc3164 | WireFormat::Rfc5424 | WireFormat::Priority => {
            out.push(b'<');
            number(out, priority, 1, b'0');
            out.push(b'>');
        }
        WireFormat::Timed | WireFormat::Short => {
            out.push(b'<');
            number(out, level.into(), 1, b'0');
            out.push(b'>');
        }
        WireFormat::Iso | WireFormat::Raw | WireFormat::Unset => {}
    }
    mark(out.len());
    match format {
        WireFormat::Local | WireFormat::Rfc3164 => legacy(out, meta.time, date, mark),
        WireFormat::Rfc5424 => {
            out.extend_from_slice(b"1 ");
            mark(out.len());
            if meta.time == b"-" {
                out.extend_from_slice(b"-");
                mark(out.len());
                out.push(b' ');
            } else {
                timestamp(out, meta.time, date, mark);
            }
        }
        WireFormat::Timed | WireFormat::Iso => timestamp(out, meta.time, date, mark),
        _ => {}
    }
    mark(out.len());
    match format {
        WireFormat::Rfc3164 => {
            if meta.host.is_empty() {
                out.extend_from_slice(b"localhost ");
                mark(out.len());
            } else {
                word(out, meta.host, mark);
            }
            tagged(out, meta, mark);
        }
        WireFormat::Local => tagged(out, meta, mark),
        WireFormat::Rfc5424 => {
            for text in [meta.host, meta.tag, meta.pid, meta.msgid, meta.structured] {
                word(out, text, mark);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date() -> Clock {
        // Sun, 06 Nov 1994 08:49:37 UTC
        Clock {
            seconds: 784_111_777,
            micros: 1234,
            local: crate::utc,
        }
    }

    fn header(format: WireFormat, host: Option<&[u8]>) -> String {
        let meta = Metadata {
            host: host.unwrap_or_default(),
            tag: b"haproxy",
            pid: b"7",
            structured: b"-",
            ..Metadata::default()
        };
        let mut out = Vec::new();
        build(&mut out, format, (16, 6), &meta, &date());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn every_format() {
        use WireFormat::*;
        assert_eq!(header(Unset, None), "<134>Nov  6 08:49:37 haproxy[7]: ");
        assert_eq!(
            header(Unset, Some(b"h")),
            "<134>Nov  6 08:49:37 h haproxy[7]: "
        );
        assert_eq!(
            header(Rfc3164, None),
            "<134>Nov  6 08:49:37 localhost haproxy[7]: "
        );
        assert_eq!(
            header(Rfc5424, None),
            "<134>1 1994-11-06T08:49:37.001234+00:00 - haproxy 7 - - "
        );
        assert_eq!(header(Priority, None), "<134>");
        assert_eq!(header(Short, None), "<6>");
        assert_eq!(header(Timed, None), "<6>1994-11-06T08:49:37.001234+00:00 ");
        assert_eq!(header(Iso, None), "1994-11-06T08:49:37.001234+00:00 ");
        assert_eq!(header(Raw, None), "");
    }

    #[test]
    fn headers_longer_than_the_datagram() {
        let meta = Metadata {
            tag: b"haproxy",
            pid: b"7",
            ..Metadata::default()
        };
        let cut_to = |limit| {
            let mut out = Vec::new();
            cut(
                &mut out,
                WireFormat::Rfc3164,
                (16, 6),
                &meta,
                &date(),
                limit,
            );
            String::from_utf8(out).unwrap()
        };
        assert_eq!(cut_to(5), "");
        // The part which ends at the limit is gone too.
        assert_eq!(cut_to(21), "<134>");
        assert_eq!(cut_to(22), "<134>Nov  6 08:49:37 ");
        assert_eq!(cut_to(40), "<134>Nov  6 08:49:37 localhost haproxy[");
    }

    #[test]
    fn a_date_is_made_anew_each_second() {
        let at = |seconds| {
            let mut out = Vec::new();
            now_legacy(&mut out, &Clock { seconds, ..date() });
            String::from_utf8(out).unwrap()
        };
        assert_eq!(at(784_111_777), "Nov  6 08:49:37 ");
        assert_eq!(at(784_111_777), "Nov  6 08:49:37 ");
        assert_eq!(at(784_111_778), "Nov  6 08:49:38 ");
        assert_eq!(at(784_111_777), "Nov  6 08:49:37 ");
    }

    #[test]
    fn dates_of_received_messages() {
        let built = |format, time: &[u8]| {
            let meta = Metadata {
                time,
                ..Metadata::default()
            };
            let mut out = Vec::new();
            build(&mut out, format, (16, 6), &meta, &date());
            String::from_utf8(out).unwrap()
        };
        use WireFormat::*;
        assert_eq!(
            built(Rfc3164, b"2026-10-06T01:02:03Z"),
            "<134>Oct  6 01:02:03 localhost "
        );
        assert_eq!(built(Iso, b"Oct  6 01:02:03"), "1994-10-06T01:02:03-00:00 ");
        assert_eq!(built(Iso, b"Dec  6 01:02:03"), "1993-12-06T01:02:03-00:00 ");
    }
}
