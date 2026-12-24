//! The headers of the syslog formats. C: log.c: build_log_header

use std::io::Write as _;

use hap_config::proxy::logging::WireFormat;
use hap_core::time::gmt_offset;
use hap_sample::LocalTime;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// What a header says besides the priority and the date.
pub(super) struct Metadata<'a> {
    /// `log-send-hostname`
    pub host: Option<&'a [u8]>,
    pub tag: &'a [u8],
    pub pid: u32,
    /// The structured data of RFC 5424.
    pub structured: &'a [u8],
}

/// The current date as headers need it.
pub(super) struct Date {
    pub local: LocalTime,
    pub micros: u32,
}

/// `timeofday_as_iso_us()`
fn iso(out: &mut Vec<u8>, date: &Date) {
    let tm = &date.local.tm;
    let utc = hap_core::time::gmtime(date.local.seconds);
    let offset = gmt_offset(tm, &utc);
    let (hours, minutes) = offset.split_at(offset.len().min(3));
    // writing to a `Vec` cannot fail
    let _ = write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}{hours}:{minutes} ",
        tm.year,
        tm.month + 1,
        tm.day,
        tm.hour,
        tm.minute,
        tm.second,
        date.micros
    );
}

/// `Jan  1 00:00:00 `
fn legacy(out: &mut Vec<u8>, date: &Date) {
    let tm = &date.local.tm;
    let month = MONTHS.get(tm.month as usize).copied().unwrap_or("Jan");
    let _ = write!(
        out,
        "{month} {:2} {:02}:{:02}:{:02} ",
        tm.day, tm.hour, tm.minute, tm.second
    );
}

/// Appends the header of a message of `level` from `facility` in `format` to
/// `out`. Without a format it is the one for a local syslog server, or that of
/// RFC 3164 if there is a host name to send.
pub(super) fn build(
    out: &mut Vec<u8>,
    format: WireFormat,
    (facility, level): (u8, u8),
    meta: &Metadata<'_>,
    date: &Date,
) {
    let format = match format {
        WireFormat::Unset if meta.host.is_some() => WireFormat::Rfc3164,
        WireFormat::Unset => WireFormat::Local,
        other => other,
    };
    let priority = u32::from(facility) * 8 + u32::from(level);
    match format {
        WireFormat::Local
        | WireFormat::Rfc3164
        | WireFormat::Rfc5424
        | WireFormat::Priority
        | WireFormat::Unset => {
            let _ = write!(out, "<{priority}>");
        }
        WireFormat::Timed | WireFormat::Short => {
            let _ = write!(out, "<{level}>");
        }
        WireFormat::Iso | WireFormat::Raw => {}
    }
    match format {
        WireFormat::Local | WireFormat::Rfc3164 => legacy(out, date),
        WireFormat::Rfc5424 => {
            out.extend_from_slice(b"1 ");
            iso(out, date);
        }
        WireFormat::Timed | WireFormat::Iso => iso(out, date),
        _ => {}
    }
    let word = |out: &mut Vec<u8>, text: &[u8]| {
        out.extend_from_slice(if text.is_empty() { b"-" } else { text });
        out.push(b' ');
    };
    let tagged = |out: &mut Vec<u8>| {
        out.extend_from_slice(meta.tag);
        let _ = write!(out, "[{}]: ", meta.pid);
    };
    match format {
        WireFormat::Rfc3164 => {
            word(out, meta.host.unwrap_or(b"localhost"));
            if !meta.tag.is_empty() {
                tagged(out);
            }
        }
        WireFormat::Local if !meta.tag.is_empty() => tagged(out),
        WireFormat::Rfc5424 => {
            word(out, meta.host.unwrap_or_default());
            word(out, meta.tag);
            let _ = write!(out, "{} ", meta.pid);
            word(out, b"");
            // Trailing spaces of the structured data are dropped.
            let end = meta.structured.iter().rposition(|&c| c != b' ');
            word(out, &meta.structured[..end.map_or(0, |at| at + 1)]);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date() -> Date {
        // Sun, 06 Nov 1994 08:49:37 UTC
        Date {
            local: crate::utc(784_111_777),
            micros: 1234,
        }
    }

    fn header(format: WireFormat, host: Option<&[u8]>) -> String {
        let meta = Metadata {
            host,
            tag: b"haproxy",
            pid: 7,
            structured: b"- ",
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
}
