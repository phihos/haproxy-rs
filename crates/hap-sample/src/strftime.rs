//! `strftime()` as glibc does it in the C locale, with the `%N` HAProxy adds for
//! the millisecond and microsecond converters.

use crate::context::LocalTime;
use hap_core::time::Tm;

const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// Day of the year from 0 and day of the week from Sunday, as `gmtime` fills
/// them.
fn yday_wday(tm: &Tm) -> (i64, i64) {
    // There is no day 0: all of C's `struct tm` is zero.
    if tm.day == 0 {
        return (0, 0);
    }
    const BEFORE: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let month = tm.month.min(11) as usize;
    let yday = BEFORE[month] + i64::from(tm.day) - 1 + i64::from(month > 1 && leap(tm.year));
    let prior = tm.year - 1;
    let jan1 = (1 + prior * 365 + prior.div_euclid(4) - prior.div_euclid(100)
        + prior.div_euclid(400))
    .rem_euclid(7);
    (yday, (jan1 + yday).rem_euclid(7))
}

/// ISO 8601 week number and the year it belongs to.
fn iso_week(year: i64, yday: i64, wday: i64) -> (i64, i64) {
    // Days from the Monday of week 1 to `yday`.
    let days = |yday: i64| yday - (yday - wday + 382).rem_euclid(7) + 3;
    let year_len = |y: i64| 365 + i64::from(leap(y));
    let mut week = days(yday);
    let mut iso_year = year;
    if week < 0 {
        iso_year -= 1;
        week = days(yday + year_len(iso_year));
    } else {
        let next = days(yday - year_len(year));
        if next >= 0 {
            iso_year += 1;
            week = next;
        }
    }
    (week / 7 + 1, iso_year)
}

struct Spec {
    pad: Option<u8>,
    upper: bool,
    swap: bool,
    width: usize,
}

struct Out {
    bytes: Vec<u8>,
    limit: usize,
}

impl Out {
    /// Appends a field, or fails when the result would not fit.
    fn put(&mut self, text: &[u8], width: usize, pad: u8) -> Option<()> {
        let fill = width.saturating_sub(text.len());
        if self.bytes.len() + fill + text.len() >= self.limit {
            return None;
        }
        self.bytes.resize(self.bytes.len() + fill, pad);
        self.bytes.extend_from_slice(text);
        Some(())
    }

    fn text(&mut self, text: &[u8], spec: &Spec) -> Option<()> {
        let from = self.bytes.len();
        self.put(
            text,
            spec.width,
            spec.pad.filter(|&p| p == b'0').unwrap_or(b' '),
        )?;
        let written = &mut self.bytes[from..];
        if spec.upper {
            written.make_ascii_uppercase();
        } else if spec.swap {
            written.make_ascii_lowercase();
        }
        Some(())
    }

    /// A number of at least `digits` digits.
    fn number(&mut self, value: i64, digits: usize, default_pad: u8, spec: &Spec) -> Option<()> {
        let pad = spec.pad.unwrap_or(default_pad);
        let digits = digits.max(spec.width);
        let negative = value < 0;
        let mut room = [0; 20];
        let mut at = room.len();
        let mut rest = value.unsigned_abs();
        loop {
            at -= 1;
            room[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        let magnitude = &room[at..];
        let sign: &[u8] = if negative { b"-" } else { b"" };
        let length = magnitude.len() + sign.len();
        // Without padding the field's width is filled as for a text.
        let (fill, before) = match pad {
            b'-' => (spec.width.saturating_sub(length), Some(b' ')),
            b'0' => (digits.saturating_sub(length), None),
            b' ' | b'_' => (digits.saturating_sub(length), Some(b' ')),
            _ => (0, None),
        };
        if self.bytes.len() + fill + length >= self.limit {
            return None;
        }
        if let Some(space) = before {
            self.bytes.resize(self.bytes.len() + fill, space);
        }
        self.bytes.extend_from_slice(sign);
        if pad == b'0' {
            self.bytes.resize(self.bytes.len() + fill, b'0');
        }
        self.bytes.extend_from_slice(magnitude);
        Some(())
    }
}

fn format_into(out: &mut Out, format: &[u8], time: &LocalTime) -> Option<()> {
    let tm = &time.tm;
    let (yday, wday) = yday_wday(tm);
    let hour12 = match tm.hour % 12 {
        0 => 12,
        h => h,
    };
    let day_name = DAYS[wday as usize % 7].as_bytes();
    let month_name = MONTHS[tm.month.min(11) as usize].as_bytes();
    let mut i = 0;
    while i < format.len() {
        if format[i] != b'%' {
            out.put(&format[i..=i], 0, b' ')?;
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        let mut spec = Spec {
            pad: None,
            upper: false,
            swap: false,
            width: 0,
        };
        while let Some(&c) = format.get(i) {
            match c {
                b'_' | b'-' | b'0' => spec.pad = Some(c),
                b'^' => spec.upper = true,
                b'#' => spec.swap = true,
                _ => break,
            }
            i += 1;
        }
        while let Some(&c) = format.get(i).filter(|c| c.is_ascii_digit()) {
            spec.width = (spec.width * 10 + usize::from(c - b'0')).min(out.limit);
            i += 1;
        }
        let modifier = format.get(i).copied().filter(|&c| c == b'E' || c == b'O');
        i += usize::from(modifier.is_some());
        let conversion = format.get(i).copied().unwrap_or(0);
        i += 1;
        let composite: Option<&[u8]> = match conversion {
            b'c' => Some(b"%a %b %e %H:%M:%S %Y"),
            b'D' | b'x' => Some(b"%m/%d/%y"),
            b'F' => Some(b"%Y-%m-%d"),
            b'r' => Some(b"%I:%M:%S %p"),
            b'R' => Some(b"%H:%M"),
            b'T' | b'X' => Some(b"%H:%M:%S"),
            _ => None,
        };
        if let Some(sub) = composite {
            let mut inner = Out {
                bytes: Vec::new(),
                limit: out.limit,
            };
            format_into(&mut inner, sub, time)?;
            out.text(&inner.bytes, &spec)?;
            continue;
        }
        match conversion {
            b'a' | b'A' | b'b' | b'h' | b'B' => {
                let name = match conversion {
                    b'a' => &day_name[..3],
                    b'A' => day_name,
                    b'B' => month_name,
                    _ => &month_name[..3],
                };
                spec.upper |= spec.swap;
                spec.swap = false;
                out.text(name, &spec)?;
            }
            b'p' | b'P' => {
                let name: &[u8] = if tm.hour >= 12 { b"PM" } else { b"AM" };
                if conversion == b'P' || spec.swap {
                    spec.swap = true;
                    spec.upper = false;
                }
                out.text(name, &spec)?;
            }
            b'C' => out.number(tm.year.div_euclid(100), 1, b'0', &spec)?,
            b'd' => out.number(tm.day.into(), 2, b'0', &spec)?,
            b'e' => out.number(tm.day.into(), 2, b' ', &spec)?,
            b'g' | b'G' | b'V' => {
                let (week, year) = iso_week(tm.year, yday, wday);
                match conversion {
                    b'V' => out.number(week, 2, b'0', &spec)?,
                    b'g' => out.number(year.rem_euclid(100), 2, b'0', &spec)?,
                    _ => out.number(year, 1, b'0', &spec)?,
                }
            }
            b'H' => out.number(tm.hour.into(), 2, b'0', &spec)?,
            b'I' => out.number(hour12.into(), 2, b'0', &spec)?,
            b'j' => out.number(yday + 1, 3, b'0', &spec)?,
            b'k' => out.number(tm.hour.into(), 2, b' ', &spec)?,
            b'l' => out.number(hour12.into(), 2, b' ', &spec)?,
            b'm' => out.number(i64::from(tm.month) + 1, 2, b'0', &spec)?,
            b'M' => out.number(tm.minute.into(), 2, b'0', &spec)?,
            b'n' => out.text(b"\n", &spec)?,
            b't' => out.text(b"\t", &spec)?,
            b'%' => out.put(b"%", 0, b' ')?,
            b's' => out.number(time.seconds, 1, b'0', &spec)?,
            b'S' => out.number(tm.second.into(), 2, b'0', &spec)?,
            b'u' => out.number((wday + 6) % 7 + 1, 1, b'0', &spec)?,
            b'w' => out.number(wday, 1, b'0', &spec)?,
            b'U' => out.number((yday + 7 - wday) / 7, 2, b'0', &spec)?,
            b'W' => out.number((yday + 7 - (wday + 6) % 7) / 7, 2, b'0', &spec)?,
            b'y' => out.number(tm.year.rem_euclid(100), 2, b'0', &spec)?,
            b'Y' => out.number(tm.year, 1, b'0', &spec)?,
            b'z' => {
                let sign = if time.offset < 0 { '-' } else { '+' };
                let minutes = time.offset.unsigned_abs() / 60;
                let value = minutes / 60 * 100 + minutes % 60;
                out.put(format!("{sign}{value:04}").as_bytes(), spec.width, b' ')?;
            }
            b'Z' => out.text(time.zone.as_bytes(), &spec)?,
            // Unknown conversions are copied.
            _ => out.put(&format[start..i.min(format.len())], 0, b' ')?,
        }
    }
    Some(())
}

/// Formats `time`. Empty if the result does not fit in `size` bytes with its
/// terminating zero.
pub fn strftime(format: &[u8], time: &LocalTime, size: usize) -> Vec<u8> {
    let format = format.split(|&c| c == 0).next().unwrap_or_default();
    let mut out = Out {
        // What a date takes, at once.
        bytes: Vec::with_capacity(size.min(48)),
        limit: size,
    };
    match format_into(&mut out, format, time) {
        Some(()) => out.bytes,
        None => Vec::new(),
    }
}

/// Replaces `%N` and `%<width>N` with the fraction of the second, at most nine
/// digits. C: conv_time_common. `None` if the format gets too long.
pub fn expand_nanos(format: &[u8], nanos: u64, size: usize) -> Option<Vec<u8>> {
    let mut digits = format!("{nanos:09}").into_bytes();
    digits.truncate(9);
    let mut out = Vec::new();
    let mut rest = format;
    let mut replaced = false;
    // C: lookup_convspec_N: any other conversion restarts the search after it.
    let mut scan = 0;
    while let Some(at) = rest[scan..]
        .iter()
        .position(|&c| c == b'%')
        .map(|i| scan + i)
    {
        let mut end = at + 1;
        while rest.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
        }
        if rest.get(end) != Some(&b'N') {
            if end >= rest.len() {
                break;
            }
            scan = end;
            continue;
        }
        let width = if end == at + 1 {
            9
        } else {
            (hap_core::number::read_uint(&rest[at + 1..end]).0 as usize).min(9)
        };
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(&digits[..width]);
        replaced = true;
        rest = &rest[end + 1..];
        scan = 0;
        if out.len() >= size {
            return None;
        }
    }
    if !replaced {
        return Some(format.to_vec());
    }
    out.extend_from_slice(rest);
    (out.len() < size).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> LocalTime {
        LocalTime {
            tm: hap_core::time::gmtime(seconds),
            seconds,
            offset: 0,
            zone: "GMT".into(),
        }
    }

    #[test]
    fn conversions() {
        let run = |f: &str, t: i64| {
            String::from_utf8(strftime(f.as_bytes(), &at(t), 1024)).unwrap_or_default()
        };
        assert_eq!(
            run("%Y-%m-%d %H:%M:%S %a %A %b %B %j %z %Z %s", 1_234_567_890),
            "2009-02-13 23:31:30 Fri Friday Feb February 044 +0000 GMT 1234567890"
        );
        assert_eq!(
            run("%e|%-d|%_m|%5Y|%^a|%#p|%P|%q|%", 0),
            " 1|1| 1|01970|THU|am|am|%q|%"
        );
        assert_eq!(run("%G-W%V-%u %U %W", 1_704_067_199), "2023-W52-7 53 52");
        assert_eq!(strftime(b"%Y", &at(0), 4), b"");
    }

    #[test]
    fn nanoseconds() {
        let e = |f: &str| expand_nanos(f.as_bytes(), 12_345_678, 100);
        assert_eq!(e("%S.%3N %N"), Some(b"%S.012 012345678".to_vec()));
        // C looks again from the second `%`.
        assert_eq!(e("%%N %12N"), Some(b"%012345678 012345678".to_vec()));
    }
}
