//! Calendar times: the log date formats, HTTP dates and short durations.
//!
//! Local time depends on the system's time zone database, so it is converted
//! by the caller; everything here takes broken down times.

use std::fmt::Write;

pub const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const DAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// A broken down time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tm {
    /// The full year.
    pub year: i64,
    /// 0 to 11.
    pub month: u32,
    /// Day of the month, from 1.
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// 1 for Monday to 7 for Sunday as the date parsers count; [`gmtime`]
    /// counts Sunday as 0 like the C library. 0 also means unknown.
    pub weekday: u32,
}

/// Days from 1970-01-01 to the given date of the proleptic Gregorian calendar.
/// `month` counts from 0 and `day` from 1; out of range days carry over.
fn days_from_civil(year: i64, month: u32, day: i64) -> i64 {
    // Count years from March, so that the leap day ends them.
    let month = i64::from(month) + 1;
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468 + day - 1
}

/// `my_timegm()`: seconds since the epoch of a UTC time with a valid month.
///
/// C counts the days of the whole years in 32 unsigned bits, so a year before
/// 1970 gives a date far in the future.
pub fn timegm(tm: &Tm) -> i64 {
    let new_year = days_from_civil(tm.year, 0, 1);
    let in_year = days_from_civil(tm.year, tm.month, i64::from(tm.day)) - new_year;
    (i64::from(new_year as u32) + in_year) * 86400
        + i64::from(tm.hour) * 3600
        + i64::from(tm.minute) * 60
        + i64::from(tm.second)
}

/// The inverse of [`gmtime`], also before 1970.
fn seconds_since_epoch(tm: &Tm) -> i64 {
    days_from_civil(tm.year, tm.month, i64::from(tm.day)) * 86400
        + i64::from(tm.hour * 3600 + tm.minute * 60 + tm.second)
}

/// `gmtime()`.
pub fn gmtime(seconds: i64) -> Tm {
    let days = seconds.div_euclid(86400);
    let rest = seconds.rem_euclid(86400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 2 } else { mp - 10 } as u32;
    Tm {
        year: yoe + era * 400 + i64::from(month < 2),
        month,
        day,
        hour: rest / 3600,
        minute: rest / 60 % 60,
        second: rest % 60,
        weekday: (days + 4).rem_euclid(7) as u32,
    }
}

/// The offset of local time from UTC as `+hhmm`, from both forms of the same
/// instant (`get_gmt_offset()`).
pub fn gmt_offset(local: &Tm, utc: &Tm) -> String {
    String::from_utf8_lossy(&gmt_offset_bytes(local, utc)).into_owned()
}

/// [`gmt_offset`] without allocating, for the headers of the log lines.
pub fn gmt_offset_bytes(local: &Tm, utc: &Tm) -> [u8; 5] {
    let diff = seconds_since_epoch(local) - seconds_since_epoch(utc);
    let minutes = (diff.unsigned_abs() % 86400 / 60) as u32;
    let mut offset = [if diff < 0 { b'-' } else { b'+' }; 5];
    two_digits(&mut offset, 1, minutes / 60);
    two_digits(&mut offset, 3, minutes % 60);
    offset
}

/// Writes `n`'s last two digits at `at`.
fn two_digits(out: &mut [u8], at: usize, n: u32) {
    out[at] = b'0' + (n / 10 % 10) as u8;
    out[at + 1] = b'0' + (n % 10) as u8;
}

/// The `dd/Mon/yyyy:hh:mm:ss` of the log dates at the start of `N` bytes, the
/// others zero. `None` for a year that does not have four digits. Once or
/// more for every log line: without the formatter and without allocating.
fn log_date<const N: usize>(tm: &Tm) -> Option<[u8; N]> {
    let month = MONTHS.get(tm.month as usize)?;
    if !(0..=9999).contains(&tm.year) {
        return None;
    }
    let mut date = [0; N];
    two_digits(&mut date, 0, tm.day);
    date[2] = b'/';
    date[3..6].copy_from_slice(month.as_bytes());
    date[6] = b'/';
    two_digits(&mut date, 7, (tm.year / 100) as u32);
    two_digits(&mut date, 9, (tm.year % 100) as u32);
    for (at, part) in [(11, tm.hour), (14, tm.minute), (17, tm.second)] {
        date[at] = b':';
        two_digits(&mut date, at + 1, part);
    }
    Some(date)
}

/// [`log_date_millis`] as bytes, for the log lines.
pub fn log_date_millis_bytes(tm: &Tm, micros: u32) -> Option<[u8; 24]> {
    let mut date: [u8; 24] = log_date(tm)?;
    let millis = micros / 1000 % 1000;
    date[20] = b'.';
    date[21] = b'0' + (millis / 100) as u8;
    two_digits(&mut date, 22, millis);
    Some(date)
}

/// [`log_date_utc`] as bytes, for the log lines.
pub fn log_date_utc_bytes(tm: &Tm) -> Option<[u8; 26]> {
    let mut date: [u8; 26] = log_date(tm)?;
    date[20..].copy_from_slice(b" +0000");
    Some(date)
}

/// A date made above, which is ASCII.
fn text(date: &[u8]) -> Option<String> {
    String::from_utf8(date.to_vec()).ok()
}

/// `date2str_log()`: the date of `%t`, with milliseconds.
pub fn log_date_millis(tm: &Tm, micros: u32) -> Option<String> {
    text(&log_date_millis_bytes(tm, micros)?)
}

/// `gmt2str_log()`: the date of `%T`.
pub fn log_date_utc(tm: &Tm) -> Option<String> {
    text(&log_date_utc_bytes(tm)?)
}

/// `localdate2str_log()`: the date of `%Tl`, with the zone's offset.
pub fn log_date_local(tm: &Tm, offset: &str) -> Option<String> {
    let date = text(&log_date::<20>(tm)?)?;
    Some(format!("{date} {offset}"))
}

/// What is left of a date being parsed.
struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn literal(&mut self, text: &[u8]) -> Option<()> {
        self.0 = self.0.strip_prefix(text)?;
        Some(())
    }

    fn digits(&mut self, count: usize) -> Option<u32> {
        let mut value = 0;
        for _ in 0..count {
            let (&c, rest) = self.0.split_first()?;
            if !c.is_ascii_digit() {
                return None;
            }
            value = value * 10 + u32::from(c - b'0');
            self.0 = rest;
        }
        Some(value)
    }

    /// The position in `names` of the three letter name that comes next.
    fn name(&mut self, names: &[&str]) -> Option<u32> {
        let found = names
            .iter()
            .position(|n| self.0.starts_with(&n.as_bytes()[..3]))?;
        self.0 = &self.0[3..];
        Some(found as u32)
    }

    fn time(&mut self, tm: &mut Tm) -> Option<()> {
        tm.hour = self.digits(2)?;
        self.literal(b":")?;
        tm.minute = self.digits(2)?;
        self.literal(b":")?;
        tm.second = self.digits(2)?;
        Some(())
    }
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`.
fn imf_date(mut text: Cursor<'_>) -> Option<Tm> {
    let mut tm = Tm {
        weekday: text.name(&DAYS)? + 1,
        ..Tm::default()
    };
    text.literal(b", ")?;
    tm.day = text.digits(2)?;
    text.literal(b" ")?;
    tm.month = text.name(&MONTHS)?;
    text.literal(b" ")?;
    tm.year = i64::from(text.digits(4)?);
    text.literal(b" ")?;
    text.time(&mut tm)?;
    text.literal(b" GMT")?;
    Some(tm)
}

/// `Sunday, 06-Nov-94 08:49:37 GMT`, also with a four digit year.
fn rfc850_date(mut text: Cursor<'_>) -> Option<Tm> {
    let day = DAYS.iter().position(|d| text.0.starts_with(d.as_bytes()))?;
    text.0 = &text.0[DAYS[day].len()..];
    let mut tm = Tm {
        weekday: day as u32 + 1,
        ..Tm::default()
    };
    text.literal(b", ")?;
    tm.day = text.digits(2)?;
    text.literal(b"-")?;
    tm.month = text.name(&MONTHS)?;
    text.literal(b"-")?;
    let short = i64::from(text.digits(2)?);
    if text.literal(b" ").is_some() {
        // Two digit years up to 60 are in this century.
        tm.year = 1900 + short + if short <= 60 { 100 } else { 0 };
    } else {
        tm.year = short * 100 + i64::from(text.digits(2)?);
        text.literal(b" ")?;
    }
    text.time(&mut tm)?;
    text.literal(b" GMT")?;
    Some(tm)
}

/// `Sun Nov  6 08:49:37 1994`.
fn asctime_date(mut text: Cursor<'_>) -> Option<Tm> {
    let mut tm = Tm {
        weekday: text.name(&DAYS)? + 1,
        ..Tm::default()
    };
    text.literal(b" ")?;
    tm.month = text.name(&MONTHS)?;
    text.literal(b" ")?;
    tm.day = match text.literal(b" ") {
        Some(()) => text.digits(1)?,
        None => text.digits(2)?,
    };
    text.literal(b" ")?;
    text.time(&mut tm)?;
    text.literal(b" ")?;
    tm.year = i64::from(text.digits(4)?);
    Some(tm)
}

/// `parse_imf_date()`, `parse_rfc850_date()` and `parse_asctime_date()`: one form only.
pub fn parse_imf_date(text: &[u8]) -> Option<Tm> {
    imf_date(Cursor(text))
}

pub fn parse_rfc850_date(text: &[u8]) -> Option<Tm> {
    rfc850_date(Cursor(text))
}

pub fn parse_asctime_date(text: &[u8]) -> Option<Tm> {
    asctime_date(Cursor(text))
}

/// `parse_http_date()`: any of the three forms of RFC 7231, in UTC. Anything
/// may follow. Numbers are not checked against the calendar.
pub fn parse_http_date(text: &[u8]) -> Option<Tm> {
    imf_date(Cursor(text))
        .or_else(|| rfc850_date(Cursor(text)))
        .or_else(|| asctime_date(Cursor(text)))
}

/// `human_time()`: the two largest units, such as `1d2h` or `3m4s`. `?` if
/// negative.
pub fn human_time(value: i32, per_second: i16) -> String {
    if value < 0 || per_second <= 0 {
        return "?".to_owned();
    }
    let t = value / i32::from(per_second);
    let mut out = String::new();
    let mut left = 2;
    for (amount, unit) in [
        (t / 86400, 'd'),
        (t % 86400 / 3600, 'h'),
        (t % 3600 / 60, 'm'),
    ] {
        if left > 0 && amount > 0 {
            let _ = write!(out, "{amount}{unit}");
            left -= 1;
        }
    }
    if (left > 0 && t % 60 != 0) || t == 0 {
        let _ = write!(out, "{}s", t % 60);
    }
    out
}

/// `print_time_short()`: nanoseconds in seven characters.
pub fn short_time(nanos: u64) -> String {
    let mut value = nanos as f64;
    let unit = 'unit: {
        if value <= 0.0 {
            break 'unit "   -   ";
        }
        for (unit, per_next) in [
            ("ns", 1000.0),
            ("us", 1000.0),
            ("ms", 1000.0),
            ("s ", 60.0),
            ("m ", 60.0),
            ("h ", 24.0),
            ("d ", 365.0),
            ("yr", 1000.0),
        ] {
            if value < per_next {
                break 'unit unit;
            }
            value /= per_next;
        }
        value = 0.0;
        "  inf  "
    };
    if value <= 0.0 {
        format!("{unit:>7}")
    } else if value < 10.0 {
        format!("{value:1.3}{unit}")
    } else if value < 100.0 {
        format!("{value:2.2}{unit}")
    } else {
        format!("{value:3.1}{unit}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: Tm = Tm {
        year: 1994,
        month: 10,
        day: 6,
        hour: 8,
        minute: 49,
        second: 37,
        weekday: 7,
    };

    #[test]
    fn http_dates() {
        for text in [
            &b"Sun, 06 Nov 1994 08:49:37 GMT"[..],
            b"Sunday, 06-Nov-94 08:49:37 GMT trailing",
            b"Sunday, 06-Nov-1994 08:49:37 GMT",
            b"Sun Nov  6 08:49:37 1994",
            b"Sun Nov 06 08:49:37 1994",
        ] {
            assert_eq!(parse_http_date(text), Some(SAMPLE), "{text:?}");
        }
        assert_eq!(parse_http_date(b"Sun, 6 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(parse_http_date(b"sun, 06 Nov 1994 08:49:37 GMT"), None);
        let tm = parse_http_date(b"Monday, 01-Jan-60 00:00:00 GMT").unwrap();
        assert_eq!(tm.year, 2060);
    }

    #[test]
    fn calendar() {
        assert_eq!(timegm(&SAMPLE), 784_111_777);
        assert_eq!(
            gmtime(784_111_777),
            Tm {
                weekday: 0,
                ..SAMPLE
            }
        );
        assert_eq!(gmtime(-1).year, 1969);
        assert!(timegm(&gmtime(-1)) > 1 << 40);
        for s in (-100_000_000_000..100_000_000_000).step_by(999_999_937) {
            assert_eq!(seconds_since_epoch(&gmtime(s)), s);
        }
    }

    #[test]
    fn log_dates() {
        assert_eq!(
            log_date_millis(&SAMPLE, 12_345).unwrap(),
            "06/Nov/1994:08:49:37.012"
        );
        assert_eq!(log_date_utc(&SAMPLE).unwrap(), "06/Nov/1994:08:49:37 +0000");
        let utc = Tm { hour: 14, ..SAMPLE };
        let offset = gmt_offset(&SAMPLE, &utc);
        assert_eq!(offset, "-0600");
        assert!(
            log_date_local(&SAMPLE, &offset)
                .unwrap()
                .ends_with(" -0600")
        );
    }

    #[test]
    fn durations() {
        assert_eq!(human_time(0, 1), "0s");
        assert_eq!(human_time(90_061, 1), "1d1h");
        assert_eq!(human_time(86_401, 1), "1d1s");
        assert_eq!(human_time(5000, 1000), "5s");
        assert_eq!(human_time(-1, 1), "?");
        assert_eq!(short_time(0), "   -   ");
        assert_eq!(short_time(1), "1.000ns");
        assert_eq!(short_time(12_345), "12.35us");
        assert_eq!(short_time(u64::MAX), "584.9yr");
    }
}
