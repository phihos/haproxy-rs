//! Time and size values with unit suffixes, as the configuration writes them.

/// The unit a time value without suffix is in, and that the result is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeUnit {
    Micros,
    Millis,
    Seconds,
    Minutes,
    Hours,
    Days,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeError {
    /// The character at this offset is not acceptable there.
    Invalid(usize),
    /// The result is 2^31 or more.
    Overflow,
    /// A non-zero value rounded down to nothing.
    Underflow,
}

/// A parsed time which has not been taken yet: the value cannot be had without
/// saying where the warning goes.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct ParsedTime {
    value: Result<u32, TimeError>,
    warning: Option<Vec<u8>>,
}

impl ParsedTime {
    /// The value, after handing the warning to `warn`: C prints it while it
    /// parses, so also for a value which is then rejected. It has no line
    /// feed; whoever prints it adds one, as to any other message.
    pub fn value(self, warn: impl FnOnce(Vec<u8>)) -> Result<u32, TimeError> {
        if let Some(warning) = self.warning {
            warn(warning);
        }
        self.value
    }
}

fn digit(text: &[u8], i: usize) -> Option<u8> {
    text.get(i).filter(|c| c.is_ascii_digit()).map(|c| c - b'0')
}

/// `parse_time_err()`: digits followed by `us`, `ms`, `s`, `m`, `h`, `d` or
/// nothing, converted to `unit` and rounded up. Arithmetic wraps at 64 bits
/// as in C.
pub fn parse_time(text: &[u8], unit: TimeUnit) -> ParsedTime {
    let mut warning = None;
    ParsedTime {
        value: time_value(text, unit, &mut warning),
        warning,
    }
}

fn time_value(
    text: &[u8],
    unit: TimeUnit,
    warning: &mut Option<Vec<u8>>,
) -> Result<u32, TimeError> {
    if digit(text, 0).is_none() {
        return Err(TimeError::Invalid(0));
    }
    let (mut omult, mut odiv): (u64, u64) = match unit {
        TimeUnit::Micros => (1_000_000, 1),
        TimeUnit::Millis => (1000, 1),
        TimeUnit::Seconds => (1, 1),
        TimeUnit::Minutes => (1, 60),
        TimeUnit::Hours => (1, 3600),
        TimeUnit::Days => (1, 86400),
    };
    let mut i = 0;
    let mut value: u64 = 0;
    while let Some(d) = digit(text, i) {
        value = value.wrapping_mul(10).wrapping_add(u64::from(d));
        i += 1;
    }

    let at = |i: usize| text.get(i).copied().unwrap_or(0);
    let (mut imult, mut idiv): (u64, u64) = (1, 1);
    let mut has_unit = true;
    match at(i) {
        0 => {
            has_unit = false;
            (omult, odiv) = (1, 1);
        }
        b's' => {}
        b'u' => {
            if at(i + 1) != b's' {
                return Err(TimeError::Invalid(i));
            }
            idiv = 1_000_000;
            i += 1;
        }
        b'm' => {
            if at(i + 1) == b's' {
                idiv = 1000;
                i += 1;
            } else {
                imult = 60;
            }
        }
        b'h' => imult = 3600,
        b'd' => imult = 86400,
        _ => return Err(TimeError::Invalid(i)),
    }
    if has_unit && at(i + 1) != 0 {
        let mut w = b"unexpected character '".to_vec();
        w.push(at(i + 1));
        w.extend_from_slice(b"' after the timer value '");
        w.extend_from_slice(text.split(|&c| c == 0).next().unwrap_or(text));
        w.extend_from_slice(
            b"', only (us=microseconds,ms=milliseconds,s=seconds,m=minutes,h=hours,d=days) \
are supported. This will be reported as an error in next versions.",
        );
        *warning = Some(w);
    }

    // Reduce the fractions to stay away from overflows.
    if omult % idiv == 0 {
        (omult, idiv) = (omult / idiv, 1);
    }
    if idiv % omult == 0 {
        (idiv, omult) = (idiv / omult, 1);
    }
    if imult % odiv == 0 {
        (imult, odiv) = (imult / odiv, 1);
    }
    if odiv % imult == 0 {
        (odiv, imult) = (odiv / imult, 1);
    }
    let divisor = idiv * odiv;
    let result = value.wrapping_mul(imult * omult).wrapping_add(divisor - 1) / divisor;
    if result >= 0x8000_0000 {
        Err(TimeError::Overflow)
    } else if result == 0 && value != 0 {
        Err(TimeError::Underflow)
    } else {
        Ok(result as u32)
    }
}

/// Parses digits and one suffix among `shifts`, bounded by `max`. The error is
/// the offset of the character at fault.
fn parse_size(text: &[u8], max: u64, shifts: &[u8]) -> Result<u64, usize> {
    if digit(text, 0).is_none() {
        return Err(0);
    }
    let mut i = 0;
    let mut value: u64 = 0;
    while let Some(d) = digit(text, i) {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d)))
            .filter(|&v| v <= max)
            .ok_or(i)?;
        i += 1;
    }
    let suffix = text.get(i).copied().unwrap_or(0);
    if suffix != 0 {
        let rank = shifts
            .iter()
            .position(|&s| s == suffix.to_ascii_lowercase())
            .ok_or(i)?;
        let shift = 10 * (rank + 1);
        if value > max >> shift {
            return Err(i);
        }
        value <<= shift;
        if text.get(i + 1).is_some_and(|&c| c != 0) {
            return Err(i + 1);
        }
    }
    Ok(value)
}

/// `parse_size_ui()`: up to 32 bits, with `k`, `m` or `g`.
pub fn parse_size_u32(text: &[u8]) -> Result<u32, usize> {
    parse_size(text, u64::from(u32::MAX), b"kmg").map(|v| v as u32)
}

/// `parse_size_ull()`: up to 64 bits, with `k`, `m`, `g`, `t` or `p`.
pub fn parse_size_u64(text: &[u8]) -> Result<u64, usize> {
    parse_size(text, u64::MAX, b"kmgtp")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let t = |s: &[u8], u| parse_time(s, u).value;
        assert_eq!(t(b"10", TimeUnit::Millis), Ok(10));
        assert_eq!(t(b"10s", TimeUnit::Millis), Ok(10_000));
        assert_eq!(t(b"1us", TimeUnit::Millis), Ok(1));
        assert_eq!(t(b"90s", TimeUnit::Minutes), Ok(2));
        assert_eq!(t(b"2147483647", TimeUnit::Millis), Ok(2_147_483_647));
        assert_eq!(t(b"2147483648", TimeUnit::Millis), Err(TimeError::Overflow));
        assert_eq!(t(b"25d", TimeUnit::Millis), Err(TimeError::Overflow));
        assert_eq!(t(b"x", TimeUnit::Millis), Err(TimeError::Invalid(0)));
        assert_eq!(t(b"1x", TimeUnit::Millis), Err(TimeError::Invalid(1)));
        assert_eq!(t(b"1u", TimeUnit::Millis), Err(TimeError::Invalid(1)));
        let p = parse_time(b"1sx", TimeUnit::Millis);
        let mut warnings = Vec::new();
        assert_eq!(p.value(|w| warnings.push(w)), Ok(1000));
        assert!(
            warnings[0].starts_with(b"unexpected character 'x' after the timer value '1sx', only ")
        );
        assert!(warnings[0].ends_with(b"next versions."));
        assert!(parse_time(b"1ms", TimeUnit::Millis).warning.is_none());
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size_u32(b"16k"), Ok(16384));
        assert_eq!(parse_size_u32(b"4G"), Err(1));
        assert_eq!(parse_size_u32(b"4294967295"), Ok(u32::MAX));
        assert_eq!(parse_size_u32(b"4294967296"), Err(9));
        assert_eq!(parse_size_u32(b"1kk"), Err(2));
        assert_eq!(parse_size_u32(b"1t"), Err(1));
        assert_eq!(parse_size_u32(b""), Err(0));
        assert_eq!(parse_size_u64(b"1p"), Ok(1 << 50));
        assert_eq!(parse_size_u64(b"18446744073709551616"), Err(19));
    }
}
