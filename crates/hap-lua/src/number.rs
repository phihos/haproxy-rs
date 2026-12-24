//! Conversions between numbers and their text forms, as Lua does them.

use crate::value::Value;

/// `isspace` of the C locale.
pub fn is_space(c: u8) -> bool {
    matches!(c, b' ' | 0x09..=0x0d)
}

fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| !is_space(c)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&c| !is_space(c))
        .map_or(start, |p| p + 1);
    &s[start..end]
}

fn hex_digit(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

fn sign(s: &[u8]) -> (bool, &[u8]) {
    match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    }
}

fn hex_prefix(s: &[u8]) -> Option<&[u8]> {
    match s {
        [b'0', b'x' | b'X', rest @ ..] => Some(rest),
        _ => None,
    }
}

/// An integer numeral. Decimal numerals that do not fit are rejected, hexadecimal ones wrap around.
pub fn str_to_int(s: &[u8]) -> Option<i64> {
    let (neg, s) = sign(trim(s));
    let mut a: u64 = 0;
    if let Some(digits) = hex_prefix(s) {
        if digits.is_empty() {
            return None;
        }
        for &c in digits {
            a = a.wrapping_mul(16).wrapping_add(u64::from(hex_digit(c)?));
        }
    } else {
        if s.is_empty() {
            return None;
        }
        for &c in s {
            if !c.is_ascii_digit() {
                return None;
            }
            a = a.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
        }
        if a > i64::MAX as u64 + u64::from(neg) {
            return None;
        }
    }
    Some(if neg { a.wrapping_neg() } else { a } as i64)
}

/// A hexadecimal float without its `0x` prefix, rounded to nearest even as `strtod` does.
fn hex_float(s: &[u8]) -> Option<f64> {
    let mut mantissa: u64 = 0;
    let mut exponent: i64 = 0;
    let mut sticky = false;
    let mut digits = 0;
    let mut dot = false;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c == b'.' && !dot {
            dot = true;
        } else if let Some(d) = hex_digit(c) {
            digits += 1;
            if mantissa >> 60 == 0 {
                mantissa = mantissa * 16 + u64::from(d);
                if dot {
                    exponent -= 4;
                }
            } else {
                sticky |= d != 0;
                if !dot {
                    exponent += 4;
                }
            }
        } else {
            break;
        }
        i += 1;
    }
    if digits == 0 {
        return None;
    }
    if i < s.len() && (s[i] | 0x20) == b'p' {
        let (neg, rest) = sign(&s[i + 1..]);
        if rest.is_empty() || !rest.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let e = rest.iter().fold(0i64, |e, &c| {
            (e.saturating_mul(10) + i64::from(c - b'0')).min(1 << 40)
        });
        exponent += if neg { -e } else { e };
        i = s.len();
    }
    if i != s.len() {
        return None;
    }
    if mantissa == 0 {
        return Some(0.0);
    }
    // Normalise to 64 significant bits, then round to what the result can hold.
    let shift = mantissa.leading_zeros();
    mantissa <<= shift;
    exponent -= i64::from(shift);
    let top = exponent + 63;
    if top > 1023 {
        return Some(f64::INFINITY);
    }
    let keep: i64 = if top >= -1022 { 53 } else { 53 - (-1022 - top) };
    if keep < 0 {
        return Some(0.0);
    }
    let drop = 64 - keep as u32;
    let (mut kept, rest) = if drop == 64 {
        (0, mantissa)
    } else {
        (mantissa >> drop, mantissa << (64 - drop))
    };
    let half = 1u64 << 63;
    if rest > half || (rest == half && (sticky || kept & 1 == 1)) {
        kept += 1;
    }
    let mut value = kept as f64;
    let mut e = exponent + i64::from(drop);
    while e > 0 {
        let step = e.min(1000);
        value *= 2f64.powi(step as i32);
        e -= step;
    }
    while e < 0 {
        let step = (-e).min(1000);
        value /= 2f64.powi(step as i32);
        e += step;
    }
    Some(value)
}

fn is_decimal_float(s: &[u8]) -> bool {
    let digits = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
    let mut i = digits(s);
    let mut any = i > 0;
    if s.get(i) == Some(&b'.') {
        let n = digits(&s[i + 1..]);
        any |= n > 0;
        i += 1 + n;
    }
    if !any {
        return false;
    }
    if matches!(s.get(i), Some(b'e' | b'E')) {
        let (_, rest) = sign(&s[i + 1..]);
        let n = digits(rest);
        return n > 0 && n == rest.len();
    }
    i == s.len()
}

/// A float numeral. `inf` and `nan` are not numerals.
pub fn str_to_float(s: &[u8]) -> Option<f64> {
    let (neg, s) = sign(trim(s));
    let value = if let Some(digits) = hex_prefix(s) {
        hex_float(digits)?
    } else if is_decimal_float(s) {
        std::str::from_utf8(s).ok()?.parse().ok()?
    } else {
        return None;
    };
    Some(if neg { -value } else { value })
}

/// What `tonumber` makes of a string: an integer if it can be one, else a float.
pub fn str_to_number(s: &[u8]) -> Option<Value> {
    str_to_int(s)
        .map(Value::Int)
        .or_else(|| str_to_float(s).map(Value::Float))
}

/// `printf("%.*g")`.
pub fn format_g(x: f64, precision: usize) -> String {
    if x.is_nan() {
        return if x.is_sign_negative() { "-nan" } else { "nan" }.to_string();
    }
    if x.is_infinite() {
        return if x < 0.0 { "-inf" } else { "inf" }.to_string();
    }
    let precision = precision.max(1);
    let scientific = format!("{:.*e}", precision - 1, x);
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i64 = exponent.parse().unwrap_or(0);
    let strip = |s: &str| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s.to_string()
        }
    };
    if exponent < -4 || exponent >= precision as i64 {
        let sign = if exponent < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", strip(mantissa), exponent.unsigned_abs())
    } else {
        let decimals = (precision as i64 - 1 - exponent) as usize;
        strip(&format!("{x:.decimals$}"))
    }
}

/// The text of a float: `%.14g`, with `.0` added when it would look like an integer.
pub fn float_to_string(x: f64) -> String {
    let mut s = format_g(x, 14);
    if s.bytes().all(|c| c == b'-' || c.is_ascii_digit()) {
        s.push_str(".0");
    }
    s
}

/// The float as an integer, if it has an exact one.
pub fn float_to_int(f: f64) -> Option<i64> {
    (f.floor() == f && in_int_range(f)).then_some(f as i64)
}

pub fn in_int_range(f: f64) -> bool {
    f >= i64::MIN as f64 && f < -(i64::MIN as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numerals() {
        assert_eq!(str_to_number(b" 10 "), Some(Value::Int(10)));
        assert_eq!(str_to_number(b"0x10"), Some(Value::Int(16)));
        assert_eq!(str_to_number(b"0xffffffffffffffff"), Some(Value::Int(-1)));
        assert_eq!(
            str_to_number(b"-9223372036854775808"),
            Some(Value::Int(i64::MIN))
        );
        assert_eq!(
            str_to_number(b"9223372036854775808"),
            Some(Value::Float(2f64.powi(63)))
        );
        assert_eq!(str_to_number(b"3."), Some(Value::Float(3.0)));
        assert_eq!(str_to_number(b".5e1"), Some(Value::Float(5.0)));
        assert_eq!(str_to_number(b"0x1.8p1"), Some(Value::Float(3.0)));
        assert_eq!(str_to_number(b"0x.1"), Some(Value::Float(0.0625)));
        for bad in [
            &b""[..],
            b".",
            b"inf",
            b"nan",
            b"1e",
            b"0x",
            b"1 2",
            b"e1",
            b"1\x002",
        ] {
            assert_eq!(str_to_number(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn floats_print_like_c() {
        for (x, s) in [
            (1.0, "1.0"),
            (-0.0, "-0.0"),
            (0.1, "0.1"),
            (1e100, "1e+100"),
            (1e14, "1e+14"),
            (1e13, "10000000000000.0"),
            (123456.789, "123456.789"),
            (1.0 / 3.0, "0.33333333333333"),
            (1e-5, "1e-05"),
            (f64::INFINITY, "inf"),
            (2f64.powi(63), "9.2233720368548e+18"),
        ] {
            assert_eq!(float_to_string(x), s);
        }
    }
}
