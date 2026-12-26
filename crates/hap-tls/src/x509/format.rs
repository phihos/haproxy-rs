//! How HAProxy shows the parts of a certificate: distinguished names, dates,
//! serial numbers, key kinds and the names of TLS numbers.
//! C: ssl_utils.c
//! C (OpenSSL): a_strex.c: X509_NAME_print_ex(), a_print.c: ASN1_TIME_print()

use std::borrow::Cow;

use super::der::{self, Der};
use super::tables::{CURVES, SIGNATURE_SCHEMES, VERIFY_ERRORS};
use super::{Algorithm, Attribute, Certificate, Name, Time};

/// A value of a name without the NULs at its end; `None` for one inside, which
/// would cut the name short for who reads it as a C string.
fn without_nul(value: &[u8]) -> Option<&[u8]> {
    match value.iter().position(|&b| b == 0) {
        Some(at) => value[at..].iter().all(|&b| b == 0).then(|| &value[..at]),
        None => Some(value),
    }
}

/// The DN as `/C=FR/O=...`, `ssl_sock_get_dn_oneline()`. `None` when there is
/// nothing, a value has a NUL inside, or it would be longer than `limit`.
pub fn dn_oneline(name: &Name, limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for attribute in &name.attributes {
        let value = without_nul(attribute.data())?;
        out.push(b'/');
        out.extend_from_slice(attribute.name().as_bytes());
        out.push(b'=');
        out.extend_from_slice(value);
        if out.len() > limit {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The value of one attribute, `ssl_sock_get_dn_entry()`: the `position`th of
/// that name, counted from the end when it is negative. A trailing NUL is
/// kept, one of them, as C keeps it.
pub fn dn_entry<'a>(name: &'a Name, entry: &[u8], position: i64) -> Option<&'a [u8]> {
    let mut found: i64 = 0;
    let count = name.attributes.len();
    for i in 0..count {
        let at = if position < 0 { count - 1 - i } else { i };
        let attribute = &name.attributes[at];
        if !attribute.name().as_bytes().eq_ignore_ascii_case(entry) {
            continue;
        }
        found += if position < 0 { -1 } else { 1 };
        if found != position {
            continue;
        }
        let data = attribute.data();
        let kept = without_nul(data)?.len();
        return Some(&data[..data.len().min(kept + 1)]);
    }
    None
}

/// How `X509_NAME_print_ex()` is told to write a name.
struct Style {
    /// The last attribute first.
    reversed: bool,
    /// Between relative names, and between the attributes of one.
    separators: [&'static str; 2],
    equals: &'static str,
    /// `ASN1_STRFLGS_ESC_QUOTE`: a value with special characters is put in
    /// quotes rather than each of them escaped.
    quote: bool,
    /// An attribute without a name has its value dumped.
    dump_unknown: bool,
}

/// Writes `name`. False where OpenSSL gives up, with what it had written.
fn print_name(out: &mut Vec<u8>, name: &Name, style: &Style) -> bool {
    let count = name.attributes.len();
    let mut before = None;
    for i in 0..count {
        let at = if style.reversed { count - 1 - i } else { i };
        let attribute = &name.attributes[at];
        if let Some(set) = before {
            out.extend_from_slice(style.separators[usize::from(set == attribute.set)].as_bytes());
        }
        before = Some(attribute.set);
        let known = attribute.short_name();
        let label = attribute.name();
        // `char objtmp[80]`
        out.extend_from_slice(&label.as_bytes()[..label.len().min(79)]);
        out.extend_from_slice(style.equals.as_bytes());
        match characters(attribute) {
            Characters::Bytes(value) if known.is_some() || !style.dump_unknown => {
                escape(out, &value, style.quote);
            }
            Characters::Broken if known.is_some() || !style.dump_unknown => return false,
            _ => dump(out, attribute),
        }
    }
    true
}

/// `X509_NAME_oneline()`: `/C=FR/O=...` with what is not printable as `\xHH`.
pub(crate) fn oneline(out: &mut Vec<u8>, name: &Name) {
    for attribute in &name.attributes {
        out.push(b'/');
        out.extend_from_slice(attribute.name().as_bytes());
        out.push(b'=');
        for &byte in &attribute.value {
            if (b' '..=b'~').contains(&byte) {
                if matches!(byte, b'/' | b'+') {
                    out.push(b'\\');
                }
                out.push(byte);
            } else {
                out.extend_from_slice(format!("\\x{byte:02X}").as_bytes());
            }
        }
    }
}

/// The DN as LDAP writes it (RFC 2253), `XN_FLAG_RFC2253`.
pub fn dn_rfc2253(name: &Name) -> Option<Vec<u8>> {
    let style = Style {
        reversed: true,
        separators: [",", "+"],
        equals: "=",
        quote: false,
        dump_unknown: true,
    };
    let mut out = Vec::new();
    (print_name(&mut out, name, &style) && !out.is_empty()).then_some(out)
}

/// The DN as `C = FR, O = ...`, `XN_FLAG_ONELINE`, as far as it can be
/// written.
pub(crate) fn dn_spaced(out: &mut Vec<u8>, name: &Name) {
    let style = Style {
        reversed: false,
        separators: [", ", " + "],
        equals: " = ",
        quote: true,
        dump_unknown: false,
    };
    print_name(out, name, &style);
}

/// What OpenSSL makes of a value: the bytes it escapes one by one.
enum Characters<'a> {
    Bytes(Cow<'a, [u8]>),
    /// The type is one of characters and the content does not fit it.
    Broken,
    /// Not a string: it is dumped.
    Other,
}

fn characters(attribute: &Attribute) -> Characters<'_> {
    match attribute.tag {
        // UTF-8 is taken byte by byte without a look.
        der::UTF8_STRING => Characters::Bytes(Cow::Borrowed(&attribute.value)),
        // Numeric, printable, T61, IA5, the times and visible strings have a
        // character in each byte.
        0x12..=0x14 | 0x16..=0x18 | 0x1a | der::UNIVERSAL_STRING | der::BMP_STRING => {
            match attribute.utf8() {
                Some(utf8) => Characters::Bytes(utf8.into()),
                None => Characters::Broken,
            }
        }
        _ => Characters::Other,
    }
}

/// `do_buf()` with `do_esc_char()`, in quotes if asked and needed.
fn escape(out: &mut Vec<u8>, value: &[u8], quote: bool) {
    let special = |at: usize, b: u8| {
        // Of a single character only its being the last counts.
        let first = at == 0 && value.len() > 1;
        let last = at + 1 == value.len();
        matches!(b, b',' | b'+' | b'<' | b'>' | b';')
            || b == b'#' && first
            || b == b' ' && (first || last)
    };
    let quoted = quote && value.iter().enumerate().any(|(at, &b)| special(at, b));
    if quoted {
        out.push(b'"');
    }
    for (at, &b) in value.iter().enumerate() {
        if special(at, b) {
            if !quoted {
                out.push(b'\\');
            }
            out.push(b);
        } else if b == b'"' || b == b'\\' {
            out.extend_from_slice(&[b'\\', b]);
        } else if (0x20..0x7f).contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("\\{b:02X}").as_bytes());
        }
    }
    if quoted {
        out.push(b'"');
    }
}

/// `#` and the encoding of the value in hexadecimal (`do_dump()`).
fn dump(out: &mut Vec<u8>, attribute: &Attribute) {
    let length = attribute.value.len();
    let mut encoded = vec![attribute.tag];
    if length < 0x80 {
        encoded.push(length as u8);
    } else {
        let digits = length.to_be_bytes();
        let used = &digits[length.leading_zeros() as usize / 8..];
        encoded.push(0x80 | used.len() as u8);
        encoded.extend_from_slice(used);
    }
    encoded.extend_from_slice(&attribute.value);
    out.push(b'#');
    for b in encoded {
        out.extend_from_slice(format!("{b:02X}").as_bytes());
    }
}

/// The serial number without sign, `ssl_sock_get_serial()`.
pub fn serial(certificate: &Certificate) -> Vec<u8> {
    let content = &certificate.serial;
    if content.first().is_some_and(|&b| b & 0x80 != 0) {
        // Negative: two's complement.
        let mut out: Vec<u8> = content.iter().map(|b| !b).collect();
        for b in out.iter_mut().rev() {
            let (sum, carry) = b.overflowing_add(1);
            *b = sum;
            if !carry {
                break;
            }
        }
        let zeros = out.len() - der::magnitude(&out).len();
        return out.split_off(zeros);
    }
    match der::magnitude(content) {
        [] => vec![0],
        magnitude => magnitude.to_vec(),
    }
}

/// A date as the samples give it, `YYMMDDhhmmss[Z]`: `ssl_sock_get_time()`.
pub fn date(time: &Time) -> Option<&[u8]> {
    let text = &time.text[..];
    if time.tag == der::GENERALIZED_TIME {
        (text.len() >= 12 && text.starts_with(b"20")).then(|| &text[2..])
    } else {
        (text.len() >= 10 && text[0] < b'5').then_some(text)
    }
}

/// Days from 1970-01-01 to a civil date, counting years from March.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let month = i64::from((month + 9) % 12);
    let day_of_year = (153 * month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = of_era * 365 + of_era / 4 - of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The year, month and day of a number of days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let of_era = days.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36524 - of_era / 146_096) / 365;
    let day_of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month + 2) / 5 + 1) as u32;
    let month = if month < 10 { month + 3 } else { month - 9 } as u32;
    (year + era * 400 + i64::from(month <= 2), month, day)
}

/// A date, `ossl_asn1_time_to_tm()`: the seconds since 1970 and the digits of
/// a fraction. The zone is `Z` or an offset; a UTC time has at least 13
/// characters and a generalized one 15.
pub(crate) fn moment(time: &Time) -> Option<(i64, &[u8])> {
    let generalized = time.tag == der::GENERALIZED_TIME;
    let mut rest = &time.text[..];
    if rest.len() < if generalized { 15 } else { 13 } {
        return None;
    }
    let number = |rest: &mut &[u8], low: u32, high: u32| {
        let (text, after) = rest.split_at_checked(2)?;
        *rest = after;
        let value = text.iter().try_fold(0, |v, &c| {
            c.is_ascii_digit().then(|| v * 10 + u32::from(c - b'0'))
        })?;
        (low..=high).contains(&value).then_some(value)
    };
    let year = if generalized {
        i64::from(number(&mut rest, 0, 99)?) * 100 + i64::from(number(&mut rest, 0, 99)?)
    } else {
        let year = i64::from(number(&mut rest, 0, 99)?);
        year + if year < 50 { 2000 } else { 1900 }
    };
    let month = number(&mut rest, 1, 12)?;
    let day = number(&mut rest, 1, 31)?;
    let next = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    if i64::from(day) > days_from_civil(next.0, next.1, 1) - days_from_civil(year, month, 1) {
        return None;
    }
    let hour = number(&mut rest, 0, 23)?;
    let minute = number(&mut rest, 0, 59)?;
    let mut second = 0;
    if !matches!(rest.first(), Some(b'Z' | b'+' | b'-')) {
        second = number(&mut rest, 0, 59)?;
    }
    let mut fraction: &[u8] = b"";
    if generalized && let Some(digits) = rest.strip_prefix(b".") {
        let count = digits.iter().take_while(|c| c.is_ascii_digit()).count();
        if count == 0 {
            return None;
        }
        fraction = &digits[..count];
        rest = &digits[count..];
    }
    let offset = match rest {
        [b'Z'] => 0,
        [sign @ (b'+' | b'-'), digits @ ..] if digits.len() == 4 => {
            let mut digits = digits;
            let hours = number(&mut digits, 0, 12)?;
            let minutes = number(&mut digits, 0, 59)?;
            let offset = i64::from(hours * 3600 + minutes * 60);
            if *sign == b'+' { offset } else { -offset }
        }
        _ => return None,
    };
    let seconds = i64::from(hour * 3600 + minute * 60 + second);
    Some((
        days_from_civil(year, month, day) * 86400 + seconds - offset,
        fraction,
    ))
}

/// Seconds since 1970 as `ASN1_to_time_t()` counts them; `None` where C has
/// -1. Its `my_timegm()` counts the days before a year before 1970 in 32 bits
/// without sign, which gives dates far in the future.
pub fn unix_time(time: &Time) -> Option<i64> {
    let (seconds, _) = moment(time)?;
    let days = seconds.div_euclid(86400);
    let (year, _, _) = civil_from_days(days);
    let new_year = days_from_civil(year, 1, 1);
    let total = u64::from(new_year as u32) + (days - new_year) as u64;
    let seconds = total
        .wrapping_mul(86400)
        .wrapping_add(seconds.rem_euclid(86400) as u64) as i64;
    (seconds != -1).then_some(seconds)
}

/// `Jan  2 03:04:05 2030 GMT`, `x509_get_notafter()`.
pub fn date_text(time: &Time) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (seconds, fraction) = moment(time)?;
    let (year, month, day) = civil_from_days(seconds.div_euclid(86400));
    let of_day = seconds.rem_euclid(86400);
    // Only a fraction in its usual place is shown.
    let shown = if time.text.len() > 15 && time.text.get(14) == Some(&b'.') {
        format!(".{}", String::from_utf8_lossy(fraction))
    } else {
        String::new()
    };
    Some(format!(
        "{} {day:2} {:02}:{:02}:{:02}{shown} {year} GMT",
        MONTHS[(month - 1) as usize],
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60,
    ))
}

/// The SHA-1 of the certificate, its fingerprint.
pub fn fingerprint(certificate: &Certificate) -> [u8; 20] {
    use sha1::{Digest, Sha1};
    Sha1::digest(&certificate.der).into()
}

/// `RSA2048`, `EC256` and the like, `cert_get_pkey_algo()`.
pub fn key_algorithm(certificate: &Certificate) -> Option<String> {
    let key = &certificate.public_key;
    let kind = match key.algorithm {
        Algorithm::Rsa => "RSA",
        Algorithm::Ec(_) => "EC",
        Algorithm::Dsa => "DSA",
        _ => return None,
    };
    Some(format!("{kind}{}", key.bits))
}

/// `sigalg2str()`
pub fn signature_scheme_name(scheme: u16) -> Option<&'static str> {
    SIGNATURE_SCHEMES
        .iter()
        .find(|(id, _)| *id == scheme)
        .map(|(_, name)| *name)
}

/// `curveid2str()`: the IANA name of a group.
pub fn curve_name(group: u16) -> Option<&'static str> {
    CURVES.iter().find(|c| c.0 == group)?.3
}

/// The group a curve name stands for, in any of its three spellings, as far as
/// the library knows it: `curves2nid()`.
pub fn curve_group(name: &[u8]) -> Option<u16> {
    CURVES
        .iter()
        .find(|c| {
            c.1 && [c.2, c.3, c.4]
                .iter()
                .flatten()
                .any(|n| n.as_bytes() == name)
        })
        .map(|c| c.0)
}

/// The number of an `X509_V_*` constant, `x509_v_err_str_to_int()`.
pub fn verify_error_code(name: &[u8]) -> Option<i32> {
    VERIFY_ERRORS
        .iter()
        .find(|(n, _)| n.as_bytes() == name)
        .map(|(_, code)| *code)
}

/// `x509_v_err_int_to_str()`
pub fn verify_error_name(code: i32) -> Option<&'static str> {
    VERIFY_ERRORS
        .iter()
        .find(|(_, c)| *c == code)
        .map(|(name, _)| *name)
}

/// A list of 16-bit numbers without the GREASE values (RFC 8701), at most
/// `limit` bytes of it: `exclude_tls_grease()`. A last odd byte is kept.
pub fn without_grease(list: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(list.len().min(limit));
    let mut at = 0;
    while let Some(pair) = list.get(at..at + 2) {
        if pair[0] != pair[1] || pair[0] & 0x0f != 0x0a {
            if out.len() + 2 > limit {
                break;
            }
            out.extend_from_slice(pair);
        }
        at += 2;
    }
    if let Some(&next) = list.get(at)
        && out.len() < limit
    {
        out.push(next);
    }
    out
}

/// The DN of a `Name` encoding, such as an issuer named in an extension.
pub fn parse_name(encoded: &[u8]) -> Option<Name> {
    Name::parse(Der::new(encoded).expect(der::SEQUENCE).ok()?).ok()
}

/// The spellings of the group known by `number` or `name`: IANA, ANSI and
/// NIST, those of its first entry (`sample_conv_curve2name()`).
pub fn curve_spellings(number: Option<i64>, name: &[u8]) -> Option<[Option<&'static str>; 3]> {
    let item = CURVES.iter().find(|c| match number {
        Some(number) => i64::from(c.0) == number,
        None => [c.2, c.3, c.4]
            .iter()
            .flatten()
            .any(|n| n.as_bytes().eq_ignore_ascii_case(name)),
    })?;
    let first = CURVES.iter().find(|c| c.0 == item.0)?;
    Some([first.3, first.2, first.4])
}
