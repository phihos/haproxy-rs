//! HTTP converters.
//! C: http_conv.c

use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::{Context, Direction};
use crate::expr::ParseEnv;
use crate::registry::{Conv, new_conv as conv};
use crate::sample::{Sample, SmpType as T, flag};
use crate::strftime::strftime;
use hap_core::msg;
use hap_core::time::{parse_http_date, timegm};
use hap_http::header::{language_range_matches, parse_qvalue};

const INDEX: Spec = Spec {
    min: 1,
    types: &[ArgType::Sint],
};

/// The hardening rules that reject a message, by their bit
/// (`http_hardening_kws`).
const REJECTING: &[(u32, &str)] = &[
    (0x1, "reject-duplicate-host-header"),
    (0x2, "reject-lowercase-method"),
    (0x4, "reject-underscore-in-header-name"),
    (0x8, "reject-underscore-in-trailer-name"),
    (0x200, "reject-header-trailer-folding"),
    (0x400, "reject-ctl-in-header-trailer"),
    (0x800, "reject-content-length-with-te"),
    (0x1000, "reject-content-length-leading-zero"),
    (0x2000, "reject-duplicate-content-length"),
    (0x4000, "reject-forbidden-payload"),
    (0x8000, "reject-out-of-range-status"),
    (0x10000, "reject-advanced-methods"),
    (0x20000, "reject-unexpected-request-payload"),
    (0x40000, "reject-unexpected-request-upgrade"),
];

pub(super) const TABLE: &[Conv] = &[
    conv(
        "http_date",
        Spec {
            min: 0,
            types: &[ArgType::Sint, ArgType::Str],
        },
        Some(check_date_unit),
        T::Sint,
        T::Str,
        http_date,
    ),
    conv("date", NONE, None, T::Str, T::Sint, date),
    conv("hdng_rej_name", NONE, None, T::Sint, T::Str, hdng_rej_name),
    conv("capture-req", INDEX, None, T::Str, T::Str, capture_req),
    conv("capture-res", INDEX, None, T::Str, T::Str, capture_res),
    conv(
        "language",
        Spec {
            min: 1,
            types: &[ArgType::Str, ArgType::Str],
        },
        None,
        T::Str,
        T::Str,
        language,
    ),
    conv(
        "url_dec",
        Spec {
            min: 0,
            types: &[ArgType::Sint],
        },
        None,
        T::Str,
        T::Str,
        url_dec,
    ),
    conv(
        "url_enc",
        Spec {
            min: 1,
            types: &[ArgType::Str],
        },
        Some(check_url_enc),
        T::Str,
        T::Str,
        url_enc,
    ),
];

/// The name of the lowest rejecting rule in a mask of hardening conditions.
fn hdng_rej_name(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let mask = smp.data.sint() as u32;
    let Some((_, name)) = REJECTING
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .min_by_key(|(bit, _)| *bit)
    else {
        return false;
    };
    smp.set_str(*name);
    smp.flags |= flag::CONST;
    true
}

fn capture(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let Some(Ok(index)) = args.sint_at(0).map(usize::try_from) else {
        return false;
    };
    ctx.set_capture(side, index, smp.data.bytes())
}

fn capture_req(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    capture(args, smp, ctx, Direction::Request)
}

fn capture_res(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    capture(args, smp, ctx, Direction::Response)
}

/// The time units of `date` and `http_date`, as fractions of a second.
pub(crate) fn check_date_unit(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    if let Some(unit) = args.str_at(1) {
        let per_second = match super::c_str(unit) {
            b"s" => 1,
            b"ms" => 1000,
            b"us" => 1_000_000,
            _ => {
                return Err(msg!("expects 's', 'ms' or 'us', got '{}'", unit));
            }
        };
        args[1] = Arg::Sint(per_second);
    }
    Ok(())
}

fn http_date(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let mut value = smp.data.sint().wrapping_add(args.sint_at(0).unwrap_or(0));
    let per_second = args.sint_at(1).unwrap_or(1).max(1);
    let fraction = value % per_second;
    value /= per_second;
    let time = super::time::zone_time(ctx, value & 0x007f_ffff_ffff_ffff, false);
    let mut out = strftime(b"%a, %d %b %04Y %H:%M:%S", &time, 64);
    match per_second {
        1000 => out.extend_from_slice(format!(".{fraction:03}").as_bytes()),
        1_000_000 => out.extend_from_slice(format!(".{fraction:06}").as_bytes()),
        _ => {}
    }
    out.extend_from_slice(b" GMT");
    smp.set_str(out);
    true
}

fn date(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    match parse_http_date(smp.data.bytes()) {
        Some(tm) => {
            smp.set_sint(timegm(&tm));
            true
        }
        None => false,
    }
}

/// The preferred language of an `Accept-Language` value among those listed,
/// separated by `;`.
fn language(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let list = super::c_str(args.str_at(0).unwrap_or_default());
    let value = smp.data.bytes();
    let at = |i: usize| value.get(i).copied().unwrap_or(0);
    let skip = |mut i: usize| {
        while i < value.len() && hap_core::number::is_space(value[i]) {
            i += 1;
        }
        i
    };
    let mut best: &[u8] = b"";
    let mut best_q = 0;
    let mut i = 0;
    loop {
        i = skip(i);
        if i >= value.len() {
            break;
        }
        let token_start = i;
        while i < value.len() && !matches!(at(i), b';' | b',') && !hap_core::number::is_space(at(i))
        {
            i += 1;
        }
        if i > token_start {
            let token = &value[token_start..i];
            let found = list
                .split(|&c| c == b';')
                .find(|w| language_range_matches(token, w));
            if let Some(word) = found {
                let mut q = 1000;
                i = skip(i);
                let mut process = i >= value.len() || at(i) == b',';
                if !process && at(i) == b';' {
                    process = true;
                    let mut p = skip(i + 1);
                    let eat = |c: u8, p: &mut usize| {
                        if *p < value.len() && value[*p] == c {
                            *p = skip(*p + 1);
                            true
                        } else {
                            false
                        }
                    };
                    if eat(b'q', &mut p) && eat(b'=', &mut p) && p < value.len() {
                        let (parsed, used) = parse_qvalue(&value[p..]);
                        q = parsed;
                        p += used;
                    }
                    i = p;
                }
                if process && q > best_q {
                    best = word;
                    if q >= 1000 {
                        break;
                    }
                    best_q = q;
                }
            }
        }
        while i < value.len() && at(i) != b',' {
            i += 1;
        }
        if i >= value.len() {
            break;
        }
        i += 1;
    }
    if best.is_empty()
        && let Some(default) = args.str_at(1)
    {
        best = default;
    }
    let found = !best.is_empty();
    let out = best.to_vec();
    smp.set_str(out);
    smp.flags |= flag::CONST;
    found
}

fn url_dec(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    if smp.data.bytes().len() >= ctx.bufsize() {
        return false;
    }
    let in_form = args.sint_at(0).is_some_and(|v| v != 0);
    match hap_core::encode::url_decode(smp.data.bytes(), in_form) {
        Ok(out) => {
            smp.set_str(out);
            smp.flags &= !flag::CONST;
            true
        }
        Err(_) => false,
    }
}

fn check_url_enc(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    match super::c_str(args.str_at(0).unwrap_or_default()) {
        b"" | b"query" => {
            *args = vec![Arg::Sint(0)];
            Ok(())
        }
        _ => Err("Unexpected encode type. Allowed value is 'query'".into()),
    }
}

/// Encodes all but the unreserved characters of RFC 3986.
fn url_enc(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let size = ctx.bufsize();
    let input = smp.data.bytes();
    let mut out = Vec::with_capacity(input.len().min(size));
    // C: encode_chunk stops at the end of the input, and fails if the output
    // does not fit.
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &c in input {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
            out.push(c);
        } else {
            let digit = |d: u8| HEX[usize::from(d & 15)];
            out.extend_from_slice(&[b'%', digit(c >> 4), digit(c)]);
        }
        if out.len() >= size {
            return false;
        }
    }
    smp.set_str(out);
    true
}
