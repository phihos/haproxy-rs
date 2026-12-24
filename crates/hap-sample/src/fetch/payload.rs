//! Fetches of the raw bytes of a TCP stream, and `wait_end`.
//! C: payload.c

mod hello;

use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::{Buffer, Context, Direction};
use crate::expr::ParseEnv;
use crate::place::use_;
use crate::registry::{CheckFn, Fetch, FetchFn, new_fetch as fetch};
use crate::sample::{Data, Sample, SmpType as T, flag, opt};
use hap_core::number::read_i64;

const L6: u32 = use_::L6REQ | use_::L6RES;

const fn plain(name: &'static str, output: T, use_bits: u32, run: FetchFn) -> Fetch {
    fetch(name, NONE, None, output, use_bits, run)
}

const fn payload_fetch(name: &'static str, use_bits: u32) -> Fetch {
    let spec = Spec {
        min: 2,
        types: &[ArgType::Sint, ArgType::Sint],
    };
    fetch(name, spec, Some(check_payload), T::Bin, use_bits, payload)
}

const fn lv_fetch(name: &'static str, use_bits: u32) -> Fetch {
    let spec = Spec {
        min: 2,
        types: &[ArgType::Sint, ArgType::Sint, ArgType::Str],
    };
    fetch(name, spec, Some(check_lv), T::Bin, use_bits, payload_lv)
}

const fn rdp(name: &'static str, output: T, run: FetchFn) -> Fetch {
    let spec = Spec {
        min: 0,
        types: &[ArgType::Str],
    };
    fetch(name, spec, None, output, use_::L6REQ, run)
}

const fn distcc(name: &'static str, output: T, run: FetchFn) -> Fetch {
    let spec = Spec {
        min: 1,
        types: &[ArgType::Str, ArgType::Sint],
    };
    let check: CheckFn = check_distcc;
    fetch(name, spec, Some(check), output, L6, run)
}

pub(super) const TABLE: &[Fetch] = &[
    distcc("distcc_body", T::Bin, distcc_body),
    distcc("distcc_param", T::Sint, distcc_param),
    payload_fetch("payload", L6),
    lv_fetch("payload_lv", L6),
    rdp("rdp_cookie", T::Str, rdp_cookie),
    rdp("rdp_cookie_cnt", T::Sint, rdp_cookie_cnt),
    plain("req_len", T::Sint, use_::L6REQ, len),
    plain("req.len", T::Sint, use_::L6REQ, len),
    payload_fetch("req.payload", use_::L6REQ),
    lv_fetch("req.payload_lv", use_::L6REQ),
    rdp("req.rdp_cookie", T::Str, rdp_cookie),
    rdp("req.rdp_cookie_cnt", T::Sint, rdp_cookie_cnt),
    plain("res.len", T::Sint, use_::L6RES, len),
    payload_fetch("res.payload", use_::L6RES),
    lv_fetch("res.payload_lv", use_::L6RES),
    plain("wait_end", T::Bool, use_::INTRN, wait_end),
];

pub(super) const HELLO_TABLE: &[Fetch] = hello::TABLE;

fn wait_end(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    if smp.opt & opt::FINAL == 0 {
        smp.flags |= flag::MAY_CHANGE;
        return false;
    }
    smp.set_bool(true);
    true
}

fn len(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let len = match ctx.buffer(Direction::of(smp.opt)) {
        Some(Buffer::Http { used }) => used,
        Some(Buffer::Raw { data, .. }) => data.len(),
        None => return false,
    };
    smp.set_sint(len as i64);
    smp.flags = flag::VOLATILE | flag::MAY_CHANGE;
    true
}

/// The bytes of the channel of `direction` in TCP mode. HTTP streams keep none.
struct Raw<'a> {
    data: &'a [u8],
    size: usize,
    limit: usize,
    open: bool,
}

fn raw(ctx: &dyn Context, direction: Direction) -> Option<Raw<'_>> {
    match ctx.buffer(direction)? {
        Buffer::Http { .. } => None,
        Buffer::Raw {
            data,
            size,
            limit,
            open,
        } => Some(Raw {
            data,
            size,
            limit,
            open,
        }),
    }
}

/// Waits for more data.
fn too_short(smp: &mut Sample) -> bool {
    smp.flags = flag::MAY_CHANGE | flag::CONST;
    false
}

fn never(smp: &mut Sample) -> bool {
    smp.flags = 0;
    false
}

fn bytes(smp: &mut Sample, value: Vec<u8>) -> bool {
    smp.data = Data::Bin(value);
    smp.flags = flag::VOLATILE | flag::CONST;
    true
}

/// An argument the check left as an integer. C takes it as unsigned.
fn unsigned(args: &[Arg], at: usize) -> usize {
    args.sint_at(at).map_or(0, |v| v as u32 as usize)
}

fn check_payload(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let range = 0..=i64::from(i32::MAX);
    for (at, what) in ["offset", "length"].into_iter().enumerate() {
        if !range.contains(&args.sint_at(at).unwrap_or(0)) {
            return Err(format!("payload {what} must be between 0 and {}", i32::MAX));
        }
    }
    Ok(())
}

fn payload(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let (offset, size) = (unsigned(args, 0), unsigned(args, 1));
    let Some(raw) = raw(ctx, Direction::of(smp.opt)) else {
        return false;
    };
    if size > raw.size || offset + size > raw.size {
        return never(smp);
    }
    if offset + size > raw.data.len() {
        return too_short(smp);
    }
    let end = if size == 0 {
        raw.data.len()
    } else {
        offset + size
    };
    let open = size == 0 && raw.open;
    let value = raw.data[offset..end].to_vec();
    bytes(smp, value);
    if open {
        smp.flags |= flag::MAY_CHANGE;
    }
    true
}

/// Checks `(<offset>,<length>[,[+-]<offset2>])` and packs the third as
/// `offset2 * 2 + relative`.
fn check_lv(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    const MAX: i64 = i32::MAX as i64;
    let first = args.sint_at(0).unwrap_or(0);
    let length = args.sint_at(1).unwrap_or(0);
    if !(0..=MAX).contains(&first) {
        return Err(format!("payload offset1 must be between 0 and {MAX}"));
    }
    if !(1..=MAX).contains(&length) {
        return Err(format!("payload length must be between 1 and {MAX}"));
    }
    let Some(text) = args.str_at(2).filter(|t| !t.is_empty()) else {
        return Ok(());
    };
    let relative = matches!(text.first(), Some(b'+' | b'-'));
    let text = text.split(|&c| c == 0).next().unwrap_or_default();
    let (second, used) = read_i64(text);
    if used < text.len() {
        return Err("payload offset2 is not a number".to_string());
    }
    if !(-2 * MAX..=MAX).contains(&second) {
        return Err("payload offset2 out of range".to_string());
    }
    if first + length + second < 0 {
        return Err("payload offset2 too negative".to_string());
    }
    if relative && first + length + second > MAX {
        return Err("payload offset2 too large".to_string());
    }
    args[2] = Arg::Sint(second * 2 + i64::from(relative));
    Ok(())
}

fn payload_lv(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let (at, width) = (unsigned(args, 0), unsigned(args, 1));
    let direction = Direction::of(smp.opt);
    if ctx.buffer(direction).is_none() {
        return too_short(smp);
    }
    let Some(raw) = raw(ctx, direction) else {
        return false;
    };
    let Some(length) = raw.data.get(at..at + width) else {
        return too_short(smp);
    };
    let length = length
        .iter()
        .fold(0u32, |v, &b| v.wrapping_shl(8) | u32::from(b)) as usize;
    let mut offset = (at + width) as u32;
    if let Some(packed) = args.sint_at(2) {
        let second = (packed >> 1) as u32;
        offset = if packed & 1 != 0 {
            offset.wrapping_add(second)
        } else {
            second
        };
    }
    let offset = offset as usize;
    if length == 0 || length > raw.size || offset + length > raw.size {
        return never(smp);
    }
    match raw.data.get(offset..offset + length) {
        Some(value) => {
            let value = value.to_vec();
            bytes(smp, value)
        }
        None => too_short(smp),
    }
}

/// The request is too short to tell whether it has the cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooShort;

/// The value of the RDP cookie `name` (any if empty) of the connection request
/// `data` (`fetch_rdp_cookie_name`).
pub fn find_cookie<'a>(data: &'a [u8], name: &[u8]) -> Result<Option<&'a [u8]>, TooShort> {
    if data.len() <= 11 {
        return Err(TooShort);
    }
    let data = &data[11..];
    if data.len() <= 7 {
        return Err(TooShort);
    }
    if !data[..7].eq_ignore_ascii_case(b"Cookie:") {
        return Ok(None);
    }
    let mut data = &data[7..];
    while let Some(rest) = data.strip_prefix(b" ") {
        data = rest;
    }
    if !name.is_empty() {
        if data.len() <= name.len() {
            return Err(TooShort);
        }
        if data[name.len()] != b'=' || !data[..name.len()].eq_ignore_ascii_case(name) {
            return Ok(None);
        }
        data = &data[name.len() + 1..];
    } else {
        let Some(end) = data.iter().position(|&c| matches!(c, b'=' | b'\r' | b'\n')) else {
            return Err(TooShort);
        };
        if data[end] != b'=' {
            return Ok(None);
        }
        data = &data[end + 1..];
    }
    let end = data.iter().position(|&c| c == b'\r').unwrap_or(data.len());
    if data.len() - end < 2 {
        return Err(TooShort);
    }
    // a string cannot hold a NUL
    if data[end + 1] != b'\n' || data[..end].contains(&0) {
        return Ok(None);
    }
    Ok(Some(&data[..end]))
}

fn rdp_cookie(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let name = args.str_at(0).unwrap_or_default();
    let Some(raw) = raw(ctx, Direction::Request) else {
        return false;
    };
    smp.flags = flag::CONST;
    match find_cookie(raw.data, name) {
        Err(TooShort) => too_short(smp),
        Ok(None) => false,
        Ok(Some(value)) => {
            smp.set_str(value.to_vec());
            smp.flags = flag::VOLATILE | flag::CONST;
            true
        }
    }
}

fn rdp_cookie_cnt(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let found = rdp_cookie(args, smp, ctx);
    if smp.flags & flag::MAY_CHANGE != 0 {
        return false;
    }
    smp.flags = flag::VOLATILE;
    smp.set_sint(found.into());
    true
}

/// Rewrites `(<token>[,<occurrence>])` as two integers.
fn check_distcc(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let Some(&[a, b, c, d]) = args.str_at(0) else {
        return Err("token name must be exactly 4 characters".to_string());
    };
    // C adds up `char`s, which are signed.
    let token = [a, b, c, d].iter().fold(0u32, |t, &byte| {
        t.wrapping_shl(8).wrapping_add(byte as i8 as u32)
    });
    let occurrence = args.sint_at(1).unwrap_or(0);
    *args = vec![Arg::Sint(token.into()), Arg::Sint(occurrence)];
    Ok(())
}

/// The wanted token of a distcc stream: its parameter and the part of its
/// body received, with whether that is all of it.
fn distcc_token<'a>(
    args: &[Arg],
    smp: &mut Sample,
    raw: &Raw<'a>,
) -> Option<(u32, &'a [u8], bool)> {
    let wanted = unsigned(args, 0) as u32;
    let occurrence = unsigned(args, 1);
    let (mut at, mut seen) = (0, 0);
    loop {
        let Some(head) = raw.data.get(at..at + 12) else {
            // not there yet, but could it fit?
            if at + 12 <= raw.limit {
                too_short(smp);
            } else {
                never(smp);
            }
            return None;
        };
        let token = head[..4].iter().fold(0u32, |t, &b| t << 8 | u32::from(b));
        let Some(param) = head[4..]
            .iter()
            .try_fold(0u32, |v, &c| Some(v << 4 | char::from(c).to_digit(16)?))
        else {
            never(smp);
            return None;
        };
        at += 12;
        // these tokens have no body
        let body = match &token.to_be_bytes() {
            b"ARGC" | b"DIST" | b"NFIL" | b"STAT" | b"DONE" => 0,
            _ => param as usize,
        };
        let rest = &raw.data[at..];
        if token == wanted {
            seen += 1;
            if occurrence == 0 || occurrence == seen {
                smp.flags = flag::VOLATILE | flag::CONST;
                return Some((param, &rest[..body.min(rest.len())], body <= rest.len()));
            }
        }
        if body > rest.len() {
            never(smp);
            return None;
        }
        at += body;
    }
}

fn distcc_param(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(raw) = raw(ctx, Direction::of(smp.opt)) else {
        return false;
    };
    let Some((param, ..)) = distcc_token(args, smp, &raw) else {
        return false;
    };
    smp.set_sint(param.into());
    true
}

fn distcc_body(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(raw) = raw(ctx, Direction::of(smp.opt)) else {
        return false;
    };
    let Some((_, body, complete)) = distcc_token(args, smp, &raw) else {
        return false;
    };
    let body = body.to_vec();
    smp.data = Data::Bin(body);
    if !complete {
        smp.flags |= flag::MAY_CHANGE;
    }
    true
}
