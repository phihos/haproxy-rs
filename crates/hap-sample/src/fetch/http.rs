//! HTTP fetches.
//! C: http_fetch.c

use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::{Context, Direction};
use crate::expr::ParseEnv;
use crate::place::use_;
use crate::registry::{Fetch, FetchFn, new_fetch as fetch};
use crate::sample::{Cursor, Data, Meth, Sample, SmpType as T, flag, opt};
use hap_core::hash::full_hash;
use hap_core::ip;
use hap_core::number::{parse_i32, str2ui_unchecked, strl2ic};
use hap_http::message::{Block, LineFlags, MAX_HEADER_HISTORY, Message, RequestLine};
use hap_http::{params, uri};

const HDR: Spec = Spec {
    min: 0,
    types: &[ArgType::Str, ArgType::Sint],
};
const NAME: Spec = Spec {
    min: 0,
    types: &[ArgType::Str],
};
const PARAM: Spec = Spec {
    min: 0,
    types: &[ArgType::Str, ArgType::Str, ArgType::Str],
};

const RQ: u32 = use_::HRQHV;
const RS: u32 = use_::HRSHV;
const ALIAS: u32 = use_::HRQHV | use_::MAY_ALIAS;

/// A header fetch in one direction.
const fn header(name: &'static str, args: Spec, output: T, use_bits: u32, run: FetchFn) -> Fetch {
    let check: Option<crate::registry::CheckFn> = if args.types.len() == 2 {
        Some(check_occurrence)
    } else {
        None
    };
    fetch(name, args, check, output, use_bits, run)
}

use Direction::{Request as Q, Response as S};

macro_rules! sided {
    ($run:ident, $side:expr) => {{
        fn f(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            $run(args, smp, ctx, $side)
        }
        f
    }};
}

/// A fetch of whichever side is being processed.
macro_rules! either {
    ($run:ident) => {{
        fn f(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            $run(args, smp, ctx, Direction::of(smp.opt))
        }
        f
    }};
}

pub(super) const TABLE: &[Fetch] = &[
    fetch("base", NONE, None, T::Str, ALIAS, base),
    fetch("base32", NONE, None, T::Sint, ALIAS, base32),
    fetch("base32+src", NONE, None, T::Bin, ALIAS, base32_src),
    fetch("baseq", NONE, None, T::Str, ALIAS, baseq),
    header("hdr", HDR, T::Str, RQ | RS, either!(hdr)),
    header("hdr_cnt", NAME, T::Sint, RQ, sided!(hdr_cnt, Q)),
    header("hdr_ip", HDR, T::Addr, RQ, sided!(hdr_ip, Q)),
    header("hdr_val", HDR, T::Sint, RQ, sided!(hdr_val, Q)),
    fetch("http_auth_type", NONE, None, T::Str, RQ, auth_type),
    fetch("http_auth_user", NONE, None, T::Str, RQ, auth_user),
    fetch("http_auth_pass", NONE, None, T::Str, RQ, auth_pass),
    fetch("http_auth_bearer", NAME, None, T::Str, RQ, auth_bearer),
    fetch(
        "http_first_req",
        NONE,
        None,
        T::Bool,
        use_::HRQHP,
        first_req,
    ),
    fetch("method", NONE, None, T::Meth, use_::HRQHP, method),
    fetch("path", NONE, None, T::Str, ALIAS, path),
    fetch("pathq", NONE, None, T::Str, ALIAS, pathq),
    fetch("query", NAME, Some(check_query), T::Str, ALIAS, query),
    fetch(
        "req.proto_http",
        NONE,
        None,
        T::Bool,
        use_::HRQHP,
        proto_http,
    ),
    fetch(
        "req_proto_http",
        NONE,
        None,
        T::Bool,
        use_::HRQHP,
        proto_http,
    ),
    fetch("req.ver", NONE, None, T::Str, use_::HRQHP, request_version),
    fetch("req_ver", NONE, None, T::Str, use_::HRQHP, request_version),
    fetch("res.ver", NONE, None, T::Str, use_::HRSHP, response_version),
    fetch(
        "resp_ver",
        NONE,
        None,
        T::Str,
        use_::HRSHP,
        response_version,
    ),
    header("req.fhdr", HDR, T::Str, RQ, sided!(fhdr, Q)),
    header("req.fhdr_cnt", NAME, T::Sint, RQ, sided!(fhdr_cnt, Q)),
    header("req.hdr", HDR, T::Str, RQ, sided!(hdr, Q)),
    header("req.hdr_cnt", NAME, T::Sint, RQ, sided!(hdr_cnt, Q)),
    header("req.hdr_ip", HDR, T::Addr, RQ, sided!(hdr_ip, Q)),
    header("req.hdr_names", NAME, T::Str, RQ, sided!(hdr_names, Q)),
    header("req.hdr_val", HDR, T::Sint, RQ, sided!(hdr_val, Q)),
    header("res.fhdr", HDR, T::Str, RS, sided!(fhdr, S)),
    header("res.fhdr_cnt", NAME, T::Sint, RS, sided!(fhdr_cnt, S)),
    header("res.hdr", HDR, T::Str, RS, sided!(hdr, S)),
    header("res.hdr_cnt", NAME, T::Sint, RS, sided!(hdr_cnt, S)),
    header("res.hdr_ip", HDR, T::Addr, RS, sided!(hdr_ip, S)),
    header("res.hdr_names", NAME, T::Str, RS, sided!(hdr_names, S)),
    header("res.hdr_val", HDR, T::Sint, RS, sided!(hdr_val, S)),
    header("shdr", HDR, T::Str, RS, sided!(hdr, S)),
    header("shdr_cnt", NAME, T::Sint, RS, sided!(hdr_cnt, S)),
    header("shdr_ip", HDR, T::Addr, RS, sided!(hdr_ip, S)),
    header("shdr_val", HDR, T::Sint, RS, sided!(hdr_val, S)),
    fetch("status", NONE, None, T::Sint, use_::HRSHP, status),
    fetch("url", NONE, None, T::Str, ALIAS, url),
    fetch("url_ip", NONE, None, T::Ipv4, RQ, url_ip),
    fetch("url_port", NONE, None, T::Sint, RQ, url_port),
    fetch("url_param", PARAM, None, T::Str, ALIAS, url_param),
    fetch("urlp", PARAM, None, T::Str, ALIAS, url_param),
    fetch("urlp_val", PARAM, None, T::Sint, ALIAS, url_param_val),
];

fn check_occurrence(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let history = MAX_HEADER_HISTORY as i64;
    if args.sint_at(1).is_some_and(|occ| occ < -history) {
        return Err(format!("header occurrence must be >= -{history}"));
    }
    Ok(())
}

/// The message of `side` if it is being processed and its start line is in
/// (`smp_prefetch_htx`).
fn message<'c>(smp: &mut Sample, ctx: &'c dyn Context, side: Direction) -> Option<&'c Message> {
    if Direction::of(smp.opt) != side {
        return None;
    }
    let msg = ctx.message(side)?;
    if msg.is_empty() {
        smp.flags |= flag::MAY_CHANGE;
        return None;
    }
    let started = match side {
        Direction::Request => msg.request_line().is_some(),
        Direction::Response => msg.status_line().is_some(),
    };
    started.then_some(msg)
}

fn request_line<'c>(smp: &mut Sample, ctx: &'c dyn Context) -> Option<&'c RequestLine> {
    message(smp, ctx, Q)?.request_line()
}

fn set_const(smp: &mut Sample, value: Vec<u8>, flags: u32) -> bool {
    smp.set_str(value);
    smp.flags = flags | flag::CONST;
    true
}

fn method(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    // A known method is remembered after the request has gone.
    let Some(line) = ctx.message(Q).and_then(Message::request_line) else {
        return false;
    };
    let meth = Meth::new(&line.name);
    if !meth.other.is_empty() {
        if Direction::of(smp.opt) != Q {
            return false;
        }
        smp.flags |= flag::CONST;
    }
    smp.data = Data::Meth(meth);
    smp.flags |= flag::VOL_1ST;
    true
}

/// `major.minor` of a version string such as `HTTP/1.1`.
fn version(smp: &mut Sample, flags: LineFlags, text: &[u8]) -> bool {
    match text {
        [_, _, _, _, _, major, _, minor] if !flags.has(LineFlags::NOT_HTTP) => {
            let digit = |c: &u8| i32::from(*c) - i32::from(b'0');
            smp.set_str(format!("{}.{}", digit(major), digit(minor)));
            true
        }
        _ => false,
    }
}

fn request_version(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    match ctx.message(Q).and_then(Message::request_line) {
        Some(line) => version(smp, line.flags, &line.version),
        None => {
            let _ = message(smp, ctx, Q);
            false
        }
    }
}

fn response_version(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    match ctx.message(S).and_then(Message::status_line) {
        Some(line) => version(smp, line.flags, &line.version),
        None => {
            let _ = message(smp, ctx, S);
            false
        }
    }
}

fn status(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(line) = message(smp, ctx, S).and_then(Message::status_line) else {
        return false;
    };
    let code = str2ui_unchecked(&line.code);
    smp.set_sint(code.into());
    smp.flags = flag::VOL_1ST;
    true
}

fn proto_http(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    if message(smp, ctx, Q).is_none() {
        return false;
    }
    smp.set_bool(true);
    true
}

fn first_req(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    if ctx.message(Q).is_none() {
        return false;
    }
    smp.set_bool(ctx.first_request());
    true
}

fn url(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(line) = request_line(smp, ctx) else {
        return false;
    };
    let value = line.uri.clone();
    set_const(smp, value, flag::VOL_1ST)
}

/// The path of a request target, up to its `?` unless the query is wanted.
fn path_of(target: &[u8], with_query: bool) -> Option<&[u8]> {
    let path = uri::path(target)?;
    let end = if with_query {
        None
    } else {
        path.iter().position(|&c| c == b'?')
    };
    Some(&path[..end.unwrap_or(path.len())])
}

fn some_path(smp: &mut Sample, ctx: &mut dyn Context, with_query: bool) -> bool {
    let Some(path) = request_line(smp, ctx)
        .and_then(|l| path_of(&l.uri, with_query))
        .map(<[u8]>::to_vec)
    else {
        return false;
    };
    set_const(smp, path, flag::VOL_1ST)
}

fn path(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    some_path(smp, ctx, false)
}

fn pathq(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    some_path(smp, ctx, true)
}

/// The first `Host` value followed by the path.
fn host_and_path(smp: &mut Sample, ctx: &mut dyn Context, with_query: bool) -> bool {
    let Some(msg) = message(smp, ctx, Q) else {
        return false;
    };
    let host = msg
        .find_header(b"host", None, false)
        .map(|p| msg.header_value(&p))
        .filter(|h| !h.is_empty());
    let Some(host) = host else {
        // C keeps the query only for `baseq` without a host if the name says so
        return some_path(smp, ctx, with_query);
    };
    let mut out = host.to_vec();
    let path = msg.request_line().and_then(|l| path_of(&l.uri, with_query));
    if let Some(path) = path.filter(|p| p.first() == Some(&b'/')) {
        out.extend_from_slice(path);
    }
    if out.len() > ctx.bufsize() {
        return false;
    }
    smp.set_str(out);
    smp.flags = flag::VOL_1ST;
    true
}

fn base(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    host_and_path(smp, ctx, false)
}

fn baseq(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    host_and_path(smp, ctx, true)
}

fn base32(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(msg) = message(smp, ctx, Q) else {
        return false;
    };
    let host = msg
        .find_header(b"host", None, false)
        .map(|p| msg.header_value(&p))
        .unwrap_or_default();
    let path = msg
        .request_line()
        .and_then(|l| path_of(&l.uri, false))
        .filter(|p| p.first() == Some(&b'/'))
        .unwrap_or_default();
    let hash = host.iter().chain(path).fold(0u32, |h, &c| {
        u32::from(c)
            .wrapping_add(h.wrapping_shl(6))
            .wrapping_add(h.wrapping_shl(16))
            .wrapping_sub(h)
    });
    smp.set_sint(full_hash(hash).into());
    smp.flags = flag::VOL_1ST;
    true
}

fn base32_src(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(source) = ctx.client().source else {
        return false;
    };
    if !base32(args, smp, ctx) {
        return false;
    }
    let mut out = (smp.data.sint() as u32).to_be_bytes().to_vec();
    match source.ip() {
        std::net::IpAddr::V4(a) => out.extend_from_slice(&a.octets()),
        std::net::IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
    }
    smp.data = Data::Bin(out);
    true
}

fn check_query(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let Some(option) = args.first() else {
        return Ok(());
    };
    let Arg::Str(option) = option else {
        return Err("first argument must be a string".to_string());
    };
    let with_mark = match &option[..] {
        b"" => 0,
        b"with_qm" => 1,
        _ => return Err("supported options are: 'with_qm'".to_string()),
    };
    args[0] = Arg::Sint(with_mark);
    Ok(())
}

fn query(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(line) = request_line(smp, ctx) else {
        return false;
    };
    let Some(mark) = line.uri.iter().position(|&c| c == b'?') else {
        return false;
    };
    let mut start = mark + 1;
    if start < line.uri.len() && args.sint_at(0) == Some(1) {
        start = mark;
    }
    let value = line.uri[start..].to_vec();
    set_const(smp, value, flag::VOL_1ST)
}

fn url_param(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let name = args.str_at(0).unwrap_or_default();
    let delim = args
        .str_at(1)
        .and_then(|d| d.first().copied())
        .unwrap_or(b'?');
    let insensitive = args.str_at(2).and_then(|d| d.first().copied()) == Some(b'i');
    let start = match smp.cursor {
        Cursor::Offset(at) => Some(at),
        _ => None,
    };
    let Some(line) = ctx.message(Q).and_then(Message::request_line) else {
        let _ = message(smp, ctx, Q);
        return false;
    };
    let mut at = match start {
        Some(at) => at,
        None => {
            if message(smp, ctx, Q).is_none() {
                return false;
            }
            match params::query(&line.uri, delim) {
                Some(q) => line.uri.len() - q.len(),
                None => return false,
            }
        }
    };
    let target = &line.uri;
    loop {
        let Some((value, rest)) =
            params::next_value(&target[at.min(target.len())..], name, delim, insensitive)
        else {
            return false;
        };
        at = target.len() - rest.len();
        // a string cannot hold a NUL
        if value.contains(&0) {
            continue;
        }
        smp.set_str(value);
        smp.flags = flag::VOL_1ST | flag::CONST;
        smp.cursor = Cursor::Offset(at);
        if at < target.len() {
            smp.flags |= flag::NOT_LAST;
        }
        return true;
    }
}

fn url_param_val(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    if !url_param(args, smp, ctx) {
        return false;
    }
    let value = strl2ic(smp.data.bytes());
    smp.set_sint(value.into());
    true
}

/// The host and port of an absolute target (`url2sa`).
fn url_target(smp: &mut Sample, ctx: &mut dyn Context) -> Option<(std::net::Ipv4Addr, u16)> {
    let line = request_line(smp, ctx)?;
    let target = uri::split(&line.uri);
    let default = match target.scheme? {
        s if s.eq_ignore_ascii_case(b"http://") => 80,
        s if s.eq_ignore_ascii_case(b"https://") => 443,
        _ => return None,
    };
    let (host, port) = uri::split_host_port(target.authority);
    let port = match port {
        Some(p) if !p.is_empty() => u16::try_from(str2ui_unchecked(p)).ok()?,
        _ => default,
    };
    Some((ip::parse_ipv4(host)?, port))
}

fn url_ip(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some((addr, _)) = url_target(smp, ctx) else {
        return false;
    };
    smp.data = Data::Ipv4(addr);
    smp.flags = 0;
    true
}

fn url_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some((_, port)) = url_target(smp, ctx) else {
        return false;
    };
    smp.set_sint(port.into());
    smp.flags = 0;
    true
}

/// The next occurrence of a header, as `hdr` and `fhdr` find it.
fn occurrence(
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
    side: Direction,
    full: bool,
) -> bool {
    let Some(name) = args.str_at(0) else {
        return false;
    };
    let mut occ = args.sint_at(1).unwrap_or(0) as i32;
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    let after = match &smp.cursor {
        Cursor::Header(pos) if smp.flags & flag::NOT_LAST != 0 => Some(pos.clone()),
        _ => None,
    };
    if occ == 0 && smp.opt & opt::ITERATE == 0 {
        // a single fetch takes the last one by default
        occ = -1;
    }
    if occ == 0 {
        smp.flags |= flag::NOT_LAST;
    }
    smp.flags |= flag::VOL_HDR | flag::CONST;
    match msg.header_occurrence(name, occ, after.as_ref(), full) {
        Some(pos) => {
            smp.set_str(msg.header_value(&pos));
            smp.cursor = Cursor::Header(pos);
            true
        }
        None => {
            smp.set_str(Vec::new());
            smp.flags &= !flag::NOT_LAST;
            false
        }
    }
}

fn hdr(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    occurrence(args, smp, ctx, side, false)
}

fn fhdr(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    occurrence(args, smp, ctx, side, true)
}

fn count(
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
    side: Direction,
    full: bool,
) -> bool {
    let name = args.str_at(0).unwrap_or_default();
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    let found = std::iter::successors(msg.find_header(name, None, full), |p| {
        msg.find_header(name, Some(p), full)
    })
    .count();
    smp.set_sint(found as i64);
    smp.flags = flag::VOL_HDR;
    true
}

fn hdr_cnt(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    count(args, smp, ctx, side, false)
}

fn fhdr_cnt(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    count(args, smp, ctx, side, true)
}

fn hdr_val(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    if !hdr(args, smp, ctx, side) {
        return false;
    }
    let value = strl2ic(smp.data.bytes());
    smp.set_sint(value.into());
    true
}

/// An address: IPv4, maybe with a port, or IPv6, maybe in brackets.
fn header_address(value: &[u8]) -> Option<Data> {
    if let Some((addr, len)) = ip::parse_ipv4_prefix(value)
        && len > 0
    {
        if len == value.len() {
            return Some(Data::Ipv4(addr));
        }
        let port = value.get(len..).and_then(|r| r.strip_prefix(b":"));
        if port
            .and_then(parse_i32)
            .is_some_and(|p| (0..=65535).contains(&p))
        {
            return Some(Data::Ipv4(addr));
        }
    }
    let value = value.split(|&c| c == 0).next().unwrap_or_default();
    let inner = value.strip_prefix(b"[").and_then(|v| v.strip_suffix(b"]"));
    match inner {
        Some(inner) => ip::parse_ipv6(inner).map(Data::Ipv6),
        None => ip::parse_ipv6(value).map(Data::Ipv6),
    }
}

/// The next occurrence that is an address.
fn hdr_ip(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    while hdr(args, smp, ctx, side) {
        if let Some(addr) = header_address(smp.data.bytes()) {
            smp.data = addr;
            return true;
        }
        if smp.flags & flag::NOT_LAST == 0 {
            break;
        }
    }
    false
}

fn hdr_names(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let delim = args
        .str_at(0)
        .map_or(b',', |d| d.first().copied().unwrap_or(0));
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    let mut out = Vec::new();
    for block in msg.blocks() {
        match block {
            Block::EndOfHeaders => break,
            Block::Header(field) => {
                if !out.is_empty() {
                    out.push(delim);
                }
                out.extend_from_slice(&field.name);
            }
            _ => {}
        }
    }
    if out.len() > ctx.bufsize() {
        return false;
    }
    smp.set_str(out);
    smp.flags = flag::VOL_HDR;
    true
}

/// The scheme and the credentials of the request's `Authorization` header.
fn authorization<'c>(ctx: &'c dyn Context, msg: &'c Message) -> Option<(&'c [u8], &'c [u8])> {
    let name: &[u8] = if ctx.proxy_connection() {
        b"proxy-authorization"
    } else {
        b"authorization"
    };
    let pos = msg.find_header(name, None, false)?;
    let value = msg.header_value(&pos);
    let space = value.iter().position(|&c| c == b' ').filter(|&i| i > 0)?;
    let rest = &value[space..];
    let spaces = rest.iter().take_while(|&&c| c == b' ').count();
    Some((&value[..space], &rest[spaces..]))
}

/// The user and password of `Basic` authentication.
fn basic(smp: &mut Sample, ctx: &mut dyn Context) -> Option<(Vec<u8>, Vec<u8>)> {
    let msg = message(smp, ctx, Q)?;
    let (scheme, data) = authorization(ctx, msg)?;
    if !scheme.eq_ignore_ascii_case(b"basic") {
        return None;
    }
    let decoded = hap_core::base64::decode(data).ok()?;
    let text = decoded.split(|&c| c == 0).next().unwrap_or_default();
    let colon = text.iter().position(|&c| c == b':')?;
    Some((text[..colon].to_vec(), text[colon + 1..].to_vec()))
}

fn auth_type(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let is_basic = basic(smp, ctx).is_some();
    let kind: &[u8] = if is_basic {
        b"Basic"
    } else {
        let bearer = message(smp, ctx, Q)
            .and_then(|m| authorization(ctx, m))
            .is_some_and(|(s, _)| s.eq_ignore_ascii_case(b"bearer"));
        if !bearer {
            return false;
        }
        b"Bearer"
    };
    smp.set_str(kind);
    smp.flags = flag::CONST;
    true
}

fn auth_user(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    match basic(smp, ctx) {
        Some((user, _)) => set_const(smp, user, 0),
        None => false,
    }
}

fn auth_pass(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    match basic(smp, ctx) {
        Some((_, pass)) => set_const(smp, pass, 0),
        None => false,
    }
}

fn auth_bearer(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(msg) = message(smp, ctx, Q) else {
        return false;
    };
    let token = match args.str_at(0) {
        // any header, read as `Bearer <token>`
        Some(name) => msg.find_header(name, None, false).and_then(|pos| {
            let value = msg.header_value(&pos);
            let space = value.iter().position(|&c| c == b' ').filter(|&i| i > 0)?;
            if !value[..space].eq_ignore_ascii_case(b"bearer") {
                return None;
            }
            let rest = &value[space + 1..];
            let spaces = rest.iter().take_while(|&&c| c == b' ').count();
            Some(&rest[spaces..])
        }),
        None => authorization(ctx, msg)
            .filter(|(s, _)| s.eq_ignore_ascii_case(b"bearer"))
            .map(|(_, data)| data),
    };
    match token.map(<[u8]>::to_vec) {
        Some(token) => set_const(smp, token, 0),
        None => false,
    }
}
