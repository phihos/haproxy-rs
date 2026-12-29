//! What the transaction keeps: statuses, captures, the request line of the
//! logs and the unique id.
//! C: http_fetch.c: smp_fetch_srv_status, smp_fetch_uniqueid,
//! smp_fetch_capture_*, smp_fetch_hdng

use super::http::message;
use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::{Context, Direction};
use crate::expr::ParseEnv;
use crate::place::{use_, val};
use crate::registry::{Fetch, FetchFn, new_fetch as fetch};
use crate::sample::{Sample, SmpType as T, flag};
use hap_core::number::str2ui_unchecked;
use hap_http::uri;

const INDEX: Spec = Spec {
    min: 1,
    types: &[ArgType::Sint],
};

use Direction::{Request as Q, Response as S};

const fn plain(name: &'static str, output: T, use_bits: u32, run: FetchFn) -> Fetch {
    fetch(name, NONE, None, output, use_bits, run)
}

const fn capture(name: &'static str, use_bits: u32, run: FetchFn) -> Fetch {
    fetch(name, INDEX, Some(check_capture), T::Str, use_bits, run)
}

pub(super) const TABLE: &[Fetch] = &[
    capture("capture.req.hdr", use_::HRQHP, request_capture),
    plain("capture.req.method", T::Str, use_::HRQHP, logged_method),
    plain(
        "capture.req.uri",
        T::Str,
        use_::HRQHP | use_::MAY_ALIAS,
        logged_path,
    ),
    plain("capture.req.ver", T::Str, use_::HRQHP, captured_version),
    capture("capture.res.hdr", use_::HRSHP, response_capture),
    // C declares it as reading the request
    plain("capture.res.ver", T::Str, use_::HRQHP, response_version),
    plain("res.cache_hit", T::Bool, use_::HRSHP, cache_hit).also_at(val::RESPONSE),
    plain("res.cache_name", T::Str, use_::HRSHP, cache_name).also_at(val::RESPONSE),
    plain("res.comp", T::Bool, use_::HRSHP, response_compressed),
    plain("res.comp_algo", T::Str, use_::HRSHP, response_algorithm),
    plain("server_status", T::Sint, use_::HRSHP, server_status),
    plain("txn.status", T::Sint, use_::HRSHP, txn_status),
    // C gives it the number of a source instead of its bit
    plain(
        "unique-id",
        T::Str,
        use_::CONST | use_::LISTN | use_::FTEND,
        unique_id,
    ),
    plain("bs.hdng.fixed", T::Sint, use_::L5SRV, |_, smp, ctx| {
        hardening(smp, ctx, false, true)
    }),
    plain("bs.hdng.found", T::Sint, use_::L5SRV, |_, smp, ctx| {
        hardening(smp, ctx, false, false)
    }),
    plain("fs.hdng.fixed", T::Sint, use_::L5CLI, |_, smp, ctx| {
        hardening(smp, ctx, true, true)
    }),
    plain("fs.hdng.found", T::Sint, use_::L5CLI, |_, smp, ctx| {
        hardening(smp, ctx, true, false)
    }),
];

fn check_capture(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    if args.sint_at(0).is_some_and(|id| id < 0) {
        return Err("capture identifier must be >= 0".into());
    }
    Ok(())
}

/// The status the response message carries, when it is being looked at.
fn message_status(smp: &mut Sample, ctx: &dyn Context) -> Option<u16> {
    let line = message(smp, ctx, S)?.status_line()?;
    u16::try_from(str2ui_unchecked(&line.code)).ok()
}

/// Whether C has a transaction to read a status from (`smp->strm->txn.http`): the line of
/// `log-steps accept` is built before there is one.
fn no_transaction(ctx: &dyn Context) -> bool {
    ctx.message(Q).is_none() || ctx.transaction_method().is_none()
}

fn server_status(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    if no_transaction(ctx) {
        return false;
    }
    let Some(status) = ctx.server_status().or_else(|| message_status(smp, ctx)) else {
        return false;
    };
    smp.flags = flag::VOL_1ST;
    smp.set_sint(status.into());
    true
}

fn response_compressed(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    smp.set_bool(ctx.response_compressed());
    true
}

fn response_algorithm(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(name) = ctx.response_compression() else {
        return false;
    };
    smp.set_str(name.as_bytes().to_vec());
    true
}

fn cache_hit(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let hit = ctx.cache_name().is_some();
    smp.set_bool(hit);
    true
}

fn cache_name(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(name) = ctx.cache_name() else {
        return false;
    };
    smp.set_str(name.to_vec());
    true
}

fn txn_status(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    if no_transaction(ctx) {
        return false;
    }
    let Some(status) = ctx.txn_status().or_else(|| message_status(smp, ctx)) else {
        return false;
    };
    smp.set_sint(status.into());
    true
}

fn unique_id(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(id) = ctx.as_log().and_then(|log| log.log_unique_id()) else {
        return false;
    };
    smp.set_str(id);
    smp.flags = flag::CONST;
    true
}

/// The captured header `args` numbers, up to a NUL.
fn captured(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let index = usize::try_from(args.sint_at(0).unwrap_or(0)).unwrap_or(usize::MAX);
    let Some(log) = ctx.as_log() else {
        return false;
    };
    let slots = match side {
        Direction::Request => log.request_captures(),
        Direction::Response => log.response_captures(),
    };
    let Some(Some(value)) = slots.and_then(|s| s.get(index)) else {
        return false;
    };
    let value = value.split(|&c| c == 0).next().unwrap_or_default().to_vec();
    smp.set_str(value);
    smp.flags |= flag::CONST;
    true
}

fn request_capture(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    captured(args, smp, ctx, Q)
}

fn response_capture(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    captured(args, smp, ctx, S)
}

/// The request line as the logs keep it.
fn logged_line(ctx: &mut dyn Context) -> Option<Vec<u8>> {
    Some(ctx.as_log()?.request_line()?.to_vec())
}

fn logged_method(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(line) = logged_line(ctx) else {
        return false;
    };
    let method = line.split(|&c| c == b' ' || c == 0).next();
    smp.set_str(method.unwrap_or_default());
    smp.flags = flag::CONST;
    true
}

fn logged_path(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(line) = logged_line(ctx) else {
        return false;
    };
    let line = line.split(|&c| c == 0).next().unwrap_or_default();
    let mut words = line.split(|&c| c == b' ');
    let (Some(_), Some(target)) = (words.next(), words.next()) else {
        return false;
    };
    let Some(path) = uri::path(target) else {
        return false;
    };
    smp.set_str(path);
    smp.flags = flag::CONST;
    true
}

fn version(smp: &mut Sample, version: Option<&[u8]>) -> bool {
    let Some([_, _, _, _, _, major, _, minor]) = version else {
        return false;
    };
    let digit = |c: &u8| i32::from(*c) - i32::from(b'0');
    smp.set_str(format!("HTTP/{}.{}", digit(major), digit(minor)));
    true
}

fn captured_version(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let kept = ctx.captured_version().map(<[u8]>::to_vec);
    version(smp, kept.as_deref())
}

/// Of `txn->rsp.vsn` alone, not of the message: the server's version, and the
/// request's once the proxy has answered.
fn response_version(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let kept = ctx.response_version().map(<[u8]>::to_vec);
    version(smp, kept.as_deref())
}

fn hardening(smp: &mut Sample, ctx: &mut dyn Context, client: bool, fixed: bool) -> bool {
    let Some(mask) = ctx.hardening(client, fixed) else {
        return false;
    };
    smp.flags = flag::VOL_TEST;
    smp.set_sint(mask.into());
    true
}
