//! Authentication fetches.
//! C: http_fetch.c: get_http_auth and the `http_auth*` fetches

use super::http::{message, set_const};
use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::{Context, Direction};
use crate::place::use_;
use crate::registry::{Fetch, new_fetch as fetch};
use crate::sample::{Sample, SmpType as T, flag};
use hap_http::message::Message;

use Direction::Request as Q;

const NAME: Spec = Spec {
    min: 0,
    types: &[ArgType::Str],
};
const USERLIST: Spec = Spec {
    min: 1,
    types: &[ArgType::Usr],
};

const RQ: u32 = use_::HRQHV;

pub(super) const TABLE: &[Fetch] = &[
    fetch("http_auth_type", NONE, None, T::Str, RQ, auth_type),
    fetch("http_auth_user", NONE, None, T::Str, RQ, auth_user),
    fetch("http_auth_pass", NONE, None, T::Str, RQ, auth_pass),
    fetch("http_auth_bearer", NAME, None, T::Str, RQ, auth_bearer),
    fetch("http_auth", USERLIST, None, T::Bool, RQ, auth),
    fetch("http_auth_group", USERLIST, None, T::Str, RQ, auth_group),
];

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
    basic_credentials(ctx, msg)
}

/// The user and password which the request's `Authorization` header gives in
/// the `Basic` scheme (`get_http_auth`).
pub fn basic_credentials(ctx: &dyn Context, msg: &Message) -> Option<(Vec<u8>, Vec<u8>)> {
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

fn auth(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let list = args.str_at(0).unwrap_or_default();
    let Some((user, pass)) = basic(smp, ctx) else {
        return false;
    };
    let ok = ctx.check_user(list, &user, &pass);
    smp.set_bool(ok);
    true
}

/// The user's name if it may authenticate, which the `http_auth_group` ACL
/// then looks up in the groups.
fn auth_group(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let list = args.str_at(0).unwrap_or_default();
    let Some((user, pass)) = basic(smp, ctx) else {
        return false;
    };
    ctx.check_user(list, &user, &pass) && set_const(smp, user, 0)
}
