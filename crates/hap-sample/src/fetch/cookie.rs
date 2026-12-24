//! Cookie fetches.
//! C: http_fetch.c: smp_fetch_cookie, smp_fetch_cookie_cnt, smp_fetch_cookie_val,
//! smp_fetch_cookie_names

use super::http::message;
use crate::args::{Arg, ArgType, Args, Spec};
use crate::context::{Context, Direction};
use crate::place::use_;
use crate::registry::{Fetch, FetchFn, new_fetch as fetch};
use crate::sample::{Cursor, Sample, SmpType as T, flag, opt};
use hap_core::number::strl2ic;
use hap_http::cookie;

const NAME: Spec = Spec {
    min: 0,
    types: &[ArgType::Str],
};

const RQ: u32 = use_::HRQHV;
const RS: u32 = use_::HRSHV;

use Direction::{Request as Q, Response as S};

macro_rules! sided {
    ($run:ident, $side:expr) => {{
        fn f(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            $run(args, smp, ctx, $side)
        }
        f
    }};
}

const fn cook(name: &'static str, output: T, use_bits: u32, run: FetchFn) -> Fetch {
    fetch(name, NAME, None, output, use_bits, run)
}

pub(super) const TABLE: &[Fetch] = &[
    cook("cook", T::Str, RQ, sided!(value, Q)),
    cook("cookie", T::Str, RQ | RS, cookie),
    cook("cook_cnt", T::Sint, RQ, sided!(count, Q)),
    cook("cook_val", T::Sint, RQ, sided!(number, Q)),
    cook("req.cook", T::Str, RQ, sided!(value, Q)),
    cook("req.cook_cnt", T::Sint, RQ, sided!(count, Q)),
    cook("req.cook_val", T::Sint, RQ, sided!(number, Q)),
    cook("req.cook_names", T::Str, RQ, sided!(names, Q)),
    cook("res.cook", T::Str, RS, sided!(value, S)),
    cook("res.cook_cnt", T::Sint, RS, sided!(count, S)),
    cook("res.cook_val", T::Sint, RS, sided!(number, S)),
    cook("res.cook_names", T::Str, RS, sided!(names, S)),
    cook("scook", T::Str, RS, sided!(value, S)),
    cook("scook_cnt", T::Sint, RS, sided!(count, S)),
    cook("scook_val", T::Sint, RS, sided!(number, S)),
];

fn header_name(side: Direction) -> &'static [u8] {
    match side {
        Direction::Request => b"cookie",
        Direction::Response => b"set-cookie",
    }
}

/// The value of the next cookie called like the argument (any without one).
/// When iterating, every occurrence; otherwise the last one with that name, or
/// the first cookie without a name.
fn value(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let name = args.str_at(0).unwrap_or_default();
    let (mut header, mut at) = match std::mem::take(&mut smp.cursor) {
        Cursor::Cookie { header, at } if smp.flags & flag::NOT_LAST != 0 => {
            (Some(header), Some(at))
        }
        _ => (None, None),
    };
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    // the request's header lists cookies, a response header holds one
    let list = Direction::of(smp.opt) == Q;
    smp.flags |= flag::VOL_HDR;
    let mut found = false;
    loop {
        let offset = match at {
            Some(offset) => offset,
            None => {
                let Some(next) = msg.find_header(header_name(side), header.as_ref(), false) else {
                    break;
                };
                let short = msg.header_value(&next).len() < name.len() + 1;
                header = Some(next);
                if short {
                    continue;
                }
                0
            }
        };
        let Some(pos) = &header else { break };
        let text = msg.header_value(pos);
        smp.flags |= flag::CONST;
        let Some((value, rest)) =
            cookie::find_value(text.get(offset..).unwrap_or_default(), name, list)
        else {
            at = None;
            continue;
        };
        let next = text.len() - rest.len();
        smp.set_str(value);
        found = true;
        if smp.opt & opt::ITERATE != 0 {
            smp.cursor = Cursor::Cookie {
                header: pos.clone(),
                at: next,
            };
            smp.flags |= flag::NOT_LAST;
            return true;
        }
        if name.is_empty() {
            break;
        }
        at = Some(next);
    }
    smp.flags &= !flag::NOT_LAST;
    found
}

/// `cookie`: that of the side being processed.
fn cookie(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    value(args, smp, ctx, Direction::of(smp.opt))
}

fn number(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    if !value(args, smp, ctx, side) {
        return false;
    }
    let number = strl2ic(smp.data.bytes());
    smp.set_sint(number.into());
    true
}

fn count(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let name = args.str_at(0).unwrap_or_default();
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    let list = Direction::of(smp.opt) == Q;
    let mut found = 0;
    let mut header = None;
    while let Some(pos) = msg.find_header(header_name(side), header.as_ref(), false) {
        let mut text = msg.header_value(&pos);
        header = Some(pos);
        if text.len() < name.len() + 1 {
            continue;
        }
        smp.flags |= flag::CONST;
        while let Some((_, rest)) = cookie::find_value(text, name, list) {
            found += 1;
            text = rest;
            if side == S {
                break;
            }
        }
    }
    smp.set_sint(found);
    smp.flags |= flag::VOL_HDR;
    true
}

fn names(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let delimiter = args
        .str_at(0)
        .map_or(b',', |d| d.first().copied().unwrap_or(0));
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    smp.flags |= flag::VOL_HDR;
    let mut out = Vec::new();
    let mut header = None;
    // a `Set-Cookie` header is read whole: its dates hold commas
    while let Some(pos) = msg.find_header(header_name(side), header.as_ref(), side == S) {
        let mut text = msg.header_value(&pos);
        header = Some(pos);
        while let Some((name, rest)) = cookie::next_name(text, side == Q) {
            if !out.is_empty() {
                out.push(delimiter);
            }
            out.extend_from_slice(name);
            text = rest;
        }
    }
    if out.len() > ctx.bufsize() {
        return false;
    }
    smp.set_str(out);
    true
}
