//! The HTTP body and whole header block fetches.
//! C: http_fetch.c: smp_fetch_body, smp_fetch_body_len, smp_fetch_body_size,
//! smp_fetch_body_param, smp_fetch_hdrs, smp_fetch_hdrs_bin

use super::http::message;
use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::{Context, Direction};
use crate::place::use_;
use crate::registry::{Fetch, FetchFn, new_fetch as fetch};
use crate::sample::{Cursor, Data, Sample, SmpType as T, flag};
use hap_core::number::encode_varint;
use hap_http::message::{Block, Message};
use std::borrow::Cow;
use std::sync::Arc;

const PARAM: Spec = Spec {
    min: 0,
    types: &[ArgType::Str, ArgType::Str],
};

const RQ: u32 = use_::HRQHV;
const RS: u32 = use_::HRSHV;

use Direction::{Request as Q, Response as S};

macro_rules! sided {
    ($run:ident, $side:expr) => {{
        fn f(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            $run(smp, ctx, $side)
        }
        f
    }};
}

const fn plain(name: &'static str, output: T, use_bits: u32, run: FetchFn) -> Fetch {
    fetch(name, NONE, None, output, use_bits, run)
}

pub(super) const TABLE: &[Fetch] = &[
    plain("req.body", T::Bin, RQ, sided!(body, Q)),
    plain("req.body_len", T::Sint, RQ, sided!(body_len, Q)),
    plain("req.body_size", T::Sint, RQ, sided!(body_size, Q)),
    fetch(
        "req.body_param",
        PARAM,
        None,
        T::Bin,
        RQ | use_::MAY_ALIAS,
        body_param,
    ),
    plain("req.hdrs", T::Bin, RQ, sided!(headers, Q)),
    plain("req.hdrs_bin", T::Bin, RQ, sided!(headers_bin, Q)),
    plain("res.body", T::Bin, RS, sided!(body, S)),
    plain("res.body_len", T::Sint, RS, sided!(body_len, S)),
    plain("res.body_size", T::Sint, RS, sided!(body_size, S)),
    plain("res.hdrs", T::Bin, RS, sided!(headers, S)),
    plain("res.hdrs_bin", T::Bin, RS, sided!(headers_bin, S)),
];

/// The data blocks received so far, and whether the trailers follow them.
fn data_of(msg: &Message) -> (impl Iterator<Item = &[u8]>, bool) {
    let trailers = |b: &Block| matches!(b, Block::Trailer(_) | Block::EndOfTrailers);
    let data = msg
        .blocks()
        .take_while(move |&b| !trailers(b))
        .filter_map(|b| match b {
            Block::Data(d) => Some(&d[..]),
            _ => None,
        });
    (data, msg.blocks().any(trailers))
}

/// The data as one piece, copied only if it is in several.
fn joined(msg: &Message) -> Cow<'_, [u8]> {
    let (mut data, _) = data_of(msg);
    let first = data.next().unwrap_or_default();
    match data.next() {
        None => Cow::Borrowed(first),
        Some(second) => {
            let mut all = [first, second].concat();
            data.for_each(|d| all.extend_from_slice(d));
            Cow::Owned(all)
        }
    }
}

fn body(smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    let (chunks, finished) = data_of(msg);
    match chunks.count() {
        0 => {}
        1 => smp.flags |= flag::CONST,
        _ => smp.flags &= !flag::CONST,
    }
    smp.data = Data::Bin(joined(msg).into_owned());
    smp.flags |= flag::VOL_TEST;
    if !finished && ctx.more_body_expected(side) {
        smp.flags |= flag::MAY_CHANGE;
    }
    true
}

fn body_len(smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    let len: usize = data_of(msg).0.map(<[u8]>::len).sum();
    smp.set_sint(len as i64);
    smp.flags = flag::VOL_TEST;
    true
}

fn body_size(smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    if message(smp, ctx, side).is_none() {
        return false;
    }
    let size = ctx.body_size(side);
    smp.set_sint(size as i64);
    smp.flags = flag::VOL_TEST;
    true
}

/// The values of a URL-encoded body, one per call when iterating. The body may
/// be long and hold many of them, so it is not copied for each.
fn body_param(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let name = args.str_at(0).unwrap_or_default();
    let insensitive = args.str_at(1).and_then(|d| d.first().copied()) == Some(b'i');
    let (mut copy, start) = match std::mem::take(&mut smp.cursor) {
        Cursor::Body { copy, at } => (copy, Some(at)),
        _ => (None, None),
    };
    if start.is_none() && message(smp, ctx, Q).is_none() {
        return false;
    }
    let Some(msg) = ctx.message(Q) else {
        return false;
    };
    let body = match &copy {
        Some(body) => Cow::Borrowed(&body[..]),
        None => joined(msg),
    };
    let at = start.unwrap_or(0);
    if !super::http::next_param(smp, &body, at, name, b'&', insensitive) {
        return false;
    }
    if let Cow::Owned(body) = body {
        copy = Some(Arc::new(body));
    }
    if let Cursor::Offset(at) = smp.cursor {
        smp.cursor = Cursor::Body { copy, at };
    }
    true
}

/// The headers as HTTP/1 writes them, with the empty line.
fn headers(smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let limit = ctx.bufsize();
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    let mut out = Vec::new();
    for block in msg.blocks() {
        match block {
            Block::Header(field) => {
                if out.len() + field.name.len() + field.value.len() + 4 > limit {
                    return false;
                }
                out.extend_from_slice(&field.name);
                out.extend_from_slice(b": ");
                out.extend_from_slice(&field.value);
                out.extend_from_slice(b"\r\n");
            }
            Block::EndOfHeaders => {
                if out.len() + 2 > limit {
                    return false;
                }
                out.extend_from_slice(b"\r\n");
                break;
            }
            _ => {}
        }
    }
    smp.set_str(out);
    true
}

/// The headers as lengths and bytes, ending with an empty pair, as SPOE sends
/// them.
fn headers_bin(smp: &mut Sample, ctx: &mut dyn Context, side: Direction) -> bool {
    let limit = ctx.bufsize();
    let Some(msg) = message(smp, ctx, side) else {
        return false;
    };
    let mut out = Vec::new();
    for block in msg.blocks() {
        match block {
            Block::Header(field) => {
                for text in [&field.name, &field.value] {
                    encode_varint(&mut out, text.len() as u64);
                    out.extend_from_slice(text);
                }
            }
            Block::EndOfHeaders => {
                out.extend_from_slice(&[0, 0]);
                break;
            }
            _ => {}
        }
        if out.len() > limit {
            return false;
        }
    }
    if out.len() > limit {
        return false;
    }
    smp.data = Data::Bin(out);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::Context;
    use hap_http::message::{Field, LineFlags, RequestLine};
    use hap_http::method::Method;

    struct Ctx(Message);

    impl Context for Ctx {
        fn message(&self, _: Direction) -> Option<&Message> {
            Some(&self.0)
        }
    }

    #[test]
    fn parameters_of_a_body_in_pieces() {
        let mut msg = Message::new(16000);
        let line = RequestLine {
            flags: LineFlags::default(),
            method: Method::Post,
            name: b"POST".to_vec(),
            uri: b"/".to_vec(),
            version: b"HTTP/1.1".to_vec(),
        };
        msg.push(Block::Request(line)).expect("room");
        msg.push(Block::EndOfHeaders).expect("room");
        msg.push(Block::Data(b"p=1&p".to_vec())).expect("room");
        msg.push(Block::Data(b"=2&q=3".to_vec())).expect("room");
        let trailer = Field {
            name: b"x".to_vec(),
            value: b"y".to_vec(),
        };
        msg.push(Block::Trailer(trailer)).expect("room");
        let mut ctx = Ctx(msg);
        let args = [Arg::Str(b"p".to_vec())];
        let mut smp = Sample::new(0);
        for expected in [b"1", b"2"] {
            assert!(body_param(&args, &mut smp, &mut ctx));
            assert_eq!(smp.data.bytes(), expected);
        }
        assert!(!body_param(&args, &mut smp, &mut ctx));
    }
}
