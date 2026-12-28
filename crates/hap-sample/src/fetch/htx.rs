//! The fetches for developers which show the blocks of a message, as HTX
//! keeps them.
//! C: http_htx.c: smp_fetch_is_htx, smp_fetch_htx_*

use hap_http::message::{Block, Message};

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::context::{Context, Direction};
use crate::expr::ParseEnv;
use crate::place::{use_, use_ as U};
use crate::registry::{Fetch, new_fetch as fetch, spec};
use crate::sample::{Data, Sample, SmpType as T, flag};
use hap_core::number::read_uint;

const STR_1: Spec = spec(1, &[A::Str]);

const HEAD: i64 = -1;
const TAIL: i64 = -2;
const FIRST: i64 = -3;

/// The position of an HTX block, or one of the special names (`val_blk_arg`).
fn check_block(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let text = args.str_at(0).unwrap_or_default();
    let position = match text {
        b"" => {
            return Err(
                "a block position is expected (> 0) or a special block name (head, tail, first)"
                    .into(),
            );
        }
        b"head" => HEAD,
        b"tail" => TAIL,
        b"first" => FIRST,
        _ if !text.iter().all(u8::is_ascii_digit) => {
            return Err("invalid block position".into());
        }
        _ => match read_uint(text).0 as i32 {
            position @ 0.. => i64::from(position),
            _ => return Err("block position must not be negative".into()),
        },
    };
    args[0] = Arg::Sint(position);
    Ok(())
}

/// The message of the direction of the rule, if anything of it is there
/// (`smp_prefetch_htx`).
fn message<'a>(smp: &Sample, ctx: &'a dyn Context) -> Option<&'a Message> {
    ctx.htx_stream()?;
    ctx.prefetches();
    let direction = Direction::of(smp.opt);
    ctx.message(direction).filter(|m| !m.is_empty())
}

/// What the figures about a whole message end with.
fn figure(smp: &mut Sample, value: Option<usize>) -> bool {
    value.is_some_and(|value| {
        smp.set_sint(value as i64);
        smp.flags = flag::VOLATILE | flag::MAY_CHANGE;
        true
    })
}

macro_rules! figure {
    ($name:literal, |$message:ident| $value:expr) => {{
        fn run(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            let value = message(smp, ctx).map(|$message| $value);
            figure(smp, value)
        }
        fetch($name, NONE, None, T::Sint, U::HRQHV | U::HRSHV, run)
    }};
}

/// The block the argument names, `None` if there is no such block.
fn block<'a>(args: &[Arg], message: &'a Message) -> Option<&'a Block> {
    let positions = message.positions();
    let position = match args.sint_at(0)? {
        HEAD | FIRST => positions.start,
        TAIL => positions.end.checked_sub(1)?,
        position => usize::try_from(position).ok()?,
    };
    message.block_at(position)
}

fn type_name(block: Option<&Block>) -> &'static [u8] {
    match block {
        Some(Block::Request(_)) => b"HTX_BLK_REQ_SL",
        Some(Block::Response(_)) => b"HTX_BLK_RES_SL",
        Some(Block::Header(_)) => b"HTX_BLK_HDR",
        Some(Block::EndOfHeaders) => b"HTX_BLK_EOH",
        Some(Block::Data(_)) => b"HTX_BLK_DATA",
        Some(Block::Tunnel(_)) => b"HTX_BLK_RAW_DATA",
        Some(Block::Trailer(_)) => b"HTX_BLK_TLR",
        Some(Block::EndOfTrailers) => b"HTX_BLK_EOT",
        None => b"HTX_BLK_UNUSED",
    }
}

/// The payload of a block, what `htx_get_blksz` counts.
fn size(block: &Block) -> usize {
    block.size() - hap_http::message::BLOCK_OVERHEAD
}

/// A fetch of a part of one block: `part` gives nothing for a block which has
/// none, and the value is empty then.
fn part(
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
    part: impl FnOnce(Option<&Block>) -> Data,
) -> bool {
    let Some(message) = message(smp, ctx) else {
        return false;
    };
    smp.data = part(block(args, message));
    smp.flags = flag::CONST | flag::VOLATILE | flag::MAY_CHANGE;
    true
}

fn blk_type(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    part(args, smp, ctx, |b| Data::Str(type_name(b).to_vec()))
}

fn blk_size(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let found = part(args, smp, ctx, |b| {
        Data::Sint(b.map_or(0, |b| size(b) as i64))
    });
    smp.flags = flag::VOLATILE | flag::MAY_CHANGE;
    found
}

fn start_line(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let found = part(args, smp, ctx, |b| {
        let line = match b {
            Some(Block::Request(line)) => [&line.name, &line.uri, &line.version],
            Some(Block::Response(line)) => [&line.version, &line.code, &line.reason],
            _ => return Data::Str(Vec::new()),
        };
        Data::Str(line.map(|part| part.as_slice()).join(&b' '))
    });
    smp.flags = flag::VOLATILE | flag::MAY_CHANGE;
    found
}

fn header_name(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    part(args, smp, ctx, |b| match b {
        Some(Block::Header(f) | Block::Trailer(f)) => Data::Str(f.name.to_vec()),
        _ => Data::Str(Vec::new()),
    })
}

fn header_value(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    part(args, smp, ctx, |b| match b {
        Some(Block::Header(f) | Block::Trailer(f)) => Data::Str(f.value.to_vec()),
        _ => Data::Str(Vec::new()),
    })
}

fn blk_data(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    part(args, smp, ctx, |b| match b {
        Some(Block::Data(d) | Block::Tunnel(d)) => Data::Bin(d.clone()),
        _ => Data::Bin(Vec::new()),
    })
}

fn has_eom(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(eom) = message(smp, ctx).map(Message::eom) else {
        return false;
    };
    smp.set_bool(eom);
    smp.flags = flag::VOLATILE | flag::MAY_CHANGE;
    true
}

fn is_htx(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    ctx.htx_stream().is_some_and(|htx| {
        smp.set_bool(htx);
        true
    })
}

#[rustfmt::skip]
pub(super) const TABLE: &[Fetch] = &[
    figure!("internal.htx.data", |m| m.data_len()),
    figure!("internal.htx.free", |m| m.free()),
    figure!("internal.htx.free_data", |m| m.free_data()),
    fetch("internal.htx.has_eom", NONE, None, T::Bool, U::HRQHV | U::HRSHV, has_eom),
    figure!("internal.htx.nbblks", |m| m.positions().len()),
    figure!("internal.htx.size", |m| m.capacity()),
    figure!("internal.htx.used", |m| m.used()),
    fetch("internal.htx_blk.data", STR_1, Some(check_block), T::Bin, U::HRQHV | U::HRSHV, blk_data),
    fetch("internal.htx_blk.hdrname", STR_1, Some(check_block), T::Str, U::HRQHV | U::HRSHV, header_name),
    fetch("internal.htx_blk.hdrval", STR_1, Some(check_block), T::Str, U::HRQHV | U::HRSHV, header_value),
    fetch("internal.htx_blk.size", STR_1, Some(check_block), T::Sint, U::HRQHV | U::HRSHV, blk_size),
    fetch("internal.htx_blk.start_line", STR_1, Some(check_block), T::Str, U::HRQHV | U::HRSHV, start_line),
    fetch("internal.htx_blk.type", STR_1, Some(check_block), T::Str, U::HRQHV | U::HRSHV, blk_type),
    fetch("internal.strm.is_htx", NONE, None, T::Bool, use_::INTRN, is_htx),
];

#[cfg(test)]
mod tests {
    use hap_http::message::{Field, LineFlags, RequestLine};
    use hap_http::method::Method;

    use super::*;

    struct Ctx(Message);

    impl Context for Ctx {
        fn message(&self, _: Direction) -> Option<&Message> {
            Some(&self.0)
        }

        fn htx_stream(&self) -> Option<bool> {
            Some(true)
        }
    }

    fn request() -> Ctx {
        let mut message = Message::new(16000);
        let line = RequestLine {
            flags: LineFlags::default(),
            method: Method::Get,
            name: b"GET".into(),
            uri: b"/a".into(),
            version: b"HTTP/1.1".into(),
        };
        message.push(Block::Request(line)).expect("room");
        let field = Field {
            name: b"host".into(),
            value: b"x".into(),
        };
        message.push(Block::Header(field)).expect("room");
        message.push(Block::EndOfHeaders).expect("room");
        Ctx(message)
    }

    type Run = fn(&[Arg], &mut Sample, &mut dyn Context) -> bool;

    fn value(run: Run, position: i64, ctx: &mut Ctx) -> Data {
        let mut smp = Sample::new(0);
        assert!(run(&[Arg::Sint(position)], &mut smp, ctx));
        smp.data
    }

    #[test]
    fn parts_of_blocks() {
        let mut ctx = request();
        let text = |t: &str| Data::Str(t.into());
        assert_eq!(value(blk_type, HEAD, &mut ctx), text("HTX_BLK_REQ_SL"));
        assert_eq!(value(blk_type, FIRST, &mut ctx), text("HTX_BLK_REQ_SL"));
        assert_eq!(value(blk_type, TAIL, &mut ctx), text("HTX_BLK_EOH"));
        assert_eq!(value(blk_type, 9, &mut ctx), text("HTX_BLK_UNUSED"));
        assert_eq!(value(start_line, 0, &mut ctx), text("GET /a HTTP/1.1"));
        assert_eq!(value(start_line, 1, &mut ctx), text(""));
        assert_eq!(value(header_name, 1, &mut ctx), text("host"));
        assert_eq!(value(header_value, 1, &mut ctx), text("x"));
        assert_eq!(value(blk_size, 1, &mut ctx), Data::Sint(5));
        assert_eq!(value(blk_size, 2, &mut ctx), Data::Sint(1));
        assert_eq!(value(blk_data, 1, &mut ctx), Data::Bin(Vec::new()));
    }

    #[test]
    fn nothing_of_an_empty_message() {
        let mut ctx = Ctx(Message::new(16000));
        let mut smp = Sample::new(0);
        assert!(!blk_type(&[Arg::Sint(0)], &mut smp, &mut ctx));
        assert!(!has_eom(&[], &mut smp, &mut ctx));
    }
}
