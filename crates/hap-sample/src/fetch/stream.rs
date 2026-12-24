//! Information about the connection and the objects a stream is attached to.
//! C: tcp_sample.c, listener.c, frontend.c, backend.c, connection.c

use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::{Context, Names};
use crate::expr::ParseEnv;
use crate::place::use_;
use crate::registry::{Fetch, new_fetch as fetch};
use crate::sample::{Cursor, Data, Sample, SmpType as T, flag};
use hap_core::number::strtol;
use std::net::{IpAddr, SocketAddr};

const PP2_AUTHORITY: u8 = 0x02;
const PP2_UNIQUE_ID: u8 = 0x05;

const TLV: Spec = Spec {
    min: 1,
    types: &[ArgType::Str],
};

/// The type a name of `fc_pp_tlv` stands for, or a number
/// (`smp_check_tlv_type`).
fn check_tlv(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    const NAMES: &[(&str, u8)] = &[
        ("ALPN", 0x01),
        ("AUTHORITY", PP2_AUTHORITY),
        ("CRC32C", 0x03),
        ("NOOP", 0x04),
        ("UNIQUE_ID", PP2_UNIQUE_ID),
        ("SSL", 0x20),
        ("SSL_VERSION", 0x21),
        ("SSL_CN", 0x22),
        ("SSL_CIPHER", 0x23),
        ("SSL_SIG_ALG", 0x24),
        ("SSL_KEY_ALG", 0x25),
        ("NETNS", 0x30),
    ];
    let text = args.str_at(0).unwrap_or_default().to_vec();
    let named = NAMES
        .iter()
        .find(|(name, _)| text.eq_ignore_ascii_case(name.as_bytes()));
    let kind = match named {
        Some(&(_, kind)) => kind,
        None => {
            let (value, used) = strtol(&text, 0);
            let shown = String::from_utf8_lossy(&text);
            if used < text.len() {
                return Err(format!("Could not convert type '{shown}'"));
            }
            u8::try_from(value as i32).map_err(|_| format!("Invalid TLV Type '{shown}'"))?
        }
    };
    if let Some(arg) = args.first_mut() {
        *arg = Arg::Sint(kind.into());
    }
    Ok(())
}

pub(super) const TABLE: &[Fetch] = &[
    fetch("src", NONE, None, T::Addr, use_::L4CLI, src),
    fetch("src_port", NONE, None, T::Sint, use_::L4CLI, src_port),
    fetch("dst", NONE, None, T::Addr, use_::L4CLI, dst),
    fetch("dst_port", NONE, None, T::Sint, use_::L4CLI, dst_port),
    fetch("fc_dst", NONE, None, T::Addr, use_::L4CLI, fc_dst),
    fetch("fc_dst_port", NONE, None, T::Sint, use_::L4CLI, fc_dst_port),
    fetch("fc_src", NONE, None, T::Addr, use_::L4CLI, fc_src),
    fetch("fc_src_port", NONE, None, T::Sint, use_::L4CLI, fc_src_port),
    fetch(
        "fc_pp_authority",
        NONE,
        None,
        T::Str,
        use_::L4CLI,
        authority,
    ),
    fetch("fc_pp_tlv", TLV, Some(check_tlv), T::Str, use_::L5CLI, tlv),
    fetch(
        "fc_pp_unique_id",
        NONE,
        None,
        T::Str,
        use_::L4CLI,
        unique_id,
    ),
    fetch("so_id", NONE, None, T::Sint, use_::FTEND, so_id),
    fetch("so_name", NONE, None, T::Str, use_::FTEND, so_name),
    fetch("fe_id", NONE, None, T::Sint, use_::FTEND, fe_id),
    fetch("fe_name", NONE, None, T::Str, use_::FTEND, fe_name),
    fetch("be_id", NONE, None, T::Sint, use_::BKEND, be_id),
    fetch("be_name", NONE, None, T::Str, use_::BKEND, be_name),
    fetch("srv_id", NONE, None, T::Sint, use_::SERVR, srv_id),
    fetch("srv_name", NONE, None, T::Str, use_::SERVR, srv_name),
];

fn address(smp: &mut Sample, addr: Option<SocketAddr>) -> bool {
    match addr.map(|a| a.ip()) {
        Some(IpAddr::V4(a)) => smp.data = Data::Ipv4(a),
        Some(IpAddr::V6(a)) => smp.data = Data::Ipv6(a),
        None => return false,
    }
    smp.flags = 0;
    true
}

fn port(smp: &mut Sample, addr: Option<SocketAddr>) -> bool {
    match addr.map(|a| a.port()) {
        Some(p) if p != 0 => {
            smp.set_sint(p.into());
            smp.flags = 0;
            true
        }
        _ => false,
    }
}

fn src(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    address(smp, ctx.client().source)
}

fn src_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    port(smp, ctx.client().source)
}

fn dst(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    address(smp, ctx.client().destination)
}

fn dst_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    port(smp, ctx.client().destination)
}

fn fc_src(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    address(smp, ctx.connection().source)
}

fn fc_src_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    port(smp, ctx.connection().source)
}

fn fc_dst(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    address(smp, ctx.connection().destination)
}

fn fc_dst_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    port(smp, ctx.connection().destination)
}

/// The next TLV of type `kind`, after the one `smp` had.
fn next_tlv(kind: u8, smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let from = match smp.cursor {
        Cursor::Offset(at) => at,
        _ => 0,
    };
    let Some((at, value)) = ctx.pp_tlv(kind, from) else {
        smp.flags &= !flag::NOT_LAST;
        return false;
    };
    let value = value.to_vec();
    smp.cursor = Cursor::Offset(at + 1);
    smp.set_str(value);
    smp.flags |= flag::NOT_LAST;
    true
}

fn tlv(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let kind = args.sint_at(0).and_then(|kind| u8::try_from(kind).ok());
    kind.is_some_and(|kind| next_tlv(kind, smp, ctx))
}

/// Only the first of its kind.
fn first_tlv(kind: u8, smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let found = next_tlv(kind, smp, ctx);
    smp.flags &= !flag::NOT_LAST;
    found
}

fn authority(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    first_tlv(PP2_AUTHORITY, smp, ctx)
}

fn unique_id(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    first_tlv(PP2_UNIQUE_ID, smp, ctx)
}

type Object<'a> = Option<(&'a [u8], i64)>;

fn name(smp: &mut Sample, ctx: &mut dyn Context, of: for<'a> fn(&Names<'a>) -> Object<'a>) -> bool {
    let Some(name) = of(&ctx.names()).map(|(n, _)| n.to_vec()) else {
        return false;
    };
    smp.set_str(name);
    smp.flags = flag::CONST;
    true
}

fn id(smp: &mut Sample, ctx: &mut dyn Context, of: for<'a> fn(&Names<'a>) -> Object<'a>) -> bool {
    let Some((_, id)) = of(&ctx.names()) else {
        return false;
    };
    smp.set_sint(id);
    true
}

macro_rules! object {
    ($field:ident, $id:ident, $name:ident) => {
        fn $id(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            id(smp, ctx, |n| n.$field)
        }

        fn $name(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            name(smp, ctx, |n| n.$field)
        }
    };
}

object!(listener, so_id, so_name);
object!(frontend, fe_id, fe_name);
object!(backend, be_id, be_name);
object!(server, srv_id, srv_name);
