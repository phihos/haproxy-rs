//! Information about the connection and the objects a stream is attached to.
//! C: tcp_sample.c, listener.c, frontend.c, backend.c, connection.c

use crate::args::{Arg, NONE};
use crate::context::{Context, Names};
use crate::place::use_;
use crate::registry::{Fetch, new_fetch as fetch};
use crate::sample::{Data, Sample, SmpType as T, flag};
use std::net::{IpAddr, SocketAddr};

pub(super) const TABLE: &[Fetch] = &[
    fetch("src", NONE, None, T::Addr, use_::L4CLI, src),
    fetch("src_port", NONE, None, T::Sint, use_::L4CLI, src_port),
    fetch("dst", NONE, None, T::Addr, use_::L4CLI, dst),
    fetch("dst_port", NONE, None, T::Sint, use_::L4CLI, dst_port),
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

fn unique_id(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(id) = ctx.pp_unique_id().map(<[u8]>::to_vec) else {
        return false;
    };
    smp.set_str(id);
    smp.flags |= flag::CONST;
    true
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
