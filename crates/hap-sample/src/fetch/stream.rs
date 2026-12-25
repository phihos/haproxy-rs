//! Information about the connection and the objects a stream is attached to.
//! What is only declared so far, with its argument checks, is in [`LATER`] and
//! `served.rs`.
//! C: tcp_sample.c, listener.c, frontend.c, backend.c, connection.c, stconn.c,
//! stream.c, http_htx.c, queue.c

use crate::args::{Arg, ArgType, ArgType as A, Args, NONE, Spec};
use crate::context::{Context, Names, ProxyValue};
use crate::expr::ParseEnv;
use crate::place::{use_, use_ as U};
use crate::registry::{Fetch, later_fetch, new_fetch as fetch, spec};
use crate::sample::{Cursor, Data, Sample, SmpType as T, flag};
use hap_core::number::{read_uint, strtol};
use std::net::{IpAddr, SocketAddr};

/// A timeout of the stream itself, as `set-timeout` leaves it.
macro_rules! current_timeout {
    ($name:literal, $use:expr, $value:ident) => {{
        fn run(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            let Some(value) = ctx.current_timeout(ProxyValue::$value) else {
                return false;
            };
            smp.set_sint(value);
            smp.flags = flag::VOL_TXN;
            true
        }
        fetch($name, NONE, None, T::Sint, $use, run)
    }};
}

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

/// `smp_fetch_fc_glitches`
fn glitches(smp: &mut Sample, counted: Option<Option<u32>>) -> bool {
    match counted {
        Some(Some(count)) => {
            smp.set_sint(count.into());
            true
        }
        Some(None) => {
            smp.flags |= flag::MAY_CHANGE;
            false
        }
        None => false,
    }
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

pub(super) fn address(smp: &mut Sample, addr: Option<SocketAddr>) -> bool {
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

fn so_id(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    id(smp, ctx, |n| n.listener)
}

/// A `bind` line without a `name` has none.
fn so_name(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    name(smp, ctx, |n| {
        n.listener.filter(|(name, _)| !name.is_empty())
    })
}
object!(frontend, fe_id, fe_name);
object!(backend, be_id, be_name);
object!(server, srv_id, srv_name);

/// Leaves the number of units in a second (`smp_check_accept_date_unit`).
fn check_date_unit(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    if let Some(unit) = args.str_at(0) {
        let per_second = per_second(unit).ok_or_else(|| {
            let unit = String::from_utf8_lossy(unit);
            format!("expects 's', 'ms' or 'us', got '{unit}'")
        })?;
        args[0] = Arg::Sint(per_second);
    }
    Ok(())
}

fn per_second(unit: &[u8]) -> Option<i64> {
    match unit.split(|&c| c == 0).next()? {
        b"s" => Some(1),
        b"ms" => Some(1000),
        b"us" => Some(1_000_000),
        _ => None,
    }
}

/// `val_fc_time_value`.
fn check_time_unit(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let Some(unit) = args.str_at(0) else {
        return Err("Unexpected arg type".to_string());
    };
    match per_second(unit) {
        Some(per_second) if per_second > 1 => {
            args[0] = Arg::Sint(per_second);
            Ok(())
        }
        _ => Err(format!(
            "expects 'us' or 'ms', got '{}'",
            String::from_utf8_lossy(unit)
        )),
    }
}

/// The counters take no argument, and one is only worth a warning
/// (`var_fc_counter`).
fn check_counter(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    if !args.is_empty() {
        env.warn(
            "no argument supported for 'fc_*' sample expressions returning counters.\n".into(),
        );
        args.clear();
    }
    Ok(())
}

/// The position of an HTX block, or one of the special names (`val_blk_arg`).
fn check_block(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let text = args.str_at(0).unwrap_or_default();
    let position = match text {
        b"" => {
            return Err(
                "a block position is expected (> 0) or a special block name (head, tail, first)"
                    .to_string(),
            );
        }
        b"head" => -1,
        b"tail" => -2,
        b"first" => -3,
        _ if !text.iter().all(u8::is_ascii_digit) => {
            return Err("invalid block position".to_string());
        }
        _ => match read_uint(text).0 as i32 {
            position @ 0.. => i64::from(position),
            _ => return Err("block position must not be negative".to_string()),
        },
    };
    args[0] = Arg::Sint(position);
    Ok(())
}

const SINT_0: Spec = spec(0, &[A::Sint]);
const STR_0: Spec = spec(0, &[A::Str]);
const STR_1: Spec = spec(1, &[A::Str]);

#[rustfmt::skip]
pub(super) const LATER: &[Fetch] = &[
    // src/connection.c
    fetch("bc_err", NONE, None, T::Sint, U::L4SRV, |_, smp, ctx| {
        ctx.server_error().is_some_and(|error| {
            smp.set_sint(error.number.into());
            smp.flags = 0;
            true
        })
    }),
    fetch("bc_err_name", NONE, None, T::Str, U::L4SRV, |_, smp, ctx| {
        ctx.server_error().is_some_and(|error| {
            smp.set_str(error.name);
            smp.flags = 0;
            true
        })
    }),
    fetch("bc_err_str", NONE, None, T::Str, U::L4SRV, |_, smp, ctx| {
        ctx.server_error().is_some_and(|error| {
            smp.set_str(error.text);
            smp.flags = 0;
            true
        })
    }),
    fetch("bc_glitches", NONE, None, T::Sint, U::L4SRV, |_, smp, ctx| {
        glitches(smp, ctx.glitches(true))
    }),
    later_fetch("bc_http_major", NONE, None, T::Sint, U::L4SRV),
    later_fetch("bc_nb_streams", NONE, None, T::Sint, U::L5SRV),
    later_fetch("bc_settings_streams_limit", NONE, None, T::Sint, U::L5SRV),
    fetch("fc_err", NONE, None, T::Sint, U::L4CLI, |_, smp, ctx| {
        ctx.connection_error().is_some_and(|error| {
            smp.set_sint(error.number.into());
            smp.flags = 0;
            true
        })
    }),
    fetch("fc_err_name", NONE, None, T::Str, U::L4CLI, |_, smp, ctx| {
        ctx.connection_error().is_some_and(|error| {
            smp.set_str(error.name);
            smp.flags = 0;
            true
        })
    }),
    fetch("fc_err_str", NONE, None, T::Str, U::L4CLI, |_, smp, ctx| {
        ctx.connection_error().is_some_and(|error| {
            smp.set_str(error.text);
            smp.flags = 0;
            true
        })
    }),
    fetch("fc_glitches", NONE, None, T::Sint, U::L4CLI, |_, smp, ctx| {
        glitches(smp, ctx.glitches(false))
    }),
    later_fetch("fc_http_major", NONE, None, T::Sint, U::L4CLI),
    later_fetch("fc_nb_streams", NONE, None, T::Sint, U::L4CLI),
    later_fetch("fc_rcvd_proxy", NONE, None, T::Bool, U::L4CLI),
    later_fetch("fc_settings_streams_limit", NONE, None, T::Sint, U::L5CLI),
    // src/http_htx.c
    later_fetch("internal.htx.data", NONE, None, T::Sint, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx.free", NONE, None, T::Sint, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx.free_data", NONE, None, T::Sint, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx.has_eom", NONE, None, T::Bool, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx.nbblks", NONE, None, T::Sint, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx.size", NONE, None, T::Sint, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx.used", NONE, None, T::Sint, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx_blk.data", STR_1, Some(check_block), T::Bin, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx_blk.hdrname", STR_1, Some(check_block), T::Str, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx_blk.hdrval", STR_1, Some(check_block), T::Str, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx_blk.size", STR_1, Some(check_block), T::Sint, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx_blk.start_line", STR_1, Some(check_block), T::Str, U::HRQHV | U::HRSHV),
    later_fetch("internal.htx_blk.type", STR_1, Some(check_block), T::Str, U::HRQHV | U::HRSHV),
    later_fetch("internal.strm.is_htx", NONE, None, T::Bool, U::INTRN),
    // src/listener.c
    later_fetch("dst_conn", NONE, None, T::Sint, U::FTEND),
    // src/stconn.c
    later_fetch("bs.aborted", NONE, None, T::Sint, U::L5SRV),
    later_fetch("bs.debug_str", SINT_0, None, T::Str, U::L5SRV),
    later_fetch("bs.id", NONE, None, T::Sint, U::L5SRV),
    later_fetch("bs.rst_code", NONE, None, T::Sint, U::L5SRV),
    later_fetch("fs.aborted", NONE, None, T::Sint, U::L5CLI),
    later_fetch("fs.debug_str", SINT_0, None, T::Str, U::L5CLI),
    later_fetch("fs.id", NONE, None, T::Str, U::L5CLI),
    later_fetch("fs.rst_code", NONE, None, T::Sint, U::L5CLI),
    // src/stream.c
    current_timeout!("cur_client_timeout", U::FTEND, ClientTimeout),
    current_timeout!("cur_connect_timeout", U::BKEND, ConnectTimeout),
    current_timeout!("cur_queue_timeout", U::BKEND, QueueTimeout),
    current_timeout!("cur_server_timeout", U::BKEND, ServerTimeout),
    current_timeout!("cur_tarpit_timeout", U::FTEND | U::BKEND, BackendTarpitTimeout),
    current_timeout!("cur_tunnel_timeout", U::BKEND, TunnelTimeout),
    later_fetch("last_entity", NONE, None, T::Str, U::INTRN),
    later_fetch("last_rule_file", NONE, None, T::Str, U::INTRN),
    later_fetch("last_rule_line", NONE, None, T::Sint, U::INTRN),
    later_fetch("term_events", NONE, None, T::Str, U::INTRN),
    later_fetch("txn.id32", NONE, None, T::Sint, U::INTRN),
    fetch(
        "txn.sess_term_state",
        NONE,
        None,
        T::Str,
        U::INTRN,
        |_, smp, ctx| {
            let Some(state) = ctx.termination_state() else {
                return false;
            };
            smp.set_str(state.to_vec());
            smp.flags = flag::VOLATILE;
            true
        },
    ),
    later_fetch("waiting_entity", NONE, None, T::Str, U::INTRN),
    // src/tcp_sample.c
    later_fetch("accept_date", STR_0, Some(check_date_unit), T::Sint, U::L4CLI),
    later_fetch("bc_dst", NONE, None, T::Addr, U::L4SRV),
    later_fetch("bc_dst_port", NONE, None, T::Sint, U::L4SRV),
    fetch("bc_reused", NONE, None, T::Bool, U::L4SRV, |_, smp, ctx| {
        ctx.as_log().is_some_and(|log| {
            smp.set_bool(log.counts().reused);
            true
        })
    }),
    later_fetch("bc_rtt", STR_0, Some(check_time_unit), T::Sint, U::L4CLI),
    later_fetch("bc_rttvar", STR_0, Some(check_time_unit), T::Sint, U::L4CLI),
    later_fetch("bc_src", NONE, None, T::Addr, U::L4SRV),
    later_fetch("bc_src_port", NONE, None, T::Sint, U::L4SRV),
    later_fetch("dst_is_local", NONE, None, T::Bool, U::L4CLI),
    later_fetch("fc_dst_is_local", NONE, None, T::Bool, U::L4CLI),
    later_fetch("fc_fackets", STR_0, Some(check_counter), T::Sint, U::L4CLI),
    later_fetch("fc_lost", STR_0, Some(check_counter), T::Sint, U::L4CLI),
    later_fetch("fc_reordering", STR_0, Some(check_counter), T::Sint, U::L4CLI),
    later_fetch("fc_retrans", STR_0, Some(check_counter), T::Sint, U::L4CLI),
    later_fetch("fc_rtt", STR_0, Some(check_time_unit), T::Sint, U::L4CLI),
    later_fetch("fc_rttvar", STR_0, Some(check_time_unit), T::Sint, U::L4CLI),
    later_fetch("fc_sacked", STR_0, Some(check_counter), T::Sint, U::L4CLI),
    later_fetch("fc_saved_syn", NONE, None, T::Bin, U::L4CLI),
    later_fetch("fc_src_is_local", NONE, None, T::Bool, U::L4CLI),
    later_fetch("fc_unacked", STR_0, Some(check_counter), T::Sint, U::L4CLI),
    later_fetch("request_date", STR_0, Some(check_date_unit), T::Sint, U::HRQHP),
    later_fetch("src_is_local", NONE, None, T::Bool, U::L4CLI),
];
