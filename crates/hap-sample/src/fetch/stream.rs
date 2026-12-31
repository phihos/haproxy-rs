//! Information about the connection and the objects a stream is attached to.
//! C: tcp_sample.c, listener.c, frontend.c, backend.c, connection.c, stconn.c,
//! stream.c, http_htx.c, queue.c

use crate::args::{Arg, ArgType, ArgType as A, Args, NONE, Spec};
use crate::context::{ConnInfo, Context, Entity, Mux, Names, ProxyValue};
use crate::conv::c_str;
use crate::expr::ParseEnv;
use crate::fetch::debug::debug_str;
use crate::place::{use_, use_ as U};
use crate::registry::{Fetch, new_fetch as fetch, spec};
use crate::sample::{Cursor, Data, Sample, SmpType as T, flag};
use hap_core::msg;
use hap_core::number::strtol;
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

fn boolean(smp: &mut Sample, value: Option<bool>) -> bool {
    value.is_some_and(|value| {
        smp.set_bool(value);
        smp.flags = 0;
        true
    })
}

/// What a multiplexer says, or that it may say later.
fn mux(smp: &mut Sample, ctx: &mut dyn Context, server: bool) -> Option<Mux> {
    match ctx.mux(server)? {
        Some(mux) => Some(mux),
        None => {
            smp.flags |= flag::MAY_CHANGE;
            None
        }
    }
}

/// `smp_fetch_fc_http_major`
fn http_major(smp: &mut Sample, ctx: &mut dyn Context, server: bool) -> bool {
    let Some(version) = mux(smp, ctx, server).and_then(|m| m.http) else {
        return false;
    };
    smp.set_sint(version.into());
    true
}

/// `smp_fetch_fc_nb_streams`
fn streams(smp: &mut Sample, ctx: &mut dyn Context, server: bool) -> bool {
    let Some(mux) = mux(smp, ctx, server) else {
        return false;
    };
    smp.set_sint(mux.streams.into());
    smp.flags = flag::VOL_TEST;
    true
}

/// `smp_fetch_fc_streams_limit`
fn streams_limit(smp: &mut Sample, ctx: &mut dyn Context, server: bool) -> bool {
    let Some(mux) = mux(smp, ctx, server) else {
        return false;
    };
    smp.set_sint(mux.limit.into());
    smp.flags = 0;
    true
}

/// `smp_fetch_sid`
fn stream_id(smp: &mut Sample, ctx: &mut dyn Context, server: bool) -> bool {
    match ctx.mux_stream(server) {
        Some(Some(id)) => {
            smp.set_sint(id);
            smp.flags = flag::VOL_TXN;
            true
        }
        Some(None) => {
            smp.flags |= flag::MAY_CHANGE;
            false
        }
        None => false,
    }
}

/// `smp_fetch_strm_aborted`
fn aborted(smp: &mut Sample, ctx: &mut dyn Context, server: bool) -> bool {
    let Some(code) = ctx.stream_abort(server) else {
        return false;
    };
    smp.set_bool(code.is_some());
    smp.flags = flag::VOL_TXN;
    true
}

/// `smp_fetch_strm_rst_code`
fn reset_code(smp: &mut Sample, ctx: &mut dyn Context, server: bool) -> bool {
    match ctx.stream_abort(server) {
        Some(Some(code)) => {
            smp.set_sint(code as i64);
            smp.flags = flag::VOL_TXN;
            true
        }
        Some(None) => {
            smp.flags |= flag::MAY_CHANGE;
            false
        }
        None => false,
    }
}

/// The text of `last_entity` and `waiting_entity`.
fn entity_text(entity: Entity) -> Vec<u8> {
    match entity {
        Entity::Rule { file, line } => {
            let mut text = file;
            text.extend_from_slice(format!(":{line}").as_bytes());
            text
        }
        Entity::Filter(id) => id,
        Entity::BufferRequest => b"http-buffer-request".to_vec(),
    }
}

fn entity(smp: &mut Sample, text: Option<Vec<u8>>) -> bool {
    text.is_some_and(|text| {
        smp.set_str(text);
        smp.flags = flag::VOL_TXN;
        true
    })
}

/// `smp_fetch_accept_date`, which `request_date` shares.
fn date(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, request: bool) -> bool {
    let Some(timing) = ctx.as_log().map(|log| log.timing()) else {
        return false;
    };
    let (seconds, micros) = timing.accept;
    // The request is in once the handshake and the wait for it are over.
    let later = match timing.idle {
        idle @ 0.. if request => idle + timing.handshake,
        _ => 0,
    };
    let micros = i64::from(micros) + later * 1000;
    let (seconds, micros) = (seconds + micros / 1_000_000, micros % 1_000_000);
    smp.set_sint(match args.sint_at(0) {
        Some(1000) => seconds * 1000 + micros / 1000,
        Some(1_000_000) => seconds * 1_000_000 + micros,
        _ => seconds,
    });
    smp.flags |= flag::VOL_TEST | flag::MAY_CHANGE;
    true
}

/// `fc_rtt` and its siblings, in milliseconds unless asked for microseconds.
fn time(
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
    server: bool,
    what: ConnInfo,
) -> bool {
    let Some(micros) = ctx.connection_info(server, what) else {
        return false;
    };
    let in_millis = args.sint_at(0).is_none_or(|unit| unit == 1000);
    smp.set_sint(if in_millis {
        (micros + 500) / 1000
    } else {
        micros
    });
    true
}

fn counter(smp: &mut Sample, ctx: &mut dyn Context, what: ConnInfo) -> bool {
    ctx.connection_info(false, what).is_some_and(|count| {
        smp.set_sint(count);
        true
    })
}

/// `smp_fetch_src_is_local` and its siblings.
fn local(smp: &mut Sample, ctx: &mut dyn Context, addr: Option<SocketAddr>) -> bool {
    // A connection without an address of IP is over a UNIX socket, which C counts as local.
    let local = addr.map_or(Some(true), |a| ctx.is_local(a.ip()));
    boolean(smp, local)
}

const PP2_AUTHORITY: u8 = 0x02;
const PP2_UNIQUE_ID: u8 = 0x05;

const TLV: Spec = Spec {
    min: 1,
    types: &[ArgType::Str],
};

/// The type a name of `fc_pp_tlv` stands for, or a number
/// (`smp_check_tlv_type`).
fn check_tlv(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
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
    // A number, and what is said, end at a NUL; a name is compared whole.
    let named = NAMES
        .iter()
        .find(|(name, _)| text.eq_ignore_ascii_case(name.as_bytes()));
    let kind = match named {
        Some(&(_, kind)) => kind,
        None => {
            let text = c_str(&text);
            let (value, used) = strtol(text, 0);
            let shown = &text;
            if used < text.len() {
                return Err(msg!("Could not convert type '{}'", shown));
            }
            u8::try_from(value as i32).map_err(|_| msg!("Invalid TLV Type '{}'", shown))?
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
    ctx.asks_destination();
    address(smp, ctx.client().destination)
}

fn dst_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    ctx.asks_destination();
    port(smp, ctx.client().destination)
}

fn fc_src(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    address(smp, ctx.connection().source)
}

fn fc_src_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    port(smp, ctx.connection().source)
}

fn fc_dst(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    ctx.asks_destination();
    address(smp, ctx.connection().destination)
}

fn fc_dst_port(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    ctx.asks_destination();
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
/// The backend is the stream's: without one there is none, though `%b` of
/// such a line names the frontend.
fn be_id(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    !ctx.without_stream() && id(smp, ctx, |n| n.backend)
}

fn be_name(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    !ctx.without_stream() && name(smp, ctx, |n| n.backend)
}
object!(server, srv_id, srv_name);

/// Leaves the number of units in a second (`smp_check_accept_date_unit`).
fn check_date_unit(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    if let Some(unit) = args.str_at(0) {
        let per_second =
            per_second(unit).ok_or_else(|| msg!("expects 's', 'ms' or 'us', got '{}'", unit))?;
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
fn check_time_unit(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let Some(unit) = args.str_at(0) else {
        return Err("Unexpected arg type".into());
    };
    match per_second(unit) {
        Some(per_second) if per_second > 1 => {
            args[0] = Arg::Sint(per_second);
            Ok(())
        }
        _ => Err(msg!("expects 'us' or 'ms', got '{}'", unit)),
    }
}

/// The counters take no argument, and one is only worth a warning
/// (`var_fc_counter`).
fn check_counter(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    if !args.is_empty() {
        env.warn(
            "no argument supported for 'fc_*' sample expressions returning counters.\n".into(),
        );
        args.clear();
    }
    Ok(())
}

const SINT_0: Spec = spec(0, &[A::Sint]);
const STR_0: Spec = spec(0, &[A::Str]);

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
    fetch("bc_http_major", NONE, None, T::Sint, U::L4SRV, |_, smp, ctx| http_major(smp, ctx, true)),
    fetch("bc_nb_streams", NONE, None, T::Sint, U::L5SRV, |_, smp, ctx| streams(smp, ctx, true)),
    fetch("bc_settings_streams_limit", NONE, None, T::Sint, U::L5SRV, |_, smp, ctx| {
        streams_limit(smp, ctx, true)
    }),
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
    fetch("fc_http_major", NONE, None, T::Sint, U::L4CLI, |_, smp, ctx| http_major(smp, ctx, false)),
    fetch("fc_nb_streams", NONE, None, T::Sint, U::L4CLI, |_, smp, ctx| streams(smp, ctx, false)),
    fetch("fc_rcvd_proxy", NONE, None, T::Bool, U::L4CLI, |_, smp, ctx| {
        boolean(smp, ctx.received_proxy())
    }),
    fetch("fc_settings_streams_limit", NONE, None, T::Sint, U::L5CLI, |_, smp, ctx| {
        streams_limit(smp, ctx, false)
    }),
    // src/listener.c
    fetch("dst_conn", NONE, None, T::Sint, U::FTEND, |_, smp, ctx| {
        ctx.listener_connections().is_some_and(|count| {
            smp.set_sint(count);
            true
        })
    }),
    // src/stconn.c
    fetch("bs.aborted", NONE, None, T::Sint, U::L5SRV, |_, smp, ctx| aborted(smp, ctx, true)),
    fetch("bs.id", NONE, None, T::Sint, U::L5SRV, |_, smp, ctx| stream_id(smp, ctx, true)),
    fetch("bs.rst_code", NONE, None, T::Sint, U::L5SRV, |_, smp, ctx| reset_code(smp, ctx, true)),
    fetch("bs.debug_str", SINT_0, None, T::Str, U::L5SRV, |args, smp, ctx| {
        debug_str(args, smp, ctx, true)
    }),
    fetch("fs.debug_str", SINT_0, None, T::Str, U::L5CLI, |args, smp, ctx| {
        debug_str(args, smp, ctx, false)
    }),
    fetch("fs.aborted", NONE, None, T::Sint, U::L5CLI, |_, smp, ctx| aborted(smp, ctx, false)),
    fetch("fs.id", NONE, None, T::Str, U::L5CLI, |_, smp, ctx| stream_id(smp, ctx, false)),
    fetch("fs.rst_code", NONE, None, T::Sint, U::L5CLI, |_, smp, ctx| reset_code(smp, ctx, false)),
    // src/stream.c
    current_timeout!("cur_client_timeout", U::FTEND, ClientTimeout),
    current_timeout!("cur_connect_timeout", U::BKEND, ConnectTimeout),
    current_timeout!("cur_queue_timeout", U::BKEND, QueueTimeout),
    current_timeout!("cur_server_timeout", U::BKEND, ServerTimeout),
    current_timeout!("cur_tarpit_timeout", U::FTEND | U::BKEND, BackendTarpitTimeout),
    current_timeout!("cur_tunnel_timeout", U::BKEND, TunnelTimeout),
    fetch("last_entity", NONE, None, T::Str, U::INTRN, |_, smp, ctx| {
        let text = ctx.last_entity().map(entity_text);
        entity(smp, text)
    }),
    fetch("last_rule_file", NONE, None, T::Str, U::INTRN, |_, smp, ctx| {
        let Some(Entity::Rule { file, .. }) = ctx.last_entity() else {
            return false;
        };
        let file = file.to_vec();
        smp.set_str(file);
        smp.flags = flag::VOL_TXN | flag::CONST;
        true
    }),
    fetch("last_rule_line", NONE, None, T::Sint, U::INTRN, |_, smp, ctx| {
        let Some(Entity::Rule { line, .. }) = ctx.last_entity() else {
            return false;
        };
        smp.set_sint(line.into());
        smp.flags = flag::VOL_TXN;
        true
    }),
    fetch("term_events", NONE, None, T::Str, U::INTRN, |_, smp, ctx| {
        ctx.term_events().is_some_and(|places| {
            smp.set_str(hap_core::term_events::format(&places));
            smp.flags = flag::VOL_TEST | flag::MAY_CHANGE;
            true
        })
    }),
    fetch("txn.id32", NONE, None, T::Sint, U::INTRN, |_, smp, ctx| {
        if ctx.without_stream() {
            return false;
        }
        let Some(number) = ctx.as_log().map(|log| log.counts().request) else {
            return false;
        };
        smp.set_sint(number.into());
        smp.flags = flag::VOL_TXN;
        true
    }),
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
    fetch("waiting_entity", NONE, None, T::Str, U::INTRN, |_, smp, ctx| {
        let text = ctx.waiting_entity().map(entity_text);
        entity(smp, text)
    }),
    // src/tcp_sample.c
    fetch("accept_date", STR_0, Some(check_date_unit), T::Sint, U::L4CLI, |args, smp, ctx| {
        date(args, smp, ctx, false)
    }),
    fetch("bc_dst", NONE, None, T::Addr, U::L4SRV, |_, smp, ctx| {
        address(smp, ctx.server_connection().and_then(|c| c.destination))
    }),
    fetch("bc_dst_port", NONE, None, T::Sint, U::L4SRV, |_, smp, ctx| {
        port(smp, ctx.server_connection().and_then(|c| c.destination))
    }),
    fetch("bc_reused", NONE, None, T::Bool, U::L4SRV, |_, smp, ctx| {
        // Of a stream only: the line of a session which has none says `-`.
        let stream = ctx.termination_state().is_some();
        ctx.as_log().filter(|_| stream).is_some_and(|log| {
            smp.set_bool(log.counts().reused);
            true
        })
    }),
    fetch("bc_rtt", STR_0, Some(check_time_unit), T::Sint, U::L4CLI, |args, smp, ctx| {
        time(args, smp, ctx, true, ConnInfo::Rtt)
    }),
    fetch("bc_rttvar", STR_0, Some(check_time_unit), T::Sint, U::L4CLI, |args, smp, ctx| {
        time(args, smp, ctx, true, ConnInfo::RttVar)
    }),
    fetch("bc_src", NONE, None, T::Addr, U::L4SRV, |_, smp, ctx| {
        address(smp, ctx.server_connection().and_then(|c| c.source))
    }),
    fetch("bc_src_port", NONE, None, T::Sint, U::L4SRV, |_, smp, ctx| {
        port(smp, ctx.server_connection().and_then(|c| c.source))
    }),
    fetch("dst_is_local", NONE, None, T::Bool, U::L4CLI, |_, smp, ctx| {
        ctx.asks_destination();
        let addr = ctx.client().destination;
        local(smp, ctx, addr)
    }),
    fetch("fc_dst_is_local", NONE, None, T::Bool, U::L4CLI, |_, smp, ctx| {
        ctx.asks_destination();
        let addr = ctx.connection().destination;
        local(smp, ctx, addr)
    }),
    fetch("fc_fackets", STR_0, Some(check_counter), T::Sint, U::L4CLI, |_, smp, ctx| {
        counter(smp, ctx, ConnInfo::Fackets)
    }),
    fetch("fc_lost", STR_0, Some(check_counter), T::Sint, U::L4CLI, |_, smp, ctx| {
        counter(smp, ctx, ConnInfo::Lost)
    }),
    fetch("fc_reordering", STR_0, Some(check_counter), T::Sint, U::L4CLI, |_, smp, ctx| {
        counter(smp, ctx, ConnInfo::Reordering)
    }),
    fetch("fc_retrans", STR_0, Some(check_counter), T::Sint, U::L4CLI, |_, smp, ctx| {
        counter(smp, ctx, ConnInfo::Retrans)
    }),
    fetch("fc_rtt", STR_0, Some(check_time_unit), T::Sint, U::L4CLI, |args, smp, ctx| {
        time(args, smp, ctx, false, ConnInfo::Rtt)
    }),
    fetch("fc_rttvar", STR_0, Some(check_time_unit), T::Sint, U::L4CLI, |args, smp, ctx| {
        time(args, smp, ctx, false, ConnInfo::RttVar)
    }),
    fetch("fc_sacked", STR_0, Some(check_counter), T::Sint, U::L4CLI, |_, smp, ctx| {
        counter(smp, ctx, ConnInfo::Sacked)
    }),
    fetch("fc_saved_syn", NONE, None, T::Bin, U::L4CLI, |_, smp, ctx| {
        ctx.saved_syn().is_some_and(|syn| {
            smp.data = Data::Bin(syn);
            true
        })
    }),
    fetch("fc_src_is_local", NONE, None, T::Bool, U::L4CLI, |_, smp, ctx| {
        let addr = ctx.connection().source;
        local(smp, ctx, addr)
    }),
    fetch("fc_unacked", STR_0, Some(check_counter), T::Sint, U::L4CLI, |_, smp, ctx| {
        counter(smp, ctx, ConnInfo::Unacked)
    }),
    fetch("request_date", STR_0, Some(check_date_unit), T::Sint, U::HRQHP, |args, smp, ctx| {
        date(args, smp, ctx, true)
    }),
    fetch("src_is_local", NONE, None, T::Bool, U::L4CLI, |_, smp, ctx| {
        let addr = ctx.client().source;
        local(smp, ctx, addr)
    }),
];
