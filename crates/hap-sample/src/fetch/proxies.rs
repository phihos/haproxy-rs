//! What is known of frontends, backends and servers: how many servers serve,
//! connections, rates, weights and settings.
//! C: backend.c, frontend.c: the fetches and converters at the end

use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::{Context, ProxyValue, ServerValue};
use crate::place::use_;
use crate::registry::{Conv, Fetch, new_conv as conv, new_fetch as fetch};
use crate::sample::{Sample, SmpType as T, flag};

const BE: Spec = Spec {
    min: 1,
    types: &[ArgType::Be],
};
const FE: Spec = Spec {
    min: 1,
    types: &[ArgType::Fe],
};
const SRV: Spec = Spec {
    min: 1,
    types: &[ArgType::Srv],
};

/// A fetch about the proxy its argument names; an empty name is one's own.
macro_rules! of_proxy {
    ($name:literal, $spec:ident, $run:ident, $value:ident) => {{
        fn $run(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            let name = args.str_at(0).unwrap_or_default();
            number(smp, ctx.proxy_value(name, ProxyValue::$value))
        }
        fetch($name, $spec, None, T::Sint, use_::INTRN, $run)
    }};
}

/// A fetch about the backend or frontend of the stream.
macro_rules! of_stream {
    ($name:literal, $use:ident, $run:ident, $value:ident) => {{
        fn $run(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            let found = number(smp, ctx.proxy_value(b"", ProxyValue::$value));
            smp.flags = flag::VOL_TXN;
            found
        }
        fetch($name, NONE, None, T::Sint, use_::$use, $run)
    }};
}

/// A fetch about the server its argument names, `backend/server` or `server`.
macro_rules! of_server {
    ($name:literal, $type:expr, $run:ident, $value:ident) => {{
        fn $run(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            let (backend, server) = split(args.str_at(0).unwrap_or_default());
            let found = number(smp, ctx.server_value(backend, server, ServerValue::$value));
            if matches!($type, T::Bool) {
                smp.data = crate::sample::Data::Bool(smp.data.sint());
            }
            found
        }
        fetch($name, SRV, None, $type, use_::INTRN, $run)
    }};
}

fn number(smp: &mut Sample, value: Option<i64>) -> bool {
    let Some(value) = value else {
        return false;
    };
    smp.set_sint(value);
    smp.flags = flag::VOL_TEST;
    true
}

/// The backend and the server of `backend/server`; the backend is empty
/// without a slash.
fn split(name: &[u8]) -> (&[u8], &[u8]) {
    match name.iter().rposition(|&c| c == b'/') {
        Some(at) => (&name[..at], &name[at + 1..]),
        None => (&[], name),
    }
}

pub(super) const TABLE: &[Fetch] = &[
    of_proxy!("nbsrv", BE, nbsrv, UsableServers),
    of_proxy!("be_conn", BE, be_conn, BackendConnections),
    of_proxy!("be_conn_free", BE, be_conn_free, BackendFreeConnections),
    of_proxy!("be_sess_rate", BE, be_sess_rate, BackendSessionRate),
    of_proxy!("connslots", BE, connslots, ConnectionSlots),
    of_proxy!("queue", BE, queue, Queued),
    of_proxy!("avg_queue", BE, avg_queue, QueuedPerServer),
    of_proxy!("fe_conn", FE, fe_conn, FrontendConnections),
    of_proxy!("fe_req_rate", FE, fe_req_rate, FrontendRequestRate),
    of_proxy!("fe_sess_rate", FE, fe_sess_rate, FrontendSessionRate),
    of_stream!("be_connect_timeout", BKEND, connect, ConnectTimeout),
    of_stream!("be_max_retries", BKEND, retries, MaxRetries),
    of_stream!("be_queue_timeout", BKEND, queue_timeout, QueueTimeout),
    of_stream!("be_server_timeout", BKEND, server_timeout, ServerTimeout),
    of_stream!("be_tarpit_timeout", BKEND, tarpit, BackendTarpitTimeout),
    of_stream!("be_tunnel_timeout", BKEND, tunnel, TunnelTimeout),
    of_stream!("fe_client_timeout", FTEND, client_timeout, ClientTimeout),
    of_stream!(
        "fe_tarpit_timeout",
        FTEND,
        front_tarpit,
        FrontendTarpitTimeout
    ),
    fetch("fe_defbe", NONE, None, T::Str, use_::FTEND, fe_defbe),
    of_server!("srv_conn", T::Sint, srv_conn, Connections),
    of_server!("srv_conn_free", T::Sint, srv_conn_free, FreeConnections),
    of_server!("srv_is_up", T::Bool, srv_is_up, Up),
    of_server!("srv_queue", T::Sint, srv_queue, Queued),
    of_server!("srv_sess_rate", T::Sint, srv_sess_rate, SessionRate),
    of_server!("srv_weight", T::Sint, srv_weight, Weight),
    of_server!("srv_iweight", T::Sint, srv_iweight, InitialWeight),
    of_server!("srv_uweight", T::Sint, srv_uweight, UserWeight),
];

fn fe_defbe(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(name) = ctx.default_backend().map(<[u8]>::to_vec) else {
        return false;
    };
    smp.set_str(name);
    smp.flags = flag::CONST;
    true
}

pub(crate) const CONVERTERS: &[Conv] = &[
    conv("fe_exists", NONE, None, T::Str, T::Bool, conv_fe_exists),
    conv("nbsrv", NONE, None, T::Str, T::Sint, conv_nbsrv),
    conv("srv_is_up", NONE, None, T::Str, T::Bool, conv_srv_is_up),
    conv("srv_queue", NONE, None, T::Str, T::Sint, conv_srv_queue),
];

/// The name the value of a sample is.
fn named(smp: &Sample) -> Vec<u8> {
    smp.data.bytes().to_vec()
}

fn conv_fe_exists(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let name = named(smp);
    let found = !name.is_empty()
        && ctx
            .proxy_value(&name, ProxyValue::FrontendConnections)
            .is_some();
    smp.data = crate::sample::Data::Bool(found.into());
    true
}

fn conv_nbsrv(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let name = named(smp);
    // An empty name names no backend.
    if name.is_empty() {
        return false;
    }
    let Some(value) = ctx.proxy_value(&name, ProxyValue::UsableServers) else {
        return false;
    };
    smp.set_sint(value);
    true
}

fn of_named(smp: &Sample, ctx: &mut dyn Context, what: ServerValue) -> Option<i64> {
    let name = named(smp);
    let (backend, server) = split(&name);
    // A slash with nothing before it names no backend either.
    if backend.is_empty() && name.first() == Some(&b'/') {
        return None;
    }
    ctx.server_value(backend, server, what)
}

fn conv_srv_is_up(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(up) = of_named(smp, ctx, ServerValue::Up) else {
        return false;
    };
    smp.data = crate::sample::Data::Bool(up);
    true
}

fn conv_srv_queue(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(queued) = of_named(smp, ctx, ServerValue::Queued) else {
        return false;
    };
    smp.set_sint(queued);
    true
}

#[cfg(test)]
mod tests {
    use crate::args::Args;
    use crate::expr::{Expr, Own, ParseEnv};

    #[test]
    fn what_is_left_out_is_the_proxy_of_the_line() {
        let mut env = ParseEnv::new(&|_| None, &|_| Err(std::io::ErrorKind::NotFound.into()));
        env.own = Some(Own {
            name: b"px".to_vec(),
            frontend: false,
            backend: true,
        });
        let mut argument = |text: &str| {
            let expr = Expr::parse(&[text.as_bytes()], &mut 0, &mut env).expect(text);
            expr.args.str_at(0).map(<[u8]>::to_vec)
        };
        assert_eq!(argument("nbsrv()"), Some(b"px".to_vec()));
        assert_eq!(argument("srv_conn(s1)"), Some(b"px/s1".to_vec()));
        assert_eq!(argument("srv_conn(be/s1)"), Some(b"be/s1".to_vec()));
        // Without the side the empty name stays, which the late message names.
        assert_eq!(argument("fe_conn()"), Some(Vec::new()));
    }
}
