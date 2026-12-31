//! A connection before it is a session: the `tcp-request connection` rules, the
//! NetScaler and PROXY protocol headers it has to send, its TLS handshake,
//! the transport parameters of QMux and the `tcp-request session` rules.
//! C: session.c: session_accept_fd, conn_complete_session,
//! session_expire_embryonic

use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use crate::runtime::timer::timeout_at;
use hap_config::proxy::http_rules::HttpRule;
use hap_config::proxy::{Mode, Proxy};
use hap_http::message::Message;
use hap_net::{ErrorCode, Transport, recv_netscaler_cip, recv_proxy};
use hap_sample::Direction;
use tokio::time::Instant;

use super::rules::{self, Expect, Finality, Lists, Position, Verdict};
use crate::log;
use crate::quic::qmux;
use crate::runtime::Shared;
use crate::server::millis;
use crate::session::Session;
use crate::stream::Stream;
use crate::tls;

/// The rule lists of one kind: those of the `defaults` section of `proxy`,
/// then its own.
pub fn lists<'a>(proxy: &'a Proxy, of: fn(&'a Proxy) -> &'a Vec<HttpRule>) -> Lists<'a> {
    let defaults = proxy.rules_from.as_deref();
    [
        defaults.map_or(&[], |d| of(d).as_slice()),
        of(proxy).as_slice(),
    ]
}

/// The `tcp-request content` rules of `proxy`: those of its `defaults`
/// section, unless `ran` has run them already, and its own.
pub fn content_lists<'a>(proxy: &'a Proxy, ran: Option<&Proxy>) -> Lists<'a> {
    let mut content = lists(proxy, |p| &p.tcp.content);
    if let Some(ran) = ran
        && let (Some(a), Some(b)) = (&proxy.rules_from, &ran.rules_from)
        && Arc::ptr_eq(a, b)
    {
        content[0] = &[];
    }
    content
}

/// Runs rules that need no data. False if they refuse the connection; with
/// `silent-drop` the TTL is in `drop`.
fn apply(
    shared: &Arc<Shared>,
    session: &mut Session,
    lists: Lists<'_>,
    expect: &mut Expect,
    drop: &mut Option<u8>,
    path: Option<crate::quic::Figures>,
) -> bool {
    if lists.iter().all(|rules| rules.is_empty()) {
        return true;
    }
    let proxy = &shared.proxies[session.frontend];
    let unused = AtomicU32::new(0);
    let mut stream = Stream::numbered(shared.clone(), session, Message::new(0), true, &unused);
    stream.session_rules = true;
    stream.path = path.map(Box::new);
    let verdict = rules::run(
        lists,
        &proxy.name,
        Direction::Request,
        Finality::FINAL,
        &mut stream,
        expect,
        &mut Position::default(),
    );
    let client = stream.client;
    session.set_ends(client.source, client.destination);
    match verdict {
        Verdict::Accept => true,
        Verdict::Drop(ttl) => {
            *drop = Some(ttl);
            false
        }
        _ => false,
    }
}

/// Receives the headers the connection has to start with.
async fn headers(
    shared: &Shared,
    session: &mut Session,
    transport: &mut Transport,
    expect: Expect,
    magic: u32,
) -> Result<(), ErrorCode> {
    let bufsize = shared.global.tune.bufsize as usize;
    if expect.netscaler_cip {
        let header = recv_netscaler_cip(transport, bufsize, magic).await?;
        session.set_ends(Some(header.source), Some(header.destination));
    }
    if expect.proxy {
        let header = recv_proxy(transport, bufsize)
            .await
            .map_err(|error| error.code())?;
        if let Some((source, destination)) = header.addresses {
            session.set_ends(Some(source), Some(destination));
        }
        session.tlvs = header.tlvs;
        session.rcvd_proxy = true;
    }
    Ok(())
}

/// Counts a connection the rules have refused, for the frontend and the
/// `bind` line (`tcp_exec_l4_rules`, `tcp_exec_l5_rules`). `silent-drop` is
/// counted as a refused request at either level.
fn count_refusal(shared: &Shared, session: &Session, level: Level, dropped: bool) {
    for counters in [
        &shared.states[session.frontend].front,
        &shared.listeners[session.socket].counters,
    ] {
        let mut counters = counters.lock();
        match level {
            _ if dropped => counters.denied_requests += 1,
            Level::Connection => counters.denied_connections += 1,
            Level::Session => counters.denied_sessions += 1,
        }
    }
}

/// What `maxsessrate` and `maxsslrate` hold: the connections which the
/// accept of the listener did not drop (`listener_accept`).
fn count_accepted(shared: &Shared, tls: bool) {
    let now = shared.clock.now();
    let mut totals = shared.totals.lock();
    totals.session_rate.count(now);
    if tls {
        totals.ssl_rate.count(now);
    }
}

#[derive(Clone, Copy)]
enum Level {
    Connection,
    Session,
}

/// The rules of a connection which arrives with its handshake done, one of
/// QUIC or of reverse HTTP (`session_accept_fd`, `conn_complete_session`).
/// `Err` if it was refused, with the time for which `silent-drop` wants the
/// other side left alone. `tls` counts it among the sessions with TLS, and
/// `path` is what `fc_rtt` and its siblings find of a QUIC connection.
pub(crate) fn admit(
    shared: &Arc<Shared>,
    session: &mut Session,
    tls: bool,
    path: Option<crate::quic::Figures>,
) -> Result<(), Option<u8>> {
    let frontend = &shared.proxies[session.frontend];
    let mut expect = Expect {
        proxy: false,
        netscaler_cip: false,
    };
    let mut drop = None;
    let connection = lists(frontend, |p| &p.tcp.connection);
    let ran = connection.iter().any(|rules| !rules.is_empty());
    if !apply(shared, session, connection, &mut expect, &mut drop, path) {
        count_refusal(shared, session, Level::Connection, drop.is_some());
        return Err(drop);
    }
    if ran {
        session.set_connection(hap_sample::Addresses {
            source: session.source,
            destination: session.destination,
        });
    }
    let rules = lists(frontend, |p| &p.tcp.session);
    if !apply(shared, session, rules, &mut expect, &mut drop, path) {
        count_refusal(shared, session, Level::Session, drop.is_some());
        return Err(drop);
    }
    count_accepted(shared, tls);
    Ok(())
}

/// What a connection has to do before its `tcp-request session` rules.
pub struct Handshakes {
    permit: Option<tls::Permit>,
    expect: Expect,
    framed: bool,
    deadline: Option<Instant>,
}

/// What C does of a new connection within the accept (`session_accept_fd`):
/// its `tcp-request connection` rules, and the `session` rules of one which has
/// no handshake to do. `None` if it was refused, and is gone.
pub fn begin(
    shared: &Arc<Shared>,
    session: &mut Session,
    bind: usize,
    mut transport: Transport,
) -> Option<(Transport, Option<Box<Handshakes>>)> {
    let frontend = &shared.proxies[session.frontend];
    let line = &frontend.binds[bind];
    // One limit for all that comes before the session.
    let limit = millis(frontend.timeouts.client_hs).or_else(|| millis(frontend.timeouts.client));
    let deadline = limit.map(|l| Instant::now() + l);
    // `maxsslconn` counts from the start; at the limit C closes without a
    // word.
    let permit = if line.tls.enabled {
        let permit = shared.tls.connections.take();
        if permit.is_none() {
            crate::tls::too_many(shared, &frontend.name, &transport);
        }
        Some(permit?)
    } else {
        None
    };
    let mut expect = Expect {
        proxy: line.accept_proxy,
        netscaler_cip: line.netscaler_cip.is_some(),
    };
    let mut drop = None;
    let connection = lists(frontend, |p| &p.tcp.connection);
    let ran = connection.iter().any(|rules| !rules.is_empty());
    if !apply(shared, session, connection, &mut expect, &mut drop, None) {
        count_refusal(shared, session, Level::Connection, drop.is_some());
        match drop {
            Some(ttl) => transport.silent_drop(ttl),
            // A single reset.
            None => transport.set_linger_risk(true),
        }
        return None;
    }
    // `set-src` and its siblings change the connection itself here, which a
    // PROXY header does not.
    if ran {
        session.set_connection(hap_sample::Addresses {
            source: session.source,
            destination: session.destination,
        });
    }
    let framed = frontend.mode == Mode::Http && line.mux.is_some_and(|m| m.name == "qmux");
    let handshakes = expect.proxy || expect.netscaler_cip || line.tls.enabled || framed;
    // With a handshake to do, the process counts a session once the
    // connection rules are passed, whatever becomes of it after them.
    if handshakes {
        count_accepted(shared, line.tls.enabled);
        let next = Handshakes {
            permit,
            expect,
            framed,
            deadline,
        };
        return Some((transport, Some(Box::new(next))));
    }
    if let Err(drop) = session_rules(shared, session, bind, expect, false) {
        if let Some(ttl) = drop {
            transport.silent_drop(ttl);
        }
        return None;
    }
    count_accepted(shared, false);
    Some((transport, None))
}

/// The handshakes of a connection, and then its `tcp-request session` rules.
/// `None` if it was refused or gave up, and is gone.
pub async fn finish(
    shared: &Arc<Shared>,
    session: &mut Session,
    bind: usize,
    mut transport: Transport,
    handshakes: Handshakes,
) -> Option<(Transport, Option<qmux::Opened>)> {
    let Handshakes {
        permit,
        expect,
        framed,
        deadline,
    } = handshakes;
    let frontend = &shared.proxies[session.frontend];
    let line = &frontend.binds[bind];
    if expect.proxy || expect.netscaler_cip {
        let magic = line.netscaler_cip.unwrap_or_default();
        let received = headers(shared, session, &mut transport, expect, magic);
        let done = match deadline {
            // The header which did not come is the one waited for first.
            Some(at) => timeout_at(at, received)
                .await
                .unwrap_or(Err(if expect.proxy {
                    ErrorCode::ProxyTimeout
                } else {
                    ErrorCode::CipTimeout
                })),
            None => received.await,
        };
        if let Err(code) = done {
            log::handshake_error(shared, session, code, None, line.name.as_deref());
            return None;
        }
        // For `show fd`: the header has come.
        if line.tls.enabled {
            let (proxy, cip) = (false, false);
            session.note(crate::session::listed::Stands::Shaking { proxy, cip });
        }
    }
    if line.tls.enabled {
        let shaken = Box::pin(tls::accept(shared, session, bind, &mut transport));
        let done = match deadline {
            Some(at) => timeout_at(at, shaken)
                .await
                .unwrap_or_else(|_| Err(ErrorCode::SslTimeout.into())),
            None => shaken.await,
        };
        if let Err(tls::Failure { code, detail }) = done {
            let name = line.name.as_deref();
            log::handshake_error(shared, session, code, detail.as_deref(), name);
            return None;
        }
        if let Some(permit) = permit {
            transport.set_tls_guard(Box::new(permit));
        }
    }
    // `proto qmux`, or a client which ALPN says speaks HTTP/3 and whose line
    // names no other protocol: the transport parameters are part of the
    // handshake.
    let framed = framed
        || frontend.mode == Mode::Http
            && line.mux.is_none()
            && transport
                .tls()
                .is_some_and(|c| c.alpn_protocol() == Some(b"h3"));
    let mut opened = None;
    if framed {
        let exchange = Box::pin(qmux::accept(shared, &mut transport));
        let done = match deadline {
            Some(at) => timeout_at(at, exchange).await.ok().and_then(Result::ok),
            None => exchange.await.ok(),
        };
        let Some(done) = done else {
            let name = line.name.as_deref();
            log::handshake_error(shared, session, ErrorCode::Qmux, None, name);
            return None;
        };
        opened = Some(done);
    }
    // By the clock of the turn, as `t_close` is: C reads one `now_ns` a turn
    // of its loop, and `%Ta` is the one less the other.
    session.handshake = crate::clock::since(session.accepted_at).as_millis() as i64;
    if let Err(drop) = session_rules(shared, session, bind, expect, true) {
        if let Some(ttl) = drop {
            transport.silent_drop(ttl);
        }
        return None;
    }
    Some((transport, opened))
}

/// Runs the `tcp-request session` rules. `Err` if they refuse the connection,
/// which is then to be dropped, as `silent-drop` wants with the value.
fn session_rules(
    shared: &Arc<Shared>,
    session: &mut Session,
    bind: usize,
    mut expect: Expect,
    handshakes: bool,
) -> Result<(), Option<u8>> {
    let frontend = &shared.proxies[session.frontend];
    let mut drop = None;
    let rules = lists(frontend, |p| &p.tcp.session);
    if apply(shared, session, rules, &mut expect, &mut drop, None) {
        return Ok(());
    }
    count_refusal(shared, session, Level::Session, drop.is_some());
    // Only a connection which had a handshake to do is logged.
    if handshakes {
        let name = frontend.binds[bind].name.as_deref();
        log::handshake_error(shared, session, ErrorCode::None, None, name);
    }
    Err(drop)
}
