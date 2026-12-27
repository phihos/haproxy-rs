//! Getting a server for a stream and making its connection.

use crate::balance;
use crate::checks::Observed;
use crate::h1::write_all;
use crate::runtime::Shared;
use crate::runtime::counters::{H1Connection, H1Stream};
use crate::server::handle::Handle;
use crate::server::idle::{Key, Lease, Place};
use crate::server::mux;
use crate::server::reuse::{self, Demand, Found};
use crate::server::{self};
use crate::stream::client::{Client, Request, Response};
use crate::stream::phases::{self};
use crate::stream::queue::{self, Refusal, Retry};
use crate::stream::{Outcome, Stream};
use crate::tcp::header;
use hap_config::proxy::options::Flags;
use hap_config::proxy::persistence::Reuse;
use hap_config::proxy::server::{Namespace, Websocket};
use hap_core::addr::Address;
use hap_http::message::{LineFlags, Message};
use hap_http::method::Method;
use hap_net::{ConnectOptions, ErrorCode, Transport};
use hap_sample::logformat::LogAddress;
use hap_sample::{SmpType, opt};
use std::cell::Cell;
use std::net::SocketAddr;
use std::os::fd::AsRawFd as _;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::{sleep, timeout};

use super::*;

/// How `stream` connects to `server` of its backend, from the address
/// `taken_over` from the request if there is one. `data` is whether something
/// of the client's waits to be sent (`CONNECT_HAS_DATA`), `header` whether a
/// PROXY protocol header does.
pub(crate) fn connect_options(
    stream: &Stream<'_>,
    server: usize,
    taken_over: Option<SocketAddr>,
    data: bool,
    header: bool,
) -> ConnectOptions {
    let backend = &stream.shared.proxies[stream.backend];
    let line = &backend.servers[server];
    let state = &stream.shared.states[stream.backend].servers[server];
    let socks4 = line.settings.socks4_proxy();
    let smart = backend.options.on.contains(Flags::TCP_SMART_CONNECT);
    let options = server::connect::of_server(&stream.shared, backend, line, state);
    let netns = match line.settings.namespace {
        Namespace::FromProxyProtocol => server::connect::client_netns(stream),
        _ => options.netns.clone(),
    };
    ConnectOptions {
        netns,
        delay_ack: smart && (data || header || socks4.is_some()),
        // Only the first attempt, and only with something to send with it.
        fastopen: line.settings.fast_open && stream.record.retries == 0 && data,
        source: server::connect::bind_of(
            Some(backend),
            &line.settings,
            state.source_ports.as_ref(),
            taken_over,
        ),
        mark: stream.bc_mark,
        tos: stream.bc_tos.map(i32::from),
        socks4,
        ..options
    }
}

/// A server for the stream, or how the stream ends without one.
pub(super) async fn obtain_server<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    preferred: Option<usize>,
) -> Result<usize, Outcome> {
    let obtained = {
        let (mut request, _) = client.split();
        let (limit, used) = (stream.timeouts.client(), stream.request.used());
        queue::obtain(stream, preferred, request.gone_or_idle(limit, used, false)).await
    };
    let why = match obtained {
        Ok(server) => return Ok(server),
        Err(why) => why,
    };
    stream.refused(why);
    if why == Refusal::Idle {
        return Err(abandon(stream, client).await);
    }
    if why == Refusal::Gone && client.split().0.overtaken() {
        stream.status = 400;
    }
    count_arrived(stream, client).await;
    Err(if why == Refusal::Gone {
        Outcome::Close
    } else {
        answer(stream, client, Local::Error(503)).await
    })
}

/// The answer to a client whose time ran out while no server was at hand: the
/// `400` of the request's analyser, which the log does not show.
async fn abandon<C: Client>(stream: &mut Stream<'_>, client: &mut C) -> Outcome {
    count_arrived(stream, client).await;
    let outcome = refuse(stream, client, 400).await;
    stream.status = 0;
    outcome
}

/// What of the body has come by the time the stream gives up counts as
/// received.
async fn count_arrived<C: Client>(stream: &mut Stream<'_>, client: &mut C) {
    let shared = stream.shared.clone();
    stream.record.bytes_in += arrived(&mut client.split().0, &shared).await;
}

/// What a request is carried by.
pub(super) enum Upstream {
    /// A connection of HTTP/1 to itself.
    Single(Box<Transport>, Box<Lease>),
    /// A stream of one of HTTP/2.
    Multiplexed(Box<Handle>),
}

/// Notes on the stream's connection which multiplexer it has got and how to
/// ask the system about it.
pub(super) fn describe(stream: &mut Stream<'_>, upstream: &mut Upstream) {
    let Some(connection) = &mut stream.server_conn else {
        return;
    };
    match upstream {
        Upstream::Single(transport, lease) => {
            connection.mux = server::ServerMux::H1(lease.requests);
            lease.requests += 1;
            connection.probe = Some(transport.probe());
        }
        Upstream::Multiplexed(handle) => {
            connection.mux = handle.mux();
            connection.probe = handle.probe();
        }
    }
}

/// What an attempt to reach a server comes to.
pub(super) enum Connected {
    /// The connection, and whether it has served before.
    To(Upstream, bool),
    /// Another attempt, to a server chosen anew if so.
    Again(bool),
    Ended(Outcome),
}

/// A connection to `server`, one kept from before or a new one.
pub(super) async fn connected<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    server: usize,
) -> Connected {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    let state = &shared.states[stream.backend];
    let thread = stream.session.thread;
    let mut settings = state.servers[server].settings();
    if let Some((address, port)) = stream.forced.as_ref().and_then(|f| f.address.clone()) {
        (settings.address, settings.port, settings.map_ports) = (address, port, false);
    }
    stream.server_conn = None;
    if let Some(redirect) = phases::server_redirect(stream, &backend.servers[server]) {
        stream.count_redirected();
        return Connected::Ended(phases::answer(stream, client, redirect).await);
    }

    let Some(header) = header::build(&backend.servers[server], stream) else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    let (address, port) = server::destination(&settings, stream.client.destination);
    let Ok(source) = server::connect::taken_over_from(stream, server) else {
        stream.end(b"IC");
        stream.count_no_address();
        return Connected::Ended(answer(stream, client, Local::Error(500)).await);
    };
    let name = backend.servers[server]
        .pool_conn_name
        .as_ref()
        .and_then(|expr| expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, stream))
        .map(|sample| sample.data.bytes().to_vec())
        .filter(|name| !name.is_empty());
    let key = Key {
        address,
        port,
        name,
        // What the server is told of the client is part of what the
        // connection is.
        proxy: header,
        source: source.and_then(|s| s.0),
        mark: stream.bc_mark,
        tos: stream.bc_tos,
    };
    // What the server is told first, the key aside.
    let proxy_header = key.proxy.clone();
    let place = Place {
        backend: stream.backend,
        server,
    };
    let demand = Demand {
        place,
        key: &key,
        thread,
        first: stream.first,
    };
    stream.websocket = is_websocket(&stream.request);
    let found = if !stream.websocket
        || server::reuses_for_websocket(
            &backend.servers[server],
            state.servers[server].use_ssl() == 1,
        ) {
        reuse::acquire(&shared, &mut stream.session.private, demand).await
    } else {
        None
    };
    if let Some(found) = found {
        let (upstream, addresses, (tls, late)) = match found {
            Found::Single(transport, lease) => {
                let (addresses, tls) =
                    (lease.log_addresses, (lease.tls.clone(), lease.late.clone()));
                let upstream = Upstream::Single(Box::new(transport), lease);
                (upstream, addresses, tls)
            }
            Found::Stream(handle) => {
                // Another stream may still be making the connection.
                let limit = stream.timeouts.connect();
                let ready = {
                    let (mut request, _) = client.split();
                    let ready = async {
                        match limit {
                            Some(limit) => timeout(limit, handle.server().established())
                                .await
                                .map_err(|_| server::Failure::Timeout),
                            None => Ok(handle.server().established().await),
                        }
                    };
                    tokio::select! {
                        biased;
                        ready = ready => ready,
                        () = request.gone(None) => Err(server::Failure::Aborted),
                    }
                };
                match ready {
                    Ok(true) => {}
                    Ok(false) => {
                        return connect_failed(stream, client, server::Failure::Refused).await;
                    }
                    Err(failure) => return connect_failed(stream, client, failure).await,
                }
                let (addresses, tls) = (handle.log_addresses(), (handle.tls(), handle.late()));
                (Upstream::Multiplexed(handle), addresses, tls)
            }
        };
        (stream.record.source_address, stream.record.server_address) = addresses;
        stream.server_established();
        stream.record.reused = true;
        stream.server_conn = Some(server::ServerConn {
            glitches: None,
            mux: server::ServerMux::None,
            probe: None,
            tls,
            error: Some(ErrorCode::None),
            late,
        });
        stream.count_connection(true);
        stream.observe(Observed::Connected);
        return Connected::To(upstream, true);
    }
    // The connections of a server of reverse HTTP come from its side only.
    if key.address == Address::Rhttp {
        stream.end(b"SC");
        stream.count_redirected();
        stream.slot = None;
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    }
    if !state.servers[server].may_connect(&backend.servers[server]) {
        return connect_failed(stream, client, server::Failure::Refused).await;
    }
    let mut tls = server::tls::attempt(&shared, stream, server, &proxy_header);
    if tls.is_none() && server::tls::lacking(&shared, (stream.backend, server)) {
        return connect_failed(stream, client, server::Failure::Refused).await;
    }
    // What the server of a TLS line agreed to for connections like this one,
    // if the request is to go before the handshake.
    let agreed = (!backend.servers[server].settings.quic)
        .then(|| {
            let attempt = tls.as_mut()?;
            server::tls::allow_early(stream, server, &key, attempt)
        })
        .flatten();
    // Without `http-reuse` a connection is the session's own from the start.
    let private = backend.persistence.reuse == Reuse::Never;
    let lease = Lease::new(&shared, place, key, private);
    let header = !proxy_header.is_empty();
    let options = connect_options(stream, server, source.and_then(|s| s.0), true, header);
    // C closes a connection nobody keeps at once; here its task does, which
    // gets its turn before another may need the same source port.
    if options.source.as_ref().is_some_and(|s| {
        s.port != 0 || s.port_range.is_some() || s.transparent.is_some_and(|(_, a)| a.port() != 0)
    }) {
        tokio::task::yield_now().await;
    }
    if backend.servers[server].settings.quic {
        return connected_over_quic(stream, client, lease, tls, &options).await;
    }
    // HTTP/2 which `proto` asks for, with nothing to agree on first, can be
    // shared from here on.
    let server_line = &backend.servers[server];
    let ssl = &server_line.settings.ssl;
    // `set server ... ssl` may have switched it.
    let tls_on = state.servers[server].use_ssl() == 1;
    let fcgi = server_line.settings.mux.is_some_and(|m| m.name == "fcgi");
    let fixed = (fcgi || server_line.settings.mux.is_some_and(|m| m.name == "h2"))
        && !(tls_on && ssl.alpn.is_some())
        && !(!fcgi && stream.websocket && server_line.settings.websocket == Websocket::H1);
    let max_reuse = server_line.settings.max_reuse;
    let (mut pending, mut single) = (None, None);
    // FastCGI sends nothing before it is connected: what fails until then is
    // a connection which failed.
    // With early data C installs HTTP/2 before the connection is made, and
    // counts it as made.
    let early_h2 = tls.as_ref().is_some_and(|tls| tls.early.is_some())
        && server_line
            .settings
            .mux
            .map_or_else(|| agreed.as_deref() == Some(b"h2"), |mux| mux.name == "h2")
        && !(stream.websocket && server_line.settings.websocket == Websocket::H1);
    if fixed && !tls_on && !fcgi || early_h2 {
        // Without TLS C has no connect stage for it: the request is taken at
        // once, and what becomes of the connection is learnt as of the
        // response.
        stream.count_connection(false);
        let connecting = hap_net::connect(&lease.key.address, lease.key.port, &options);
        let connecting = match connecting {
            Ok(connecting) => connecting,
            Err(error) => {
                drop(lease);
                server::connect::report(&shared, backend, error);
                return connect_failed(stream, client, server::Failure::Unreached).await;
            }
        };
        let server_address = match lease.key.address {
            Address::V4(ip) => LogAddress::Ip((ip, lease.key.port).into()),
            Address::V6(ip) => LogAddress::Ip((ip, lease.key.port).into()),
            _ => LogAddress::Unix,
        };
        stream.record.server_address = Some(server_address);
        if let Ok(local) = connecting.local_address() {
            stream.record.source_address =
                Some(local.inet().map_or(LogAddress::Unix, LogAddress::Ip));
        }
        if let Some(taken) = source {
            stream.record.source_address = Some(taken.logged());
        }
        stream.server_established();
        let mut lease = lease;
        lease.log_addresses = (stream.record.source_address, stream.record.server_address);
        let (mut first, mut setup, mut data, mut late) = (proxy_header, None, None, None);
        if let Some(tls) = tls.filter(|_| early_h2) {
            data = tls.data_of(None, true).map(Arc::new);
            late = tls.early.clone();
            lease.tls = data.clone();
            lease.late = late.clone();
            // The handshake sends the header itself.
            first = Vec::new();
            setup = Some(tls.behind_connect(stream.timeouts.connect()));
        }
        let attached = mux::start_connecting(&shared, lease, max_reuse, connecting, first, setup)
            .and_then(|connection| Some((connection.attach(thread)?, connection)));
        let Some((handle, connection)) = attached else {
            stream.end(b"SC");
            return Connected::Ended(answer(stream, client, Local::Error(503)).await);
        };
        list(stream, &connection, false);
        stream.server_conn = Some(server::ServerConn {
            glitches: None,
            mux: server::ServerMux::None,
            probe: None,
            tls: data,
            error: Some(ErrorCode::None),
            late,
        });
        stream.observe(Observed::Connected);
        return Connected::To(Upstream::Multiplexed(Box::new(handle)), false);
    }
    if fixed {
        let attached = mux::Pending::new(fcgi, &shared, lease, max_reuse).and_then(|made| {
            let connection = made.server()?;
            let handle = connection.attach(thread)?;
            list(stream, connection, false);
            Some((made, handle))
        });
        let Some((made, handle)) = attached else {
            stream.end(b"SC");
            return Connected::Ended(answer(stream, client, Local::Error(503)).await);
        };
        pending = Some((made, handle));
    } else {
        single = Some(lease);
    }
    stream.count_connection(false);
    let began = tokio::time::Instant::now();
    // A client's time which has run out before the server is connected
    // (`set-timeout client` with what becomes no time at all): the connection
    // is begun and given up.
    let expired = stream.timeouts.client() == Some(Duration::ZERO) && !client.split().0.complete();
    let mut opening = server::Opening::new(tls);
    opening.http = true;
    // What a buffer cannot take is not read, and the close behind it not met.
    let room = shared
        .message_capacity()
        .saturating_sub(max_rewrite(&shared));
    opening.leaving_seen = client.split().0.body_size() <= room as u64;
    // C installs HTTP/1 on a connection before it is made, unless a handshake
    // has to say what it speaks. The request is then forwarded towards it.
    let speaks_h1 = !fcgi && !fixed && !(tls_on && ssl.alpn.is_some());
    let attached = speaks_h1 && forwards_early(&shared);
    let idle = Cell::new(false);
    let (limit, used) = (stream.timeouts.client(), stream.request.used());
    let opened = {
        let (mut request, _) = client.split();
        server::open(
            &settings,
            stream.client.destination,
            &options,
            &mut stream.record,
            &mut opening,
            stream.timeouts.connect(),
            // abortonclose, which HTTP has unless told otherwise
            async {
                if !expired {
                    idle.set(request.gone_or_idle(limit, used, attached).await);
                }
            },
        )
        .await
    };
    if let Some(taken) = source {
        stream.record.source_address = Some(taken.logged());
    }
    if expired && matches!(opened, Ok(_) | Err(server::Failure::Aborted))
        || idle.get() && matches!(opened, Err(server::Failure::Aborted))
    {
        stream.end(b"cC");
        stream.status = 400;
        if idle.get() {
            stream.both(|c| c.client_aborts += 1);
            count_arrived(stream, client).await;
        }
        return Connected::Ended(refuse(stream, client, 400).await);
    }
    stream.server_conn = opening.connection(opened.as_ref().ok());
    let tls_data = stream.server_conn.as_ref().and_then(|c| c.tls.clone());
    let late = stream.server_conn.as_ref().and_then(|c| c.late.clone());
    let mut transport = match opened {
        Ok(transport) => {
            stream.server_fd = Some(transport.as_raw_fd());
            transport
        }
        Err(failure) => {
            if let Some(error) = opening.unmade {
                server::connect::report(&shared, backend, error);
            }
            // C installs HTTP/1 on a connection before it is made, unless a
            // handshake has to say what it speaks.
            if speaks_h1 && !matches!(failure, server::Failure::Unreached) {
                let counted = &shared.states[stream.backend].h1_back;
                drop(H1Connection::new(counted));
                drop(H1Stream::new(counted));
            }
            drop((pending, single));
            return connect_failed(stream, client, failure).await;
        }
    };
    let qmux = crate::quic::backend::speaks_qmux(backend, server_line, &transport);
    if !qmux {
        stream.server_established();
    }
    if opening.tls.is_none() && !proxy_header.is_empty() {
        let limit = stream.timeouts.connect();
        if write_all(&mut transport, &proxy_header, limit)
            .await
            .is_err()
        {
            stream.end(b"SC");
            return Connected::Ended(answer(stream, client, Local::Error(503)).await);
        }
    }
    if qmux && let Some(lease) = single.take() {
        let limit = stream.timeouts.connect();
        let limit = limit.map(|limit| limit.saturating_sub(began.elapsed()));
        return connected_over_qmux(stream, client, lease, transport, limit).await;
    }
    let addresses = (stream.record.source_address, stream.record.server_address);
    let probe = transport.probe();
    let learn = |lease: &mut Lease| {
        lease.probe = Some(probe);
        lease.tls = tls_data;
        lease.late = late;
        lease.log_addresses = addresses;
    };
    stream.observe(Observed::Connected);
    if let Some((made, handle)) = pending {
        if made.established(transport, learn).is_none() {
            stream.end(b"SC");
            return Connected::Ended(answer(stream, client, Local::Error(503)).await);
        }
        return opened_stream(stream, client, handle).await;
    }
    let Some(mut lease) = single else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    let agreed = agreed.as_deref();
    if !fcgi && !server::speaks_h2(backend, server_line, stream.websocket, &transport, agreed) {
        learn(&mut lease);
        let counted = &shared.states[stream.backend].h1_back;
        transport.set_meter(Some(H1Connection::new(counted)));
        let upstream = Upstream::Single(Box::new(transport), Box::new(lease));
        return Connected::To(upstream, false);
    }
    // With ALPN the protocol is only known now, and C's lists differ then.
    let made = mux::Pending::new(fcgi, &shared, lease, max_reuse);
    let connection = made.and_then(|made| made.established(transport, learn));
    let attached = connection.and_then(|c| Some((c.attach(thread)?, c)));
    let Some((handle, connection)) = attached else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    // With early data the multiplexer is there before the handshake.
    let negotiated = tls_on && ssl.alpn.is_some() && agreed.is_none();
    list(stream, &connection, negotiated);
    opened_stream(stream, client, handle).await
}

/// A stream of a connection which was just made. Over FastCGI with
/// `option get-values` the request waits for what the application says first,
/// and to C the connection is not there until then.
async fn opened_stream<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    handle: Handle,
) -> Connected {
    if let Handle::Fcgi(request) = &handle {
        let limit = stream
            .timeouts
            .server(&stream.shared.proxies[stream.backend].timeouts);
        let wait = async {
            match limit {
                Some(limit) => timeout(limit, request.answered()).await.ok(),
                None => Some(request.answered().await),
            }
        };
        let answered = {
            let (mut peer, _) = client.split();
            tokio::select! {
                answered = wait => answered,
                () = peer.gone(None) => Some(true),
            }
        };
        match answered {
            Some(true) => {}
            Some(false) => {
                drop(handle);
                return connect_failed(stream, client, server::Failure::Refused).await;
            }
            None => {
                drop(handle);
                stream.end(b"sH");
                return Connected::Ended(answer(stream, client, Local::Error(504)).await);
            }
        }
    }
    Connected::To(Upstream::Multiplexed(Box::new(handle)), false)
}

/// A new connection to a server over QUIC. As with ALPN over TCP, what it
/// speaks is known once the handshake is done, and others find it then.
async fn connected_over_quic<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    lease: Lease,
    tls: Option<server::tls::Attempt>,
    options: &ConnectOptions,
) -> Connected {
    let shared = stream.shared.clone();
    let place = lease.place;
    let thread = stream.session.thread;
    let server_address = match lease.key.address {
        Address::V4(ip) => Some((ip, lease.key.port).into()),
        Address::V6(ip) => Some((ip, lease.key.port).into()),
        _ => None,
    };
    stream.record.server_address = Some(server_address.map_or(LogAddress::Unix, LogAddress::Ip));
    stream.count_connection(false);
    let expired = stream.timeouts.client() == Some(Duration::ZERO) && !client.split().0.complete();
    let limit = stream.timeouts.connect();
    // `set server ... ssl off`, and no address of the internet.
    let (Some(mut tls), Some(peer)) = (tls, server_address) else {
        return connect_failed(stream, client, server::Failure::Refused).await;
    };
    let made = {
        let (mut request, _) = client.split();
        let dial = crate::quic::backend::Dial {
            shared: &shared,
            place,
            peer,
            options,
        };
        let attempt = async {
            let attempt = crate::quic::backend::connect(dial, &mut tls);
            match limit {
                Some(limit) => timeout(limit, attempt)
                    .await
                    .unwrap_or_else(|_| Err(server::Failure::Timeout.into())),
                None => attempt.await,
            }
        };
        tokio::select! {
            biased;
            made = attempt => made,
            // abortonclose, which HTTP has unless told otherwise
            () = async {
                if !expired {
                    request.gone(None).await;
                } else {
                    std::future::pending().await
                }
            } => Err(server::Failure::Aborted.into()),
        }
    };
    if expired && !matches!(&made, Err(e) if !matches!(e.failure, server::Failure::Aborted)) {
        stream.end(b"cC");
        stream.status = 400;
        return Connected::Ended(refuse(stream, client, 400).await);
    }
    let (made, error) = match made {
        Ok(made) => (Some(made), ErrorCode::None),
        Err(refused) => {
            stream.server_conn = Some(server::ServerConn {
                glitches: None,
                mux: server::ServerMux::None,
                probe: None,
                tls: tls.data_of(None, true).map(Arc::new),
                error: Some(refused.error),
                late: None,
            });
            return connect_failed(stream, client, refused.failure).await;
        }
    };
    let Some(made) = made else {
        return connect_failed(stream, client, server::Failure::Refused).await;
    };
    let data = tls.data_of(made.tls(), false).map(Arc::new);
    stream.record.source_address = made.local_address().map(LogAddress::Ip);
    stream.server_established();
    stream.server_conn = Some(server::ServerConn {
        glitches: None,
        mux: server::ServerMux::None,
        probe: None,
        tls: data.clone(),
        error: Some(error),
        late: None,
    });
    stream.observe(Observed::Connected);
    let mut lease = lease;
    lease.tls = data;
    lease.log_addresses = (stream.record.source_address, stream.record.server_address);
    // Its task stays on this thread.
    lease.bound = true;
    let connection = made.launch(&shared, lease);
    let attached = connection.and_then(|c| Some((c.attach(thread)?, c)));
    let Some((handle, connection)) = attached else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    list(stream, &connection, true);
    Connected::To(Upstream::Multiplexed(Box::new(handle)), false)
}

/// The greetings of QMux on a connection to a server, which are part of the
/// attempt. The server is found by others once they are over.
async fn connected_over_qmux<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    mut lease: Lease,
    mut transport: Transport,
    limit: Option<Duration>,
) -> Connected {
    let shared = stream.shared.clone();
    let thread = stream.session.thread;
    let probe = transport.probe();
    let made = {
        let (mut request, _) = client.split();
        let attempt = async {
            let attempt = crate::quic::backend::connect_qmux(&shared, lease.place, transport);
            match limit {
                Some(limit) => timeout(limit, attempt)
                    .await
                    .unwrap_or(Err(server::Failure::Timeout)),
                None => attempt.await,
            }
        };
        tokio::select! {
            biased;
            made = attempt => made,
            // abortonclose, which HTTP has unless told otherwise
            () = request.gone(None) => Err(server::Failure::Aborted),
        }
    };
    let made = match made {
        Ok(made) => made,
        Err(failure) => {
            if let Some(connection) = &mut stream.server_conn {
                connection.error = Some(ErrorCode::Qmux);
            }
            return connect_failed(stream, client, failure).await;
        }
    };
    stream.server_established();
    stream.observe(Observed::Connected);
    // C's mux cannot be had for a server which allows no stream, and the
    // stream is left waiting for its response.
    if made.takes_no_stream() {
        let timeouts = &stream.shared.proxies[stream.backend].timeouts;
        let limit = stream.timeouts.server(timeouts);
        let gone = {
            let (mut request, _) = client.split();
            tokio::select! {
                () = async {
                    match limit {
                        Some(limit) => sleep(limit).await,
                        None => std::future::pending().await,
                    }
                } => false,
                () = request.gone(None) => true,
            }
        };
        if gone {
            stream.end(b"CH");
            return Connected::Ended(Outcome::Close);
        }
        stream.end(b"sH");
        return Connected::Ended(answer(stream, client, Local::Error(504)).await);
    }
    lease.probe = Some(probe);
    lease.tls = stream.server_conn.as_ref().and_then(|c| c.tls.clone());
    lease.log_addresses = (stream.record.source_address, stream.record.server_address);
    // Its task stays on this thread.
    lease.bound = true;
    let connection = made.launch(&shared, lease);
    let Some(handle) = connection.attach(thread) else {
        stream.end(b"SC");
        return Connected::Ended(answer(stream, client, Local::Error(503)).await);
    };
    list(stream, &connection, true);
    Connected::To(Upstream::Multiplexed(Box::new(handle)), false)
}

/// Whether a request asks for a WebSocket.
fn is_websocket(request: &Message) -> bool {
    let upgrade = request
        .request_line()
        .is_some_and(|line| line.flags.has(LineFlags::CONN_UPG));
    upgrade
        && request
            .find_header(b"upgrade", None, false)
            .is_some_and(|at| request.header_value(&at).eq_ignore_ascii_case(b"websocket"))
}

/// Says who finds a new connection besides the stream which made it;
/// `negotiated` if its protocol was agreed by ALPN.
fn list(stream: &mut Stream<'_>, connection: &Rc<mux::Server>, negotiated: bool) {
    let proxy = &stream.shared.proxies[stream.backend];
    let private = connection.private();
    match proxy.persistence.reuse {
        Reuse::Always if !private => connection.make_available(),
        Reuse::Safe if !negotiated => connection.give_to(&stream.session.private),
        _ if private => connection.give_to(&stream.session.private),
        _ => {}
    }
}

/// Retries, after a moment if the server has refused, or gives up.
async fn connect_failed<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    failure: server::Failure,
) -> Connected {
    let failure = if failure == server::Failure::Aborted {
        failure
    } else {
        match stream.connect_failed(failure) {
            Retry::GiveUp(first) => first,
            Retry::Again { delay, choose } => {
                // The connection which failed is gone.
                stream.server_conn = None;
                let Some(delay) = delay else {
                    return Connected::Again(choose);
                };
                let (limit, used) = (stream.timeouts.client(), stream.request.used());
                let idle = {
                    let (mut request, _) = client.split();
                    tokio::select! {
                        () = sleep(delay) => return Connected::Again(choose),
                        idle = request.gone_or_idle(limit, used, false) => idle,
                    }
                };
                if idle {
                    stream.end(b"cC");
                    stream.both(|c| c.client_aborts += 1);
                    return Connected::Ended(abandon(stream, client).await);
                }
                server::Failure::Aborted
            }
        }
    };
    // A CONNECT ends with its head, so a client which leaves it is seen among
    // what would go through the tunnel (`http_request_forward_body`).
    let connect = stream
        .request
        .request_line()
        .is_some_and(|line| line.method == Method::Connect);
    let termination = match failure {
        server::Failure::Timeout => b"sC",
        server::Failure::Refused | server::Failure::Unreached | server::Failure::WrongName => b"SC",
        server::Failure::Aborted if connect => b"CD",
        server::Failure::Aborted => b"CC",
    };
    stream.end(termination);
    count_arrived(stream, client).await;
    Connected::Ended(if failure == server::Failure::Aborted {
        Outcome::Close
    } else if failure == server::Failure::Timeout && !stream.first {
        // A request which may be sent again is not answered for a server
        // which was too slow to reach (`TX_NOT_FIRST`), and to C that is
        // every stream of HTTP/2.
        stream.status = 503;
        client.split().1.failed();
        Outcome::Close
    } else {
        answer(stream, client, Local::Error(503)).await
    })
}

/// Whether a request's body is passed to a server's connection without the
/// stream looking at it, as far as the settings go.
fn forwards_early(shared: &Shared) -> bool {
    let global = &shared.global;
    global.tune.fast_forward
        && global.tune.zero_copy_forwarding
        && global.no_effect.h1_zero_copy_recv
        && global.no_effect.h1_zero_copy_send
}

/// The server the session has a connection of its own to, which it goes back
/// to under `option prefer-last-server` or once it has to. Algorithms which
/// hash the request do not care. C: backend.c: assign_server
pub(super) fn preferred_server(stream: &mut Stream<'_>) -> Option<usize> {
    let backend = &stream.shared.proxies[stream.backend];
    let wanted =
        stream.session.prefer_last.get() || backend.options.on.contains(Flags::PREFER_LAST_SERVER);
    if !wanted || balance::hashes(&backend.balance) {
        return None;
    }
    let state = &stream.shared.states[stream.backend];
    let (servers, load) = (&state.servers, state.balancer.load());
    let insists = stream.session.prefer_last.get();
    // `max-keep-alive-queue`, less one.
    let patience = backend.connections.max_keep_alive_queue;
    stream.session.private.server_in(stream.backend, |server| {
        let room = load.max_conn(server) == 0
            || servers[server].current.load(Ordering::Relaxed) < load.dynamic_max(server);
        (insists || patience == 0 || room || load.queued(server) + 1 < patience)
            && servers[server].settings().usable()
    })
}
