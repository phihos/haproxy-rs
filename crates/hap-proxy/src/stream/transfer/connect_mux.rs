//! A request on a stream of a multiplexed server connection, new or shared.

use crate::checks::Observed;
use crate::runtime::timer::{sleep, timeout};
use crate::server;
use crate::server::handle::Handle;
use crate::server::idle::Lease;
use crate::server::mux;
use crate::stream::client::{Client, Request};
use crate::stream::{Outcome, Stream};
use hap_config::proxy::persistence::Reuse;
use hap_core::addr::Address;
use hap_net::{ConnectOptions, ErrorCode, Transport};
use hap_sample::logformat::LogAddress;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use super::connect::{Connected, Upstream, connect_failed};
use super::reply::{Local, answer, refuse};

/// A stream of a connection which was just made. Over FastCGI with
/// `option get-values` the request waits for what the application says first,
/// and to C the connection is not there until then.
pub(super) async fn opened_stream<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    handle: Handle,
) -> Connected {
    if let Handle::Fcgi(request) = &handle {
        // The values are part of making the connection for C.
        let limit = stream.timeouts.connect();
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
                return connect_failed(stream, client, server::Failure::Timeout).await;
            }
        }
    }
    Connected::To(Upstream::Multiplexed(Box::new(handle)), false)
}

/// A new connection to a server over QUIC. As with ALPN over TCP, what it
/// speaks is known once the handshake is done, and others find it then.
pub(super) async fn connected_over_quic<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    lease: Lease,
    tls: Option<Box<server::tls::Attempt>>,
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
    let before = stream.count_connection(false);
    let expired = stream.timeouts.client() == Some(Duration::ZERO) && !client.split().0.complete();
    let limit = stream.timeouts.connect();
    // `set server ... ssl off`, and no address of the internet.
    let (Some(mut tls), Some(peer)) = (tls, server_address) else {
        return connect_failed(stream, client, server::Failure::Refused).await;
    };
    server::tls::quic_ahead(stream, place.server, &lease.key, &mut tls);
    let ahead = tls.ahead().is_some();
    let (idle, used) = (Cell::new(false), stream.request.used());
    let patience = stream.timeouts.client();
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
                    idle.set(request.gone_or_idle(patience, used, false).await);
                } else {
                    std::future::pending().await
                }
            } => Err(server::Failure::Aborted.into()),
        }
    };
    if (expired || idle.get())
        && !matches!(&made, Err(e) if !matches!(e.failure, server::Failure::Aborted))
    {
        stream.end(b"cC");
        stream.status = 400;
        stream.both(|c| c.client_aborts += 1);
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
                // None for an attempt which was given up while it was made.
                error: (!matches!(
                    refused.failure,
                    server::Failure::Aborted | server::Failure::Timeout
                ))
                .then_some(refused.error),
                late: None,
            });
            // Of QUIC only the socket can fail to be begun.
            let unbegun = [server::Failure::Unreached, server::Failure::Internal];
            if unbegun.contains(&refused.failure) {
                stream.count_unbegun(before, refused.failure);
            }
            return connect_failed(stream, client, refused.failure).await;
        }
    };
    let Some(made) = made else {
        return connect_failed(stream, client, server::Failure::Refused).await;
    };
    let data = match ahead {
        true => tls.data_of(None, !tls.counts_as_made()),
        false => tls.data_of(made.tls(), false),
    };
    let data = data.map(Arc::new);
    let late = tls.early.clone();
    stream.record.source_address = made.local_address().map(LogAddress::Ip);
    stream.server_established();
    stream.server_conn = Some(server::ServerConn {
        glitches: None,
        mux: server::ServerMux::None,
        probe: None,
        tls: data.clone(),
        error: Some(error),
        late: late.clone(),
    });
    stream.observe(Observed::Connected);
    let mut lease = lease;
    lease.tls = data;
    lease.late = late;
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
pub(super) async fn connected_over_qmux<C: Client>(
    stream: &mut Stream<'_>,
    client: &mut C,
    mut lease: Lease,
    mut transport: Transport,
    limit: Option<Duration>,
) -> Connected {
    let shared = stream.shared.clone();
    let thread = stream.session.thread;
    let probe = transport.probe();
    let (idle, used) = (Cell::new(false), stream.request.used());
    let patience = stream.timeouts.client();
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
            idled = request.gone_or_idle(patience, used, false) => {
                idle.set(idled);
                Err(server::Failure::Aborted)
            }
        }
    };
    if idle.get() {
        stream.end(b"cC");
        stream.status = 400;
        stream.both(|c| c.client_aborts += 1);
        return Connected::Ended(refuse(stream, client, 400).await);
    }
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

/// Says who finds a new connection besides the stream which made it;
/// `negotiated` if its protocol was agreed by ALPN.
pub(super) fn list(stream: &mut Stream<'_>, connection: &Rc<mux::Server>, negotiated: bool) {
    let proxy = &stream.shared.proxies[stream.backend];
    let private = connection.private();
    match proxy.persistence.reuse {
        Reuse::Always if !private => connection.make_available(),
        Reuse::Safe if !negotiated => connection.give_to(&stream.session.private),
        _ if private => connection.give_to(&stream.session.private),
        _ => {}
    }
}
