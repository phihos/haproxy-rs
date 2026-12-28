//! The active side up to the reversal: connects to the server, speaks HTTP/2
//! to it as a client until its SETTINGS are in and acknowledged, and turns
//! the connection into one of the frontend.
//! C: proto_rhttp.c: new_reverse_conn; mux_h2.c: h2_conn_reverse

use std::rc::Rc;
use std::sync::Arc;

use hap_config::proxy::server::ProxyProtocol;
use hap_core::addr::Address;
use hap_http::h2::{FRAME_HEADER_SIZE, FrameHeader, PREFACE, frame_type};
use hap_http::message::Message;
use hap_net::{ProxyV2, SslTlv, Transport};
use hap_sample::{SmpType, opt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Duration, Instant, sleep_until, timeout_at};

use crate::h2::{Config, Conn, Demux, Events, Expiry, Parsing, Phase, Ping, Turn};
use crate::runtime::Shared;
use crate::runtime::counters::h2;
use crate::server::idle::{Key, Lease, Place};
use crate::server::millis;
use crate::session::Session;
use crate::stream::Stream;

/// A connection which has changed sides: what `h2::turned` takes up.
pub(super) struct Turned {
    pub transport: Transport,
    pub conn: Conn,
    pub demux: Demux,
    pub output: Vec<u8>,
}

/// Why there is none, which is also what the log says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Failed {
    /// Not even the attempt could be made.
    Allocation,
    /// It was given up, refused, or took longer than it may.
    Connection,
}

/// `timeout connect` if the backend has none.
const DEFAULT_LIMIT: Duration = Duration::from_secs(1);

/// What `session`, a frontend's which has no client yet, makes of `ask`.
fn without_client<T>(
    shared: &Arc<Shared>,
    session: &mut Session,
    ask: impl FnOnce(&mut Stream<'_>) -> T,
) -> T {
    let unused = Default::default();
    let message = Message::new(0);
    let mut stream = Stream::numbered(shared.clone(), session, message, true, &unused);
    stream.session_rules = true;
    ask(&mut stream)
}

/// The PROXY protocol header the server is sent for a connection which is for
/// nobody.
fn proxy_header(
    shared: &Arc<Shared>,
    session: &mut Session,
    place: Place,
    ends: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
) -> Vec<u8> {
    let server = &shared.proxies[place.backend].servers[place.server];
    let options = server.settings.proxy_protocol;
    let limit = shared.global.tune.bufsize as usize;
    let header = if !options.contains(ProxyProtocol::V2) {
        hap_net::make_proxy_v1(ends, limit)
    } else {
        let values: Vec<(u8, Option<Vec<u8>>)> = without_client(shared, session, |stream| {
            let tlvs = server.settings.tlvs.iter();
            tlvs.map(|tlv| {
                let format = tlv.compiled.as_deref();
                (tlv.id, format.map(|f| f.render(stream, limit)))
            })
            .collect()
        });
        let custom: Vec<(u8, Option<&[u8]>)> = values
            .iter()
            .map(|(id, value)| (*id, value.as_deref()))
            .collect();
        hap_net::make_proxy_v2(
            &ProxyV2 {
                // As for any connection without a stream.
                addresses: ends.filter(|_| shared.global.pp2_never_send_local),
                custom: &custom,
                crc32c: options.contains(ProxyProtocol::CRC32C),
                ssl: options.contains(ProxyProtocol::SSL).then(SslTlv::default),
                ..ProxyV2::default()
            },
            limit,
        )
    };
    header.unwrap_or_default()
}

/// One preconnect to the server at `place`, within `timeout connect` of its
/// backend. `session` gets what becomes known of the connection.
pub(super) async fn dial(
    shared: &Arc<Shared>,
    session: &mut Session,
    place: Place,
) -> Result<Turned, Failed> {
    let frontend = session.frontend;
    let backend = &shared.proxies[place.backend];
    let server = &backend.servers[place.server];
    let state = &shared.states[place.backend].servers[place.server];
    // `del server` leaves a bind line without its server.
    if backend.servers.is_removed(place.server) {
        return Err(Failed::Allocation);
    }
    let settings = state.settings();
    let (address, port) = crate::server::destination(&settings, None);
    if matches!(address, Address::Unresolved(_)) {
        return Err(Failed::Allocation);
    }
    // The server counts it among its connections while it is being made.
    let key = Key {
        address: address.clone(),
        port,
        name: None,
        proxy: Vec::new(),
        source: None,
        mark: None,
        tos: None,
    };
    let _used = Lease::new(shared, place, key, false);
    // A source which comes from requests has been refused ([`super::target`]).
    let mut options = crate::server::connect::of_server(shared, backend, server, state);
    // `usesrc` with an address takes it over also here (`alloc_bind_address`).
    let ports = state.source_ports.as_ref();
    options.source =
        crate::server::connect::clientless_source(Some(backend), &server.settings, ports)
            .map_err(|_| Failed::Allocation)?;
    let limit = millis(backend.timeouts.connect).unwrap_or(DEFAULT_LIMIT);
    let deadline = Instant::now() + limit;
    let mut connecting = hap_net::connect(&address, port, &options).map_err(|error| {
        crate::server::connect::report(shared, backend, error);
        Failed::Allocation
    })?;
    let local = connecting.local_address().ok().and_then(|a| a.inet());
    let peer = match address {
        Address::V4(ip) => Some((ip, port).into()),
        Address::V6(ip) => Some((ip, port).into()),
        _ => None,
    };
    let pp = ProxyProtocol::V1 | ProxyProtocol::V2;
    let header = if server.settings.proxy_protocol.intersects(pp) {
        proxy_header(shared, session, place, local.zip(peer))
    } else {
        Vec::new()
    };
    let sni = without_client(shared, session, |stream| {
        let sample = server.sni.as_ref()?;
        let sample = sample.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, stream)?;
        Some(sample.data.bytes().to_vec())
    });
    let at = (place.backend, place.server);
    let tls = crate::server::tls::attempt_alone(shared, at, sni.as_deref(), &header);
    if tls.is_none() && crate::server::tls::lacking(shared, at) {
        return Err(Failed::Connection);
    }
    let made = timeout_at(deadline, connecting.ready()).await;
    if !matches!(made, Ok(Ok(()))) {
        return Err(Failed::Connection);
    }
    let mut transport = connecting.into_transport();
    let ends = (place, frontend);
    let turned = timeout_at(deadline, async {
        if let Some(mut tls) = tls {
            tls.run(&mut transport, None)
                .await
                .map_err(|_| Failed::Connection)?;
            session.tls = tls.data(Some(&transport), false).map(Rc::new);
            // Without `proto`, what is spoken is what ALPN agrees on, and
            // only HTTP/2 can be reversed.
            let by_proto = server.settings.mux.is_some_and(|m| m.name == "h2");
            if !by_proto && !crate::h2::backend::negotiated(&transport) {
                return Err(Failed::Connection);
            }
        } else if !header.is_empty() {
            transport
                .write_all(&header)
                .await
                .map_err(|_| Failed::Connection)?;
        }
        exchange(shared, &mut transport, ends).await
    })
    .await;
    match turned {
        Ok(Ok((conn, demux, output))) => {
            session.source = peer;
            session.destination = local;
            Ok(Turned {
                transport,
                conn,
                demux,
                output,
            })
        }
        failed => {
            // Given up with a reset, as C does.
            transport.set_linger_risk(true);
            Err(match failed {
                Ok(Err(failed)) => failed,
                _ => Failed::Connection,
            })
        }
    }
}

/// Our preface and SETTINGS, and the server's: the state of the connection as
/// the frontend takes it over.
async fn exchange(
    shared: &Arc<Shared>,
    transport: &mut Transport,
    (place, frontend): (Place, usize),
) -> Result<(Conn, Demux, Vec<u8>), Failed> {
    let config = Config::backend(shared);
    let mut conn = Conn::new(config);
    conn.preface_seen = true;
    conn.phase = Phase::Settings;
    conn.turn = Turn::Asked;
    conn.out = PREFACE.to_vec();
    conn.out.extend_from_slice(&config.settings());
    let mut demux = Demux::new(Vec::new());
    let server = &shared.proxies[place.backend].servers[place.server];
    conn.ping = Ping::new(server.settings.idle_ping);
    let parsing = Parsing::server(shared, place);
    let limit = config.bufsize + FRAME_HEADER_SIZE + 1;
    loop {
        let sent = std::mem::take(&mut conn.out);
        transport
            .write_all(&sent)
            .await
            .map_err(|_| Failed::Connection)?;
        demux
            .buffer
            .reserve(limit.saturating_sub(demux.buffer.len()));
        let room = limit.saturating_sub(demux.buffer.len()) as u64;
        // `idle-ping` of the server line runs here already.
        let mut at = conn.ping.arm(None, None, false);
        let read = loop {
            let mut limited = (&mut *transport).take(room);
            tokio::select! {
                biased;
                read = limited.read_buf(&mut demux.buffer) => break read,
                () = sleep_until(at.unwrap_or_else(Instant::now)), if at.is_some() => {
                    if conn.ping.expired() != Expiry::Ping {
                        return Err(Failed::Connection);
                    }
                    conn.send_ping();
                    let ping = std::mem::take(&mut conn.out);
                    transport
                        .write_all(&ping)
                        .await
                        .map_err(|_| Failed::Connection)?;
                    at = conn.ping.interval.map(|i| Instant::now() + i);
                }
            }
        };
        let closed = !matches!(read, Ok(n) if n > 0);
        demux.run(&mut conn, &parsing, closed, &mut Events::default());
        add_counts(&mut shared.states[place.backend].back.lock().h2, &mut conn);
        if conn.turn == Turn::Now {
            break;
        }
        if conn.phase >= Phase::Error {
            give_up(transport, &mut conn).await;
            add_counts(&mut shared.states[place.backend].back.lock().h2, &mut conn);
            return Err(Failed::Connection);
        }
        if closed {
            return Err(Failed::Connection);
        }
    }
    let front = Config::new(shared);
    // The streams it may have at once stay what they were as a client.
    conn.config = Config {
        streams: config.streams,
        rx_buffers: config.rx_buffers,
        ..front
    };
    conn.max_id = 0;
    conn.turn = Turn::No;
    // It is one of the frontend's from here (`h2_conn_reverse`), also if the
    // accept never comes.
    conn.count(h2::CONNECTIONS);
    // What came with the SETTINGS is looked at as the frontend's, up to a
    // request, which waits for the accept. One which ends the connection has
    // made a failed preconnect of it.
    let waits = demux.buffer.split_off(before_headers(&demux.buffer));
    demux.run(&mut conn, &parsing, false, &mut Events::default());
    // C counts a request which it holds back, and again as it takes it up.
    if FrameHeader::parse(&waits).is_some() {
        conn.count(h2::HEADERS_RECEIVED);
    }
    demux.buffer.extend_from_slice(&waits);
    let failed = conn.phase >= Phase::Error || conn.reached_last_stream();
    if failed {
        give_up(transport, &mut conn).await;
    }
    add_counts(&mut shared.states[frontend].front.lock().h2, &mut conn);
    if failed {
        return Err(Failed::Connection);
    }
    // One whose server has closed by the time it is accepted is one which
    // failed: what has arrived is looked at.
    tokio::task::yield_now().await;
    let room = limit.saturating_sub(demux.buffer.len()) as u64;
    let mut more = (&mut *transport).take(room);
    tokio::select! {
        biased;
        read = more.read_buf(&mut demux.buffer), if room > 0 => {
            if !matches!(read, Ok(n) if n > 0) {
                return Err(Failed::Connection);
            }
        }
        () = std::future::ready(()) => {}
    }
    let output = std::mem::take(&mut conn.out);
    Ok((conn, demux, output))
}

/// A GOAWAY if it is due one, and the end, which is no reset. One whose
/// SETTINGS never came says no goodbye and is left to be reset.
async fn give_up(transport: &mut Transport, conn: &mut Conn) {
    let never_greeted = conn.phase == Phase::Failed;
    if conn.phase == Phase::Error {
        conn.goaway();
    }
    let last = std::mem::take(&mut conn.out);
    drop(transport.write_all(&last).await);
    if !never_greeted {
        drop(transport.shutdown().await);
    }
}

/// How many of the bytes received come before the first request.
fn before_headers(received: &[u8]) -> usize {
    let mut at = 0;
    while let Some(header) = FrameHeader::parse(&received[at..]) {
        let next = at + FRAME_HEADER_SIZE + header.len as usize;
        if header.ft == frame_type::HEADERS {
            return at;
        }
        if next > received.len() {
            break;
        }
        at = next;
    }
    received.len()
}

/// Adds what the connection has counted to a proxy's statistics.
fn add_counts(totals: &mut [u64], conn: &mut Conn) {
    for (total, n) in totals.iter_mut().zip(std::mem::take(&mut conn.counts)) {
        *total = total.wrapping_add_signed(n);
    }
}

#[cfg(test)]
mod tests {
    use super::before_headers;

    #[test]
    fn a_request_is_what_waits() {
        let ack = b"\0\0\0\x04\x01\0\0\0\0";
        let ping = b"\0\0\x08\x06\0\0\0\0\0abcdefgh";
        let headers = b"\0\0\x01\x01\x05\0\0\0\x01\x82";
        let all = [&ack[..], ping, headers].concat();
        assert_eq!(before_headers(&all), ack.len() + ping.len());
        assert_eq!(before_headers(ack), ack.len());
        // One which is not all there yet is left to the frontend.
        assert_eq!(before_headers(&ping[..12]), 12);
    }
}
