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
    // A source which comes from requests is refused at the start.
    let options = crate::server::connect::of_server(shared, backend, server, state);
    let limit = millis(backend.timeouts.connect).unwrap_or(DEFAULT_LIMIT);
    let deadline = Instant::now() + limit;
    let mut connecting =
        hap_net::connect(&address, port, &options).map_err(|_| Failed::Allocation)?;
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
        exchange(shared, &mut transport, place).await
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
    place: Place,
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
        flush_counts(shared, place.backend, &mut conn);
        if conn.turn == Turn::Now {
            break;
        }
        if conn.phase >= Phase::Error {
            // One whose SETTINGS never came says no goodbye.
            if conn.phase == Phase::Error {
                conn.goaway();
            }
            let last = std::mem::take(&mut conn.out);
            drop(transport.write_all(&last).await);
            return Err(Failed::Connection);
        }
        if closed {
            return Err(Failed::Connection);
        }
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
    if told_to_go(&demux.buffer) {
        return Err(Failed::Connection);
    }
    flush_counts(shared, place.backend, &mut conn);
    let output = std::mem::take(&mut conn.out);
    let frontend = Config::new(shared);
    // The streams it may have at once stay what they were as a client.
    conn.config = Config {
        streams: config.streams,
        rx_buffers: config.rx_buffers,
        ..frontend
    };
    conn.max_id = 0;
    conn.turn = Turn::No;
    Ok((conn, demux, output))
}

/// Whether what has arrived after the SETTINGS has a GOAWAY which lets no
/// stream through: C gives such a connection up before it is accepted.
fn told_to_go(mut received: &[u8]) -> bool {
    while let Some(header) = FrameHeader::parse(received) {
        let payload = &received[FRAME_HEADER_SIZE..];
        let Some(payload) = payload.get(..header.len as usize) else {
            break;
        };
        match header.ft {
            frame_type::HEADERS => break,
            frame_type::GOAWAY => {
                return payload.get(..4).is_some_and(|last| {
                    u32::from_be_bytes([last[0], last[1], last[2], last[3]]) & 0x7fff_ffff == 0
                });
            }
            _ => received = &received[FRAME_HEADER_SIZE + payload.len()..],
        }
    }
    false
}

/// What the connection counts before it changes sides is the backend's.
fn flush_counts(shared: &Shared, backend: usize, conn: &mut Conn) {
    let counts = std::mem::take(&mut conn.counts);
    let mut counters = shared.states[backend].back.lock();
    for (total, n) in counters.h2.iter_mut().zip(counts) {
        *total = total.saturating_add_signed(n);
    }
}

#[cfg(test)]
mod tests {
    use super::told_to_go;

    #[test]
    fn a_goaway_without_streams_is_the_end() {
        let ack = b"\0\0\0\x04\x01\0\0\0\0";
        let goaway = |last: u8| {
            let mut frame = b"\0\0\x08\x07\0\0\0\0\0\0\0\0".to_vec();
            frame.extend_from_slice(&[last, 0, 0, 0, 0]);
            [&ack[..], &frame].concat()
        };
        assert!(told_to_go(&goaway(0)));
        assert!(!told_to_go(&goaway(1)));
        assert!(!told_to_go(ack));
        // One which is not all there yet is left to the frontend.
        assert!(!told_to_go(&goaway(0)[..20]));
    }
}
