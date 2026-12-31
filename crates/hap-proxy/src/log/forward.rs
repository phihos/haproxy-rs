//! What a ring holds, sent to its servers: one connection to each, over which
//! the messages go in order, ending in a line feed or counted
//! (`log-proto`). A connection which ends is made anew a second later, and
//! the messages sent over it since the server went are lost.
//! C: sink.c: process_sink_forward(), sink_forward_io_handler()

use std::io;
use std::os::fd::AsRawFd as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hap_config::proxy::server::LogProto;
use hap_config::proxy::{Mode, Proxy, Server};
use hap_config::sections::ring::Ring as Section;
use hap_core::addr::Address;
use hap_net::{ConnectError, ConnectOptions, StreamError, Transcript, Transport, connect as dial};

use crate::runtime::timer::{sleep, sleep_until, timeout};
use crate::server::connect;
use hap_sample::{Context, SmpType, opt};
use hap_tls::client::Client;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::sink::Sinks;
use crate::ring::{Reader, Took};
use crate::runtime::{Shared, State};
use crate::server::millis;
use crate::server::shutdown::Kill;
use crate::server::state::ServerState;
use crate::stream::registry::{Internal, Listing, Role};

/// The time between a connection's end and the next one.
const AGAIN: Duration = Duration::from_secs(1);
/// The longest wait before a refused connection is tried once more.
const TURN_AROUND: Duration = Duration::from_secs(1);

/// Where to connect.
#[derive(Debug)]
struct Peer {
    address: Address,
    port: u16,
    counted: bool,
    /// `max-reuse`: the messages one connection takes, less one.
    max_reuse: i32,
    tls: Option<(Arc<Client>, Option<Vec<u8>>)>,
    connect: Option<Duration>,
    server: Option<Duration>,
    /// The connections tried after a failed one, before giving up for a while
    /// (`retries`).
    retries: u32,
    /// The proxy and server whose address is that of the moment, which
    /// `set server` changes.
    of: Option<(usize, usize)>,
    /// `usesrc` asks for an address nobody gives: it is never connected to.
    no_address: bool,
    /// The name of the `ring` section, which messages give as the backend's.
    ring: Vec<u8>,
    /// The server's name, of one which is no proxy's.
    name: Vec<u8>,
    /// What its `server` line asks of a connection, but for the limit on
    /// descriptors.
    options: ConnectOptions,
}

/// One server of a ring, and its place in it.
#[derive(Debug)]
pub(crate) struct Forwarder {
    peer: Peer,
    ring: usize,
    /// Until the task which serves it takes it.
    reader: Mutex<Option<Reader>>,
}

/// The messages a `server` line has read so far stay with it from one
/// connection to the next.
impl Forwarder {
    /// Which ring it reads.
    pub(crate) fn ring(&self) -> usize {
        self.ring
    }

    fn new(peer: Peer, reader: Reader) -> Forwarder {
        Forwarder {
            ring: Arc::as_ptr(reader.ring()).addr(),
            peer,
            reader: Mutex::new(Some(reader)),
        }
    }
}

/// The one `sni` expression there can be without a stream.
struct NoStream;

impl Context for NoStream {}

/// How the server of the proxy `proxy` is reached.
fn peer(
    shared: &Shared,
    clients: &crate::server::tls::Clients,
    proxy: &Proxy,
    key: (usize, usize),
    server: &Server,
) -> Result<Peer, String> {
    clients.add(&shared.global, proxy, key, server, &shared.global.tls.store)?;
    let tls = (server.settings.ssl.enabled == 1)
        .then(|| clients.of_traffic(key.0, key.1))
        .flatten()
        .map(|client| (client, server_name(server)));
    // The `source` of a log backend is its servers' too.
    let backend = (proxy.mode == Mode::Log).then_some(proxy);
    let ports = connect::port_range(&server.settings);
    let source = connect::clientless_source(backend, &server.settings, ports.as_ref());
    Ok(Peer {
        address: address(server),
        no_address: source.is_err(),
        port: server.address.port as u16,
        counted: server.settings.log_proto == LogProto::OctetCount,
        max_reuse: server.settings.max_reuse,
        tls,
        connect: millis(proxy.timeouts.connect),
        server: millis(proxy.timeouts.server),
        retries: proxy.retries.max(0) as u32,
        of: None,
        ring: proxy.name.clone(),
        name: server.name.to_vec(),
        options: ConnectOptions {
            socks4: server.settings.socks4_proxy(),
            source: source.ok().flatten(),
            ..connect::options(
                &shared.global,
                None,
                backend,
                &server.address,
                &server.settings,
                ports.as_ref(),
            )
        },
    })
}

/// Says what C says of a connection which could not be begun.
fn not_begun(shared: &Shared, peer: &Peer, error: ConnectError) {
    let backend = peer.of.and_then(|(proxy, _)| shared.proxies.get(proxy));
    match backend {
        Some(backend) => connect::report(shared, backend, error),
        None => drop(connect::say(shared, &peer.ring, error)),
    }
}

/// Those of the `ring` sections' servers. The error says why one cannot be
/// served.
pub(crate) fn of_rings(shared: &Shared, sections: &[Section]) -> Result<Vec<Forwarder>, String> {
    let clients = crate::server::tls::Clients::default();
    let mut all = Vec::new();
    for (at, section) in sections.iter().enumerate() {
        let Some(sink) = shared.logs.sinks.find(&section.name) else {
            continue;
        };
        let Some(ring) = sink.ring() else {
            continue;
        };
        let proxy = &section.proxy;
        for (number, server) in proxy.servers.iter().enumerate() {
            let peer = peer(shared, &clients, proxy, (at, number), server)?;
            // The start has refused more servers than a ring has places.
            let reader = Reader::attach(ring).ok_or("too many servers on a ring")?;
            all.push(Forwarder::new(peer, reader));
        }
    }
    Ok(all)
}

/// Those of the servers of `mode log` backends which are reached by a stream,
/// each with its own ring. C: sink_new_from_srv()
pub(crate) fn of_backends(shared: &Shared) -> Result<Vec<Forwarder>, String> {
    let clients = crate::server::tls::Clients::default();
    let mut all = Vec::new();
    for (at, proxy) in shared.proxies.iter().enumerate() {
        if proxy.mode != Mode::Log {
            continue;
        }
        for (number, server) in proxy.servers.iter().enumerate() {
            let name = [&proxy.name[..], b"/", &server.name[..]].concat();
            let Some(ring) = shared.logs.sinks.find(&name).and_then(|s| s.ring()) else {
                continue;
            };
            let mut peer = peer(shared, &clients, proxy, (at, number), server)?;
            peer.of = Some((at, number));
            let reader = Reader::attach(ring).ok_or("too many servers on a ring")?;
            all.push(Forwarder::new(peer, reader));
        }
    }
    Ok(all)
}

/// Those of the rings made for `log` lines to stream servers
/// (`sink_new_from_logger()`).
pub(super) fn implicit(
    sinks: &Sinks,
    name: &[u8],
    address: &Address,
    port: u16,
) -> Option<Forwarder> {
    let ring = sinks.find(name)?.ring()?;
    let peer = Peer {
        address: address.clone(),
        port,
        counted: false,
        max_reuse: -1,
        tls: None,
        connect: Some(Duration::from_secs(1)),
        server: Some(Duration::from_secs(5)),
        retries: 1,
        of: None,
        ring: Vec::new(),
        name: name.to_vec(),
        options: ConnectOptions::default(),
        no_address: false,
    };
    Some(Forwarder::new(peer, Reader::attach(ring)?))
}

fn address(server: &Server) -> Address {
    match server.resolved {
        Some(std::net::IpAddr::V4(ip)) => Address::V4(ip),
        Some(std::net::IpAddr::V6(ip)) => Address::V6(ip),
        None => server.address.address.clone(),
    }
}

pub(crate) fn server_name(server: &Server) -> Option<Vec<u8>> {
    let expr = server.sni.as_ref()?;
    let found = expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Str, &mut NoStream)?;
    Some(found.data.bytes().to_vec())
}

/// Serves the forwarders which fall to the thread `index` of `threads` until
/// the process stops. The thread has to wait for what is returned: a soft stop
/// lasts until the servers connected to have closed.
pub(crate) fn start(shared: &Arc<Shared>, index: usize, threads: usize) -> Vec<JoinHandle<()>> {
    (0..shared.logs.forwarders.len())
        .filter(|at| at % threads == index)
        .map(|at| {
            let shared = shared.clone();
            tokio::task::spawn_local(async move {
                let forwarder = &shared.logs.forwarders[at];
                let Some(reader) = forwarder.reader.lock().take() else {
                    return;
                };
                // A hard stop does not end it: what waits for its server
                // resists until the process gives up.
                serve(&shared, &forwarder.peer, reader).await;
            })
        })
        .collect()
}

async fn stopping(state: &mut watch::Receiver<State>) {
    let _ = state.wait_for(|s| *s != State::Running).await;
}

async fn serve(shared: &Shared, peer: &Peer, mut reader: Reader) {
    let mut state = shared.state.subscribe();
    let mut processed: u64 = 0;
    loop {
        // What is left in the ring when the process stops stays there.
        // C's applet of a connection has a session, of no listener.
        let traced = || crate::trace::session::internal(peer, usize::MAX);
        crate::trace::session::opened(shared, traced);
        // C's stream, which `shutdown session` ends.
        let listed = list(shared, peer);
        let opened = tokio::select! {
            biased;
            () = stopping(&mut state) => return,
            opened = open(shared, peer) => opened,
        };
        if let Some(transport) = opened {
            let _counted = peer.of.map(|of| Connected::count(shared, of));
            listed.entry.doing.lock().server_fd = Some(transport.as_raw_fd());
            send(
                shared,
                peer,
                transport,
                &mut reader,
                &mut processed,
                &mut state,
                &listed.entry.kill,
            )
            .await;
        }
        drop(listed);
        crate::trace::session::closed(shared, traced);
        tokio::select! {
            biased;
            () = stopping(&mut state) => return,
            () = sleep(AGAIN) => {}
        }
    }
}

/// Lists the stream C has for a connection to `peer`.
fn list(shared: &Shared, peer: &Peer) -> Listing {
    let proxy = peer
        .of
        .and_then(|(at, _)| Some((at, shared.proxies.get(at)?)));
    let server = peer.of.and_then(|(_, at)| proxy?.1.servers.get(at));
    // The ring made for a `log` line has no section: its own name is the server's.
    let ring = match peer.ring.is_empty() {
        true => &peer.name,
        false => &peer.ring,
    };
    let name = proxy.map_or(ring, |(_, proxy)| &proxy.name);
    let internal = Internal {
        role: Role::Sink,
        frontend: name.clone(),
        frontend_id: proxy.map_or(u32::MAX, |(_, proxy)| proxy.uuid),
        mode: "syslog",
        listener: None,
        server: Some(match server {
            Some(server) => (server.name.to_vec(), server.id),
            None => (peer.name.clone(), 1),
        }),
        timeout: peer.server.map_or(0, |limit| {
            u32::try_from(limit.as_millis()).unwrap_or(u32::MAX)
        }),
        proxy: proxy.map(|(at, _)| at),
    };
    shared
        .streams
        .add_internal(internal, 0, None, None, None, None)
}

/// The connection of a log backend's server, which the statistics count as a
/// session of that server and which `del server` waits for.
struct Connected<'a>(&'a ServerState);

impl<'a> Connected<'a> {
    fn count(shared: &'a Shared, (proxy, server): (usize, usize)) -> Option<Connected<'a>> {
        let run = shared.states.get(proxy)?.servers.get(server)?;
        let current = run.current.fetch_add(1, Ordering::Relaxed) + 1;
        let now = shared.clock.now();
        let mut counters = run.counters.lock();
        counters.max_sessions = counters.max_sessions.max(current.into());
        counters.sessions += 1;
        counters.session_rate.count(now);
        counters.last_session = crate::runtime::counters::epoch_seconds();
        drop(counters);
        Some(Connected(run))
    }
}

impl Drop for Connected<'_> {
    fn drop(&mut self) {
        self.0.current.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A connection, after `RETRIES` more attempts if need be.
async fn open(shared: &Shared, peer: &Peer) -> Option<Transport> {
    let tune = &shared.global.tune;
    let size = |value: u32| (value != 0).then_some(value as i32);
    let options = ConnectOptions {
        sndbuf: size(tune.server_sndbuf),
        rcvbuf: size(tune.server_rcvbuf),
        max_fd: shared.max_fd,
        ..peer.options.clone()
    };
    if peer.no_address {
        return None;
    }
    for retries in (0..=peer.retries).rev() {
        let (address, port) = peer
            .of
            .and_then(|(proxy, server)| shared.states[proxy].servers.get(server))
            .map(|server| server.settings())
            .map_or((peer.address.clone(), peer.port), |s| (s.address, s.port));
        let connecting = match dial(&address, port, &options) {
            Ok(connecting) => connecting,
            Err(error) => {
                not_begun(shared, peer, error);
                // One which could not be begun is tried again without a wait,
                // and not at all for an internal reason
                // (`back_handle_st_cer`, `connect_server`).
                if error.stream_error() == StreamError::Internal {
                    return None;
                }
                continue;
            }
        };
        let connecting = async { connecting.established().await.ok() };
        let made = match peer.connect {
            Some(limit) => match timeout(limit, connecting).await {
                Ok(made) => made,
                // The next one follows at once.
                Err(_) => continue,
            },
            None => connecting.await,
        };
        let made = match made {
            Some(transport) => secure(shared, peer, transport).await,
            None => None,
        };
        match made {
            Some(transport) => return Some(transport),
            None if retries > 0 => {
                sleep(
                    peer.connect
                        .map_or(TURN_AROUND, |limit| limit.min(TURN_AROUND)),
                )
                .await;
            }
            None => {}
        }
    }
    None
}

/// The TLS handshake of a server with `ssl`.
async fn secure(shared: &Shared, peer: &Peer, mut transport: Transport) -> Option<Transport> {
    if let Some((client, name)) = &peer.tls {
        let permit = shared.tls.connections.take()?;
        let mut prepared = client.connect(crate::runtime::current_thread().index, name.as_deref());
        prepared.offer();
        let mut transcript = Transcript::default();
        let done = transport
            .connect_tls(
                prepared.config.clone(),
                prepared.name.clone(),
                &mut transcript,
            )
            .await;
        if done.is_err() {
            prepared.failed();
            return None;
        }
        transport.set_tls_guard(Box::new(permit));
    }
    Some(transport)
}

/// Puts `message` in front of the server after what `out` holds. A message
/// which never fits is left out.
fn frame(out: &mut Vec<u8>, message: &[u8], counted: bool, room: usize) -> Took {
    let prefix = if counted {
        format!("{} ", message.len())
    } else {
        String::new()
    };
    let needed = prefix.len() + message.len() + usize::from(!counted);
    if needed > room {
        return Took::Message;
    }
    if out.len() + needed > room {
        return Took::Nothing;
    }
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(message);
    if !counted {
        out.push(b'\n');
    }
    Took::Message
}

/// Sends what the ring gets over `transport` until the connection is of no
/// more use. When the process stops, it sends what it has taken, ends its side
/// and waits for the server to end its own.
async fn send(
    shared: &Shared,
    peer: &Peer,
    mut transport: Transport,
    reader: &mut Reader,
    processed: &mut u64,
    state: &mut watch::Receiver<State>,
    kill: &Kill,
) {
    let told = kill.told();
    tokio::pin!(told);
    // Reset rather than closed if it ends for what the server did not take.
    transport.set_linger_risk(false);
    let room = shared.global.tune.bufsize as usize;
    let ring = reader.ring().clone();
    let (mut from, mut to) = tokio::io::split(transport);
    let mut out = Vec::new();
    let mut sent = 0;
    let mut junk = [0; 1024];
    let mut ended = false;
    let mut spent = false;
    let mut deadline = None;
    let mut closing = false;
    // Our side has been ended for the stop.
    let mut shut = false;
    loop {
        let added = ring.added.notified();
        tokio::pin!(added);
        added.as_mut().enable();
        // Seen before the ring is read again: what the stop itself logs is
        // not sent.
        closing |= *state.borrow() != State::Running;
        if closing && out.is_empty() {
            if !shut {
                if to.shutdown().await.is_err() {
                    return;
                }
                shut = true;
            }
            if ended {
                return;
            }
        }
        // A connection which has had its `max-reuse` messages takes no more.
        if out.is_empty() && !closing && !spent {
            let before = *processed;
            reader.read(false, |message| {
                let took = frame(&mut out, message, peer.counted, room);
                *processed += u64::from(took == Took::Message);
                took
            });
            if peer.max_reuse >= 0 {
                let each = u64::from(peer.max_reuse as u32) + 1;
                spent = *processed / each != before / each;
            }
            deadline = None;
        }
        if out.is_empty() && spent {
            break;
        }
        if sent < out.len() && deadline.is_none() {
            deadline = peer.server.map(|limit| Instant::now() + limit);
        }
        tokio::select! {
            // What the server says is thrown away, and so is its end of
            // the connection: only a failure ends ours.
            read = from.read(&mut junk), if !ended => match read {
                Ok(0) => ended = true,
                Ok(_) => {}
                Err(_) => return,
            },
            written = write(&mut to, &out[sent..]), if sent < out.len() => match written {
                Ok(written) if written > 0 => {
                    sent += written;
                    deadline = None;
                    if sent == out.len() {
                        out.clear();
                        sent = 0;
                    }
                }
                _ => return,
            },
            () = added, if out.is_empty() && !closing => {}
            // C resets the connection of a stream which is shut down.
            _ = &mut told => {
                let mut transport = from.unsplit(to);
                transport.set_linger_risk(true);
                return;
            }
            () = stopping(state), if !closing => closing = true,
            () = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                let mut transport = from.unsplit(to);
                transport.set_linger_risk(true);
                return;
            }
        }
    }
    let mut transport = from.unsplit(to);
    let _ = transport.shutdown_write();
}

async fn write(to: &mut tokio::io::WriteHalf<Transport>, data: &[u8]) -> io::Result<usize> {
    let written = to.write(data).await?;
    to.flush().await?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames() {
        let mut out = Vec::new();
        assert_eq!(frame(&mut out, b"abc", false, 12), Took::Message);
        assert_eq!(frame(&mut out, b"abc", true, 12), Took::Message);
        assert_eq!(out, b"abc\n3 abc");
        assert_eq!(frame(&mut out, b"abc", false, 12), Took::Nothing);
        // Longer than all the room: skipped.
        assert_eq!(frame(&mut out, &[0; 11], true, 12), Took::Message);
        assert_eq!(out.len(), 9);
    }
}
