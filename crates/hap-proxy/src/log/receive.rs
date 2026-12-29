//! The `log-forward` sections: syslog messages taken from datagrams and from
//! TCP connections, framed as RFC 6587 has it, and sent on to the section's
//! `log` lines. C: log.c: syslog_fd_handler(), syslog_io_handler(),
//! syslog_process_message()

use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use hap_config::bind::BindLine;
use hap_config::proxy::Proxy;
use hap_config::proxy::logging::Logger;
use hap_config::proxy::options::Flags;
use hap_config::sections::log_forward::{HostOption, LogForward};
use hap_core::addr::Address;
use hap_net::{Datagrams, Receiver, Transport, recv_netscaler_cip, recv_proxy};
use tokio::io::AsyncReadExt;
use tokio::net::UnixDatagram;
use tokio::task::yield_now;
use tokio::time::{Instant, timeout, timeout_at};

use super::trash::{self, Received};
use super::{Clock, Metadata, Source, Target, syslog};
use crate::Owner;
use crate::runtime::Shared;
use crate::server::millis;
use crate::stream::registry::{Entry, Internal, Listing, Role};

/// One section at work.
pub(crate) struct Section {
    /// The frontend C makes of it: its name, `bind` lines and limits.
    pub proxy: Box<Proxy>,
    targets: Vec<Target>,
    host: Option<HostOption>,
    /// The connections it has, for `maxconn`.
    pub connections: Arc<AtomicU32>,
    /// The connections it has had.
    pub accepted: AtomicU64,
    /// Every listener of it is paused.
    pub paused: AtomicBool,
    /// `shutdown frontend` has stopped it.
    pub stopped: AtomicBool,
    /// `maxconn`, which `set maxconn frontend` changes.
    pub max_conn: AtomicU32,
}

impl Section {
    /// Its `log` lines.
    pub(super) fn targets(&self) -> &[Target] {
        &self.targets
    }

    pub(super) fn new(section: LogForward, targets: impl Fn(&[Logger]) -> Vec<Target>) -> Section {
        Section {
            targets: targets(&section.proxy.logging.loggers),
            max_conn: AtomicU32::new(section.proxy.max_conn),
            stopped: AtomicBool::new(false),
            proxy: section.proxy,
            host: section.host,
            connections: Arc::default(),
            accepted: AtomicU64::new(0),
            paused: AtomicBool::new(false),
        }
    }
}

/// Takes one received message, from `source` unless it came over a UNIX
/// socket.
pub(crate) fn message(
    shared: &Shared,
    section: &Section,
    source: Option<IpAddr>,
    bytes: &mut [u8],
    turn: &mut bool,
) {
    shared.logs.received.fetch_add(1, Ordering::Relaxed);
    flatten(bytes);
    let options = section.proxy.options.on;
    let parsed = if options.contains(Flags::DONT_PARSE_LOG) {
        syslog::Parsed {
            message: bytes,
            ..syslog::Parsed::default()
        }
    } else {
        syslog::parse(bytes)
    };
    let mut meta = parsed.meta;
    let joined;
    let host = section
        .host
        .filter(|_| !options.contains(Flags::DONT_PARSE_LOG));
    if let Some(source) = source
        && match host {
            Some(HostOption::Replace | HostOption::Append) => true,
            Some(HostOption::Fill) => meta.host.is_empty(),
            Some(HostOption::Keep) | None => false,
        }
    {
        let source = source.to_string().into_bytes();
        joined = if host == Some(HostOption::Append) && !meta.host.is_empty() {
            appended(meta.host, &source)
        } else {
            source
        };
        meta.host = &joined;
    }
    let level = parsed.priority.map(|(_, level)| level);
    let facility = parsed.priority.map(|(facility, _)| facility);
    let clock = Clock::now(shared.local_time);
    let priority = (level, facility);
    let targets = &section.targets;
    // Only the converters of a `log-hash` write into the message.
    if !shared.logs.writes_into(targets) {
        let logs = &shared.logs;
        let source = Source::Own(None);
        logs.deliver(targets, priority, &meta, clock, parsed.message, source);
        return;
    }
    let places = trash::places(bytes, parsed.message, &meta);
    // What does not lie in the buffer is kept; the rest is read from it.
    let host = match places.1[1] {
        Some(_) => Vec::new(),
        None => meta.host.to_vec(),
    };
    let detached = Metadata {
        prio: meta.prio,
        host: &host,
        ..Metadata::default()
    };
    let mut received = Received::new(bytes, turn, places);
    let source = Source::Received(&mut received);
    let logs = &shared.logs;
    logs.deliver(targets, priority, &detached, clock, &[], source);
}

/// What `option host append` makes of the host of a message and its source.
/// C: syslog_io_handler: the host is printed with `%.*s`, which a NUL ends.
fn appended(host: &[u8], source: &[u8]) -> Vec<u8> {
    let host = host.split(|&c| c == 0).next().unwrap_or_default();
    [host, b",", source].concat()
}

/// Turns CR and LF into spaces, except those at the end, which the sending
/// drops: a message must not make two lines of output.
fn flatten(bytes: &mut [u8]) {
    let end = bytes.iter().rposition(|&c| c != b'\n' && c != 0);
    for c in &mut bytes[..end.map_or(0, |at| at + 1)] {
        if matches!(*c, b'\n' | b'\r') {
            *c = b' ';
        }
    }
}

/// Takes the datagrams of a `dgram-bind` line, the listener at `listener`,
/// until the process stops.
pub(crate) async fn datagrams(shared: Arc<Shared>, at: usize, listener: usize, receiver: Receiver) {
    let section = &shared.logs.forward_sections[at];
    let register = |receiver: &Receiver| match Socket::of(receiver) {
        Ok(socket) => socket,
        Err(error) => {
            // Without it the process would look alive and serve nothing.
            eprintln!("Cannot register a listener: {error}");
            std::process::exit(1);
        }
    };
    // Gone while the listener is paused, so that the socket can be unbound.
    let mut held = Some(register(&receiver));
    drop(receiver);
    let mut state = shared.state.subscribe();
    let mut buffer = vec![0; shared.global.tune.bufsize as usize];
    loop {
        state.borrow_and_update();
        if shared.stops_proxies() {
            return;
        }
        let state_of = &shared.listeners[listener];
        if state_of.suspended.load(Ordering::Acquire) {
            held = None;
            if state.changed().await.is_err() {
                return;
            }
            continue;
        }
        if held.is_none() {
            let shared_socket = state_of.socket.lock();
            held = shared_socket.as_ref().map(&register);
        }
        let Some(socket) = &held else {
            // Resumed and paused again before this thread saw it.
            if state.changed().await.is_err() {
                return;
            }
            continue;
        };
        tokio::select! {
            readable = socket.readable() => {
                if readable.is_err() {
                    // The runtime is going away.
                    return;
                }
            }
            _ = state.changed() => continue,
        }
        // The buffer is the chunk taken last at the start of a read.
        let mut turn = false;
        for _ in 0..shared.max_accept.max(1) {
            match socket.try_receive(&mut buffer) {
                Ok(Some((length, source))) => {
                    let bytes = &mut buffer[..length];
                    message(&shared, section, source, bytes, &mut turn);
                }
                Ok(None) | Err(_) => break,
            }
        }
        yield_now().await;
    }
}

/// The socket of a `dgram-bind` line, over IP or a UNIX one.
enum Socket {
    Ip(Datagrams),
    Unix(UnixDatagram),
}

impl Socket {
    fn of(receiver: &Receiver) -> io::Result<Socket> {
        match receiver.endpoint().address {
            Address::V4(_) | Address::V6(_) => receiver.datagrams().map(Socket::Ip),
            _ => receiver.unix_datagrams().map(Socket::Unix),
        }
    }

    async fn readable(&self) -> io::Result<()> {
        match self {
            Socket::Ip(socket) => socket.readable().await,
            Socket::Unix(socket) => socket.readable().await,
        }
    }

    /// The length of the next datagram, cut to the buffer, and its source.
    fn try_receive(&self, buffer: &mut [u8]) -> io::Result<Option<(usize, Option<IpAddr>)>> {
        match self {
            Socket::Ip(socket) => Ok(socket
                .try_receive(buffer)?
                .map(|got| (got.length, Some(got.from.ip())))),
            Socket::Unix(socket) => match socket.try_recv(buffer) {
                Ok(length) => Ok(Some((length, None))),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(error) => Err(error),
            },
        }
    }
}

/// What there is at the start of the bytes received.
#[derive(Debug, PartialEq, Eq)]
enum Frame {
    /// A message at `from..to`, which takes `length` bytes.
    Message {
        from: usize,
        to: usize,
        length: usize,
    },
    /// More must come.
    Partial,
    /// No message is here, and none will be.
    Error,
}

/// The next message of `bytes`, of which there is at least one; no more than
/// `room` can be held. With `lines` every message ends in a line feed.
fn frame(bytes: &[u8], room: usize, lines: bool) -> Frame {
    let full = bytes.len() >= room;
    let partial = if full { Frame::Error } else { Frame::Partial };
    let first = bytes[0];
    if first == b'<' || lines {
        let Some(end) = bytes.iter().position(|&c| c == b'\n') else {
            return partial;
        };
        let to = end - usize::from(end > 0 && bytes[end - 1] == b'\r');
        return Frame::Message {
            from: 0,
            to,
            length: end + 1,
        };
    }
    if !(b'1'..=b'9').contains(&first) {
        return Frame::Error;
    }
    let Some(space) = bytes.iter().position(|&c| c == b' ') else {
        return partial;
    };
    let count = hap_core::number::parse_i32(&bytes[..space]);
    let Some(count) = count.and_then(|n| usize::try_from(n).ok()) else {
        return Frame::Error;
    };
    let from = space + 1;
    if count > room {
        return Frame::Error;
    }
    if bytes.len() < from + count {
        return Frame::Partial;
    }
    Frame::Message {
        from,
        to: from + count,
        length: from + count,
    }
}

/// A connection of the `bind` line `bind` of the section, until the client
/// ends it, sends what is no message or says nothing for `timeout client`.
pub(crate) async fn connection(
    shared: Arc<Shared>,
    at: usize,
    bind: usize,
    mut transport: Transport,
    source: Option<IpAddr>,
) {
    let section = &shared.logs.forward_sections[at];
    let limit = millis(section.proxy.timeouts.client);
    {
        let now = shared.clock.now();
        let mut totals = shared.totals.lock();
        totals.session_rate.count(now);
        if section.proxy.binds[bind].tls.enabled {
            totals.ssl_rate.count(now);
        }
    }
    let line = &shared.logs.forward_sections[at].proxy.binds[bind];
    if !handshakes(&shared, line, at, bind, &mut transport, limit).await {
        return;
    }
    let _stream = Stream::new(&shared);
    let listed = list(&shared, at, bind, &transport);
    // The hard stop ends every stream; what has none yet resists it.
    tokio::select! {
        () = messages(&shared, section, &listed.entry, transport, limit, source) => {}
        () = crate::runtime::hard_stopped() => {}
        _ = listed.entry.kill.told() => {}
    }
}

/// Lists the stream C has for a connection, under the number [`Stream::new`]
/// has just taken.
fn list(shared: &Shared, at: usize, bind: usize, transport: &Transport) -> Listing {
    let section = &shared.logs.forward_sections[at];
    let socket = shared.listeners.iter().position(|listener| {
        matches!(listener.owner, Owner::Forward { section, bind: line } if section == at && line == bind)
    });
    let number = socket.and_then(|at| shared.listeners.get(at));
    let number = number.map_or(0, |listener| listener.number);
    let name = section.proxy.binds[bind].name.clone();
    let internal = Internal {
        role: Role::Syslog,
        frontend: section.proxy.name.clone(),
        frontend_id: section.proxy.uuid,
        mode: "syslog",
        listener: Some((name.unwrap_or_else(|| b"?".to_vec()), number)),
        server: None,
        timeout: section.proxy.timeouts.client,
        proxy: None,
    };
    let inet = |end: io::Result<hap_net::Peer>| end.ok().and_then(|end| end.inet());
    shared.streams.add_internal(
        internal,
        shared.logs.requests.load(Ordering::Relaxed).wrapping_sub(1),
        inet(transport.peer_address()),
        inet(transport.destination_address()),
        socket,
        Some(transport.as_raw_fd()),
    )
}

/// Reads the messages of a connection.
async fn messages(
    shared: &Shared,
    section: &Section,
    entry: &Entry,
    mut transport: Transport,
    limit: Option<Duration>,
    source: Option<IpAddr>,
) {
    let room = shared.global.tune.bufsize as usize;
    let lines = section.proxy.options.on.contains(Flags::ASSUME_RFC6587_NTF);
    let mut buffer = Vec::new();
    let mut chunk = vec![0; room];
    let mut burst = 0;
    loop {
        let read = transport.read(&mut chunk[..room - buffer.len()]);
        let read = match limit {
            Some(limit) => match timeout(limit, read).await {
                Ok(read) => read,
                Err(_) => return,
            },
            None => read.await,
        };
        let Ok(read @ 1..) = read else {
            return;
        };
        entry.doing.lock().bytes[0] += read as u64;
        buffer.extend_from_slice(&chunk[..read]);
        let mut used = 0;
        let mut turn = false;
        while used < buffer.len() {
            match frame(&buffer[used..], room, lines) {
                Frame::Message { from, to, length } => {
                    let bytes = &mut buffer[used + from..used + to];
                    message(shared, section, source, bytes, &mut turn);
                    used += length;
                }
                Frame::Partial => break,
                Frame::Error => return refuse(transport, &mut chunk).await,
            }
            // Others get their turn after `tune.maxaccept` messages.
            burst += 1;
            if burst >= shared.max_accept {
                burst = 0;
                yield_now().await;
                turn = false;
            }
        }
        buffer.drain(..used);
        if buffer.len() == room {
            break;
        }
    }
    let more = transport.read(&mut chunk[..1]);
    let more = match limit {
        Some(limit) => timeout(limit, more).await.ok(),
        None => Some(more.await),
    };
    if matches!(more, Some(Ok(1..))) {
        drop((buffer, chunk));
        std::future::pending::<()>().await;
    }
}

/// The place of a connection among the streams, which `show info` counts.
pub(crate) struct Stream<'a>(&'a Shared);

impl Stream<'_> {
    pub(crate) fn new(shared: &Shared) -> Stream<'_> {
        let mut totals = shared.totals.lock();
        totals.streams += 1;
        totals.current_streams += 1;
        shared.logs.requests.fetch_add(1, Ordering::Relaxed);
        Stream(shared)
    }
}

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        self.0.totals.lock().current_streams -= 1;
    }
}

/// Closes a connection which sent no message. What has arrived is read
/// first, so that the client sees an end rather than a reset.
async fn refuse(mut transport: Transport, chunk: &mut [u8]) {
    let _ = transport.shutdown_write();
    for _ in 0..4 {
        let more = timeout(Duration::ZERO, transport.read(chunk)).await;
        if !matches!(more, Ok(Ok(1..))) {
            return;
        }
    }
}

/// The NetScaler and PROXY protocol headers and the TLS handshake the line
/// asks for, within one `timeout client`. The source stays the address the
/// connection came from. False if the connection is to be closed.
pub(crate) async fn handshakes(
    shared: &Shared,
    line: &BindLine,
    at: usize,
    bind: usize,
    transport: &mut Transport,
    limit: Option<Duration>,
) -> bool {
    let deadline = limit.map(|l| Instant::now() + l);
    let permit = if line.tls.enabled {
        let Some(permit) = shared.tls.connections.take() else {
            return false;
        };
        Some(permit)
    } else {
        None
    };
    let done = async {
        let bufsize = shared.global.tune.bufsize as usize;
        if let Some(magic) = line.netscaler_cip {
            recv_netscaler_cip(transport, bufsize, magic).await.ok()?;
        }
        if line.accept_proxy {
            recv_proxy(transport, bufsize).await.ok()?;
        }
        if line.tls.enabled {
            let server = shared.tls.forward_line(at, bind)?;
            let mut transcript = hap_net::Transcript::default();
            transport
                .accept_tls(&mut transcript, false, true, |hello, received| {
                    let name = hello.server_name().map(str::as_bytes);
                    match server.choose_received(hello, name, received) {
                        Ok(found) => Ok(found.config),
                        Err(refusal) => Err(refusal.alert()),
                    }
                })
                .await
                .ok()?;
        }
        Some(())
    };
    let done = match deadline {
        Some(at) => timeout_at(at, done).await.ok().flatten(),
        None => done.await,
    };
    if done.is_some()
        && let Some(permit) = permit
    {
        transport.set_tls_guard(Box::new(permit));
    }
    done.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames() {
        let message = |from, to, length| Frame::Message { from, to, length };
        assert_eq!(frame(b"<1>a\r\nx", 16, false), message(0, 4, 6));
        assert_eq!(frame(b"<1>a", 16, false), Frame::Partial);
        assert_eq!(frame(b"<1>a", 4, false), Frame::Error);
        assert_eq!(frame(b"\r\n", 16, true), message(0, 0, 2));
        assert_eq!(frame(b"x", 16, false), Frame::Error);
        assert_eq!(frame(b"0 a", 16, false), Frame::Error);
        assert_eq!(frame(b"3 abcd", 16, false), message(2, 5, 5));
        assert_eq!(frame(b"3 ab", 16, false), Frame::Partial);
        assert_eq!(frame(b"12", 16, false), Frame::Partial);
        assert_eq!(frame(b"12a ", 16, false), Frame::Error);
        assert_eq!(frame(b"99999999999 ", 16, false), Frame::Error);
        assert_eq!(frame(b"16 ", 16, false), Frame::Partial);
        assert_eq!(frame(b"16 aaaaaaaaaaaaa", 16, false), Frame::Partial);
        assert_eq!(frame(b"17 ", 16, false), Frame::Error);
        assert_eq!(frame(b"1111111111111111", 16, false), Frame::Error);
    }

    #[test]
    fn a_nul_ends_the_host_which_is_appended_to() {
        assert_eq!(appended(b"a", b"s"), b"a,s");
        assert_eq!(appended(b"a\0b", b"s"), b"a,s");
        assert_eq!(appended(b"\0", b"s"), b",s");
    }

    #[test]
    fn line_ends_are_flattened() {
        let mut bytes = *b"a\nb\r\n\n\0";
        flatten(&mut bytes);
        assert_eq!(&bytes, b"a b \n\n\0");
    }
}
