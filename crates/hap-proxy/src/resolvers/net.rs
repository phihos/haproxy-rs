//! The sockets of one `resolvers` section: datagrams to each name server and
//! the sessions of those reached over TCP. Everything here runs on the thread
//! of the section.
//! C: dns.c

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::os::linux::net::SocketAddrExt;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use hap_config::proxy::server::Server;
use hap_core::addr::Address;
use hap_net::ConnectOptions;
use hap_tls::client::Client;
use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpStream, UdpSocket, UnixDatagram, UnixStream};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, spawn_local};
use tokio::time::Instant;

use super::engine::{Counters, Transmit, count};
use super::wire::MAX_MESSAGE;
use crate::tls::Connections;

/// `DNS_STREAM_MAX_PIPELINED_REQ`
const PIPELINED: usize = 4;
/// `DNS_MAX_DSS_CONSECUTIVE_ERRORS`
const ERRORS: u32 = 100;
/// How long a query sent over a session waits for its answer.
const QUERY_LIFE: Duration = Duration::from_secs(5);
/// How often idle sessions are closed.
const IDLE_PERIOD: Duration = Duration::from_secs(5);
/// Before a session which broke connects again.
const RECONNECT: Duration = Duration::from_secs(1);
/// What the queries waiting for room to be sent may take (`dns_ring_new()`).
const WAITING: usize = 2 * (MAX_MESSAGE + 5);

/// What is read of a name server before the thread's other tasks get a turn.
/// C reads until the socket is empty, without end under a flood.
const TURN: usize = 4096;

/// What `sun_path` holds.
const SUN_PATH: usize = 108;

/// An address a name server is reached at.
#[derive(Debug, Clone)]
pub enum Peer {
    Inet(SocketAddr),
    Unix(Vec<u8>),
    Abstract(Vec<u8>),
}

impl Peer {
    pub fn new(address: &Address, port: i32) -> Option<Peer> {
        Some(match address {
            Address::V4(ip) => Peer::Inet((*ip, port as u16).into()),
            Address::V6(ip) => Peer::Inet((*ip, port as u16).into()),
            Address::Unix(path) => Peer::Unix(path.clone()),
            // An `abns` name fills `sun_path` (`get_addr_len()`).
            Address::Abns(name) => {
                let mut name = name.clone();
                name.resize(SUN_PATH - 1, 0);
                Peer::Abstract(name)
            }
            Address::Abnsz(name) => Peer::Abstract(name.clone()),
            _ => return None,
        })
    }

    fn unix(&self) -> io::Result<std::os::unix::net::SocketAddr> {
        use std::os::unix::ffi::OsStrExt;
        match self {
            Peer::Unix(path) => {
                std::os::unix::net::SocketAddr::from_pathname(std::ffi::OsStr::from_bytes(path))
            }
            Peer::Abstract(name) => std::os::unix::net::SocketAddr::from_abstract_name(name),
            Peer::Inet(_) => Err(io::ErrorKind::InvalidInput.into()),
        }
    }
}

/// Where the answers go.
pub trait Deliver: Clone + 'static {
    fn deliver(&self, nameserver: usize, stream: bool, messages: &[Vec<u8>]);

    /// Applies some of what the answers of datagrams have changed. True while
    /// there is more.
    fn apply(&self) -> bool;

    /// No socket could be connected to the name server.
    fn unreachable(&self, name: &[u8]);
}

/// The socket of a name server. Sending does not wait for tokio to have found
/// it writable: a new one must send at once.
enum Socket {
    Inet(UdpSocket, SocketAddr),
    Unix(UnixDatagram),
}

impl Socket {
    fn open(peer: &Peer) -> io::Result<Socket> {
        Ok(match peer {
            // C connects with the address family of its own it keeps for
            // abstract names, which the kernel does not take.
            Peer::Abstract(_) => return Err(io::ErrorKind::Unsupported.into()),
            Peer::Inet(to) => {
                let from: SocketAddr = if to.is_ipv4() {
                    (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
                } else {
                    (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
                };
                let socket = std::net::UdpSocket::bind(from)?;
                socket.set_nonblocking(true)?;
                Socket::Inet(UdpSocket::from_std(socket)?, *to)
            }
            _ => {
                let socket = std::os::unix::net::UnixDatagram::unbound()?;
                socket.connect_addr(&peer.unix()?)?;
                socket.set_nonblocking(true)?;
                Socket::Unix(UnixDatagram::from_std(socket)?)
            }
        })
    }

    async fn readable(&self) -> io::Result<()> {
        match self {
            Socket::Inet(socket, _) => socket.readable().await,
            Socket::Unix(socket) => socket.readable().await,
        }
    }

    async fn writable(&self) -> io::Result<()> {
        match self {
            Socket::Inet(socket, _) => socket.writable().await,
            Socket::Unix(socket) => socket.writable().await,
        }
    }

    fn send(&self, query: &[u8]) -> io::Result<usize> {
        match self {
            Socket::Inet(socket, to) => SockRef::from(socket).send_to(query, &(*to).into()),
            Socket::Unix(socket) => SockRef::from(socket).send(query),
        }
    }

    /// Like [`send`](Socket::send), noting when there is no room.
    fn send_again(&self, query: &[u8]) -> io::Result<usize> {
        match self {
            Socket::Inet(socket, _) => socket.try_io(Interest::WRITABLE, || self.send(query)),
            Socket::Unix(socket) => socket.try_io(Interest::WRITABLE, || self.send(query)),
        }
    }

    /// The next datagram of the name server; others are dropped.
    fn receive(&self, into: &mut [u8]) -> io::Result<usize> {
        match self {
            Socket::Inet(socket, to) => loop {
                let (length, from) = socket.try_recv_from(into)?;
                if from.ip() == to.ip() && from.port() == to.port() {
                    return Ok(length);
                }
            },
            Socket::Unix(socket) => socket.try_recv(into),
        }
    }
}

/// Keeps a query for later, at the cost of the oldest where the room is used
/// up (`dns_ring_write()`).
fn keep_waiting(waiting: &mut VecDeque<Vec<u8>>, query: &[u8]) {
    let mut taken: usize = waiting.iter().map(Vec::len).sum();
    while taken + query.len() > WAITING {
        let Some(oldest) = waiting.pop_front() else {
            break;
        };
        taken -= oldest.len();
    }
    waiting.push_back(query.to_vec());
}

/// Sends the queries which found no room, in order.
async fn flush(socket: Rc<Socket>, datagram: Rc<Datagram>, counters: Arc<Counters>) {
    loop {
        if socket.writable().await.is_err() {
            break;
        }
        loop {
            let Some(query) = datagram.waiting.borrow().front().cloned() else {
                return;
            };
            match socket.send_again(&query) {
                Ok(_) => count(&counters.sent),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => count(&counters.send_error),
            }
            datagram.waiting.borrow_mut().pop_front();
        }
    }
    datagram.waiting.borrow_mut().clear();
}

/// The datagram socket of a name server, opened by its first query.
struct Datagram {
    peer: Peer,
    open: RefCell<Option<(Rc<Socket>, AbortHandle)>>,
    /// Queries the socket had no room for; they go when it has.
    waiting: RefCell<VecDeque<Vec<u8>>>,
}

impl Datagram {
    fn close(&self) {
        if let Some((_, reader)) = self.open.borrow_mut().take() {
            reader.abort();
        }
    }
}

struct Session {
    /// Queries it has and no answer to (`nb_queries`).
    queries: usize,
    /// Dropped to tell it to close.
    send: mpsc::UnboundedSender<Vec<u8>>,
}

/// The sessions with one name server (`struct dns_stream_server`).
#[derive(Default)]
struct Pool {
    sessions: HashMap<u64, Session>,
    /// Those with room for another query.
    free: VecDeque<u64>,
    idle: VecDeque<u64>,
    numbers: u64,
    errors: u32,
    most_active: usize,
}

impl Pool {
    fn unlist(&mut self, id: u64) {
        self.free.retain(|&s| s != id);
        self.idle.retain(|&s| s != id);
    }

    /// Lists a session again after `answered` of its queries are over.
    fn release_slots(&mut self, id: u64, answered: usize) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        session.queries = session.queries.saturating_sub(answered);
        let idle = session.queries == 0;
        self.unlist(id);
        if idle {
            self.idle.push_front(id);
        } else {
            self.free.push_front(id);
        }
    }

    fn remove(&mut self, id: u64) {
        self.unlist(id);
        self.sessions.remove(&id);
    }
}

struct Stream {
    peer: Peer,
    /// The server of its line, if it has one of its own: `Some(None)` where
    /// what the line asks for cannot be had, and nothing is connected to.
    asked: Option<Option<Secured>>,
    /// The server's `maxconn`; 0 is no limit.
    max: usize,
    pool: RefCell<Pool>,
}

struct Nameserver {
    name: Vec<u8>,
    datagram: Option<Rc<Datagram>>,
    stream: Option<Rc<Stream>>,
    counters: Arc<Counters>,
}

/// What a name server line gives.
pub struct Endpoints {
    pub name: Vec<u8>,
    pub datagram: Option<Peer>,
    pub stream: Option<(Peer, u32)>,
    /// The server of a `tcp@` line.
    pub asked: Option<Box<Server>>,
}

/// The PROXY protocol header, empty without one, and the SNI of one
/// connection.
pub struct Told {
    pub header: Vec<u8>,
    pub name: Option<Vec<u8>>,
}

type Prepare = dyn Fn(Option<SocketAddr>, Option<SocketAddr>) -> Option<Told>;

/// How a name server with a line of its own is connected to, as the server
/// keywords of the line say.
pub struct Secured {
    pub address: Address,
    pub port: u16,
    pub options: ConnectOptions,
    /// What a connection with these two ends is told first.
    pub prepare: Box<Prepare>,
    /// The client of a line with `ssl`.
    pub tls: Option<Arc<Client>>,
    /// `maxsslconn`
    pub connections: Arc<Connections>,
}

pub struct Net<D> {
    nameservers: Vec<Nameserver>,
    /// `timeout resolve`, which connecting may take.
    connect: Duration,
    deliver: D,
}

impl<D: Deliver> Net<D> {
    pub fn new(
        addresses: &[Endpoints],
        counters: impl Iterator<Item = Arc<Counters>>,
        secured: impl Iterator<Item = Option<Option<Secured>>>,
        connect: Duration,
        deliver: D,
    ) -> Net<D> {
        let mut secured = secured;
        let nameservers: Vec<Nameserver> = addresses
            .iter()
            .zip(counters)
            .map(|(address, counters)| Nameserver {
                name: address.name.clone(),
                datagram: address.datagram.clone().map(|peer| {
                    Rc::new(Datagram {
                        peer,
                        open: RefCell::new(None),
                        waiting: RefCell::default(),
                    })
                }),
                stream: address.stream.clone().map(|(peer, max)| {
                    Rc::new(Stream {
                        peer,
                        asked: secured.next().flatten(),
                        max: max as usize,
                        pool: RefCell::default(),
                    })
                }),
                counters,
            })
            .collect();
        for stream in nameservers.iter().filter_map(|n| n.stream.clone()) {
            spawn_local(close_idle(stream));
        }
        Net {
            nameservers,
            connect,
            deliver,
        }
    }

    fn datagram(&self, number: usize, query: &[u8]) -> bool {
        let nameserver = &self.nameservers[number];
        let Some(datagram) = &nameserver.datagram else {
            return false;
        };
        let counters = &nameserver.counters;
        let open = datagram.open.borrow().as_ref().map(|(s, _)| s.clone());
        let socket = match open {
            Some(socket) => socket,
            None => {
                let Ok(socket) = Socket::open(&datagram.peer) else {
                    if !matches!(datagram.peer, Peer::Inet(_)) {
                        self.deliver.unreachable(&nameserver.name);
                    }
                    return false;
                };
                let socket = Rc::new(socket);
                let reader = spawn_local(read_datagrams(
                    socket.clone(),
                    Rc::downgrade(datagram),
                    number,
                    self.deliver.clone(),
                ))
                .abort_handle();
                *datagram.open.borrow_mut() = Some((socket.clone(), reader));
                socket
            }
        };
        if !datagram.waiting.borrow().is_empty() {
            keep_waiting(&mut datagram.waiting.borrow_mut(), query);
            return true;
        }
        match socket.send(query) {
            Ok(_) => count(&counters.sent),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                keep_waiting(&mut datagram.waiting.borrow_mut(), query);
                spawn_local(flush(socket, datagram.clone(), counters.clone()));
            }
            Err(_) => {
                count(&counters.send_error);
                datagram.close();
                return false;
            }
        }
        true
    }

    /// Gives the query to a session with room, or to a new one.
    fn session(&self, number: usize, query: &[u8]) -> bool {
        let nameserver = &self.nameservers[number];
        let Some(stream) = &nameserver.stream else {
            return false;
        };
        let counters = &nameserver.counters;
        let mut pool = stream.pool.borrow_mut();
        let chosen = if let Some(&id) = pool.free.front() {
            Some(id)
        } else if let Some(id) = pool.idle.pop_front() {
            pool.free.push_back(id);
            let active = pool.sessions.len() - pool.idle.len();
            pool.most_active = pool.most_active.max(active);
            Some(id)
        } else if (stream.max == 0 || pool.sessions.len() < stream.max) && pool.errors < ERRORS {
            pool.numbers += 1;
            let id = pool.numbers;
            let (send, queries) = mpsc::unbounded_channel();
            pool.sessions.insert(id, Session { queries: 0, send });
            pool.free.push_front(id);
            spawn_local(
                Connection {
                    stream: stream.clone(),
                    id,
                    number,
                    connect: self.connect,
                    deliver: self.deliver.clone(),
                    queries,
                    unsent: VecDeque::new(),
                    sent: HashMap::new(),
                    counter: 0,
                }
                .run(),
            );
            Some(id)
        } else {
            None
        };
        let Some((id, session)) = chosen.and_then(|id| Some((id, pool.sessions.get_mut(&id)?)))
        else {
            count(&counters.send_error);
            // No session has room: the query is dropped, but the resolution
            // counts it as out (`dns_send_nameserver()` only fills a ring).
            return true;
        };
        session.queries += 1;
        let full = session.queries >= PIPELINED;
        // It only fails for a session which ends.
        let _ = session.send.send(query.to_vec());
        if full {
            pool.free.retain(|&s| s != id);
        }
        count(&counters.sent);
        true
    }
}

impl<D: Deliver> Transmit for Rc<Net<D>> {
    fn send(&mut self, nameserver: usize, stream: bool, query: &[u8]) -> bool {
        if stream {
            self.session(nameserver, query)
        } else {
            self.datagram(nameserver, query)
        }
    }
}

/// Takes what the socket has, up to [`TURN`]: whether that was all, and
/// whether the socket is of no more use.
fn read_turn(
    socket: &Socket,
    buffer: &mut [u8],
    number: usize,
    deliver: &impl Deliver,
) -> (bool, bool) {
    let mut read = 0;
    while read < TURN {
        // In pieces, so that few are kept in memory.
        let mut messages = Vec::new();
        let mut error = None;
        while messages.len() < 64 {
            match socket.receive(buffer) {
                Ok(length) => messages.push(buffer[..length].to_vec()),
                Err(e) => {
                    error = Some(e.kind());
                    break;
                }
            }
        }
        read += messages.len();
        deliver.deliver(number, false, &messages);
        if let Some(kind) = error {
            return (true, kind != io::ErrorKind::WouldBlock);
        }
    }
    (false, false)
}

async fn read_datagrams(
    socket: Rc<Socket>,
    of: std::rc::Weak<Datagram>,
    number: usize,
    deliver: impl Deliver,
) {
    let mut buffer = vec![0; MAX_MESSAGE];
    let mut broken = false;
    while !broken {
        if socket.readable().await.is_err() {
            break;
        }
        // All that has arrived is read before any server changes, and again
        // between changes: an answer the socket has no room for is lost.
        loop {
            let (drained, error) = read_turn(&socket, &mut buffer, number, &deliver);
            broken = error;
            let more = deliver.apply();
            if !more && (drained || broken) {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
    // The next query opens another.
    if let Some(datagram) = of.upgrade() {
        datagram.open.borrow_mut().take();
    }
}

/// Closes the idle sessions once fewer are needed than before
/// (`dns_process_idle_exp()`).
async fn close_idle(stream: Rc<Stream>) {
    loop {
        crate::runtime::timer::sleep(IDLE_PERIOD).await;
        let mut pool = stream.pool.borrow_mut();
        let active = pool.sessions.len() - pool.idle.len();
        pool.most_active = pool.most_active.max(active);
        if (pool.most_active - active) / 2 != 0 {
            // All of them, not only that many.
            for id in std::mem::take(&mut pool.idle) {
                pool.remove(id);
            }
        }
        pool.most_active = active;
    }
}

trait Duplex: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Duplex for T {}

/// A handshake which is still to be waited for.
type Shaking = Pin<Box<dyn Future<Output = io::Result<Box<dyn Duplex>>>>>;

/// A connection which has been made, and the handshake it is still to have.
enum Made {
    Open(Box<dyn Duplex>),
    /// Not bounded in time: C takes the connection for established.
    Secure(Shaking),
}

/// The connection of a server with such a line, up to the handshake.
/// `timeout resolve` bounds it.
async fn connect_as_asked(how: &Secured) -> io::Result<Made> {
    let refused = |_| io::Error::from(io::ErrorKind::ConnectionRefused);
    let connecting = hap_net::connect(&how.address, how.port, &how.options).map_err(refused)?;
    let mut transport = connecting.established().await.map_err(refused)?;
    let local = transport.local_address().ok().and_then(|a| a.inet());
    let peer = match how.address {
        Address::V4(ip) => Some((ip, how.port).into()),
        Address::V6(ip) => Some((ip, how.port).into()),
        _ => None,
    };
    let Some(told) = (how.prepare)(local, peer) else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    transport.write_all(&told.header).await?;
    let Some(client) = &how.tls else {
        return Ok(Made::Open(Box::new(transport)));
    };
    let Some(permit) = how.connections.take() else {
        return Err(io::ErrorKind::OutOfMemory.into());
    };
    let mut prepared = client.connect(crate::runtime::current_thread().index, told.name.as_deref());
    prepared.offer();
    let handshake = async move {
        let mut transcript = hap_net::Transcript::default();
        let done = transport
            .connect_tls(
                prepared.config.clone(),
                prepared.name.clone(),
                &mut transcript,
            )
            .await;
        if done.is_err() {
            prepared.failed();
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        transport.set_tls_guard(Box::new(permit));
        Ok(Box::new(transport) as Box<dyn Duplex>)
    };
    Ok(Made::Secure(Box::pin(handshake)))
}

async fn connect(stream: &Stream) -> io::Result<Made> {
    match &stream.asked {
        Some(Some(how)) => return connect_as_asked(how).await,
        Some(None) => return Err(io::ErrorKind::ConnectionRefused.into()),
        None => {}
    }
    let peer = &stream.peer;
    Ok(Made::Open(match peer {
        Peer::Inet(to) => {
            let socket = TcpStream::connect(to).await?;
            socket.set_nodelay(true)?;
            Box::new(socket)
        }
        _ => {
            let socket = std::os::unix::net::UnixStream::connect_addr(&peer.unix()?)?;
            socket.set_nonblocking(true)?;
            Box::new(UnixStream::from_std(socket)?)
        }
    }))
}

/// One TCP session and the queries it has.
struct Connection<D> {
    stream: Rc<Stream>,
    id: u64,
    number: usize,
    connect: Duration,
    deliver: D,
    queries: mpsc::UnboundedReceiver<Vec<u8>>,
    /// The queries not yet put on the wire, and since when they have been
    /// waiting for this handshake.
    unsent: VecDeque<(Vec<u8>, Instant)>,
    /// The queries waiting for an answer, by the id they were sent with: the
    /// one they had and when they are given up.
    sent: HashMap<u16, ([u8; 2], Instant)>,
    counter: u16,
}

/// Why a session ends.
enum End {
    /// Told to, or nothing will take it up again.
    Closed,
    Broken,
}

impl<D: Deliver> Connection<D> {
    async fn run(mut self) {
        while matches!(self.serve().await, End::Broken) && self.keep() {
            crate::runtime::timer::sleep(RECONNECT).await;
        }
    }

    /// Whether a session which broke connects again: it does for the queries
    /// it could not send (`dns_session_release()`).
    fn keep(&mut self) -> bool {
        let mut pool = self.stream.pool.borrow_mut();
        let Some(session) = pool.sessions.get_mut(&self.id) else {
            return false;
        };
        // One with nothing to send again goes.
        if session.queries == 0 || self.sent.len() >= session.queries {
            pool.remove(self.id);
            return false;
        }
        session.queries -= self.sent.len();
        let room = session.queries < PIPELINED;
        self.sent.clear();
        pool.errors = (pool.errors + 1).min(ERRORS);
        pool.unlist(self.id);
        if room {
            pool.free.push_front(self.id);
        }
        true
    }

    /// Connects, `None` if no connection is to be had.
    async fn establish(&mut self) -> Result<Option<Box<dyn Duplex>>, End> {
        // Once again, as `retries 1` of the server's proxy.
        for attempt in 0..2 {
            if attempt > 0 {
                crate::runtime::timer::sleep(self.connect.min(RECONNECT)).await;
            }
            let connecting = crate::runtime::timer::timeout(self.connect, connect(&self.stream));
            match connecting.await {
                Ok(Ok(Made::Open(connection))) => return Ok(Some(connection)),
                Ok(Ok(Made::Secure(handshake))) => {
                    if let Some(connection) = self.shake(handshake).await? {
                        return Ok(Some(connection));
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Waits for a handshake. Nothing is on the wire meanwhile, so the queries
    /// stay, for the next connection too. One which has waited as long as an
    /// answer may take gives its place up, which differs from C.
    async fn shake(&mut self, mut handshake: Shaking) -> Result<Option<Box<dyn Duplex>>, End> {
        let now = Instant::now();
        for (_, since) in &mut self.unsent {
            *since = now;
        }
        loop {
            let expire = self.unsent.front().map(|&(_, since)| since + QUERY_LIFE);
            tokio::select! {
                biased;
                done = &mut handshake => return Ok(done.ok()),
                query = self.queries.recv() => match query {
                    Some(query) => self.unsent.push_back((query, Instant::now())),
                    None => return Err(End::Closed),
                },
                () = crate::runtime::timer::sleep_until(expire.unwrap_or_else(Instant::now)),
                    if expire.is_some() =>
                {
                    let before = self.unsent.len();
                    self.unsent
                        .retain(|&(_, since)| !crate::runtime::timer::is_over(since + QUERY_LIFE));
                    let expired = before - self.unsent.len();
                    self.stream.pool.borrow_mut().release_slots(self.id, expired);
                }
            }
        }
    }

    /// Connects and carries queries until the connection ends.
    async fn serve(&mut self) -> End {
        let connection = match self.establish().await {
            Ok(Some(connection)) => connection,
            Ok(None) => return End::Broken,
            Err(end) => return end,
        };
        let (mut from, mut to) = tokio::io::split(connection);
        let mut input = Vec::new();
        let mut output = Vec::new();
        loop {
            while let Some((query, _)) = self.unsent.pop_front() {
                self.frame(&query, &mut output);
            }
            let expire = self.sent.values().map(|&(_, at)| at).min();
            tokio::select! {
                query = self.queries.recv() => match query {
                    Some(query) => self.unsent.push_back((query, Instant::now())),
                    None => return End::Closed,
                },
                written = to.write(&output), if !output.is_empty() => match written {
                    Ok(length) if length > 0 => { output.drain(..length); }
                    _ => return End::Broken,
                },
                read = from.read_buf(&mut input) => match read {
                    Ok(length) if length > 0 => self.take(&mut input),
                    _ => return End::Broken,
                },
                () = crate::runtime::timer::sleep_until(expire.unwrap_or_else(Instant::now)),
                    if expire.is_some() => self.expire(),
            }
            if input.capacity() - input.len() < 4096 {
                input.reserve(4096);
            }
        }
    }

    /// Puts a query on the wire under an id of this session.
    fn frame(&mut self, query: &[u8], output: &mut Vec<u8>) {
        let Some(&[high, low]) = query.first_chunk::<2>() else {
            return;
        };
        self.counter = self.counter.wrapping_add(1);
        output.extend_from_slice(&(query.len() as u16).to_be_bytes());
        output.extend_from_slice(&self.counter.to_be_bytes());
        output.extend_from_slice(&query[2..]);
        self.sent
            .insert(self.counter, ([high, low], Instant::now() + QUERY_LIFE));
        self.stream.pool.borrow_mut().errors = 0;
    }

    /// Hands on the whole messages among what has been read.
    fn take(&mut self, input: &mut Vec<u8>) {
        let mut at = 0;
        let mut messages = Vec::new();
        while let Some(&[high, low]) = input[at..].first_chunk::<2>() {
            let length = usize::from(u16::from_be_bytes([high, low]));
            let Some(message) = input.get(at + 2..at + 2 + length) else {
                break;
            };
            at += 2 + length;
            // One of no length, or of an id nothing waits for, is passed by.
            let id = message.first_chunk::<2>();
            let Some((original, _)) = id.and_then(|&id| self.sent.remove(&u16::from_be_bytes(id)))
            else {
                continue;
            };
            let mut message = message.to_vec();
            message[..2].copy_from_slice(&original);
            messages.push(message);
        }
        input.drain(..at);
        if messages.is_empty() {
            return;
        }
        self.stream
            .pool
            .borrow_mut()
            .release_slots(self.id, messages.len());
        for message in messages {
            self.deliver
                .deliver(self.number, true, std::slice::from_ref(&message));
        }
    }

    fn expire(&mut self) {
        let before = self.sent.len();
        self.sent
            .retain(|_, &mut (_, at)| !crate::runtime::timer::is_over(at));
        let expired = before - self.sent.len();
        if expired != 0 {
            self.stream
                .pool
                .borrow_mut()
                .release_slots(self.id, expired);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_waits_is_bounded() {
        let mut waiting = VecDeque::new();
        for i in 0..10_000u32 {
            keep_waiting(&mut waiting, &[i as u8; 100]);
        }
        assert_eq!(waiting.len(), WAITING / 100);
        assert_eq!(
            waiting.back().and_then(|q| q.first()),
            Some(&(9999u32 as u8))
        );
    }
}
