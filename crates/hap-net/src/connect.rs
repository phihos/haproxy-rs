//! Connecting to a server: `tcp_connect_server()`, `uxst_connect_server()` and
//! `sockpair_connect_server()`.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use hap_core::addr::Address;
use hap_core::netns::Netns;
use socket2::{Domain, SockAddr, Socket, Type};

use crate::code::ErrorCode;
use crate::listen::{make_foreign, mptcp_protocol};
use crate::netns;
use crate::sockaddr::Peer;
use crate::sockaddr::to_sockaddr;
use crate::sockpair::send_fd;
use crate::sys::{self, errno, strerror};
use crate::transport::{Detached, LocalEnd, Transport};
use crate::udp::Datagrams;

/// The source ports of a `source` with a range, handed out in turn.
#[derive(Debug)]
pub struct PortRange {
    free: Mutex<VecDeque<u16>>,
}

impl PortRange {
    pub fn new(low: u16, high: u16) -> Arc<Self> {
        Arc::new(Self {
            free: Mutex::new((low..=high).collect()),
        })
    }

    fn free(&self) -> MutexGuard<'_, VecDeque<u16>> {
        // The queue is valid whatever happened to another thread.
        self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(self: &Arc<Self>) -> Option<PortLease> {
        let port = self.free().pop_front()?;
        Some(PortLease {
            range: Arc::clone(self),
            port,
        })
    }
}

/// A source port in use.
#[derive(Debug)]
pub(crate) struct PortLease {
    range: Arc<PortRange>,
    port: u16,
}

impl Drop for PortLease {
    fn drop(&mut self) {
        self.range.free().push_back(self.port);
    }
}

/// TCP keep-alive; zero keeps the system's value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeepAlive {
    pub count: u32,
    pub idle: u32,
    pub interval: u32,
}

impl KeepAlive {
    pub(crate) fn apply(&self, fd: RawFd) {
        const TCP: i32 = libc::IPPROTO_TCP;
        let _ = sys::set_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        for (name, value) in [
            (libc::TCP_KEEPCNT, self.count),
            (libc::TCP_KEEPIDLE, self.idle),
            (libc::TCP_KEEPINTVL, self.interval),
        ] {
            if value != 0 {
                let _ = sys::set_int(fd, TCP, name, value as i32);
            }
        }
    }
}

/// `usesrc`: which of the client's address to connect from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transparent {
    /// `client` and a fixed address: address and port.
    AddressAndPort,
    /// `clientip` and header-given addresses: the address only.
    AddressOnly,
}

/// The `source` statement of a server or backend.
#[derive(Debug, Clone)]
pub struct SourceBind {
    /// `None` for an address which is no internet address, which nothing is
    /// bound to.
    pub address: Option<IpAddr>,
    pub port: u16,
    pub port_range: Option<Arc<PortRange>>,
    pub interface: Option<Vec<u8>>,
    /// With the address to take over.
    pub transparent: Option<(Transparent, SocketAddr)>,
}

/// What the `server` line and its backend ask of a connection.
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    pub mptcp: bool,
    /// `socks4`: the proxy the connection is made to, which is asked for one
    /// to the destination.
    pub socks4: Option<(Address, u16)>,
    /// `option srvtcpka`.
    pub keepalive: Option<KeepAlive>,
    pub source: Option<SourceBind>,
    /// Delay the first ACK so that data leave with it
    /// (`option tcp-smart-connect`).
    pub delay_ack: bool,
    /// `cc`.
    pub congestion: Option<Vec<u8>>,
    pub md5sig: Option<Vec<u8>>,
    /// `tcp-ut`, in milliseconds.
    pub tcp_user_timeout: u32,
    /// `tfo`, to be set only when data are waiting.
    pub fastopen: bool,
    /// `tune.sndbuf.server`, `tune.rcvbuf.server` and
    /// `tune.notsent-lowat.server`.
    pub sndbuf: Option<i32>,
    pub rcvbuf: Option<i32>,
    pub notsent_lowat: Option<i32>,
    pub mark: Option<u32>,
    pub tos: Option<i32>,
    /// Descriptors from this one on are refused (`global.maxsock`).
    pub max_fd: Option<RawFd>,
    /// The master marks its sockets close-on-exec.
    pub cloexec: bool,
    /// `namespace`: where the socket is made, unless it is a socket pair.
    pub netns: Option<Arc<Netns>>,
    /// [`Transport::silence_shutdowns`].
    pub silent: bool,
}

/// `SF_ERR_*`: what the stream's termination state is made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    ServerTimeout,
    ServerClose,
    ProxyCondition,
    Resource,
    Internal,
}

/// Why a connection was not made. `i32`s are error numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectErrorKind {
    /// `socket()` failed.
    Socket(i32),
    /// The descriptor is beyond the limit.
    MaxSock,
    /// The socket could not be made non-blocking.
    Setup,
    /// The source address could not be bound.
    Bind {
        transparent: bool,
        range_empty: bool,
        /// What the last system call left, 0 with no port to try.
        errno: i32,
    },
    Md5,
    /// `connect()` found no port.
    NoFreePort {
        unix: bool,
        errno: i32,
    },
    AddressInUse {
        unix: bool,
        errno: i32,
    },
    TimedOut,
    Refused(i32),
    /// The attempt that was in progress failed.
    Failed(i32),
    /// The SOCKS4 proxy did not make the connection (`CO_ER_SOCKS4_*`).
    Socks4(ErrorCode, Option<i32>),
    /// No descriptor pair, or it could not be passed on.
    SocketPair {
        channel: Option<i32>,
        fd: i32,
    },
}

/// The priority of a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    Emergency,
    Error,
}

/// What C writes about a failed connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Printed unless quiet.
    pub console: Option<String>,
    /// An alert.
    pub alert: Option<String>,
    /// Sent to the backend's logs.
    pub log: Option<(Priority, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("connection failed: {0:?}")]
pub struct ConnectError(pub ConnectErrorKind);

impl ConnectError {
    pub fn stream_error(&self) -> StreamError {
        use ConnectErrorKind as K;
        match self.0 {
            K::Socket(libc::ENFILE | libc::EMFILE | libc::ENOBUFS | libc::ENOMEM)
            | K::Bind { .. }
            | K::NoFreePort { .. }
            | K::AddressInUse { .. } => StreamError::Resource,
            K::Socket(libc::EPERM) | K::MaxSock => StreamError::ProxyCondition,
            K::Socket(_) | K::Setup => StreamError::Internal,
            K::TimedOut => StreamError::ServerTimeout,
            K::Md5 | K::Refused(_) | K::Failed(_) | K::Socks4(..) => StreamError::ServerClose,
            K::SocketPair { channel: None, .. } => StreamError::Resource,
            K::SocketPair { .. } => StreamError::Internal,
        }
    }

    /// The `bc_err` code; [`ErrorCode::None`] where C sets none.
    pub fn code(&self) -> ErrorCode {
        use ConnectErrorKind as K;
        match self.0 {
            K::Socket(libc::ENFILE) => ErrorCode::SystemFdLimit,
            K::Socket(libc::EMFILE) => ErrorCode::ProcessFdLimit,
            K::Socket(libc::ENOBUFS | libc::ENOMEM) => ErrorCode::SystemMemory,
            K::Socket(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT) => ErrorCode::NoProtocol,
            K::MaxSock => ErrorCode::ConfFdLimit,
            K::Bind {
                range_empty: true, ..
            } => ErrorCode::PortRange,
            K::Bind { .. } => ErrorCode::CantBind,
            K::NoFreePort { .. } => ErrorCode::FreePorts,
            K::AddressInUse { .. } => ErrorCode::AddressInUse,
            K::Failed(code) => ErrorCode::from_errno(code),
            K::Socks4(code, _) => code,
            K::Md5 | K::SocketPair { channel: None, .. } => ErrorCode::None,
            K::Socket(_) | K::Setup | K::TimedOut | K::Refused(_) | K::SocketPair { .. } => {
                ErrorCode::Socket
            }
        }
    }

    pub fn report(&self, backend: &str, maxsock: i32) -> Report {
        use ConnectErrorKind as K;
        let emergency = |text: String| Some((Priority::Emergency, text));
        let mut report = Report::default();
        match self.0 {
            K::Socket(code) => {
                report.console = Some("Cannot get a server socket.".into());
                report.log = match code {
                    libc::ENFILE => emergency(format!(
                        "Proxy {backend} reached system FD limit (maxsock={maxsock}). Please check system tunables."
                    )),
                    libc::EMFILE => emergency(format!(
                        "Proxy {backend} reached process FD limit (maxsock={maxsock}). Please check 'ulimit-n' and restart."
                    )),
                    libc::ENOBUFS | libc::ENOMEM => emergency(format!(
                        "Proxy {backend} reached system memory limit (maxsock={maxsock}). Please check system tunables."
                    )),
                    libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT => None,
                    libc::EPERM => emergency(format!(
                        "Proxy {backend} has insufficient permissions to open server socket."
                    )),
                    other => emergency(format!(
                        "Proxy {backend} cannot create a server socket: {}",
                        strerror(other)
                    )),
                };
            }
            K::MaxSock => {
                let text = "socket(): not enough free sockets. Raise -n argument. Giving up.";
                report.alert = Some(text.into());
                report.log = emergency(text.into());
            }
            K::Setup => {
                let text = "Cannot set client socket to non blocking mode.";
                report.console = Some(text.into());
                report.log = emergency(text.into());
            }
            K::Bind { transparent, .. } => {
                let which = if transparent { "tproxy " } else { "" };
                let text = format!(
                    "Cannot bind to {which}source address before connect() for backend {backend}."
                );
                report.alert = Some(format!("{text} Aborting."));
                report.log = emergency(text);
            }
            K::NoFreePort { unix, errno } | K::AddressInUse { unix, errno } => {
                let why = match self.0 {
                    K::AddressInUse { .. } => "local address already in use",
                    _ if unix => {
                        "can't connect to destination unix socket, check backlog size on the server"
                    }
                    _ => "no free ports",
                };
                let mut text = format!("Connect() failed for backend {backend}: {why}");
                if unix {
                    text = format!("{text} ({})", strerror(errno));
                }
                text.push('.');
                report.console = Some(text.clone());
                report.log = Some((Priority::Error, text));
            }
            K::SocketPair { channel: None, .. } => {
                report.alert = Some("socketpair(): Cannot create socketpair. Giving up.".into());
            }
            K::SocketPair {
                channel: Some(channel),
                fd,
            } => {
                report.alert = Some(format!(
                    "socketpair: Cannot transfer the fd {fd} over sockpair@{channel}. Giving up."
                ));
            }
            K::Md5 | K::TimedOut | K::Refused(_) | K::Failed(_) | K::Socks4(..) => {}
        }
        report
    }
}

/// A connection attempt under way.
#[derive(Debug)]
pub struct Connecting {
    transport: Transport,
    pending: bool,
    socks4: Option<Socks4>,
}

impl Connecting {
    pub fn descriptor(&self) -> RawFd {
        self.transport.as_raw_fd()
    }

    /// Our end of the connection, which has an address from the start.
    pub fn local_address(&self) -> io::Result<Peer> {
        self.transport.local_address()
    }

    /// Our end, whose address is asked for only if something wants it.
    pub fn local_end(&self) -> LocalEnd {
        self.transport.local_end()
    }

    /// Waits for the connection to be established. Dropping this gives it up.
    pub async fn established(mut self) -> Result<Transport, ConnectError> {
        self.ready().await?;
        Ok(self.transport)
    }

    /// Like [`Connecting::established`] for a caller which may stop waiting
    /// and come back, or hand it to another thread. After success
    /// [`Connecting::into_transport`] gives the connection.
    pub async fn ready(&mut self) -> Result<(), ConnectError> {
        self.reached().await?;
        if let Some(socks4) = &mut self.socks4 {
            socks4
                .run(&mut self.transport)
                .await
                .map_err(ConnectError)?;
            self.socks4 = None;
        }
        Ok(())
    }

    /// The part of [`Connecting::ready`] before a SOCKS4 proxy is asked: the
    /// connection to what was connected to.
    pub async fn reached(&mut self) -> Result<(), ConnectError> {
        if self.pending {
            let failed = |e: io::Error| errno(&e);
            let error = match self.transport.connected().await {
                Ok(None) => None,
                Ok(Some(e)) | Err(e) => Some(failed(e)),
            };
            if let Some(code) = error {
                self.transport.set_linger_risk(false);
                return Err(ConnectError(ConnectErrorKind::Failed(code)));
            }
            self.pending = false;
        }
        Ok(())
    }

    pub fn into_transport(self) -> Transport {
        self.transport
    }

    /// Says that nothing more will be sent on a connection which is given up.
    pub fn shutdown_write(&mut self) {
        let _ = self.transport.shutdown_write();
    }

    /// The error which waits on the socket, such as a reset behind a part of
    /// a reply, which nothing reads past.
    pub fn take_error(&self) -> Option<i32> {
        self.transport.take_error().map(|e| errno(&e))
    }

    /// Takes it off this thread's runtime, so that another may wait for it.
    pub fn detach(self) -> DetachedConnecting {
        DetachedConnecting {
            transport: self.transport.detach(),
            pending: self.pending,
            socks4: self.socks4,
        }
    }
}

/// A [`Connecting`] between two runtimes.
#[derive(Debug)]
pub struct DetachedConnecting {
    transport: Detached,
    pending: bool,
    socks4: Option<Socks4>,
}

impl DetachedConnecting {
    /// Registers with the runtime of the calling thread.
    pub fn attach(self) -> io::Result<Connecting> {
        Ok(Connecting {
            transport: self.transport.attach()?,
            pending: self.pending,
            socks4: self.socks4,
        })
    }
}

/// What `conn_send_socks4_proxy_request()` asks a SOCKS4 proxy for.
#[derive(Debug)]
struct Socks4 {
    request: [u8; 16],
    sent: usize,
}

/// The reply of a SOCKS4 proxy (`SOCKS4_HS_RSP_LEN`).
const SOCKS4_REPLY: usize = 8;

impl Socks4 {
    fn new(address: &Address, port: u16) -> Socks4 {
        let ip = match address {
            Address::V4(ip) => ip.octets(),
            // As C takes it: the first 32 bits of an IPv6 address which are
            // not all zero.
            Address::V6(ip) => {
                let octets = ip.octets();
                let words = octets.as_chunks::<4>().0.iter();
                *words.into_iter().find(|w| **w != [0; 4]).unwrap_or(&[0; 4])
            }
            _ => [0; 4],
        };
        let mut request = *b"\x04\x01\0\0\0\0\0\0HAProxy\0";
        request[2..4].copy_from_slice(&port.to_be_bytes());
        request[4..8].copy_from_slice(&ip);
        Socks4 { request, sent: 0 }
    }

    /// Sends the request and takes the reply off the stream. Dropping this and
    /// calling it again goes on where it was.
    async fn run(&mut self, transport: &mut Transport) -> Result<(), ConnectErrorKind> {
        let failed = |code, error: Option<io::Error>| {
            ConnectErrorKind::Socks4(code, error.map(|e| errno(&e)))
        };
        while self.sent < self.request.len() {
            let rest = &self.request[self.sent..];
            let written = poll_fn(|cx| transport.poll_send(cx, rest, false)).await;
            self.sent += written.map_err(|e| failed(ErrorCode::Socks4Send, Some(e)))?;
        }
        let mut reply = [0; SOCKS4_REPLY];
        match transport.peek_whole(&mut reply).await {
            Ok(0) => return Err(failed(ErrorCode::Socks4Recv, None)),
            Ok(_) => {}
            Err(e) => return Err(failed(ErrorCode::Socks4Abort, Some(e))),
        }
        // Only the second byte counts, which is 90 for a connection made.
        if reply[1] != 90 {
            return Err(failed(ErrorCode::Socks4Deny, None));
        }
        match transport.try_read(&mut reply) {
            Ok(SOCKS4_REPLY) => Ok(()),
            _ => Err(failed(ErrorCode::Socks4Recv, None)),
        }
    }
}

/// Starts connecting to `address`. Must be called within a runtime.
pub fn connect(
    address: &Address,
    port: u16,
    options: &ConnectOptions,
) -> Result<Connecting, ConnectError> {
    let result = match *address {
        Address::Sockpair(channel) => connect_sockpair(channel, options),
        Address::V4(_) | Address::V6(_) => connect_inet(address, port, options),
        // C has no other address for a UNIX socket, which is asked as if it
        // were the proxy.
        _ => connect_unix(address, options).map(|mut connecting| {
            connecting.socks4 = options.socks4.as_ref().map(|_| Socks4::new(address, port));
            connecting
        }),
    };
    let mut connecting = result.map_err(ConnectError)?;
    if options.silent {
        connecting.transport.silence_shutdowns();
    }
    Ok(connecting)
}

fn inet_domain(address: &Address) -> Domain {
    match address {
        Address::V6(_) => Domain::IPV6,
        _ => Domain::IPV4,
    }
}

/// The part of `sock_create_server_socket()` common to all families.
fn server_socket(
    domain: Domain,
    mptcp: bool,
    options: &ConnectOptions,
) -> Result<Socket, ConnectErrorKind> {
    let socket = netns::within(options.netns.as_deref(), || {
        // Non-blocking from the start, which saves the two calls of `fcntl`.
        Socket::new_raw(domain, Type::STREAM.nonblocking(), mptcp_protocol(mptcp))
    })
    .map_err(|e| ConnectErrorKind::Socket(errno(&e)))?;
    if options.max_fd.is_some_and(|max| socket.as_raw_fd() >= max) {
        return Err(ConnectErrorKind::MaxSock);
    }
    let setup = |_| ConnectErrorKind::Setup;
    if domain != Domain::UNIX {
        socket.set_tcp_nodelay(true).map_err(setup)?;
    }
    if options.cloexec {
        socket.set_cloexec(true).map_err(setup)?;
    }
    if let Some(mark) = options.mark {
        let _ = socket.set_mark(mark);
    }
    Ok(socket)
}

/// `sock_set_tos()`.
fn set_tos(fd: RawFd, address: &Address, tos: i32) {
    let v4 = || sys::set_int(fd, libc::IPPROTO_IP, libc::IP_TOS, tos);
    let _ = match address {
        Address::V4(_) => v4(),
        Address::V6(ip) if ip.to_ipv4_mapped().is_some() => v4(),
        Address::V6(_) => sys::set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, tos),
        _ => Ok(()),
    };
}

/// `tcp_bind_socket()`: binds to the configured address, or to the client's.
/// Returns whether it is the latter that failed.
fn bind_source(socket: &Socket, source: &SourceBind, port: u16) -> Result<(), bool> {
    let fd = socket.as_raw_fd();
    // The family of the `source` address decides how.
    let foreign = source.transparent.is_some()
        && source
            .address
            .is_some_and(|a| make_foreign(fd, a.is_ipv6()));
    let _ = socket.set_reuse_address(true);
    // is_inet_addr() looks at the address only, a port alone is not bound.
    let bind = |address: SocketAddr| {
        if address.ip().is_unspecified() {
            Ok(())
        } else {
            socket.bind(&SockAddr::from(address))
        }
    };
    match source.transparent {
        Some((what, client)) if foreign => {
            let port = match what {
                Transparent::AddressAndPort => client.port(),
                Transparent::AddressOnly => 0,
            };
            bind(SocketAddr::new(client.ip(), port)).map_err(|_| true)
        }
        _ => {
            if let Some(address) = source.address {
                bind(SocketAddr::new(address, port)).map_err(|_| false)?;
            }
            match source.transparent {
                // The client's address was wanted and cannot be had.
                Some(_) => Err(true),
                None => Ok(()),
            }
        }
    }
}

/// Binds the source, trying up to ten ports of a range.
fn bind_from(socket: &Socket, source: &SourceBind) -> Result<Option<PortLease>, ConnectErrorKind> {
    if let Some(interface) = &source.interface {
        let name = [interface.as_slice(), b"\0"].concat();
        let _ = sys::set_bytes(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            &name,
        );
    }
    let failure = |transparent, range_empty: bool| ConnectErrorKind::Bind {
        transparent,
        range_empty,
        errno: if range_empty {
            0
        } else {
            errno(&io::Error::last_os_error())
        },
    };
    let Some(range) = &source.port_range else {
        let _ = sys::set_int(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BIND_ADDRESS_NO_PORT,
            1,
        );
        return bind_source(socket, source, source.port)
            .map(|()| None)
            .map_err(|transparent| failure(transparent, false));
    };
    let mut transparent = false;
    for _ in 0..10 {
        let Some(lease) = range.take() else {
            return Err(failure(transparent, true));
        };
        match bind_source(socket, source, lease.port) {
            Ok(()) => return Ok(Some(lease)),
            Err(which) => transparent = which,
        }
    }
    Err(failure(transparent, false))
}

/// What the error of a `connect()` call means. `Ok` is whether it is still in
/// progress.
fn connect_result(result: io::Result<()>, unix: bool) -> Result<bool, ConnectErrorKind> {
    let Err(error) = result else {
        return Ok(false);
    };
    let code = errno(&error);
    match code {
        libc::EINPROGRESS | libc::EALREADY => Ok(true),
        libc::EISCONN => Ok(false),
        libc::EAGAIN | libc::EADDRNOTAVAIL => {
            Err(ConnectErrorKind::NoFreePort { unix, errno: code })
        }
        libc::EADDRINUSE => Err(ConnectErrorKind::AddressInUse { unix, errno: code }),
        libc::ETIMEDOUT => Err(ConnectErrorKind::TimedOut),
        _ => Err(ConnectErrorKind::Refused(code)),
    }
}

fn set_buffers(fd: RawFd, options: &ConnectOptions) {
    if let Some(size) = options.sndbuf {
        let _ = sys::set_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, size);
    }
    if let Some(size) = options.rcvbuf {
        let _ = sys::set_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, size);
    }
}

fn finish(
    socket: Socket,
    inet: bool,
    pending: bool,
    port: Option<PortLease>,
) -> Result<Connecting, ConnectErrorKind> {
    let mut transport = Transport::new(socket, inet)
        .map_err(|e| ConnectErrorKind::Socket(errno(&e)))?
        .with_port(port);
    // Server connections over TCP are closed hard unless the server closes.
    transport.set_linger_risk(inet);
    Ok(Connecting {
        transport,
        pending,
        socks4: None,
    })
}

fn connect_inet(
    address: &Address,
    port: u16,
    options: &ConnectOptions,
) -> Result<Connecting, ConnectErrorKind> {
    const TCP: i32 = libc::IPPROTO_TCP;
    let socket = server_socket(inet_domain(address), options.mptcp, options)?;
    let fd = socket.as_raw_fd();
    if let Some(tos) = options.tos {
        set_tos(fd, address, tos);
    }
    if let Some(keepalive) = &options.keepalive {
        keepalive.apply(fd);
    }
    let lease = match &options.source {
        Some(source) => bind_from(&socket, source)?,
        None => None,
    };
    if options.delay_ack {
        let _ = sys::set_int(fd, TCP, libc::TCP_QUICKACK, 0);
    }
    if let Some(algorithm) = &options.congestion {
        let _ = sys::set_bytes(fd, TCP, libc::TCP_CONGESTION, algorithm);
    }
    // The socket is of the destination's family, also if the proxy's address
    // is not, which the kernel then refuses.
    let (to, to_port) = match &options.socks4 {
        Some((proxy, port)) => (proxy, *port),
        None => (address, port),
    };
    let destination = to_sockaddr(to, to_port).map_err(|e| ConnectErrorKind::Socket(errno(&e)))?;
    if let Some(key) = &options.md5sig {
        sys::set_md5_key(fd, &destination, key).map_err(|_| ConnectErrorKind::Md5)?;
    }
    if options.tcp_user_timeout != 0 {
        let timeout = options.tcp_user_timeout as i32;
        let _ = sys::set_int(fd, TCP, libc::TCP_USER_TIMEOUT, timeout);
    }
    if options.fastopen {
        let _ = sys::set_int(fd, TCP, libc::TCP_FASTOPEN_CONNECT, 1);
    }
    if let Some(lowat) = options.notsent_lowat {
        let _ = sys::set_int(fd, TCP, libc::TCP_NOTSENT_LOWAT, lowat);
    }
    set_buffers(fd, options);
    let pending = connect_result(socket.connect(&destination), false)?;
    let mut connecting = finish(socket, true, pending, lease)?;
    connecting.socks4 = options.socks4.as_ref().map(|_| Socks4::new(address, port));
    Ok(connecting)
}

/// The socket of a QUIC connection to a server (`quic_connect_server()`): of
/// datagrams, bound to the source the server asks for and connected.
pub fn connect_datagrams(
    address: &Address,
    port: u16,
    options: &ConnectOptions,
) -> Result<Datagrams, ConnectError> {
    let fail = |kind| ConnectError(kind);
    let other = |e: io::Error| fail(ConnectErrorKind::Socket(errno(&e)));
    let socket = netns::within(options.netns.as_deref(), || {
        Socket::new_raw(inet_domain(address), Type::DGRAM, None)
    })
    .map_err(other)?;
    let fd = socket.as_raw_fd();
    if options.max_fd.is_some_and(|max| fd >= max) {
        return Err(fail(ConnectErrorKind::MaxSock));
    }
    let setup = |_| fail(ConnectErrorKind::Setup);
    socket.set_nonblocking(true).map_err(setup)?;
    if options.cloexec {
        socket.set_cloexec(true).map_err(setup)?;
    }
    if let Some(mark) = options.mark {
        let _ = socket.set_mark(mark);
    }
    if let Some(tos) = options.tos {
        set_tos(fd, address, tos);
    }
    let lease = match &options.source {
        Some(source) => bind_from(&socket, source).map_err(fail)?,
        None => None,
    };
    set_buffers(fd, options);
    let destination = to_sockaddr(address, port).map_err(other)?;
    socket
        .connect(&destination)
        .map_err(|e| fail(ConnectErrorKind::Refused(errno(&e))))?;
    Datagrams::from_connected(socket, lease).map_err(other)
}

fn connect_unix(
    address: &Address,
    options: &ConnectOptions,
) -> Result<Connecting, ConnectErrorKind> {
    let socket = server_socket(Domain::UNIX, false, options)?;
    set_buffers(socket.as_raw_fd(), options);
    // A path that does not fit in sun_path cannot be configured.
    let destination = to_sockaddr(address, 0).map_err(|e| ConnectErrorKind::Refused(errno(&e)))?;
    let pending = connect_result(socket.connect(&destination), true)?;
    finish(socket, false, pending, None)
}

/// Makes a socket pair and passes one end over `channel`.
fn connect_sockpair(
    channel: RawFd,
    options: &ConnectOptions,
) -> Result<Connecting, ConnectErrorKind> {
    let no_pair = |fd| ConnectErrorKind::SocketPair { channel: None, fd };
    let (theirs, ours) =
        Socket::pair_raw(Domain::UNIX, Type::STREAM, None).map_err(|_| no_pair(-1))?;
    if options.max_fd.is_some_and(|max| ours.as_raw_fd() >= max) {
        return Err(ConnectErrorKind::MaxSock);
    }
    let setup = |_| ConnectErrorKind::Setup;
    ours.set_nonblocking(true).map_err(setup)?;
    if options.cloexec {
        ours.set_cloexec(true).map_err(setup)?;
    }
    set_buffers(ours.as_raw_fd(), options);
    send_fd(channel, &theirs).map_err(|_| ConnectErrorKind::SocketPair {
        channel: Some(channel),
        fd: theirs.as_raw_fd(),
    })?;
    finish(ours, false, false, None)
}

#[cfg(test)]
mod socks4_tests {
    use super::*;

    #[test]
    fn the_request_names_the_destination() {
        let request = |address: &str, port| {
            let address = address.parse::<IpAddr>().map(|ip| match ip {
                IpAddr::V4(ip) => Address::V4(ip),
                IpAddr::V6(ip) => Address::V6(ip),
            });
            Socks4::new(&address.expect("an address"), port).request
        };
        assert_eq!(
            &request("127.0.0.9", 8080),
            b"\x04\x01\x1f\x90\x7f\0\0\x09HAProxy\0"
        );
        // Of an IPv6 address the first 32 bits which are not all zero.
        assert_eq!(&request("::102:304:506:708", 81)[4..8], [1, 2, 3, 4]);
        assert_eq!(&request("::", 1)[4..8], [0, 0, 0, 0]);
    }
}
