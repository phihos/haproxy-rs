//! Binding and listening, in C's two phases: first every receiver is bound
//! ([`bind_receiver`]), then every listener listens ([`Receiver::listen`]).

use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, OnceLock};

use bitflags::bitflags;
use hap_core::addr::Address;
use hap_core::ip::format_ip;
use hap_core::netns::Netns;
use socket2::{Domain, Protocol, Socket, Type};

use crate::netns;
use crate::sockaddr::{SUN_PATH, to_sockaddr};
use crate::sys::{self, errno, strerror};

bitflags! {
    /// C's `ERR_*` bits.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ErrorFlags: u8 {
        const RETRYABLE = 0x01;
        const FATAL = 0x02;
        const ABORT = 0x04;
        const WARN = 0x08;
        const ALERT = 0x10;
    }
}

/// What a bind phase has to report. A warning can accompany success.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub flags: ErrorFlags,
    pub message: Option<Vec<u8>>,
}

/// Where to listen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub address: Address,
    pub port: u16,
    pub mptcp: bool,
    /// A socket of datagrams, for QUIC.
    pub datagram: bool,
}

/// The `bind` line options that act on the socket.
#[derive(Debug, Clone, Default)]
pub struct BindOptions {
    /// The effective backlog, see [`listener_backlog`].
    pub backlog: u32,
    pub v4v6: bool,
    pub v6only: bool,
    /// `transparent`: the address need not be local.
    pub transparent: bool,
    pub interface: Option<Vec<u8>>,
    /// `mss`; a negative value is applied to accepted connections only.
    pub mss: i32,
    pub congestion: Option<Vec<u8>>,
    pub md5sig: Option<Vec<u8>>,
    /// `tcp-ss`.
    pub save_syn: i32,
    /// `tcp-ut`, in milliseconds.
    pub tcp_user_timeout: u32,
    pub defer_accept: bool,
    pub tfo: bool,
    pub nolinger: bool,
    pub no_quickack: bool,
    /// Global `noreuseport`.
    pub no_reuseport: bool,
    /// `tune.rcvbuf.frontend` and `tune.sndbuf.frontend`, 0 to leave them;
    /// used for datagrams only.
    pub rcvbuf: u32,
    pub sndbuf: u32,
    /// Owner of a UNIX socket.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Permissions of a UNIX socket, 0 to leave them.
    pub mode: u32,
    /// Descriptors from this one on are refused (`global.maxsock`).
    pub max_fd: Option<RawFd>,
    /// `namespace`: where the socket is made.
    pub netns: Option<Arc<Netns>>,
}

/// `listener_backlog()`: the first of these that is set, else 1024.
pub fn listener_backlog(
    bind_backlog: u32,
    frontend_backlog: u32,
    bind_maxconn: u32,
    frontend_maxconn: u32,
) -> u32 {
    [
        bind_backlog,
        frontend_backlog,
        bind_maxconn,
        frontend_maxconn,
    ]
    .into_iter()
    .find(|&v| v != 0)
    .unwrap_or(1024)
}

/// A bound socket that does not listen yet.
#[derive(Debug)]
pub struct Receiver {
    /// Shared by all who accept on it, so that the process has one
    /// descriptor for each listener, as C has.
    pub(crate) socket: Arc<Socket>,
    pub(crate) endpoint: Endpoint,
    /// What [`Receiver::listen`] was given, for [`Receiver::rebind`].
    pub(crate) options: Arc<BindOptions>,
    /// The socket was handed down by the parent (`fd@`, `sockpair@`), which
    /// may still use it: it is never suspended (`RX_F_INHERITED_SOCK`).
    pub(crate) inherited: bool,
    /// The parent handed it down, or a copy of such a one: the parent passes
    /// it on itself (`FD_EXPORTED` is not set).
    from_parent: bool,
}

/// What suspending a receiver came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suspended {
    /// It keeps its socket, which is only no longer to be accepted from.
    Paused,
    /// An abstract socket cannot be paused: every descriptor of it is to be
    /// closed, and [`Receiver::rebind`] makes another.
    Unbound,
}

impl Receiver {
    fn new(socket: Socket, endpoint: &Endpoint, inherited: bool) -> Receiver {
        Receiver {
            socket: Arc::new(socket),
            endpoint: endpoint.clone(),
            options: Arc::default(),
            inherited,
            from_parent: inherited,
        }
    }

    /// One whose socket an old process has handed over, which is this
    /// process's own, to be suspended and passed on like one it bound.
    pub fn transferred(mut self) -> Receiver {
        self.inherited = false;
        self.from_parent = false;
        self
    }

    /// Another listener on the same socket, for another thread group, which
    /// leaves suspending it to this one (`RX_F_MUST_DUP`). Both are passed on.
    pub fn duplicate(&self) -> std::io::Result<Receiver> {
        let mut other = self.try_clone()?;
        other.inherited = true;
        Ok(other)
    }

    /// Whether `_getsocks` passes its socket on.
    pub fn is_exported(&self) -> bool {
        !self.from_parent
    }

    /// Where it listens.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Makes a TCP socket refuse connections, and a socket of datagrams get
    /// none, until [`Receiver::resume`] (`tcp_suspend_receiver`,
    /// `udp_suspend_receiver`, `uxst_suspend_receiver`). An error says that
    /// it still listens.
    pub fn suspend(&self) -> io::Result<Suspended> {
        match self.endpoint.address {
            Address::Abns(_) | Address::Abnsz(_) => return Ok(Suspended::Unbound),
            _ if self.inherited => {}
            Address::V4(_) | Address::V6(_) if self.endpoint.datagram => {
                // Connected to itself it gets nobody else's datagrams.
                self.socket.connect(&self.socket.local_addr()?)?;
            }
            Address::V4(_) | Address::V6(_) => {
                if let Err(e) = sys::disconnect(self.as_raw_fd())
                    && accepting(self.as_raw_fd())
                {
                    return Err(e);
                }
            }
            _ => {}
        }
        Ok(Suspended::Paused)
    }

    /// Listens again after [`Receiver::suspend`].
    pub fn resume(&self, backlog: u32) -> io::Result<()> {
        match self.endpoint.address {
            Address::V4(_) | Address::V6(_) if self.inherited => Ok(()),
            Address::V4(_) | Address::V6(_) if self.endpoint.datagram => {
                sys::disconnect(self.as_raw_fd())
            }
            Address::V4(_) | Address::V6(_) => {
                self.socket.listen(backlog.min(i32::MAX as u32) as i32)
            }
            _ => Ok(()),
        }
    }

    /// What it listens with.
    pub fn options(&self) -> Arc<BindOptions> {
        self.options.clone()
    }

    /// Another handle of the same descriptor, for a thread to accept on. The
    /// socket is closed with the last of them.
    pub fn share(&self) -> Receiver {
        Receiver {
            socket: self.socket.clone(),
            endpoint: self.endpoint.clone(),
            options: self.options.clone(),
            inherited: self.inherited,
            from_parent: self.from_parent,
        }
    }

    /// Another descriptor of the same socket, where C has one of its own.
    pub fn try_clone(&self) -> std::io::Result<Receiver> {
        Ok(Receiver {
            socket: Arc::new(self.socket.try_clone()?),
            ..self.share()
        })
    }
}

impl AsFd for Receiver {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl AsRawFd for Receiver {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

/// Whether IPv6 sockets are for IPv6 only unless told otherwise.
pub(crate) fn defaults_v6only() -> bool {
    defaults().v6only
}

/// The system's defaults, read once (`sock_inet_prepare()`).
struct Defaults {
    v6only: bool,
    mss4: i32,
    mss6: i32,
    mptcp_mss4: i32,
    mptcp_mss6: i32,
}

fn defaults() -> &'static Defaults {
    static DEFAULTS: OnceLock<Defaults> = OnceLock::new();
    DEFAULTS.get_or_init(|| {
        let probe = |domain, protocol, level, name| {
            Socket::new(domain, Type::STREAM, protocol)
                .and_then(|s| sys::get_int(s.as_raw_fd(), level, name))
                .unwrap_or(-1)
        };
        let mss = |domain, protocol| probe(domain, protocol, libc::IPPROTO_TCP, libc::TCP_MAXSEG);
        let mptcp = Some(Protocol::MPTCP);
        Defaults {
            v6only: probe(Domain::IPV6, None, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY) > 0,
            mss4: mss(Domain::IPV4, None),
            mss6: mss(Domain::IPV6, None),
            mptcp_mss4: mss(Domain::IPV4, mptcp),
            mptcp_mss6: mss(Domain::IPV6, mptcp),
        }
    })
}

fn domain(address: &Address) -> Domain {
    match address {
        Address::V4(_) => Domain::IPV4,
        Address::V6(_) => Domain::IPV6,
        _ => Domain::UNIX,
    }
}

pub(crate) fn mptcp_protocol(mptcp: bool) -> Option<Protocol> {
    mptcp.then_some(Protocol::MPTCP)
}

/// Lets a socket bind to an address that is not local, with whichever option
/// the system accepts.
pub(crate) fn make_foreign(fd: RawFd, v6: bool) -> bool {
    let transparent = if v6 {
        sys::set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT, 1)
    } else {
        sys::set_int(fd, libc::IPPROTO_IP, libc::IP_TRANSPARENT, 1)
    };
    transparent.is_ok() || sys::set_int(fd, libc::IPPROTO_IP, libc::IP_FREEBIND, 1).is_ok()
}

/// `addr_to_str()` and the port, as bind messages show an address.
fn inet_name(endpoint: &Endpoint) -> String {
    let ip = endpoint.address.ip().map(format_ip).unwrap_or_default();
    format!("[{ip}:{}]", endpoint.port)
}

/// `sa2str()` of a UNIX address.
pub fn unix_name(address: &Address) -> Vec<u8> {
    let c_string = |b: &[u8]| b.split(|&c| c == 0).next().unwrap_or_default().to_vec();
    match address {
        Address::Unix(path) => c_string(path),
        Address::Abns(name) | Address::Abnsz(name) => [b"abns@", &c_string(name)[..]].concat(),
        _ => Vec::new(),
    }
}

/// Binds one address, or takes over the inherited socket of an `fd@` or
/// `sockpair@` one, which is then neither configured nor bound.
pub fn bind_receiver(
    endpoint: &Endpoint,
    inherited: Option<OwnedFd>,
    options: &BindOptions,
) -> (Status, Option<Receiver>) {
    match endpoint.address {
        Address::Sockpair(fd) => bind_sockpair(endpoint, inherited, fd, options),
        Address::V4(_) | Address::V6(_) => bind_inet(endpoint, inherited, options),
        _ => bind_unix(endpoint, inherited, options),
    }
}

/// Why a receiver could not be set up.
struct Failure(ErrorFlags, String);

const FATAL_ALERT: ErrorFlags = ErrorFlags::FATAL.union(ErrorFlags::ALERT);
const RETRY_ALERT: ErrorFlags = ErrorFlags::RETRYABLE.union(ErrorFlags::ALERT);

/// What listening on a receiver which is not bound comes to.
pub fn not_bound(name: &[u8]) -> Status {
    Status {
        flags: FATAL_ALERT,
        message: Some([&b"receiving socket not bound for ["[..], name, b"]"].concat()),
    }
}

/// What C says of a second listener on one socket which cannot be had
/// (`sock_inet_bind_receiver`, `sock_unix_bind_receiver`).
pub fn not_duplicated(endpoint: &Endpoint, error: &std::io::Error) -> Status {
    let mut message = format!("cannot dup() receiving socket ({})", sys::error_text(error));
    message.push_str(" for ");
    let mut message = message.into_bytes();
    match endpoint.address {
        Address::Unix(_) | Address::Abns(_) | Address::Abnsz(_) => {
            message.push(b'[');
            message.extend(unix_name(&endpoint.address));
            message.push(b']');
        }
        _ => message.extend(inet_name(endpoint).into_bytes()),
    }
    Status {
        flags: ErrorFlags::RETRYABLE | ErrorFlags::ALERT,
        message: Some(message),
    }
}

/// Binds and listens anew where [`Receiver::suspend`] has unbound, with what
/// each of the two steps has to say (`default_resume_listener`). The receiver
/// is there if it listens.
pub fn rebind(endpoint: &Endpoint, options: &BindOptions) -> (Vec<Status>, Option<Receiver>) {
    let (status, bound) = bind_receiver(endpoint, None, options);
    let Some(bound) = bound else {
        // C goes on to listen on what it could not bind.
        return (vec![status, not_bound(&unix_name(&endpoint.address))], None);
    };
    let (listening, bound) = bound.listen(options);
    (vec![status, listening], bound)
}

/// The checks every receiver gets once it has a descriptor.
fn prepare(socket: &Socket, options: &BindOptions) -> Result<(), Failure> {
    if options.max_fd.is_some_and(|max| socket.as_raw_fd() >= max) {
        return Err(Failure(
            FATAL_ALERT | ErrorFlags::ABORT,
            "not enough free sockets (raise '-n' parameter)".into(),
        ));
    }
    socket
        .set_nonblocking(true)
        .map_err(|_| Failure(FATAL_ALERT, "cannot make socket non-blocking".into()))
}

fn bind_sockpair(
    endpoint: &Endpoint,
    inherited: Option<OwnedFd>,
    fd: RawFd,
    options: &BindOptions,
) -> (Status, Option<Receiver>) {
    let result = match inherited {
        Some(owned) => {
            let socket = Socket::from(owned);
            prepare(&socket, options).map(|()| socket)
        }
        None => Err(Failure(
            FATAL_ALERT,
            "sockpair may be only used with inherited FDs".into(),
        )),
    };
    match result {
        Ok(socket) => (
            Status::default(),
            Some(Receiver::new(socket, endpoint, true)),
        ),
        Err(Failure(flags, message)) => (
            Status {
                flags,
                message: Some(format!("{message} for [fd {fd}]").into_bytes()),
            },
            None,
        ),
    }
}

fn bind_inet(
    endpoint: &Endpoint,
    inherited: Option<OwnedFd>,
    options: &BindOptions,
) -> (Status, Option<Receiver>) {
    let mut status = Status::default();
    let external = inherited.is_some();
    let result = open_inet(endpoint, inherited, options, &mut status);
    let socket = match result {
        Ok(socket) => Some(socket),
        Err(Failure(flags, message)) => {
            status.flags |= flags;
            status.message = Some(message.into_bytes());
            None
        }
    };
    if let Some(message) = &mut status.message {
        message.extend_from_slice(format!(" for {}", inet_name(endpoint)).as_bytes());
    }
    let receiver = socket.map(|socket| Receiver::new(socket, endpoint, external));
    (status, receiver)
}

fn open_inet(
    endpoint: &Endpoint,
    inherited: Option<OwnedFd>,
    options: &BindOptions,
    status: &mut Status,
) -> Result<Socket, Failure> {
    let cannot_create = |e: io::Error| {
        Failure(
            RETRY_ALERT,
            format!("cannot create receiving socket ({})", sys::error_text(&e)),
        )
    };
    let external = inherited.is_some();
    let socket = match inherited {
        Some(owned) => Socket::from(owned),
        None => netns::within(options.netns.as_deref(), || {
            let kind = if endpoint.datagram {
                Type::DGRAM
            } else {
                Type::STREAM
            };
            let protocol = mptcp_protocol(endpoint.mptcp);
            Socket::new(domain(&endpoint.address), kind, protocol)
        })
        .map_err(cannot_create)?,
    };
    prepare(&socket, options)?;
    if external {
        return Ok(socket);
    }
    let fd = socket.as_raw_fd();
    let v6 = matches!(endpoint.address, Address::V6(_));
    // Only the last message is kept, the flags add up.
    let mut note = |flags, message: Vec<u8>| {
        status.flags |= flags;
        status.message = Some(message);
    };
    if socket.set_reuse_address(true).is_err() {
        note(ErrorFlags::ALERT, b"cannot do so_reuseaddr".to_vec());
    }
    if !options.no_reuseport {
        // Old kernels refuse it, which is silently accepted.
        let _ = socket.set_reuse_port(true);
    }
    if options.transparent && !make_foreign(fd, v6) {
        note(
            ErrorFlags::ALERT,
            "cannot make receiving socket transparent".into(),
        );
    }
    if let Some(interface) = &options.interface {
        let name = [interface.as_slice(), b"\0"].concat();
        if let Err(e) = sys::set_bytes(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, &name) {
            note(
                ErrorFlags::WARN,
                [
                    &b"cannot bind receiver to device '"[..],
                    interface,
                    format!("' ({})", sys::error_text(&e)).as_bytes(),
                ]
                .concat(),
            );
        }
    }
    if v6 {
        let only = options.v6only || (defaults().v6only && !options.v4v6);
        let _ = socket.set_only_v6(only);
    }
    to_sockaddr(&endpoint.address, endpoint.port)
        .and_then(|address| socket.bind(&address))
        .map_err(|e| {
            Failure(
                RETRY_ALERT,
                format!("cannot bind socket ({})", sys::error_text(&e)),
            )
        })?;
    Ok(socket)
}

fn bind_unix(
    endpoint: &Endpoint,
    inherited: Option<OwnedFd>,
    options: &BindOptions,
) -> (Status, Option<Receiver>) {
    let external = inherited.as_ref().map(AsRawFd::as_raw_fd);
    match open_unix(endpoint, inherited, options) {
        Ok(socket) => (
            Status::default(),
            Some(Receiver::new(socket, endpoint, external.is_some())),
        ),
        Err(Failure(flags, message)) => {
            let message = match external {
                Some(fd) => format!("{message} [fd {fd}]").into_bytes(),
                None => [
                    message.as_bytes(),
                    b" [",
                    &unix_name(&endpoint.address),
                    b"]",
                ]
                .concat(),
            };
            (
                Status {
                    flags,
                    message: Some(message),
                },
                None,
            )
        }
    }
}

/// The names a UNIX socket goes through while it replaces an older one.
struct Replacement {
    path: Vec<u8>,
    temporary: Vec<u8>,
    backup: Vec<u8>,
}

fn os_path(bytes: &[u8]) -> &std::path::Path {
    use std::os::unix::ffi::OsStrExt;
    std::path::Path::new(std::ffi::OsStr::from_bytes(bytes))
}

/// Unlinks leftovers and keeps a second name for an existing socket.
fn prepare_replacement(path: &[u8]) -> Result<Replacement, Failure> {
    let too_long = || {
        Failure(
            FATAL_ALERT,
            "name too long for UNIX socket (limit usually 97)".into(),
        )
    };
    let suffixed = |suffix: &str| {
        let name = [path, format!(".{}.{suffix}", std::process::id()).as_bytes()].concat();
        (name.len() < SUN_PATH).then_some(name)
    };
    let replacement = Replacement {
        path: path.to_vec(),
        temporary: suffixed("tmp").ok_or_else(too_long)?,
        backup: suffixed("bak").ok_or_else(too_long)?,
    };
    let failed = |what: &str, e: &io::Error| {
        Failure(
            FATAL_ALERT,
            format!(
                "error when trying to {what} previous UNIX socket ({})",
                sys::error_text(e)
            ),
        )
    };
    let absent = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    for name in [&replacement.temporary, &replacement.backup] {
        match fs::remove_file(os_path(name)) {
            Err(e) if !absent(&e) => return Err(failed("unlink", &e)),
            _ => {}
        }
    }
    match fs::hard_link(os_path(path), os_path(&replacement.backup)) {
        Err(e) if !absent(&e) => Err(failed("preserve", &e)),
        _ => Ok(replacement),
    }
}

impl Replacement {
    /// Sets owner and mode of the new socket and moves it into place.
    fn publish(&self, options: &BindOptions) -> Result<(), Failure> {
        let temporary = os_path(&self.temporary);
        let failure = |what: &str, e: io::Error| {
            Failure(FATAL_ALERT, format!("{what} ({})", sys::error_text(&e)))
        };
        let owned = if options.uid.is_some() || options.gid.is_some() {
            std::os::unix::fs::chown(temporary, options.uid, options.gid)
        } else {
            Ok(())
        };
        let changed = owned.and_then(|()| match options.mode {
            0 => Ok(()),
            mode => fs::set_permissions(temporary, fs::Permissions::from_mode(mode)),
        });
        if let Err(e) = changed {
            return Err(failure("cannot change UNIX socket ownership", e));
        }
        if let Err(e) = fs::rename(temporary, os_path(&self.path)) {
            // Put the previous socket back.
            if let Err(back) = fs::rename(os_path(&self.backup), os_path(&self.path))
                && back.kind() == io::ErrorKind::NotFound
            {
                let _ = fs::remove_file(os_path(&self.path));
            }
            return Err(failure("cannot switch final and temporary UNIX sockets", e));
        }
        Ok(())
    }

    fn discard(&self) {
        let _ = fs::remove_file(os_path(&self.temporary));
        let _ = fs::remove_file(os_path(&self.backup));
    }
}

fn open_unix(
    endpoint: &Endpoint,
    inherited: Option<OwnedFd>,
    options: &BindOptions,
) -> Result<Socket, Failure> {
    if let Some(owned) = inherited {
        let socket = Socket::from(owned);
        prepare(&socket, options)?;
        return Ok(socket);
    }
    // A path starting with a zero byte is abstract, as in C.
    let replacement = match &endpoint.address {
        Address::Unix(path) if !path.is_empty() => Some(prepare_replacement(path)?),
        _ => None,
    };
    let result = create_unix(endpoint, options, replacement.as_ref());
    if let Some(replacement) = &replacement {
        match &result {
            Ok(_) => {
                let _ = fs::remove_file(os_path(&replacement.backup));
            }
            Err(_) => replacement.discard(),
        }
    }
    result
}

fn create_unix(
    endpoint: &Endpoint,
    options: &BindOptions,
    replacement: Option<&Replacement>,
) -> Result<Socket, Failure> {
    let kind = if endpoint.datagram {
        Type::DGRAM
    } else {
        Type::STREAM
    };
    let netns = options.netns.as_deref();
    let socket = netns::within(netns, || Socket::new(Domain::UNIX, kind, None)).map_err(|e| {
        Failure(
            FATAL_ALERT,
            format!("cannot create receiving socket ({})", sys::error_text(&e)),
        )
    })?;
    prepare(&socket, options)?;
    let address = match replacement {
        Some(r) => to_sockaddr(&Address::Unix(r.temporary.clone()), 0),
        None => to_sockaddr(&endpoint.address, 0),
    };
    address
        .and_then(|address| socket.bind(&address))
        .map_err(|e| match errno(&e) {
            libc::EADDRINUSE => Failure(
                RETRY_ALERT,
                "cannot bind UNIX socket (already in use)".into(),
            ),
            code => Failure(
                FATAL_ALERT,
                format!("cannot bind UNIX socket ({})", strerror(code)),
            ),
        })?;
    if let Some(replacement) = replacement {
        replacement.publish(options)?;
    }
    Ok(socket)
}

/// The problems of the listening phase, all of them.
#[derive(Default)]
struct Problems {
    flags: ErrorFlags,
    texts: Vec<String>,
}

impl Problems {
    fn add(&mut self, flags: ErrorFlags, what: &str, result: io::Result<()>) {
        if let Err(e) = result {
            self.flags |= flags;
            self.texts
                .push(format!("cannot {what}, ({})", sys::error_text(&e)));
        }
    }
}

fn accepting(fd: RawFd) -> bool {
    sys::get_int(fd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN).is_ok_and(|v| v > 0)
}

impl Receiver {
    /// Applies the listener options and listens, unless the parent process did
    /// already. On failure the socket is closed.
    pub fn listen(mut self, options: &BindOptions) -> (Status, Option<Self>) {
        self.options = Arc::new(options.clone());
        match self.endpoint.address {
            Address::V4(_) | Address::V6(_) => self.listen_inet(options),
            Address::Sockpair(_) => (Status::default(), Some(self)),
            _ => self.listen_unix(options),
        }
    }

    fn listen_unix(self, options: &BindOptions) -> (Status, Option<Self>) {
        if !self.endpoint.datagram
            && !accepting(self.as_raw_fd())
            && let Err(e) = self.socket.listen(backlog(options))
        {
            let status = Status {
                flags: FATAL_ALERT,
                message: Some(
                    [
                        format!(
                            "cannot listen on UNIX socket ({}) for [",
                            sys::error_text(&e)
                        )
                        .as_bytes(),
                        &unix_name(&self.endpoint.address),
                        b"]",
                    ]
                    .concat(),
                ),
            };
            return (status, None);
        }
        (Status::default(), Some(self))
    }

    /// `tcp_bind_listener()`.
    fn listen_inet(self, options: &BindOptions) -> (Status, Option<Self>) {
        if self.endpoint.datagram {
            crate::udp::listen(&self, options);
            return (Status::default(), Some(self));
        }
        const TCP: i32 = libc::IPPROTO_TCP;
        let fd = self.as_raw_fd();
        let mut problems = Problems::default();
        let warn = ErrorFlags::WARN;

        if options.nolinger {
            let _ = sys::set_linger(fd, 1, 0);
        } else if let Ok(linger) = sys::get_linger(fd)
            && (linger.l_onoff == 1 || linger.l_linger == 0)
        {
            let _ = sys::set_linger(fd, 0, 0);
        }

        if options.mss > 0 {
            problems.add(
                warn,
                &format!("set MSS to {}", options.mss),
                sys::set_int(fd, TCP, libc::TCP_MAXSEG, options.mss),
            );
        } else {
            // An inherited socket may carry another value.
            let d = defaults();
            let v4 = matches!(self.endpoint.address, Address::V4(_));
            let default = match (self.endpoint.mptcp, v4) {
                (true, true) => d.mptcp_mss4,
                (true, false) => d.mptcp_mss6,
                (false, true) => d.mss4,
                (false, false) => d.mss6,
            };
            let current = sys::get_int(fd, TCP, libc::TCP_MAXSEG).unwrap_or(-1);
            if default > 0 && current != default {
                problems.add(
                    warn,
                    &format!("set MSS to {default}"),
                    sys::set_int(fd, TCP, libc::TCP_MAXSEG, default),
                );
            }
        }
        if let Some(algorithm) = &options.congestion {
            problems.add(
                warn,
                "set TCP congestion control algorithm",
                sys::set_bytes(fd, TCP, libc::TCP_CONGESTION, algorithm),
            );
        }
        if let Some(key) = &options.md5sig {
            let result = to_sockaddr(&self.endpoint.address, self.endpoint.port)
                .and_then(|address| sys::set_md5_key(fd, &address, key));
            if result.is_err() {
                problems.add(ErrorFlags::ALERT, "set TCP MD5 signature", result);
                problems.flags = ErrorFlags::ALERT | ErrorFlags::ABORT;
            }
        }
        if options.save_syn != 0 {
            problems.add(
                warn,
                "set TCP Save SYN",
                sys::set_int(fd, TCP, libc::TCP_SAVE_SYN, options.save_syn),
            );
        } else {
            let _ = sys::set_int(fd, TCP, libc::TCP_SAVE_SYN, 0);
        }
        let timeout = options.tcp_user_timeout as i32;
        let result = sys::set_int(fd, TCP, libc::TCP_USER_TIMEOUT, timeout);
        if timeout != 0 {
            problems.add(warn, "set TCP User Timeout", result);
        }
        // Accepting is deferred by up to one second.
        let result = sys::set_int(fd, TCP, libc::TCP_DEFER_ACCEPT, options.defer_accept.into());
        if options.defer_accept {
            problems.add(warn, "enable DEFER_ACCEPT", result);
        }
        if options.tfo {
            let length = backlog(options);
            problems.add(
                warn,
                "enable TCP_FASTOPEN",
                sys::set_int(fd, TCP, libc::TCP_FASTOPEN, length),
            );
        } else if sys::get_int(fd, TCP, libc::TCP_FASTOPEN).is_ok_and(|length| length != 0) {
            problems.add(
                warn,
                "disable TCP_FASTOPEN",
                sys::set_int(fd, TCP, libc::TCP_FASTOPEN, 0),
            );
        }

        let mut listening = true;
        if !accepting(fd)
            && let Err(e) = self.socket.listen(backlog(options))
        {
            listening = false;
            problems.flags |= RETRY_ALERT;
            problems.texts.push(format!(
                "cannot listen to socket: ({})",
                sys::error_text(&e)
            ));
        }
        if listening {
            let quickack = i32::from(!options.no_quickack);
            let _ = sys::set_int(fd, TCP, libc::TCP_QUICKACK, quickack);
        }

        let status = Status {
            flags: problems.flags,
            message: (!problems.texts.is_empty()).then(|| {
                format!(
                    "{} for {}",
                    problems.texts.join(", "),
                    inet_name(&self.endpoint)
                )
                .into_bytes()
            }),
        };
        (status, listening.then_some(self))
    }
}

fn backlog(options: &BindOptions) -> i32 {
    options.backlog.min(i32::MAX as u32) as i32
}

#[cfg(test)]
mod tests;
