//! Where a `log` line sends to, and the sending: one non-blocking datagram or
//! write per line. C: log.c: __do_send_log

use std::cell::RefCell;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};

use socket2::SockRef;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixDatagram};

use hap_config::proxy::logging::{LogTarget, Logger};
use hap_core::addr::Address;

use super::backend::LogBackend;
use super::sink::Sinks;

/// The name of the ring of a `log` line to a stream server.
pub(super) fn implicit_name(logger: &Logger) -> Vec<u8> {
    format!("ring#{}", logger.ring_number.unwrap_or_default()).into_bytes()
}

/// Where lines go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Destination {
    Udp(SocketAddr),
    Unix(Vec<u8>),
    /// A name in the abstract namespace, padded to the full length for `abns@`.
    Abstract(Vec<u8>),
    Fd(i32),
    /// A ring, by its place in the sinks.
    Ring(usize),
    /// A `mode log` backend, by its place among them.
    Backend(usize),
    /// What nothing starts with.
    None,
}

/// The length of `sun_path`.
const UNIX_PATH: usize = 108;

impl Destination {
    pub fn new(logger: &Logger, sinks: &Sinks, backends: &[LogBackend]) -> Destination {
        let parsed = match &logger.target {
            LogTarget::Address(parsed) => parsed,
            LogTarget::Ring(name) => {
                return sinks
                    .position(name)
                    .map_or(Destination::None, Destination::Ring);
            }
            LogTarget::Stream(_) => {
                return sinks
                    .position(&implicit_name(logger))
                    .map_or(Destination::None, Destination::Ring);
            }
            LogTarget::Backend(name) => {
                return backends
                    .iter()
                    .position(|b| &b.name == name)
                    .map_or(Destination::None, Destination::Backend);
            }
        };
        let port = parsed.port as u16;
        match &parsed.address {
            Address::V4(ip) => Destination::Udp((*ip, port).into()),
            Address::V6(ip) => Destination::Udp((*ip, port).into()),
            Address::Unix(path) => Destination::Unix(path.clone()),
            Address::Abns(name) => {
                let mut name = name.clone();
                name.resize(UNIX_PATH - 1, 0);
                Destination::Abstract(name)
            }
            Address::Abnsz(name) => Destination::Abstract(name.clone()),
            Address::Fd(fd) => Destination::Fd(*fd),
            Address::Sockpair(_) | Address::Unresolved(_) | Address::Rhttp => Destination::None,
        }
    }
}

/// The sockets a thread sends its datagrams with.
#[derive(Default)]
struct Sockets {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    unix: Option<UnixDatagram>,
}

/// `tune.sndbuf.backend`; 0 leaves the sockets as the system makes them.
static SEND_BUFFER: AtomicU32 = AtomicU32::new(0);

/// Said at startup, before a thread has made a socket.
pub(crate) fn set_send_buffer(size: u32) {
    SEND_BUFFER.store(size, Ordering::Relaxed);
}

/// Failure to set it is ignored, as C does.
fn sized<'s>(socket: impl Into<SockRef<'s>>) {
    let size = SEND_BUFFER.load(Ordering::Relaxed);
    if size != 0 {
        let _ = socket.into().set_send_buffer_size(size as usize);
    }
}

thread_local! {
    static SOCKETS: RefCell<Sockets> = RefCell::default();
}

/// Why a line could not be sent.
pub(super) enum SendError {
    /// No socket could be made to send it with.
    Socket(io::Error),
    Send(io::Error),
}

impl From<io::Error> for SendError {
    fn from(error: io::Error) -> Self {
        Self::Send(error)
    }
}

fn udp(slot: &mut Option<UdpSocket>, any: SocketAddr) -> Result<&UdpSocket, SendError> {
    let socket = match slot.take() {
        Some(socket) => socket,
        None => {
            let socket = UdpSocket::bind(any).map_err(SendError::Socket)?;
            socket.set_nonblocking(true)?;
            sized(&socket);
            socket
        }
    };
    Ok(slot.insert(socket))
}

fn unix(slot: &mut Option<UnixDatagram>) -> Result<&UnixDatagram, SendError> {
    let socket = match slot.take() {
        Some(socket) => socket,
        None => {
            let socket = UnixDatagram::unbound().map_err(SendError::Socket)?;
            socket.set_nonblocking(true)?;
            sized(&socket);
            socket
        }
    };
    Ok(slot.insert(socket))
}

/// Sends one line. An error of kind `WouldBlock` is a line that was dropped.
pub(super) fn send(destination: &Destination, line: &[u8]) -> Result<(), SendError> {
    SOCKETS.with_borrow_mut(|sockets| {
        match destination {
            Destination::Udp(to) if to.is_ipv4() => {
                let any = (Ipv4Addr::UNSPECIFIED, 0).into();
                udp(&mut sockets.v4, any)?.send_to(line, to)?;
            }
            Destination::Udp(to) => {
                let any = (Ipv6Addr::UNSPECIFIED, 0).into();
                udp(&mut sockets.v6, any)?.send_to(line, to)?;
            }
            Destination::Unix(path) => {
                let path = std::ffi::OsStr::from_bytes(path);
                unix(&mut sockets.unix)?.send_to(line, path)?;
            }
            Destination::Abstract(name) => {
                let to = UnixAddr::from_abstract_name(name)?;
                unix(&mut sockets.unix)?.send_to_addr(line, &to)?;
            }
            Destination::Fd(fd) => hap_net::write_line(*fd, line)?,
            // The sinks see to rings, and a backend chooses one of the others.
            Destination::Ring(_) | Destination::Backend(_) | Destination::None => {}
        }
        Ok(())
    })
}
