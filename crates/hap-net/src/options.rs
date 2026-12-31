//! The options which rules set on the socket of a connection while it is
//! served. C: connection.h: conn_set_tos, conn_set_mark; sock.h

use hap_core::netns::Netns;
use hap_core::term_events::{Place, SharedTermLog, TermLog, event};
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::netns;
use crate::sys;

/// The socket of a connection which the holder keeps open. What the system
/// refuses, for want of rights or of a socket which has the option, stays as
/// it was.
#[derive(Debug, Clone, Copy)]
pub struct SocketOptions {
    pub(crate) fd: RawFd,
    /// Whether it is an Internet socket.
    pub(crate) inet: bool,
}

/// The socket of a connection which may be closed at any time, after which
/// the system is no longer asked about it: its number may then be another's.
/// C has the connection as long as the stream, so what it last said is kept.
#[derive(Debug, Clone)]
pub struct Probe {
    pub(crate) options: SocketOptions,
    pub(crate) ending: std::sync::Arc<Ending>,
}

/// What [`Probe`]s share with their connection. Every client connection has one.
#[derive(Debug, Default)]
pub(crate) struct Ending {
    /// `None` while the connection is open. In a box: few are asked once it is closed.
    info: Mutex<Option<Option<Box<TcpInfo>>>>,
    /// What happened to the connection (`conn->term_evts_log`).
    pub(crate) events: SharedTermLog,
    /// The `errno` of the first read or write which failed, 0 for none.
    pub(crate) errno: AtomicI32,
    /// Whether TLS lies over the socket.
    pub(crate) tls: std::sync::atomic::AtomicBool,
}

impl Ending {
    /// Keeps what the system says of the connection, which is about to close.
    pub(crate) fn keep(&self, info: Option<TcpInfo>) {
        *self.info.lock().unwrap_or_else(PoisonError::into_inner) = Some(info.map(Box::new));
    }
}

impl Probe {
    /// The number of the socket, while it is open.
    pub fn descriptor(&self) -> RawFd {
        self.options.fd
    }

    /// What the first read or write which failed said (`conn_set_errno()`).
    pub fn errno(&self) -> Option<i32> {
        Some(self.ending.errno.load(Ordering::Relaxed)).filter(|&e| e != 0)
    }

    /// What has happened to the connection, as far as its layers noticed.
    pub fn events(&self) -> TermLog {
        self.ending.events.get()
    }

    /// Notes what a layer above the socket has seen.
    pub fn report(&self, place: Place, server: bool, event: u8) {
        self.ending.events.report(place, server, event);
    }

    /// Notes that the connection is being closed: the TLS over it first.
    pub fn report_close(&self, server: bool) {
        // A layer which has failed is not shut down.
        let events = self.events();
        if self.ending.tls.load(Ordering::Relaxed)
            && !events.has(event::RCV_ERR)
            && !events.has(event::SND_ERR)
        {
            self.report(Place::Transport, server, event::SHUTW);
        }
        self.report(Place::Fd, server, event::SHUTW);
    }

    /// `silent-drop` of the socket, ahead of its close: whether it is in
    /// repair mode now, so that nothing leaves it any more.
    pub fn repair(&self, ttl: u8) -> bool {
        self.options.inet && crate::transport::repair(self.options.fd, ttl)
    }

    /// [`Probe::report_close`] of a socket in repair mode: what TLS would
    /// say of its end does not leave.
    pub fn report_muted_close(&self) {
        if self.ending.tls.load(Ordering::Relaxed) {
            self.report(Place::Transport, false, event::SHUTW);
            self.report(Place::Fd, false, event::SND_ERR);
        }
        self.report(Place::Fd, false, event::SHUTW);
    }

    /// `TCP_QUICKACK` 1, for an Internet connection which is still open.
    pub fn quickack(&self) {
        // Held while the descriptor is used.
        let ending = self
            .ending
            .info
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if ending.is_none() && self.options.inet {
            let fd = self.options.fd;
            let _ = sys::set_int(fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK, 1);
        }
    }

    /// `TCP_SAVED_SYN`: the headers of the SYN, which the system gives once
    /// and only with `TCP_SAVE_SYN` on the listener. Nothing for a connection
    /// which is over or not of TCP.
    pub fn saved_syn(&self) -> Option<Vec<u8>> {
        // Held while the descriptor is used.
        let ending = self
            .ending
            .info
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ending
            .is_none()
            .then(|| sys::saved_syn(self.options.fd).ok())?
    }

    /// `TCP_INFO`, as of now or of the end of the connection, if it has any.
    pub fn tcp_info(&self) -> Option<TcpInfo> {
        // Held while the descriptor is used.
        let ending = self
            .ending
            .info
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match &*ending {
            Some(kept) => kept.as_deref().copied(),
            None => self.options.tcp_info(),
        }
    }
}

/// What `TCP_INFO` says of a connection (`tcp_get_info`).
#[derive(Debug, Clone, Copy)]
pub struct TcpInfo {
    /// Both in microseconds.
    pub rtt: u32,
    pub rttvar: u32,
    pub unacked: u32,
    pub sacked: u32,
    pub lost: u32,
    pub retrans: u32,
    pub fackets: u32,
    pub reordering: u32,
}

impl SocketOptions {
    /// `TCP_INFO`; a socket which is not of TCP has none.
    pub fn tcp_info(self) -> Option<TcpInfo> {
        sys::tcp_info(self.fd).ok()
    }

    /// `SO_MARK`, for an Internet socket.
    pub fn set_mark(self, mark: u32) {
        if self.inet {
            // `SO_MARK` takes the 32 bits as they are.
            let _ = sys::set_int(self.fd, libc::SOL_SOCKET, libc::SO_MARK, mark as i32);
        }
    }

    /// `IP_TOS`, or `IPV6_TCLASS` where `peer` is an IPv6 address which is no
    /// mapped IPv4 one.
    pub fn set_tos(self, peer: IpAddr, tos: i32) {
        let v4 = match peer {
            IpAddr::V4(_) => true,
            IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some(),
        };
        let (level, name) = if v4 {
            (libc::IPPROTO_IP, libc::IP_TOS)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
        };
        let _ = sys::set_int(self.fd, level, name, tos);
    }
}

/// Whether `addr` is an address of this machine: one which a datagram socket
/// can be bound and connected to (`addr_is_local`). `None` if the system does
/// not say.
pub fn is_local(netns: Option<&Netns>, addr: IpAddr) -> Option<bool> {
    let any_port = std::net::SocketAddr::new(addr, 0);
    match netns::within(netns, || std::net::UdpSocket::bind(any_port)) {
        Ok(socket) => Some(socket.connect(any_port).is_ok()),
        Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable => Some(false),
        Err(_) => None,
    }
}

#[cfg(test)]
mod local_tests {
    use super::*;

    #[test]
    fn addresses_of_this_machine() {
        assert_eq!(
            is_local(None, "127.0.0.1".parse().expect("address")),
            Some(true)
        );
        // Of documentation: no machine has it.
        assert_eq!(
            is_local(None, "192.0.2.1".parse().expect("address")),
            Some(false)
        );
    }
}
