//! The options which rules set on the socket of a connection while it is
//! served. C: connection.h: conn_set_tos, conn_set_mark; sock.h

use std::net::IpAddr;
use std::os::fd::RawFd;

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

impl SocketOptions {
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
