//! Between [`Address`] and the kernel's socket addresses.

use std::ffi::OsStr;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;

use hap_core::addr::Address;
use socket2::{SockAddr, SockRef};

/// `sizeof(sun_path)`.
pub(crate) const SUN_PATH: usize = 108;

/// One end of a connection, or of an inherited socket. The port of a UNIX
/// socket is zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub address: Address,
    pub port: u16,
}

impl Peer {
    pub fn inet(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.address.ip()?, self.port))
    }
}

/// The kernel's form of an address to bind or connect to. An `abns` name is
/// padded to the whole of `sun_path`; the length of an `abnsz` one ends with
/// the name (`get_addr_len()`).
pub fn to_sockaddr(address: &Address, port: u16) -> io::Result<SockAddr> {
    let unix = |path: &[u8]| SockAddr::unix(OsStr::from_bytes(path));
    match address {
        Address::V4(ip) => Ok(SocketAddrV4::new(*ip, port).into()),
        Address::V6(ip) => Ok(SocketAddrV6::new(*ip, port, 0, 0).into()),
        Address::Unix(path) => unix(path),
        Address::Abns(name) => {
            let mut path = [0; SUN_PATH];
            let len = name.len().min(SUN_PATH - 1);
            path[1..1 + len].copy_from_slice(&name[..len]);
            unix(&path)
        }
        Address::Abnsz(name) => {
            let name = name.split(|&c| c == 0).next().unwrap_or_default();
            unix(&[b"\0", &name[..name.len().min(SUN_PATH - 1)]].concat())
        }
        Address::Unresolved(_) | Address::Fd(_) | Address::Sockpair(_) | Address::Rhttp => {
            Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT))
        }
    }
}

/// A kernel address of a live connection. The abstract UNIX families are told
/// apart by their length (`sock_restore_unix_family()`).
pub(crate) fn from_sockaddr(address: &SockAddr) -> Peer {
    if let Some(inet) = address.as_socket() {
        let ip = match inet.ip() {
            IpAddr::V4(ip) => Address::V4(ip),
            IpAddr::V6(ip) => Address::V6(ip),
        };
        return Peer {
            address: ip,
            port: inet.port(),
        };
    }
    let address = match address.as_abstract_namespace() {
        Some(name) => {
            // The name without its padding.
            let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            if name.len() == SUN_PATH - 1 {
                Address::Abns(name[..end].to_vec())
            } else {
                Address::Abnsz(name[..end].to_vec())
            }
        }
        None => Address::Unix(
            address
                .as_pathname()
                .map(|p| p.as_os_str().as_bytes().to_vec())
                .unwrap_or_default(),
        ),
    };
    Peer { address, port: 0 }
}

/// `getsockname()` or `getpeername()` of a descriptor that is only looked at.
pub(crate) fn query_name(fd: RawFd, peer: bool) -> io::Result<SockAddr> {
    // SAFETY: the closure passes on the storage and length it is given, and
    // reports success only if the call filled them.
    let result = unsafe {
        SockAddr::try_init(|storage, len| {
            let result = if peer {
                libc::getpeername(fd, storage.cast(), len)
            } else {
                libc::getsockname(fd, storage.cast(), len)
            };
            match result {
                -1 => Err(io::Error::last_os_error()),
                _ => Ok(()),
            }
        })
    };
    result.map(|((), address)| address)
}

/// `sock_inet_get_dst()`: the address the client connected to, which for a
/// redirected IPv4 connection is the one before translation.
pub(crate) fn original_destination(socket: SockRef<'_>) -> io::Result<SockAddr> {
    let local = socket.local_addr()?;
    if local.is_ipv4()
        && !socket.ip_transparent_v4().unwrap_or(false)
        && let Ok(original) = socket.original_dst_v4()
    {
        return Ok(original);
    }
    Ok(local)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abstract_lengths() {
        let offset = std::mem::offset_of!(libc::sockaddr_un, sun_path) as u32;
        let abns = to_sockaddr(&Address::Abns(b"a".to_vec()), 0).expect("abns");
        assert_eq!(abns.len(), offset + 108);
        assert_eq!(from_sockaddr(&abns).address, Address::Abns(b"a".to_vec()));
        let abnsz = to_sockaddr(&Address::Abnsz(b"a".to_vec()), 0).expect("abnsz");
        assert_eq!(abnsz.len(), offset + 2);
        assert_eq!(from_sockaddr(&abnsz).address, Address::Abnsz(b"a".to_vec()));
    }
}
