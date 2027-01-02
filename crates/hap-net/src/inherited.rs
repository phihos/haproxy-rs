//! Descriptors handed over by the parent process: `fd@N` and `sockpair@N`.

use std::collections::HashSet;
use std::io;
use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;

use hap_core::addr::{Address, SocketInfo};
use socket2::SockAddr;

use crate::sockaddr::query_name;
use crate::sys;

/// What `str2sa_range()` asks of an inherited socket, for
/// `hap_core::addr::AddrEnv::socket()`. The error is the system's message.
///
/// C does not restore the abstract families here: an abstract socket is a UNIX
/// socket with an empty path. A socket of a family HAProxy has no protocol for
/// is reported without address.
pub fn socket_info(fd: i32) -> Result<SocketInfo, String> {
    let local = query_name(fd, false).map_err(|e| sys::error_text(&e))?;
    let stream = sys::get_int(fd, libc::SOL_SOCKET, libc::SO_TYPE)
        .ok()
        .map(|kind| kind == libc::SOCK_STREAM);
    let (address, port) = endpoint(&local);
    Ok(SocketInfo {
        address,
        port,
        stream,
    })
}

fn endpoint(name: &SockAddr) -> (Address, u16) {
    match name.as_socket() {
        Some(inet) if inet.is_ipv4() || inet.is_ipv6() => {
            let address = match inet.ip() {
                std::net::IpAddr::V4(ip) => Address::V4(ip),
                std::net::IpAddr::V6(ip) => Address::V6(ip),
            };
            (address, inet.port())
        }
        _ if name.family() == libc::AF_UNIX as libc::sa_family_t => {
            let path = name
                .as_pathname()
                .map(|p| p.as_os_str().as_bytes().to_vec())
                .unwrap_or_default();
            (Address::Unix(path), 0)
        }
        _ => (Address::Unresolved(None), 0),
    }
}

/// Where the two ends of a socket are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ends {
    pub local: (Address, u16),
    /// `None` for a socket which is not connected.
    pub peer: Option<(Address, u16)>,
}

/// The numbers of `range` which are descriptors of this process, many to one
/// system call: asking each takes as long as the whole list otherwise. All of
/// `range` where the kernel does not take that many at once.
pub fn open_descriptors(range: std::ops::Range<RawFd>) -> Vec<RawFd> {
    let mut asked: Vec<libc::pollfd> = range
        .clone()
        .map(|fd| libc::pollfd {
            fd,
            events: 0,
            revents: 0,
        })
        .collect();
    // SAFETY: the pointer and the length are those of `asked`, which the
    // kernel only writes `revents` of; a timeout of 0 does not wait.
    let done = unsafe { libc::poll(asked.as_mut_ptr(), asked.len() as libc::nfds_t, 0) };
    if done < 0 {
        return range.collect();
    }
    asked
        .iter()
        .filter(|p| p.revents & libc::POLLNVAL == 0)
        .map(|p| p.fd)
        .collect()
}

/// The ends of descriptor `fd`, `None` if it is no socket.
pub fn socket_ends(fd: RawFd) -> Option<Ends> {
    let local = endpoint(&query_name(fd, false).ok()?);
    let peer = query_name(fd, true).ok().map(|name| endpoint(&name));
    Some(Ends { local, peer })
}

/// What a socket says of its connection at the moment it is asked.
#[derive(Debug, Clone, Copy, Default)]
pub struct Carried {
    /// The bytes read from it, 0 of a socket which is not of TCP.
    pub read: u64,
    /// The bytes written to it, whether they have left or not.
    pub written: u64,
    /// It takes no more to write.
    pub full: bool,
    /// Milliseconds since data last left.
    pub sent_ago: u32,
    /// Milliseconds since data last arrived.
    pub received_ago: u32,
    /// The peer has shut its side down and all it had sent has been read (TCP only).
    pub ended: bool,
    /// This end has been shut down for writing (TCP only).
    pub shut: bool,
}

/// [`Carried`] of socket `fd`. `connected` is for one which this process has connected, of which
/// the kernel counts the SYN. A number which stands for no socket any more gives nothing worse
/// than zeros or another socket's figures.
pub fn carried(fd: RawFd, connected: bool) -> Carried {
    let mut carried = Carried::default();
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: one `pollfd` which lives through the call, without waiting.
    carried.full = unsafe { libc::poll(&mut poll, 1, 0) } == 0;
    // `struct tcp_info`, of which `libc` has only the old part.
    let mut info = [0u8; 192];
    let mut len = info.len() as libc::socklen_t;
    // SAFETY: the system writes at most `len` bytes into `info`.
    let asked = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if asked != 0 || (len as usize) < 136 {
        return carried;
    }
    let wide = |at: usize| u64::from_ne_bytes(info[at..at + 8].try_into().unwrap_or_default());
    // `tcpi_last_data_sent`, `tcpi_last_data_recv`, `tcpi_bytes_acked` and `tcpi_bytes_received`
    carried.sent_ago = u32::from_ne_bytes(info[44..48].try_into().unwrap_or_default());
    carried.received_ago = u32::from_ne_bytes(info[52..56].try_into().unwrap_or_default());
    let queued = |request: libc::Ioctl| {
        let mut bytes: libc::c_int = 0;
        // SAFETY: FIONREAD and TIOCOUTQ write one `int`.
        let asked = unsafe { libc::ioctl(fd, request, &mut bytes) };
        match asked {
            0 => u64::try_from(bytes).unwrap_or(0),
            _ => 0,
        }
    };
    let unread = queued(libc::FIONREAD);
    // `tcpi_state`: a FIN has come in TIME_WAIT, CLOSE_WAIT, LAST_ACK and CLOSING, and one has
    // gone in FIN_WAIT1, FIN_WAIT2, TIME_WAIT, LAST_ACK and CLOSING.
    carried.ended = matches!(info[0], 6 | 8 | 9 | 11) && unread == 0;
    carried.shut = matches!(info[0], 4..=6 | 9 | 11);
    carried.read = wide(128).saturating_sub(unread);
    carried.written = (wide(120) + queued(libc::TIOCOUTQ)).saturating_sub(connected.into());
    carried
}

/// Hands out the inherited descriptors the configuration names. Create it once,
/// at startup.
#[derive(Debug, Default)]
pub struct InheritedFds {
    taken: HashSet<RawFd>,
}

impl InheritedFds {
    /// Takes descriptor `fd` over. A second listener on the same one gets a
    /// duplicate. The error is the message of `dup()` or `fcntl()`.
    pub fn claim(&mut self, fd: RawFd) -> io::Result<OwnedFd> {
        if fd < 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        // SAFETY: fcntl(F_GETFD) takes no pointers and only reads the flags.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
            return Err(io::Error::last_os_error());
        }
        if self.taken.insert(fd) {
            // SAFETY: `fd` is open, it was inherited from the parent and is
            // named by the configuration, so no object of this process owns
            // it, and `taken` hands it out only once.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        // SAFETY: `fd` is open, as checked above, and is only borrowed for the
        // duplication.
        unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::os::fd::{AsRawFd, IntoRawFd};
    use std::os::unix::net::UnixDatagram;

    use super::*;

    #[test]
    fn what_a_connection_has_carried() {
        use std::io::{Read as _, Write as _};
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let mut client =
            std::net::TcpStream::connect(listener.local_addr().expect("name")).expect("connect");
        let (mut accepted, _) = listener.accept().expect("accept");
        std::thread::sleep(std::time::Duration::from_millis(600));
        client.write_all(b"abc").expect("write");
        accepted.read_exact(&mut [0; 3]).expect("read");
        let carried = carried(accepted.as_raw_fd(), false);
        assert_eq!((carried.read, carried.written), (3, 0));
        assert!(carried.received_ago < 400, "{}", carried.received_ago);
    }

    #[test]
    fn inspection() {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("bind");
        let info = socket_info(tcp.as_raw_fd()).expect("socket");
        assert_eq!(info.address, Address::V4([127, 0, 0, 1].into()));
        assert_eq!(info.port, tcp.local_addr().expect("name").port());
        assert_eq!(info.stream, Some(true));

        let unix = UnixDatagram::unbound().expect("socket");
        let info = socket_info(unix.as_raw_fd()).expect("socket");
        assert_eq!(info.address, Address::Unix(Vec::new()));
        assert_eq!(info.stream, Some(false));

        let file = std::fs::File::open("/dev/null").expect("open");
        assert_eq!(
            socket_info(file.as_raw_fd()).unwrap_err(),
            "Socket operation on non-socket"
        );
        assert_eq!(socket_info(1_000_000).unwrap_err(), "Bad file descriptor");
    }

    #[test]
    fn claimed_once() {
        let fd = TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .into_raw_fd();
        let mut inherited = InheritedFds::default();
        let first = inherited.claim(fd).expect("claim");
        let second = inherited.claim(fd).expect("claim");
        assert_eq!(first.as_raw_fd(), fd);
        assert_ne!(second.as_raw_fd(), fd);
        assert!(inherited.claim(1_000_000).is_err());
    }
}

#[cfg(test)]
mod open_tests {
    use std::os::fd::AsRawFd;

    use super::open_descriptors;

    #[test]
    fn the_open_numbers_are_those_of_descriptors() {
        let file = std::fs::File::open("/dev/null").expect("opens");
        let fd = file.as_raw_fd();
        let open = open_descriptors(fd..fd + 1);
        assert_eq!(open, [fd]);
        assert!(open_descriptors(1 << 20..(1 << 20) + 5).is_empty());
    }
}
