//! The listening sockets an old process hands to its successor: `_getsocks`
//! on its command line, and `-x` of the new one.
//! C: cli.c: _getsocks(); sock.c: sock_get_old_sockets(),
//! sock_find_compatible_fd()
//!
//! The old process sends their number, then messages of up to 252 descriptors,
//! each with a record per descriptor: the length and name of its namespace
//! (none here), the same of its interface, and four zero bytes. Every message
//! is acknowledged by an integer.

use std::io::{IoSlice, IoSliceMut, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use socket2::SockRef;

use hap_core::addr::Address;

use crate::listen::{BindOptions, Endpoint, defaults_v6only};
use crate::sockaddr::{query_name, to_sockaddr};
use crate::sys;

/// The most descriptors one message carries (`MAX_SEND_FD`).
const PER_MESSAGE: usize = 252;

/// How long each side waits for the other.
const PATIENCE: Duration = Duration::from_secs(1);

/// The largest record of one descriptor, for which the receiver has room.
const RECORD: usize = 1 + 4096 + 1 + 16 + 4;

/// Waits for `channel` to be ready, as a blocking socket with a timeout does.
fn wait(channel: BorrowedFd<'_>, flags: PollFlags) -> bool {
    let timeout = PollTimeout::try_from(PATIENCE).unwrap_or(PollTimeout::MAX);
    loop {
        match poll(&mut [PollFd::new(channel, flags)], timeout) {
            Err(Errno::EINTR) => continue,
            Ok(ready) => return ready > 0,
            Err(_) => return false,
        }
    }
}

/// Sends `data` with `fds` in one message.
fn send(channel: BorrowedFd<'_>, data: &[u8], fds: &[RawFd]) -> bool {
    let control = [ControlMessage::ScmRights(fds)];
    let control: &[ControlMessage] = if fds.is_empty() { &[] } else { &control };
    loop {
        match sendmsg::<()>(
            channel.as_raw_fd(),
            &[IoSlice::new(data)],
            control,
            MsgFlags::MSG_NOSIGNAL,
            None,
        ) {
            Err(Errno::EINTR) => continue,
            Err(Errno::EAGAIN) if wait(channel, PollFlags::POLLOUT) => continue,
            sent => return sent == Ok(data.len()),
        }
    }
}

/// Whether the other side acknowledged a message.
fn acknowledged(channel: BorrowedFd<'_>) -> bool {
    let mut ack = [0; 4];
    loop {
        if !wait(channel, PollFlags::POLLIN) {
            return false;
        }
        match nix::unistd::read(channel, &mut ack) {
            Err(Errno::EINTR | Errno::EAGAIN) => continue,
            read => return read.is_ok_and(|n| n > 0),
        }
    }
}

/// The names which go with a socket: those of its namespace and of the
/// interface it is bound to.
pub type Names<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

/// Sends the sockets, each with its names, to the client on `channel`. The error is C's warning. Nothing is sent for none.
pub fn send_sockets(
    channel: BorrowedFd<'_>,
    sockets: &[(BorrowedFd<'_>, Names<'_>)],
) -> Result<(), &'static str> {
    if sockets.is_empty() {
        return Ok(());
    }
    let count = i32::try_from(sockets.len()).unwrap_or(i32::MAX);
    if !send(channel, &count.to_ne_bytes(), &[]) {
        return Err("Failed to send the number of sockets to send");
    }
    for batch in sockets.chunks(PER_MESSAGE) {
        let mut records = Vec::new();
        let mut fds = Vec::new();
        for &(socket, (netns, interface)) in batch {
            fds.push(socket.as_raw_fd());
            for name in [netns, interface] {
                let name = name.unwrap_or_default();
                let name = &name[..name.len().min(255)];
                records.push(name.len() as u8);
                records.extend_from_slice(name);
            }
            records.extend_from_slice(&[0; 4]);
        }
        if !send(channel, &records, &fds) {
            return Err("Failed to transfer sockets");
        }
        if !acknowledged(channel) {
            return Err("Unexpected error while transferring sockets");
        }
    }
    Ok(())
}

/// A socket which an old process has handed over.
#[derive(Debug)]
struct Transferred {
    fd: OwnedFd,
    netns: Vec<u8>,
    interface: Vec<u8>,
}

/// The sockets of an old process which no listener has taken yet. Dropping it
/// closes them (`sock_drop_unused_old_sockets`).
#[derive(Debug, Default)]
pub struct OldSockets(Vec<Transferred>);

impl OldSockets {
    /// Asks on `address`, a UNIX socket path or `sockpair@<fd>`, for the
    /// sockets. The messages of a failure are those C prints, the last one what
    /// failed; `warnings` collects what it says and goes on.
    pub fn receive(address: &[u8], warnings: &mut Vec<String>) -> Result<OldSockets, Vec<String>> {
        let channel = connect(address)?;
        let channel = channel.as_fd();
        let failed = |message: &str| vec![message.to_owned()];
        let number = || failed("Failed to get the number of sockets to be transferred !");
        if (&*SockRef::from(&channel))
            .write_all(b"_getsocks\n")
            .is_err()
        {
            return Err(number());
        }
        let mut count = [0; 4];
        match receive(channel, &mut count, MsgFlags::MSG_WAITALL) {
            Some((4, _)) => {}
            _ => return Err(number()),
        }
        // A negative one is a size nothing can be allocated for.
        let count = usize::try_from(i32::from_ne_bytes(count))
            .map_err(|_| failed("Failed to allocate memory while receiving sockets"))?;
        if count == 0 {
            return Ok(OldSockets::default());
        }
        let mut fds: Vec<OwnedFd> = Vec::new();
        let mut records = Vec::new();
        let limit = count.saturating_mul(RECORD);
        let mut chunk = vec![0; (PER_MESSAGE * RECORD).min(limit)];
        while fds.len() < count {
            let room = chunk.len().min(limit - records.len());
            if room == 0 {
                return Err(failed(
                    "Received more data than expected while receiving sockets",
                ));
            }
            let Some((read, received)) = receive(channel, &mut chunk[..room], MsgFlags::empty())
            else {
                break;
            };
            let _ = (&*SockRef::from(&channel)).write_all(&(fds.len() as i32).to_ne_bytes());
            if received.len() + fds.len() > count {
                return Err(failed("Got to many sockets !"));
            }
            fds.extend(received);
            records.extend_from_slice(&chunk[..read]);
        }
        if fds.len() != count {
            return Err(vec![format!(
                "We didn't get the expected number of sockets (expecting {count} got {})",
                fds.len()
            )]);
        }
        let mut rest = &records[..];
        let mut taken = Vec::new();
        for fd in fds {
            // Not a socket: left out, and its record stays for the next one.
            if SockRef::from(&fd).local_addr().is_err() {
                warnings.push("Failed to get socket address".to_owned());
                continue;
            }
            let (Some(netns), Some(interface), Some(_)) =
                (field(&mut rest), field(&mut rest), rest.split_off(..4))
            else {
                return Err(failed("Inconsistency while transferring sockets"));
            };
            let (netns, interface) = (netns.to_vec(), interface.to_vec());
            taken.push(Transferred {
                fd,
                netns,
                interface,
            });
        }
        // C searches from the last one received.
        taken.reverse();
        Ok(OldSockets(taken))
    }

    /// Takes the socket which `endpoint` with `options` would otherwise bind,
    /// if there is one.
    pub fn take(&mut self, endpoint: &Endpoint, options: &BindOptions) -> Option<OwnedFd> {
        let at = self
            .0
            .iter()
            .position(|old| compatible(old, endpoint, options))?;
        Some(self.0.remove(at).fd)
    }
}

/// A length byte and that many.
fn field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(*rest.split_off_first()?);
    rest.split_off(..length)
}

fn connect(address: &[u8]) -> Result<OwnedFd, Vec<String>> {
    let shown = String::from_utf8_lossy(address);
    if let Some(number) = address.strip_prefix(b"sockpair@") {
        let pair = UnixStream::pair();
        let Ok((theirs, ours)) = pair else {
            return Err(vec![
                "socketpair(): Cannot create socketpair. Giving up.".into(),
            ]);
        };
        let fd = hap_core::number::strtol(number, 0).0;
        let fd = RawFd::try_from(fd).unwrap_or(-1);
        return match crate::send_fd(fd, &theirs) {
            Ok(()) => Ok(ours.into()),
            Err(_) => Err(vec![format!(
                "socketpair: Cannot transfer the fd {} over sockpair@{fd}. Giving up.",
                theirs.as_raw_fd()
            )]),
        };
    }
    // As much as `sun_path` holds.
    let path = &address[..address.len().min(107)];
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
    match UnixStream::connect(path) {
        Ok(stream) => Ok(stream.into()),
        Err(_) => Err(vec![format!(
            "Failed to connect to the old process socket '{shown}'"
        )]),
    }
}

/// One message and its descriptors, `None` at the end, a failure or after a
/// second of silence.
fn receive(
    channel: BorrowedFd<'_>,
    data: &mut [u8],
    flags: MsgFlags,
) -> Option<(usize, Vec<OwnedFd>)> {
    let mut control = nix::cmsg_space!([RawFd; PER_MESSAGE]);
    let mut iov = [IoSliceMut::new(data)];
    let message = loop {
        if !wait(channel, PollFlags::POLLIN) {
            return None;
        }
        let flags = flags | MsgFlags::MSG_CMSG_CLOEXEC;
        match recvmsg::<()>(channel.as_raw_fd(), &mut iov, Some(&mut control), flags) {
            Err(Errno::EINTR | Errno::EAGAIN) => continue,
            result => break result.ok()?,
        }
    };
    let mut fds = Vec::new();
    for part in message.cmsgs().ok()? {
        if let ControlMessageOwned::ScmRights(received) = part {
            fds.extend(received.into_iter().map(|fd| {
                // SAFETY: the kernel has just created this descriptor for us,
                // nothing else knows of it.
                unsafe { OwnedFd::from_raw_fd(fd) }
            }));
        }
    }
    (message.bytes > 0).then_some((message.bytes, fds))
}

/// Whether `old` is what `endpoint` asks for.
fn compatible(old: &Transferred, endpoint: &Endpoint, options: &BindOptions) -> bool {
    let fd = old.fd.as_raw_fd();
    let socket = SockRef::from(&old.fd);
    let datagram = socket.r#type().is_ok_and(|t| t == socket2::Type::DGRAM);
    if datagram != endpoint.datagram {
        return false;
    }
    let Ok(local) = query_name(fd, false) else {
        return false;
    };
    let wanted_interface = options.interface.as_deref().unwrap_or_default();
    let wanted_netns = options.netns.as_ref().map_or(&[][..], |n| &n.name);
    if wanted_interface != old.interface || wanted_netns != old.netns {
        return false;
    }
    let option = |level, name| sys::get_int(fd, level, name).is_ok_and(|v| v != 0);
    let (foreign, v6only) = match &endpoint.address {
        Address::V4(_) => (
            option(libc::IPPROTO_IP, libc::IP_TRANSPARENT)
                || option(libc::IPPROTO_IP, libc::IP_FREEBIND),
            false,
        ),
        Address::V6(_) => (
            option(libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT)
                || option(libc::IPPROTO_IP, libc::IP_FREEBIND),
            option(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
        ),
        _ => (false, false),
    };
    let want_v6only = matches!(endpoint.address, Address::V6(_))
        && (options.v6only || (defaults_v6only() && !options.v4v6));
    if foreign != options.transparent || v6only != want_v6only {
        return false;
    }
    match &endpoint.address {
        Address::V4(ip) => local
            .as_socket()
            .is_some_and(|a| a.ip() == std::net::IpAddr::V4(*ip) && a.port() == endpoint.port),
        Address::V6(ip) => local
            .as_socket()
            .is_some_and(|a| a.ip() == std::net::IpAddr::V6(*ip) && a.port() == endpoint.port),
        Address::Unix(path) => local
            .as_pathname()
            .is_some_and(|p| same_path(p.as_os_str().as_bytes(), path)),
        Address::Abns(_) | Address::Abnsz(_) => to_sockaddr(&endpoint.address, endpoint.port)
            .is_ok_and(|a| {
                a.as_abstract_namespace().is_some()
                    && a.as_abstract_namespace() == local.as_abstract_namespace()
            }),
        _ => false,
    }
}

/// `sock_unix_addrcmp()`: equal paths, where `<path>.<digits>.tmp`, under
/// which a socket was bound before it took its name, stands for `<path>`.
fn same_path(a: &[u8], b: &[u8]) -> bool {
    let at = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
    let mut i = 0;
    let mut dot = 0;
    while at(a, i) == at(b, i) {
        if at(a, i) == 0 {
            return true;
        }
        if at(a, i) == b'.' {
            dot = i;
        }
        i += 1;
    }
    if at(a, i) == 0 || at(b, i) == 0 {
        if at(a, i) != b'.' && at(b, i) != b'.' {
            return false;
        }
        dot = i;
    }
    if dot == 0 {
        return false;
    }
    let temporary = |s: &[u8]| {
        if at(s, i) == 0 {
            return true;
        }
        let after = s.get(dot + 1..).unwrap_or_default();
        let digits = after.iter().take_while(|c| c.is_ascii_digit()).count();
        &after[digits..] == b".tmp"
    };
    temporary(a) && temporary(b)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn paths() {
        assert!(same_path(b"/tmp/test", b"/tmp/test"));
        assert!(same_path(b"/tmp/test.1822.tmp", b"/tmp/test"));
        assert!(same_path(b"/tmp/test.1822.tmp", b"/tmp/test.17.tmp"));
        assert!(!same_path(b"/tmp/test.1822.bak", b"/tmp/test"));
        assert!(!same_path(b"/tmp/test2", b"/tmp/test"));
        assert!(!same_path(b"/tmp/a", b"/tmp/b"));
    }

    #[test]
    fn handed_over_and_found() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let directory = std::env::temp_dir().join(format!("takeover-{}", std::process::id()));
        let _ = std::fs::remove_file(&directory);
        let path = directory.as_os_str().as_bytes().to_vec();
        let old = std::os::unix::net::UnixListener::bind(&directory).expect("bind");
        let sender = std::thread::spawn(move || {
            let (client, _) = old.accept().expect("accept");
            let mut request = [0; 10];
            std::io::Read::read_exact(&mut &client, &mut request).expect("request");
            assert_eq!(&request, b"_getsocks\n");
            // Two messages' worth.
            let sockets = [(listener.as_fd(), (None, None)); 300];
            send_sockets(client.as_fd(), &sockets).expect("sent");
        });
        let mut sockets = OldSockets::receive(&path, &mut Vec::new()).expect("received");
        sender.join().expect("sender");
        let _ = std::fs::remove_file(&directory);
        let mut endpoint = Endpoint {
            address: Address::V4([127, 0, 0, 1].into()),
            port: port.wrapping_add(1),
            mptcp: false,
            datagram: false,
        };
        let options = BindOptions::default();
        assert!(sockets.take(&endpoint, &options).is_none());
        endpoint.port = port;
        assert!(sockets.take(&endpoint, &options).is_some());
        assert_eq!(sockets.0.len(), 299);
    }
}
