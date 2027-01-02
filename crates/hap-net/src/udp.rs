//! Sockets of datagrams, with the local address each one came to: what
//! `quic_sock.c` needs of the system.

use std::cell::RefCell;
use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recv, recvmsg, sendmsg,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::connect::PortLease;
use crate::listen::{BindOptions, Receiver};
use crate::sys;

thread_local! {
    /// Room for what comes with a datagram, kept from one call to the next.
    static CONTROL: RefCell<Vec<u8>> =
        RefCell::new(nix::cmsg_space!(libc::in_pktinfo, libc::in6_pktinfo));
}

/// What there is to receive: data, or an error.
const RECEIVE: Interest = Interest::READABLE.add(Interest::ERROR);

/// The options of a socket of datagrams which `quic_bind_listener()` sets.
pub(crate) fn listen(receiver: &Receiver, options: &BindOptions) {
    let fd = receiver.as_raw_fd();
    // Failures pass in silence, as in C.
    match receiver.endpoint().address {
        hap_core::addr::Address::V4(_) => {
            let _ = sys::set_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
        }
        hap_core::addr::Address::V6(_) => {
            let _ = sys::set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
        }
        _ => {}
    }
    for (name, size) in [
        (libc::SO_RCVBUF, options.rcvbuf),
        (libc::SO_SNDBUF, options.sndbuf),
    ] {
        if size > 0 {
            let size = i32::try_from(size).unwrap_or(i32::MAX);
            let _ = sys::set_int(fd, libc::SOL_SOCKET, name, size);
        }
    }
}

/// A datagram which was read.
#[derive(Clone, Copy, Debug)]
pub struct Received {
    pub length: usize,
    pub from: SocketAddr,
    /// The address it was sent to, if the system told it.
    pub to: Option<IpAddr>,
}

/// Watches `socket`, which may be other threads' too, in the runtime of the
/// calling thread.
fn register(socket: Arc<Socket>) -> io::Result<AsyncFd<Arc<Socket>>> {
    let interest = Interest::READABLE | Interest::WRITABLE | Interest::ERROR;
    // SAFETY: the `Socket` owns its descriptor and is never replaced, and
    // the `AsyncFd` holds it, so it stays open and the same as long.
    let io = unsafe { AsyncFd::register_with_interest(socket, interest) }?;
    Ok(io)
}

/// A socket of datagrams in the runtime of the calling thread.
#[derive(Debug)]
pub struct Datagrams {
    socket: AsyncFd<Arc<Socket>>,
    /// The port it is bound to.
    port: u16,
    /// The port of a `source` range, given back with the socket.
    _lease: Option<PortLease>,
}

fn address(storage: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = storage.as_sockaddr_in() {
        return Some(SocketAddr::V4(SocketAddrV4::new(v4.ip(), v4.port())));
    }
    let v6 = storage.as_sockaddr_in6()?;
    Some(SocketAddr::V6(SocketAddrV6::new(
        v6.ip(),
        v6.port(),
        v6.flowinfo(),
        v6.scope_id(),
    )))
}

/// The same of a UNIX socket of datagrams.
#[derive(Debug)]
pub struct UnixDatagrams(AsyncFd<Arc<Socket>>);

impl UnixDatagrams {
    /// Waits until a datagram can be read.
    pub async fn readable(&self) -> io::Result<()> {
        self.0.readable().await.map(drop)
    }

    /// Reads one datagram into `buffer`, cutting what does not fit.
    /// `WouldBlock` if there is none.
    pub fn try_recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.try_io(Interest::READABLE, |socket| {
            Ok(recv(socket.as_raw_fd(), buffer, MsgFlags::empty())?)
        })
    }
}

impl Receiver {
    /// The socket of datagrams, for the calling thread.
    pub fn datagrams(&self) -> io::Result<Datagrams> {
        self.socket.set_nonblocking(true)?;
        let port = self.socket.local_addr()?.as_socket();
        Ok(Datagrams {
            socket: register(self.socket.clone())?,
            port: port.map_or(0, |address| address.port()),
            _lease: None,
        })
    }

    /// The same of a UNIX socket.
    pub fn unix_datagrams(&self) -> io::Result<UnixDatagrams> {
        self.socket.set_nonblocking(true)?;
        register(self.socket.clone()).map(UnixDatagrams)
    }
}

impl Datagrams {
    /// A socket for one peer of a socket which is bound to `local`
    /// (`qc_alloc_fd()`): what the peer sends is then read from it.
    pub fn connected(local: SocketAddr, peer: SocketAddr) -> io::Result<Datagrams> {
        let socket = Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        let (level, name) = if local.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        };
        sys::set_int(socket.as_raw_fd(), level, name, 1)?;
        socket.bind(&local.into())?;
        socket.connect(&peer.into())?;
        socket.set_nonblocking(true)?;
        Ok(Datagrams {
            socket: register(Arc::new(socket))?,
            port: local.port(),
            _lease: None,
        })
    }

    /// Takes a socket which is connected to its peer.
    pub(crate) fn from_connected(
        socket: Socket,
        lease: Option<PortLease>,
    ) -> io::Result<Datagrams> {
        let port = socket
            .local_addr()?
            .as_socket()
            .map_or(0, |address| address.port());
        socket.set_nonblocking(true)?;
        Ok(Datagrams {
            socket: register(Arc::new(socket))?,
            port,
            _lease: lease,
        })
    }

    /// The address the socket is bound to.
    pub fn local_address(&self) -> io::Result<SocketAddr> {
        let address = self.socket.get_ref().local_addr()?.as_socket();
        address.ok_or_else(|| io::ErrorKind::Unsupported.into())
    }

    /// Its descriptor, which `show quic` names.
    pub fn descriptor(&self) -> i32 {
        self.socket.as_raw_fd()
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Waits until a datagram can be read.
    pub async fn readable(&self) -> io::Result<()> {
        // A connected socket whose peer refuses says so as an error, which
        // is not data to read: `try_receive()` gives it.
        self.socket.ready(RECEIVE).await.map(drop)
    }

    /// Reads one datagram into `buffer`, cutting what does not fit. `None` if
    /// there is none to read now.
    pub fn try_receive(&self, buffer: &mut [u8]) -> io::Result<Option<Received>> {
        let read = self.socket.try_io(Interest::READABLE, |socket| {
            CONTROL.with_borrow_mut(|control| {
                let mut iov = [IoSliceMut::new(buffer)];
                let message = recvmsg::<SockaddrStorage>(
                    socket.as_raw_fd(),
                    &mut iov,
                    Some(control),
                    MsgFlags::empty(),
                )?;
                let mut to = None;
                for item in message.cmsgs().into_iter().flatten() {
                    match item {
                        ControlMessageOwned::Ipv4PacketInfo(info) => {
                            let bits = u32::from_be(info.ipi_addr.s_addr);
                            to = Some(IpAddr::V4(Ipv4Addr::from(bits)));
                        }
                        ControlMessageOwned::Ipv6PacketInfo(info) => {
                            to = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
                        }
                        _ => {}
                    }
                }
                let from = message.address.as_ref().and_then(address);
                Ok((message.bytes, from, to))
            })
        });
        match read {
            Ok((length, Some(from), to)) => Ok(Some(Received { length, from, to })),
            Ok((_, None, _)) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => self.pending_error(),
            Err(error) => Err(error),
        }
    }

    /// The error which woke [`Datagrams::readable`], if one did. tokio has no
    /// readiness for data and errors at once.
    fn pending_error(&self) -> io::Result<Option<Received>> {
        let taken = self.socket.try_io(Interest::ERROR, |socket| {
            match socket.take_error()? {
                Some(error) => Ok(error),
                // Seen, so that it wakes nobody again.
                None => Err(io::ErrorKind::WouldBlock.into()),
            }
        });
        match taken {
            Ok(error) => Err(error),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Sends a datagram to `to`, with `from` as its source address where the
    /// socket is bound to none. Waits for room in the socket's buffer.
    pub async fn send(&self, data: &[u8], to: SocketAddr, from: Option<IpAddr>) -> io::Result<()> {
        self.socket
            .async_io(Interest::WRITABLE, |_| self.send_now(&[data], to, from))
            .await
    }

    /// Sends datagrams one after another. With `segment`, the full size of a
    /// datagram of this path, a run of full ones, its last one maybe shorter,
    /// goes in one call which the kernel cuts apart (`UDP_SEGMENT`). The error is one which no later call mends.
    pub async fn send_all(
        &self,
        datagrams: &[Vec<u8>],
        to: SocketAddr,
        from: Option<IpAddr>,
        segment: Option<usize>,
    ) -> io::Result<()> {
        let mut rest = datagrams;
        while !rest.is_empty() {
            let (run, after) = rest.split_at(segment.map_or(1, |full| segments(rest, full)));
            rest = after;
            let sent = self
                .socket
                .async_io(Interest::WRITABLE, |_| self.send_now(run, to, from))
                .await;
            match sent {
                Ok(()) => {}
                // Some devices take no segments.
                Err(error) if run.len() > 1 && error.raw_os_error() == Some(libc::EIO) => {
                    for datagram in run {
                        ignore_transient(self.send(datagram, to, from).await)?;
                    }
                }
                Err(error) => ignore_transient(Err(error))?,
            }
        }
        Ok(())
    }

    /// The same, giving up instead of waiting.
    pub fn try_send(&self, data: &[u8], to: SocketAddr, from: Option<IpAddr>) -> io::Result<()> {
        self.socket
            .try_io(Interest::WRITABLE, |_| self.send_now(&[data], to, from))
    }

    /// One call: several `datagrams` are segments of the size of the first.
    fn send_now<D: AsRef<[u8]>>(
        &self,
        datagrams: &[D],
        to: SocketAddr,
        from: Option<IpAddr>,
    ) -> io::Result<()> {
        // Most calls have one datagram: no list is made for it.
        let one;
        let many: Vec<IoSlice<'_>>;
        let iov: &[IoSlice<'_>] = match datagrams {
            [datagram] => {
                one = [IoSlice::new(datagram.as_ref())];
                &one
            }
            _ => {
                many = datagrams.iter().map(|d| IoSlice::new(d.as_ref())).collect();
                &many
            }
        };
        let size = iov.first().map_or(0, |d| d.len());
        let segment = u16::try_from(size).unwrap_or(0);
        let cut = (datagrams.len() > 1).then_some(ControlMessage::UdpGsoSegments(&segment));
        let to = SockaddrStorage::from(to);
        let fd = self.socket.as_raw_fd();
        let send = |source: Option<ControlMessage<'_>>| {
            let flags = MsgFlags::MSG_DONTWAIT;
            let to = Some(&to);
            match (source, cut) {
                (Some(source), Some(cut)) => sendmsg(fd, iov, &[source, cut], flags, to),
                (Some(one), None) | (None, Some(one)) => sendmsg(fd, iov, &[one], flags, to),
                (None, None) => sendmsg(fd, iov, &[], flags, to),
            }
        };
        match from {
            Some(IpAddr::V4(from)) => {
                let info = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from(from).to_be(),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                send(Some(ControlMessage::Ipv4PacketInfo(&info)))?;
            }
            Some(IpAddr::V6(from)) => {
                let info = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: from.octets(),
                    },
                    ipi6_ifindex: 0,
                };
                send(Some(ControlMessage::Ipv6PacketInfo(&info)))?;
            }
            None => {
                send(None)?;
            }
        }
        Ok(())
    }
}

/// What `qc_snd_buf()` calls transient: the datagram is lost, no more.
fn ignore_transient(sent: io::Result<()>) -> io::Result<()> {
    sent.or_else(|error| match error.raw_os_error() {
        Some(libc::ENOTCONN | libc::EINPROGRESS) => Ok(()),
        _ => Err(error),
    })
}

/// The most segments of one call (`QUIC_MAX_GSO_DGRAMS`), and the most bytes
/// of them which one datagram to the kernel can hold.
const SEGMENTS: usize = 52;
const SEGMENTED: usize = 65_507;

/// The bytes of `datagrams` which [`Datagrams::send_all`] sends as segments.
pub fn segmented_bytes(datagrams: &[Vec<u8>], full: usize) -> u64 {
    let mut rest = datagrams;
    let mut bytes = 0;
    while !rest.is_empty() {
        let (run, after) = rest.split_at(segments(rest, full).min(rest.len()));
        rest = after;
        if run.len() > 1 {
            bytes += run.iter().map(|d| d.len() as u64).sum::<u64>();
        }
    }
    bytes
}

/// How many of `datagrams` one segmented call takes. C's `qc_prep_pkts()` goes
/// on in the same buffer only behind a datagram of the path's full size.
fn segments(datagrams: &[Vec<u8>], full: usize) -> usize {
    let size = datagrams.first().map_or(0, Vec::len);
    if size != full {
        return 1;
    }
    let mut total = 0;
    let mut count = 0;
    for datagram in datagrams.iter().take(SEGMENTS) {
        total += datagram.len();
        if datagram.len() > size || total > SEGMENTED {
            break;
        }
        count += 1;
        if datagram.len() < size {
            break;
        }
    }
    count.max(1)
}

#[cfg(test)]
mod tests {
    use hap_core::addr::Address;

    use super::*;
    use crate::listen::{Endpoint, bind_receiver};

    #[tokio::test]
    async fn a_wildcard_socket_answers_from_the_address_asked() {
        let endpoint = Endpoint {
            address: Address::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
            mptcp: false,
            datagram: true,
        };
        let options = BindOptions::default();
        let (status, receiver) = bind_receiver(&endpoint, None, &options);
        assert_eq!(status.message, None);
        let (_, receiver) = receiver.expect("bound").listen(&options);
        let ours = receiver.expect("listens").datagrams().expect("socket");
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("peer");
        peer.send_to(b"ping", ("127.0.0.2", ours.port()))
            .expect("sent");
        let mut buffer = [0; 3];
        let got = loop {
            ours.readable().await.expect("readable");
            if let Some(got) = ours.try_receive(&mut buffer).expect("read") {
                break got;
            }
        };
        // Cut to the buffer.
        assert_eq!((got.length, &buffer), (3, b"pin"));
        assert_eq!(got.to, Some("127.0.0.2".parse().expect("address")));
        ours.send(b"pong", got.from, got.to).await.expect("sent");
        let mut answer = [0; 16];
        let (length, from) = peer.recv_from(&mut answer).expect("answer");
        assert_eq!(&answer[..length], b"pong");
        assert_eq!(from.to_string(), format!("127.0.0.2:{}", ours.port()));
    }

    #[tokio::test]
    async fn a_refusing_peer_wakes_the_reader_once() {
        let port = {
            let gone = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
            gone.local_addr().expect("address").port()
        };
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let ours = Datagrams::connected(local, peer).expect("connected");
        ours.send(b"ping", peer, None).await.expect("sent");
        let woken = tokio::time::timeout(std::time::Duration::from_secs(5), ours.readable());
        woken.await.expect("in time").expect("readable");
        let mut buffer = [0; 8];
        let error = ours.try_receive(&mut buffer).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(matches!(ours.try_receive(&mut buffer), Ok(None)));
    }

    #[test]
    fn a_segmented_call_takes_a_run_of_one_size() {
        let runs = |sizes: &[usize]| {
            let datagrams: Vec<Vec<u8>> = sizes.iter().map(|&n| vec![0; n]).collect();
            segments(&datagrams, 1252)
        };
        assert_eq!(runs(&[1252, 1252, 1252]), 3);
        assert_eq!(runs(&[1252, 90, 1252]), 2);
        assert_eq!(runs(&[90, 1252]), 1);
        // A handshake's Initial datagrams are padded to 1200 bytes only.
        assert_eq!(runs(&[1200, 1200]), 1);
        assert_eq!(runs(&[1252; 80]), 52);
        assert_eq!(runs(&[]), 1);
    }

    #[tokio::test]
    async fn a_peer_which_is_gone_fails_a_connected_socket() {
        let local = "127.0.0.1:0".parse().expect("address");
        let gone = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let peer = gone.local_addr().expect("address");
        drop(gone);
        let ours = Datagrams::connected(local, peer).expect("socket");
        let datagrams = [b"ping".to_vec()];
        let mut failed = false;
        for _ in 0..100 {
            failed |= ours.send_all(&datagrams, peer, None, None).await.is_err();
            if failed {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(failed);
    }
}
