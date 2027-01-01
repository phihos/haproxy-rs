//! An established stream connection. TLS sits between [`Transport`] and the
//! socket ([`Transport::accept_tls`]), so users only see bytes.

use std::cell::{Cell, RefCell};
use std::io::{self, Read};
use std::marker::PhantomData;
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};

use hap_core::term_events::{Place, event};
use nix::errno::Errno;
use nix::sys::socket::{MsgFlags, recv};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use rustls::server::ClientHello;
use socket2::{SockRef, Socket};
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};

use crate::connect::{KeepAlive, PortLease};
use crate::fd::{Fd, Notes, fd_notes};
use crate::meter::{self, Meter};
use crate::options::{Ending, Probe, SocketOptions};
use crate::sockaddr::{Peer, from_sockaddr, original_destination};
use crate::splice::{HangUp, SpliceHandle};
use crate::sys;
use crate::tls::{self, HandshakeError, Layer};

/// The options a frontend sets on an accepted connection
/// (`session_accept_fd()`).
#[derive(Debug, Clone, Default)]
pub struct ClientOptions {
    /// `option tcpka` or `clitcpka`.
    pub keepalive: Option<KeepAlive>,
    /// `option nolinger`.
    pub nolinger: bool,
    /// The bind line's `mss` if negative: how much to lower it by.
    pub mss: i32,
    /// `tune.sndbuf.client` and `tune.rcvbuf.client`.
    pub sndbuf: Option<i32>,
    pub rcvbuf: Option<i32>,
    /// `tune.notsent-lowat.client`, for TCP.
    pub notsent_lowat: Option<i32>,
}

/// A connection between two runtimes.
#[derive(Debug)]
pub struct Detached {
    socket: Socket,
    inet: bool,
    linger_risk: bool,
    silent: bool,
    unannounced: bool,
    port: Option<PortLease>,
    tls: Option<Box<Layer>>,
    alive: Option<Arc<Ending>>,
    meter: Option<Box<dyn Meter>>,
    polled: bool,
    unwritten: bool,
    /// Not registered with a runtime yet.
    unregistered: bool,
}

impl Detached {
    /// A connected, non-blocking stream socket nothing has been done with.
    pub(crate) fn new(socket: Socket, inet: bool) -> Detached {
        Detached {
            socket,
            inet,
            linger_risk: false,
            silent: false,
            unannounced: false,
            port: None,
            tls: None,
            alive: None,
            meter: None,
            polled: false,
            unwritten: true,
            unregistered: true,
        }
    }

    /// Registers with the runtime of the calling thread.
    pub fn attach(self) -> io::Result<Transport> {
        // One which nothing has been done with yet is registered when it first has to wait.
        let mut transport = if self.unregistered {
            Transport::accepted(self.socket, self.inet)
        } else {
            Transport::new(self.socket, self.inet)?
        }
        .with_port(self.port);
        transport.unwritten = self.unwritten;
        transport.linger_risk = self.linger_risk;
        transport.silent = self.silent;
        transport.unannounced = self.unannounced;
        transport.tls = self.tls;
        transport.alive = self.alive;
        transport.meter = self.meter;
        if self.polled {
            transport.note_polled();
        }
        Ok(transport)
    }
}

/// A connected, non-blocking stream socket registered with the thread's
/// runtime.
#[derive(Debug)]
pub struct Transport {
    /// Shared only with a [`SpliceHandle`], which does not keep it open.
    io: Arc<Fd>,
    /// Accepted and nothing written yet: the first write is tried before the poller is asked.
    unwritten: bool,
    inet: bool,
    /// Closing resets the connection (`FD_LINGER_RISK`), unless the peer has
    /// closed its side.
    linger_risk: bool,
    /// Shutdowns send no FIN (`SE_SHW_SILENT`).
    silent: bool,
    /// Dropping it sends no `close_notify`.
    unannounced: bool,
    /// Set while writes are of an unfinished message (`MSG_MORE`), by who
    /// holds [`Transport::more_flag`].
    more: Option<Arc<AtomicBool>>,
    /// The source port it was taken from, returned when dropped.
    _port: Option<PortLease>,
    tls: Option<Box<Layer>>,
    /// What it shares with its [`Probe`]s, once there is one.
    alive: Option<Arc<Ending>>,
    meter: Option<Box<dyn Meter>>,
    /// Nothing has been read yet.
    fresh: bool,
    /// A read which does not wait has found nothing.
    missed: bool,
    /// `option nolinger`.
    nolinger: bool,
    /// The end of the peer's data has been read.
    read_all: bool,
}

/// Puts a socket which `silent-drop` closes into repair mode, where `ttl` is 0
/// and that is allowed. What has arrived is acknowledged first, so that the
/// peer does not send it again to a closed socket
/// (C: tcp_exec_action_silent_drop).
pub(crate) fn repair(fd: std::os::fd::RawFd, ttl: u8) -> bool {
    sys::drain(fd);
    let _ = sys::set_int(fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK, 1);
    ttl == 0 && sys::set_int(fd, libc::IPPROTO_TCP, libc::TCP_REPAIR, 1).is_ok()
}

impl Transport {
    /// Takes a non-blocking socket and registers it. Must be called within a runtime.
    pub(crate) fn new(socket: Socket, inet: bool) -> io::Result<Self> {
        let mut transport = Transport::accepted(socket, inet);
        transport.unwritten = false;
        transport.io.polled()?;
        Ok(transport)
    }

    /// A connection which was just accepted. It is registered with the runtime which first has to wait for it.
    pub(crate) fn accepted(socket: Socket, inet: bool) -> Self {
        Notes::begin(socket.as_raw_fd());
        Self {
            io: Arc::new(Fd::new(socket)),
            unwritten: true,
            inet,
            linger_risk: false,
            silent: false,
            unannounced: false,
            more: None,
            _port: None,
            tls: None,
            alive: None,
            meter: None,
            fresh: true,
            missed: false,
            nolinger: false,
            read_all: false,
        }
    }

    pub(crate) fn with_port(mut self, port: Option<PortLease>) -> Self {
        self._port = port;
        self
    }

    pub(crate) fn socket(&self) -> &Socket {
        self.io.get_ref()
    }

    /// What splices to or from the socket while the kernel does the records:
    /// none before it has been handed the keys.
    pub fn pipe_handle(&self) -> Option<SpliceHandle> {
        self.tls
            .as_ref()
            .is_none_or(|tls| tls.kernel_has_it())
            .then(|| SpliceHandle(Arc::downgrade(&self.io)))
    }

    /// Whether what it carries can be spliced, now or once the kernel does
    /// the records.
    pub fn may_splice(&self) -> bool {
        self.tls.as_ref().is_none_or(|tls| tls.may_splice())
    }

    /// Whether the kernel does the records, of which a splice stops at one
    /// that is not data.
    pub fn kernel_records(&self) -> bool {
        self.tls.as_ref().is_some_and(|tls| tls.kernel_has_it())
    }

    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }

    /// The protocol ALPN agreed on.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.tls.as_ref().and_then(|tls| tls.alpn_protocol())
    }

    /// What splices to or from the socket, unless what it carries is not
    /// what the streams see (TLS).
    pub fn splice_handle(&self) -> Option<SpliceHandle> {
        self.tls
            .is_none()
            .then(|| SpliceHandle(Arc::downgrade(&self.io)))
    }

    /// What tells when the peer has closed, also behind bytes which nobody reads, with TLS too.
    pub fn hang_up_handle(&self) -> HangUp {
        HangUp(SpliceHandle(Arc::downgrade(&self.io)))
    }

    pub fn is_inet(&self) -> bool {
        self.inet
    }

    /// Takes the socket off this thread's runtime, so that another thread may
    /// [`Detached::attach`] it to its own.
    pub fn detach(mut self) -> Detached {
        let port = self._port.take();
        let linger_risk = std::mem::take(&mut self.linger_risk);
        let inet = self.inet;
        let (silent, unannounced) = (self.silent, self.unannounced);
        let tls = self.tls.take();
        let alive = self.alive.take();
        let meter = self.meter.take();
        let polled = fd_notes(self.as_raw_fd()).polled_in;
        let (unwritten, unregistered) = (self.unwritten, !self.io.is_registered());
        // `Drop` has nothing left to do, and the descriptor has to outlive the
        // registration.
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is never used or dropped again, so `io` is moved out
        // exactly once; the fields left behind own nothing.
        let io = unsafe { std::ptr::read(&this.io) };
        // A handle holds it only while it is polled, which is not now.
        let io = Arc::into_inner(io).expect("nothing else holds the socket");
        Detached {
            socket: io.into_inner(),
            inet,
            linger_risk,
            silent,
            unannounced,
            port,
            tls,
            alive,
            meter,
            polled,
            unwritten,
            unregistered,
        }
    }

    /// What a read which does not wait came to says whether input has had to
    /// be waited for.
    fn note_missed(&mut self, result: &io::Result<usize>) {
        match result {
            Ok(_) if self.missed || !self.fresh => self.note_polled(),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.missed = true,
            _ => {}
        }
    }

    /// Something has come which the first read, made before the poller is
    /// asked, did not give.
    fn note_polled(&self) {
        Notes::set(self.as_raw_fd(), Notes::POLLED_IN, true);
    }

    /// From now on `meter` is told what goes through; `None` drops the one
    /// there is.
    pub fn set_meter(&mut self, meter: Option<Box<dyn Meter>>) {
        self.meter = meter;
    }

    /// The server side of a TLS handshake; from then on the transport reads
    /// and writes the data inside. See [`HandshakeError`], and `tls::accept`
    /// for early data.
    pub async fn accept_tls<C: Into<tls::Choice>>(
        &mut self,
        transcript: &mut tls::Transcript,
        fixed_protocol: bool,
        abort_on_close: bool,
        choose: impl FnOnce(&ClientHello<'_>, &[u8]) -> Result<C, u8>,
    ) -> Result<(), HandshakeError> {
        let reading = tls::Reading {
            fixed_protocol,
            abort_on_close,
        };
        let tls = tls::accept(&self.io, transcript, reading, choose).await?;
        self.tls = Some(Box::new(Layer::User(tls)));
        self.note_tls();
        Ok(())
    }

    /// For those who ask about the connection from outside.
    fn note_tls(&self) {
        if let Some(ending) = &self.alive {
            ending.tls.store(self.tls.is_some(), Ordering::Relaxed);
        }
    }

    /// Tells `watch` what the TLS of the connection does from now on.
    pub fn watch_tls(&mut self, watch: tls::Watch) {
        if let Some(layer) = &mut self.tls {
            layer.watch(watch);
        }
    }

    /// The client side of a TLS handshake, likewise. Nothing may be written
    /// before it has succeeded.
    pub async fn connect_tls(
        &mut self,
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        transcript: &mut tls::Transcript,
    ) -> Result<(), HandshakeError> {
        let tls = tls::connect(&self.io, config, name, transcript).await?;
        self.tls = Some(Box::new(Layer::User(tls)));
        self.note_tls();
        Ok(())
    }

    /// The client side of a TLS handshake with early data: what is written
    /// first goes with the ClientHello, and the handshake ends with the reads
    /// and writes that follow, `done` being told how. See [`tls::Without`]
    /// for a session which takes none; if the handshake is still to come,
    /// whether early data can be sent.
    pub async fn connect_tls_early(
        &mut self,
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        transcript: &mut tls::Transcript,
        without: tls::Without,
        done: tls::Completion,
    ) -> Result<Option<bool>, HandshakeError> {
        let (tls, early) =
            tls::connect_early(&self.io, config, name, transcript, without, done).await?;
        self.tls = Some(Box::new(Layer::User(tls)));
        self.note_tls();
        Ok(early)
    }

    /// The TLS connection, if there is one.
    pub fn tls(&self) -> Option<&rustls::Connection> {
        self.tls.as_deref().and_then(Layer::connection)
    }

    /// The handshake in which early data was taken, if it was.
    pub fn early_data(&self) -> Option<&Arc<tls::EarlyData>> {
        self.tls.as_deref().and_then(Layer::early_data)
    }

    /// Has `done` told how a handshake still going on ends; gives it back if
    /// there is none.
    pub fn on_handshake_completion(
        &mut self,
        done: tls::Completion,
    ) -> Result<(), tls::Completion> {
        match &mut self.tls {
            Some(tls) => tls.on_completion(done),
            None => Err(done),
        }
    }

    /// Keeps `guard` as long as the TLS connection lives.
    pub fn set_tls_guard(&mut self, guard: Box<dyn std::any::Any + Send>) {
        if let Some(tls) = &mut self.tls {
            tls.set_guard(guard);
        }
    }

    /// Whether an error on the socket is pending (`SO_ERROR`), which is then
    /// forgotten.
    pub fn take_error(&self) -> Option<io::Error> {
        self.socket().take_error().ok().flatten()
    }

    /// Tells the peer of the end of the data: `close_notify`, as far as the
    /// socket takes it at once.
    pub fn close_notify(&mut self) {
        let socket = self.io.get_ref();
        if let Some(tls) = &mut self.tls {
            tls.close_notify(socket);
        }
    }

    /// `getpeername()`: the source of a client, the destination of a server.
    pub fn peer_address(&self) -> io::Result<Peer> {
        Ok(from_sockaddr(&self.socket().peer_addr()?))
    }

    /// `getsockname()`.
    pub fn local_address(&self) -> io::Result<Peer> {
        Ok(from_sockaddr(&self.socket().local_addr()?))
    }

    /// The address a client connected to, before any redirection.
    pub fn destination_address(&self) -> io::Result<Peer> {
        Ok(from_sockaddr(&original_destination(SockRef::from(
            self.socket(),
        ))?))
    }

    /// Failures to set an option are ignored, as C does.
    pub fn apply_client_options(&mut self, options: &ClientOptions) {
        const TCP: i32 = libc::IPPROTO_TCP;
        let fd = self.as_raw_fd();
        if self.inet {
            let _ = sys::set_int(fd, TCP, libc::TCP_NODELAY, 1);
            if let Some(keepalive) = &options.keepalive {
                keepalive.apply(fd);
            }
            if options.nolinger {
                // On the socket at once, so that it is reset whoever has
                // closed first.
                let _ = sys::set_linger(fd, 1, 0);
                self.linger_risk = true;
                self.nolinger = true;
            }
            if options.mss < 0
                && let Ok(mss) = sys::get_int(fd, TCP, libc::TCP_MAXSEG)
            {
                let lowered = mss.saturating_add(options.mss);
                let _ = sys::set_int(fd, TCP, libc::TCP_MAXSEG, lowered);
            }
            if let Some(lowat) = options.notsent_lowat {
                let _ = sys::set_int(fd, TCP, libc::TCP_NOTSENT_LOWAT, lowat);
            }
        }
        if let Some(size) = options.sndbuf {
            let _ = sys::set_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, size);
        }
        if let Some(size) = options.rcvbuf {
            let _ = sys::set_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, size);
        }
    }

    pub fn set_linger_risk(&mut self, risk: bool) {
        self.linger_risk = risk;
    }

    pub fn linger_risk(&self) -> bool {
        self.linger_risk
    }

    /// `option nolinger` of a backend, on a connection to its server: from now
    /// on a shutdown sends no FIN, and the close resets unless the peer has
    /// closed first. `close_notify` is still sent.
    pub fn silence_shutdowns(&mut self) {
        self.silent = true;
    }

    pub fn shutdowns_silenced(&self) -> bool {
        self.silent
    }

    /// Dropping it sends no `close_notify`, as C's `mux_pt` closes: only a
    /// shutdown or [`Transport::close_notify`] announces the end.
    pub fn drop_unannounced(&mut self) {
        self.unannounced = true;
    }

    /// A flag which, while set, has [`AsyncWrite`] say that data follows, so
    /// that the system holds a part back. It reaches the socket when the halves
    /// of a split connection are all the writer has.
    pub fn more_flag(&mut self) -> Arc<AtomicBool> {
        self.more.get_or_insert_default().clone()
    }

    /// Whether the peer has neither closed nor sent data that is unread. What
    /// TLS sends on its own, such as tickets, is taken in.
    pub fn is_quiet(&mut self) -> bool {
        if let Some(tls) = &mut self.tls {
            let read = tls.try_read(self.io.get_ref(), &mut [0]);
            return matches!(read, Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        }
        // Nothing to ask the system while the runtime has heard nothing of the
        // socket since what was there has been read. Unconstrained: a task
        // which has used up its turn is told to wait whatever there is.
        let mut nobody = Context::from_waker(std::task::Waker::noop());
        let heard = std::pin::pin!(tokio::task::unconstrained(self.io.readable()));
        heard.poll(&mut nobody).is_pending() || self.asked_quiet()
    }

    /// What the runtime has heard of the input and not found to be over: `Some(true)` with the end of the peer's
    /// side, `None` with nothing, or where the socket has not had to be waited for.
    fn heard(&self) -> Option<bool> {
        if !self.io.is_registered() {
            return None;
        }
        let mut nobody = Context::from_waker(std::task::Waker::noop());
        let readable = std::pin::pin!(tokio::task::unconstrained(self.io.readable()));
        match readable.poll(&mut nobody) {
            Poll::Ready(Ok(guard)) => Some(guard.ready().is_read_closed()),
            _ => None,
        }
    }

    /// For after a read which came back short, and so took all there was: whether the end of the peer's side has
    /// been heard of, which is taken here without another read, as C takes it (`raw_sock_to_buf`). Without TLS.
    pub fn take_heard_end(&mut self) -> bool {
        let ended = self.tls.is_none() && self.heard() == Some(true);
        if ended {
            self.linger_risk = false;
            self.note(event::SHUTR);
        }
        ended
    }

    /// Before a close, as `sock_drain()`: an end of the peer which has been heard of makes it a close in good
    /// order without a read, what else has been heard of is read off, and a socket which is not ready is not asked.
    /// TLS is asked in any case, which may hold what the socket no longer has.
    pub fn drain_before_close(&mut self) {
        if self.tls.is_none() {
            match self.heard() {
                None => return,
                Some(true) => {
                    self.linger_risk = false;
                    return;
                }
                Some(false) => {}
            }
        }
        let mut scratch = [0; 1024];
        for _ in 0..8 {
            match self.try_read(&mut scratch) {
                Ok(n) if n > 0 => {}
                _ => break,
            }
        }
    }

    /// For who wants to know its address only if something asks.
    pub fn local_end(&self) -> LocalEnd {
        LocalEnd(Arc::downgrade(&self.io))
    }

    /// [`Transport::is_quiet`], asked of the system also where the runtime has
    /// heard nothing: for who comes without the sockets having been looked at
    /// since the peer may have closed.
    pub fn is_quiet_now(&mut self) -> bool {
        match self.tls {
            // TLS asks in any case.
            Some(_) => self.is_quiet(),
            None => self.asked_quiet(),
        }
    }

    /// Before a close: takes note of an end of the peer which is there unread,
    /// for those who ask the connection's [`Probe`], as C's read of a message
    /// meets it. True if there is one. Nothing is asked where there is no
    /// probe, or of TLS.
    pub fn note_waiting_end(&mut self) -> bool {
        // Behind a read which has failed there is no end to take note of.
        let failed = |ending: &Arc<Ending>| ending.events.get().has(event::RCV_ERR);
        if self.alive.as_ref().is_none_or(failed) || self.tls.is_some() {
            return false;
        }
        let mut byte = [std::mem::MaybeUninit::uninit()];
        let ended = matches!(self.socket().peek(&mut byte), Ok(0));
        if ended {
            self.note(event::SHUTR);
        }
        ended
    }

    fn asked_quiet(&self) -> bool {
        let mut byte = [std::mem::MaybeUninit::uninit()];
        matches!(
            self.socket().peek(&mut byte),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock
        )
    }

    /// Whether the peer of an idle connection over TLS has already closed it
    /// or sent data: what [`Transport::poll_disturbed`] is not told of, as TLS
    /// may hold it. False without TLS.
    pub fn disturbed_already(&mut self) -> bool {
        self.tls.is_some() && !self.is_quiet()
    }

    /// Ready once the peer of an idle connection closes it or sends data,
    /// which is lost with it. A peer which has closed is closed to and not
    /// reset, as one whose end has been read (`conn_sock_read0`). Ask
    /// [`Transport::disturbed_already`] first.
    pub fn poll_disturbed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let fd = self.as_raw_fd();
        loop {
            let Ok(mut guard) = ready!(self.io.poll_read_ready(cx)) else {
                return Poll::Ready(());
            };
            let read = match &mut self.tls {
                Some(tls) => tls.try_read(guard.get_inner(), &mut [0]),
                None => recv(fd, &mut [0], MsgFlags::MSG_PEEK).map_err(io::Error::from),
            };
            match read {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Ok(0) => {
                    drop(guard);
                    self.linger_risk = false;
                    return Poll::Ready(());
                }
                _ => return Poll::Ready(()),
            }
        }
    }

    /// For the options rules set on the socket, which is only for as long as
    /// this transport is open.
    pub fn options(&self) -> SocketOptions {
        SocketOptions {
            fd: self.as_raw_fd(),
            inet: self.inet,
        }
    }

    /// A way to ask the system about the connection for as long as it is
    /// open, on whatever thread.
    pub fn probe(&mut self) -> Probe {
        let options = self.options();
        let ending = self.alive.get_or_insert_default().clone();
        self.note_tls();
        Probe { options, ending }
    }

    /// What `silent-drop` does to a socket which stays in use: it is put in
    /// repair mode where `ttl` is 0 and that is allowed, which is then true and
    /// nothing leaves it any more, or else its packets live `ttl` hops.
    pub fn mute(&mut self, ttl: u8) -> bool {
        let fd = self.as_raw_fd();
        if !self.inet {
            return false;
        }
        if repair(fd, ttl) {
            self.linger_risk = false;
            return true;
        }
        let socket = SockRef::from(self.socket());
        let hops = u32::from(ttl.max(1));
        match socket.local_addr().ok().and_then(|a| a.as_socket()) {
            Some(address) if address.is_ipv4() => {
                let _ = socket.set_ttl_v4(hops);
            }
            Some(_) => {
                let _ = socket.set_unicast_hops_v6(hops);
            }
            None => {}
        }
        self.linger_risk = true;
        false
    }

    /// `silent-drop`: closes without the peer learning of it. With a `ttl` of
    /// 0 the socket is put into repair mode, which needs privileges; else, or
    /// failing that, the reset it sends lives for `ttl` hops.
    pub fn silent_drop(mut self, ttl: u8) {
        self.mute(ttl);
    }

    /// Waits until there is something to read, or the peer has closed.
    pub async fn readable(&mut self) -> io::Result<()> {
        if self.tls.as_mut().is_some_and(|tls| tls.readable_now()) {
            return Ok(());
        }
        self.io.readable().await?.retain_ready();
        Ok(())
    }

    /// Waits until the socket has failed, which a reset still does to one
    /// whose peer has closed its side.
    pub async fn failed(&self) -> io::Result<()> {
        self.io
            .polled()?
            .ready(Interest::ERROR)
            .await?
            .retain_ready();
        Ok(())
    }

    /// Waits until there is room to write.
    pub async fn writable(&self) -> io::Result<()> {
        self.io.writable().await?.retain_ready();
        Ok(())
    }

    /// Waits for a connection which is being made, and gives the error it has
    /// failed with. The system is only asked where it has reported one.
    pub(crate) async fn connected(&self) -> io::Result<Option<io::Error>> {
        let mut ready = self.io.writable().await?;
        let failed = ready.ready().is_write_closed();
        ready.retain_ready();
        if failed {
            self.socket().take_error()
        } else {
            Ok(None)
        }
    }

    /// Looks at what has arrived without taking it, waiting for at least one
    /// byte or the end of the stream.
    pub async fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        let fd = self.as_raw_fd();
        self.io
            .async_io(Interest::READABLE, |_| {
                Ok(recv(fd, buf, MsgFlags::MSG_PEEK)?)
            })
            .await
    }

    /// Waits until all of `buf` can be looked at, which it returns the length
    /// of; 0 if the peer closed first. What has come of a part stays, and only
    /// more of it, or the end, is looked at again.
    pub async fn peek_whole(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let fd = self.as_raw_fd();
        loop {
            let mut ready = self.io.readable().await?;
            match recv(fd, buf, MsgFlags::MSG_PEEK) {
                Ok(n) if n == 0 || n == buf.len() => return Ok(n),
                // No more can come, and the end is not one of what is there:
                // only the caller's time ends this.
                Ok(_) if ready.ready().is_read_closed() => std::future::pending().await,
                Ok(_) | Err(Errno::EAGAIN) => ready.clear_ready(),
                Err(Errno::EINTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// One `send()`. `more` announces that data follows (`MSG_MORE`).
    pub fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
        more: bool,
    ) -> Poll<io::Result<usize>> {
        let sent = if let Some(tls) = &mut self.tls {
            let written = tls.poll_write(cx, &self.io, buf, more);
            self.note_blocked(match &written {
                Poll::Pending => true,
                Poll::Ready(written) => written.as_ref().is_ok_and(|&n| n < buf.len()),
            });
            let written = ready!(written);
            if let Err(error) = &written {
                self.keep_errno(error);
            }
            written?
        } else {
            let flags = libc::MSG_NOSIGNAL | if more { libc::MSG_MORE } else { 0 };
            let mut unwaited = std::mem::take(&mut self.unwritten);
            loop {
                // The poller says nothing of a connection before it was asked to, so the first write is tried
                // as it is, as C does.
                if std::mem::take(&mut unwaited) {
                    match self.socket().send_with_flags(buf, flags) {
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            self.note_blocked(true);
                        }
                        result => break self.note_sent(result, buf.len())?,
                    }
                }
                let mut guard = ready!(self.io.poll_write_ready(cx))?;
                match guard.try_io(|io| io.get_ref().send_with_flags(buf, flags)) {
                    Ok(result) => break self.note_sent(result, buf.len())?,
                    Err(_would_block) => self.note_blocked(true),
                }
            }
        };
        if let Some(meter) = &self.meter {
            meter.sent(sent);
        }
        Poll::Ready(Ok(sent))
    }

    fn note_sent(&self, result: io::Result<usize>, asked: usize) -> io::Result<usize> {
        match &result {
            Ok(sent) => {
                self.note_blocked(*sent < asked);
                meter::count_sent(*sent);
            }
            Err(error) => {
                self.keep_errno(error);
                self.note(event::SND_ERR);
            }
        }
        result
    }

    /// A write which took less than it was given, or nothing, waits to write until one takes all.
    fn note_blocked(&self, blocked: bool) {
        Notes::set(self.as_raw_fd(), Notes::WRITE_BLOCKED, blocked);
    }

    /// A read which filled its room leaves the socket ready: there may be more.
    fn note_full(&self, full: bool) {
        Notes::set(self.as_raw_fd(), Notes::READ_FULL, full);
    }

    /// Asks the runtime about the socket now, for a connection which will be waited on. Its events then come in
    /// the order in which they happen: the end of a connection which a client closes is seen before the next
    /// connection of that client, which a registration made at the wait can be too late for.
    ///
    /// Its first write then waits for the poller, by which time HTTP/2 has its answer to go with its settings.
    pub fn register(&mut self) {
        self.unwritten = false;
        // A failure shows at the wait.
        let _ = self.io.polled();
    }

    /// The first read waits for the poller too: C asks nothing of a check's connection which is not ready, and so
    /// has heard of an end which came with the first bytes when it reads them.
    pub fn read_when_ready(&mut self) {
        self.fresh = false;
    }

    /// Reads what has already arrived, without waiting: `WouldBlock` if there
    /// is nothing.
    pub fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let result = match &mut self.tls {
            Some(tls) => tls.try_read(self.io.get_ref(), buf),
            None => self.socket().read(buf),
        };
        self.note_missed(&result);
        self.note_read(&result, *result.as_ref().unwrap_or(&1));
        let read = result?;
        if read == 0 {
            self.linger_risk = false;
        }
        if self.tls.is_none() {
            self.note_full(read != 0 && read == buf.len());
        }
        self.count_received(read);
        Ok(read)
    }

    /// [`Transport::try_read`] onto the end of `out`, at most `room` bytes,
    /// which are not zeroed first except over TLS.
    pub fn try_append(&mut self, out: &mut Vec<u8>, room: usize) -> io::Result<usize> {
        let have = out.len();
        if self.tls.is_some() {
            out.resize(have + room, 0);
            let result = self.try_read(&mut out[have..]);
            out.truncate(have + *result.as_ref().unwrap_or(&0));
            return result;
        }
        out.reserve(room);
        let read = self.try_receive(&mut out.spare_capacity_mut()[..room])?;
        // SAFETY: the system has written the first `read` bytes of the spare
        // capacity.
        unsafe { out.set_len(have + read) };
        Ok(read)
    }

    /// [`Transport::try_read`] without TLS into memory which need not be
    /// written before.
    fn try_receive(&mut self, room: &mut [std::mem::MaybeUninit<u8>]) -> io::Result<usize> {
        let asked = room.len();
        let result = self.socket().recv(room);
        self.note_missed(&result);
        self.note_read(&result, *result.as_ref().unwrap_or(&1));
        self.note_full(matches!(result, Ok(n) if n != 0 && n == asked));
        let read = result?;
        if read == 0 {
            self.linger_risk = false;
        }
        self.count_received(read);
        Ok(read)
    }

    /// Notes an event of the socket (`raw_sock.c`). The side is that of
    /// whoever reads the log, which [`Probe::events`] leaves to it.
    fn note(&self, event: u8) {
        if let Some(ending) = &self.alive
            // Nothing is sent once a read has failed (`CO_FL_ERROR`).
            && !(event == event::SND_ERR && ending.events.get().has(event::RCV_ERR))
        {
            ending.events.report(Place::Fd, false, event);
            // `ssl_sock` notes the end and the error which the socket under
            // it had.
            if self.tls.is_some() && matches!(event, event::SHUTR | event::RCV_ERR) {
                ending.events.report(Place::Transport, false, event);
            }
        }
    }

    /// Keeps why a read or a write failed, for [`Probe::errno`].
    fn keep_errno(&self, error: &io::Error) {
        if let (Some(ending), Some(errno)) = (&self.alive, error.raw_os_error())
            && error.kind() != io::ErrorKind::WouldBlock
        {
            let kept = &ending.errno;
            let _ = kept.compare_exchange(0, errno, Ordering::Relaxed, Ordering::Relaxed);
        }
    }

    fn note_read<T>(&self, result: &io::Result<T>, read: usize) {
        if let Err(error) = result {
            self.keep_errno(error);
        }
        match result {
            Ok(_) if read == 0 => self.note(event::SHUTR),
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => self.note(event::RCV_ERR),
            _ => {}
        }
    }

    fn count_received(&self, bytes: usize) {
        if let Some(meter) = &self.meter {
            meter.received(bytes);
        }
    }

    /// Half-closes the sending side.
    pub fn shutdown_write(&mut self) -> io::Result<()> {
        self.close_notify();
        if self.silent {
            return Ok(());
        }
        self.socket().shutdown(Shutdown::Write)
    }

    /// The FIN alone, also where shutdowns are silenced.
    pub fn send_fin(&self) {
        let _ = self.socket().shutdown(Shutdown::Write);
    }

    /// Half-closes the receiving side.
    pub fn shutdown_read(&self) -> io::Result<()> {
        self.socket().shutdown(Shutdown::Read)
    }
}

impl AsFd for Transport {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket().as_fd()
    }
}

/// Our end of a connection, which does not keep it open.
#[derive(Debug, Clone)]
pub struct LocalEnd(Weak<Fd>);

impl LocalEnd {
    /// `getsockname()`, while the connection is open.
    pub fn address(&self) -> Option<std::net::SocketAddr> {
        let io = self.0.upgrade()?;
        from_sockaddr(&io.get_ref().local_addr().ok()?).inet()
    }
}

impl AsRawFd for Transport {
    fn as_raw_fd(&self) -> RawFd {
        self.socket().as_raw_fd()
    }
}

impl AsyncRead for Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // A read of nothing asks whether there may be something to read, which
        // the runtime knows without asking the system. What TLS holds, or the
        // first read, is found by reading alone.
        if buf.remaining() == 0 {
            if self.tls.is_none() && !self.fresh {
                ready!(self.io.poll_read_ready(cx))?.retain_ready();
            }
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        if let Some(tls) = &mut this.tls {
            let before = buf.filled().len();
            let result = ready!(tls.poll_read(cx, &this.io, buf));
            let read = buf.filled().len() - before;
            this.note_read(&result, read);
            result?;
            if read == 0 {
                this.linger_risk = false;
            }
            this.count_received(read);
            return Poll::Ready(Ok(()));
        }
        // The reference reads a connection once before it asks the poller, so
        // that a close which came with the first bytes is not seen yet.
        if std::mem::take(&mut this.fresh) {
            match receive(this.io.get_ref(), buf) {
                Ok(n) => {
                    if n == 0 {
                        this.linger_risk = false;
                        this.read_all = true;
                        this.note(event::SHUTR);
                    }
                    this.count_received(n);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    this.keep_errno(&error);
                    this.note(event::RCV_ERR);
                    return Poll::Ready(Err(error));
                }
            }
        }
        let read = loop {
            let mut guard = ready!(this.io.poll_read_ready(cx))?;
            let asked = buf.remaining();
            match guard.try_io(|io| receive(io.get_ref(), buf)) {
                Ok(result) => {
                    this.note_full(matches!(result, Ok(n) if n != 0 && n == asked));
                    // A short read has taken all there was. Whether the peer
                    // has closed since is for the next event to say, as in
                    // the reference; one already reported stays.
                    if result.as_ref().is_ok_and(|&n| n != 0 && n < asked) {
                        guard.clear_ready();
                    }
                    if let Err(error) = &result {
                        self.keep_errno(error);
                        self.note(event::RCV_ERR);
                    }
                    break result?;
                }
                Err(_would_block) => {
                    this.note_full(false);
                    continue;
                }
            }
        };
        if read == 0 {
            // The peer closed first, so there is no risk in closing normally.
            self.linger_risk = false;
            self.read_all = true;
            self.note(event::SHUTR);
        }
        self.note_polled();
        self.count_received(read);
        Poll::Ready(Ok(()))
    }
}

/// Reads into the unfilled room of `buf` without zeroing it first, and
/// counts what came as filled.
fn receive(socket: &Socket, buf: &mut ReadBuf<'_>) -> io::Result<usize> {
    // SAFETY: `recv` writes to the slice and never de-initialises a byte of
    // it.
    let n = socket.recv(unsafe { buf.unfilled_mut() })?;
    // SAFETY: the system has written the first `n` bytes.
    unsafe { buf.assume_init(n) };
    buf.advance(n);
    Ok(n)
}

impl AsyncWrite for Transport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let more = self
            .more
            .as_ref()
            .is_some_and(|m| m.load(Ordering::Relaxed));
        self.poll_send(cx, buf, more)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Half-closes the sending side.
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close_notify();
        // No FIN goes before the reset to a peer which has closed
        // (`conn_sock_shutw`).
        if self.silent || self.nolinger && self.read_all {
            return Poll::Ready(Ok(()));
        }
        match self.socket().shutdown(Shutdown::Write) {
            Err(e) if e.kind() != io::ErrorKind::NotConnected => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(())),
        }
    }
}

/// Set where nothing can ask what `TCP_INFO` said of a connection which is over.
static TCP_INFO_UNASKED: AtomicBool = AtomicBool::new(false);

/// Spares each connection which closes the question to the system.
pub fn leave_tcp_info_unasked() {
    TCP_INFO_UNASKED.store(true, Ordering::Relaxed);
}

thread_local! {
    static RESET_DROPPED: Cell<bool> = const { Cell::new(false) };
    static LEAVING: Cell<bool> = const { Cell::new(false) };
    static HELD: RefCell<Option<Vec<Dropped>>> = const { RefCell::new(None) };
}

/// What of a dropped [`Transport`] keeps its connection open.
type Dropped = (Arc<Fd>, Option<PortLease>);

/// While this lives, the connections its thread drops stay open until what
/// [`HoldDropped::take`] gives is dropped: for what has to be done between the end of
/// their owner and their close.
pub struct HoldDropped(PhantomData<*const ()>);

/// The connections [`HoldDropped`] has kept open. Dropping it closes them.
pub struct Held(#[expect(dead_code, reason = "held to be dropped")] Vec<Dropped>);

impl HoldDropped {
    #[allow(clippy::new_without_default)]
    pub fn new() -> HoldDropped {
        HELD.set(Some(Vec::new()));
        HoldDropped(PhantomData)
    }

    pub fn take(self) -> Held {
        Held(HELD.take().unwrap_or_default())
    }
}

impl Drop for HoldDropped {
    fn drop(&mut self) {
        drop(HELD.take());
    }
}

/// The thread is done, and what it still holds goes with it: no server is told,
/// as C leaves the connections of a process which ends to the system.
pub fn leave_unannounced() {
    LEAVING.set(true);
}

/// While this lives, the connections its thread drops are reset: for what is
/// inside a task which is given up as a whole.
pub struct ResetDropped(PhantomData<*const ()>);

impl ResetDropped {
    #[allow(clippy::new_without_default)]
    pub fn new() -> ResetDropped {
        RESET_DROPPED.set(true);
        ResetDropped(PhantomData)
    }
}

impl Drop for ResetDropped {
    fn drop(&mut self) {
        RESET_DROPPED.set(false);
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        // A server is told of the close, however its connection ends while the
        // thread goes on.
        if !self.unannounced && !LEAVING.get() && self.tls.as_deref().is_some_and(Layer::is_client)
        {
            self.close_notify();
        }
        if self.linger_risk || RESET_DROPPED.get() {
            let _ = sys::set_linger(self.as_raw_fd(), 1, 0);
        }
        // The descriptor is closed after this. Where no probe is left, nobody asks.
        if let Some(ending) = &self.alive
            && Arc::strong_count(ending) > 1
        {
            let asked = !TCP_INFO_UNASKED.load(Ordering::Relaxed);
            ending.keep(asked.then(|| self.options().tcp_info()).flatten());
        }
        // Not there any more once the thread's own values go.
        let _ = HELD.try_with(|held| {
            if let Some(held) = held.borrow_mut().as_mut() {
                held.push((self.io.clone(), self._port.take()));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    use tokio::io::AsyncReadExt as _;

    use super::*;

    fn pair() -> (Transport, UnixStream) {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        ours.set_nonblocking(true).expect("nonblocking");
        let transport = Transport::new(Socket::from(OwnedFd::from(ours)), false);
        (transport.expect("registered"), theirs)
    }

    #[tokio::test]
    async fn input_which_was_there_at_once_says_nothing_of_the_poller() {
        let (mut transport, mut peer) = pair();
        peer.write_all(b"a").expect("written");
        let mut got = [0; 8];
        assert_eq!(transport.read(&mut got).await.expect("read"), 1);
        assert!(!fd_notes(transport.as_raw_fd()).polled_in);
        // The next has to be waited for.
        let (read, ()) = tokio::join!(transport.read(&mut got), async {
            tokio::task::yield_now().await;
            peer.write_all(b"b").expect("written");
        });
        assert_eq!(read.expect("read"), 1);
        assert!(fd_notes(transport.as_raw_fd()).polled_in);
        // It stays with the connection on another runtime.
        let fd = transport.as_raw_fd();
        let moved = transport.detach().attach().expect("attached");
        assert!(fd_notes(fd).polled_in && moved.as_raw_fd() == fd);
    }

    #[tokio::test]
    async fn a_read_which_found_nothing_says_that_input_was_waited_for() {
        let (mut transport, mut peer) = pair();
        let mut got = [0; 8];
        assert!(transport.try_read(&mut got).is_err());
        peer.write_all(b"a").expect("written");
        transport.readable().await.expect("readable");
        assert_eq!(transport.try_read(&mut got).expect("read"), 1);
        assert!(fd_notes(transport.as_raw_fd()).polled_in);
    }

    #[tokio::test]
    async fn an_accepted_connection_is_registered_when_it_first_has_to_wait() {
        let (ours, mut peer) = UnixStream::pair().expect("pair");
        ours.set_nonblocking(true).expect("nonblocking");
        let mut transport = Transport::accepted(Socket::from(OwnedFd::from(ours)), false);
        peer.write_all(b"a").expect("written");
        let mut got = [0; 8];
        assert_eq!(transport.read(&mut got).await.expect("read"), 1);
        poll_fn(|cx| transport.poll_send(cx, b"b", false))
            .await
            .expect("sent");
        assert!(!transport.io.is_registered());
        // One moved to another thread before that is still not.
        let mut transport = transport.detach().attach().expect("attached");
        assert!(!transport.io.is_registered());
        let (read, ()) = tokio::join!(transport.read(&mut got), async {
            tokio::task::yield_now().await;
            peer.write_all(b"c").expect("written");
        });
        assert_eq!(read.expect("read"), 1);
        assert!(transport.io.is_registered());
    }

    #[tokio::test]
    async fn a_write_which_finds_no_room_and_a_read_which_fills_its_room_are_noted() {
        let (mut transport, mut peer) = pair();
        let fd = transport.as_raw_fd();
        let data = [0; 65536];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        transport.writable().await.expect("writable");
        while transport.poll_send(&mut cx, &data, false).is_ready() {}
        assert!(fd_notes(fd).write_blocked);
        peer.write_all(b"ab").expect("written");
        transport.readable().await.expect("readable");
        let mut got = [0; 1];
        assert_eq!(transport.try_read(&mut got).expect("read"), 1);
        assert!(fd_notes(fd).read_full);
        let mut got = [0; 8];
        assert_eq!(transport.try_read(&mut got).expect("read"), 1);
        assert!(!fd_notes(fd).read_full);
    }

    #[tokio::test]
    async fn an_end_which_came_with_the_data_is_taken_without_a_read() {
        let (mut transport, mut peer) = pair();
        transport.set_linger_risk(true);
        transport.read_when_ready();
        // Nothing has been heard of yet: the drain asks nothing.
        transport.drain_before_close();
        assert!(transport.linger_risk() && !fd_notes(transport.as_raw_fd()).polled_in);
        peer.write_all(b"a").expect("written");
        peer.shutdown(std::net::Shutdown::Write).expect("shut");
        let mut got = [0; 8];
        assert_eq!(transport.read(&mut got).await.expect("read"), 1);
        assert!(transport.take_heard_end());
        assert!(!transport.linger_risk());
    }

    #[tokio::test]
    async fn a_peer_which_goes_on_has_no_end_to_take() {
        let (mut transport, mut peer) = pair();
        transport.set_linger_risk(true);
        transport.read_when_ready();
        peer.write_all(b"a").expect("written");
        let mut got = [0; 8];
        assert_eq!(transport.read(&mut got).await.expect("read"), 1);
        assert!(!transport.take_heard_end());
        transport.drain_before_close();
        assert!(transport.linger_risk());
    }
}
