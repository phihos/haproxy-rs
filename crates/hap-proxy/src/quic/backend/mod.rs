//! QUIC to servers: one connection carries the requests of many clients, each
//! on a stream of its own, and HTTP/3 is what they speak. A task moves its
//! datagrams; the streams of the proxy use it through a [`Handle`]. The lists
//! it is found in are those of every multiplexed connection
//! ([`crate::server::mux`]).
//! C: proto_quic.c: quic_connect_server; quic_conn.c: qc_new_conn; mux_quic.c,
//! the backend side; h3.c

mod host;
mod qmux;
mod shown;
mod stream;

use super::conn::{Origin, Traced};
use super::show::{self, List, Membership, MuxView, View};
use super::stats::{Account, Totals};
use crate::session::MuxFacts;
use crate::trace::quic::{h3 as h3trace, qcm};
use hap_sample::ConnInfo;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use crate::runtime::timer::sleep_until;
use hap_core::freq::tick;
use hap_http::h3::{self, Code, Outcome};
use hap_http::message::Message;
use hap_net::{ConnectOptions, Datagrams, Transcript};
use hap_quic::connection::{
    Config, Connect, Connection, Event, Phase, State as Handshake, Streams,
};
use hap_quic::recovery::{self, Algorithm, Settings};
use hap_quic::streams::{Event as StreamEvent, Mux, Settings as MuxSettings};
use hap_quic::transport_params::{LocalSettings, TransportParameters};
use hap_quic::{Cid, ConnectionError, Side, Version};
use hap_tls::connection::random_bytes;
use tokio::sync::Notify;
use tokio::task::{spawn_local, yield_now};
use tokio::time::Instant;

pub(crate) use qmux::{connect as connect_qmux, speaks as speaks_qmux};
pub use stream::Handle;

use super::conn::{now, transmit};
use super::qmux::Wire;
use super::{DATAGRAM_LIMIT, OWN_BURST, tx_memory};
use crate::filters::load;
use crate::runtime::{Shared, ThreadInfo};
use crate::server::Failure;
use crate::server::idle::{self, Claim, Lease, Place};
use crate::server::millis;
use crate::server::mux::{self, Listing, Multiplexed, Server};
use crate::server::tls::Attempt;

pub(crate) type Link = Rc<RefCell<Conn>>;

/// A token, and the revision of the server which gave it.
type Token = (u32, Vec<u8>);

thread_local! {
    /// The token each server has given for the next connection to it
    /// (`srv->per_thr[].quic_retry_token`): one for a server.
    static TOKENS: RefCell<HashMap<(usize, usize), Token>> = RefCell::default();
}

/// Tells the server of `place` from one which was deleted from the same slot.
fn revision(shared: &Shared, place: Place) -> u32 {
    let server = &shared.states[place.backend].servers[place.server];
    server.revision.load(Relaxed)
}

/// What is kept of one stream.
struct Exchange {
    rx: h3::Stream,
    /// What has been decoded and not taken yet.
    message: Message,
    /// Data which did not fit into the message it was taken for.
    left: Vec<u8>,
    /// A [`Handle`] has it.
    held: bool,
    /// The head of an HTTP/0.9 response is made.
    began: bool,
    /// The end of the response has been decoded.
    ended: bool,
    /// The response could not be decoded, and the stream was given up.
    failed: bool,
    /// The server's RESET_STREAM.
    reset: bool,
    /// The server's STOP_SENDING.
    stopped: bool,
    /// Its code (`abort_info`).
    abort: Option<u64>,
    /// Told when there is more of the response, or none will come.
    readable: Arc<Notify>,
    /// Told when the request can go on, or never will.
    writable: Arc<Notify>,
}

impl Exchange {
    fn new(rx: h3::Stream, capacity: usize, held: bool) -> Exchange {
        Exchange {
            rx,
            message: Message::new(capacity),
            left: Vec::new(),
            held,
            began: false,
            ended: false,
            failed: false,
            reset: false,
            stopped: false,
            abort: None,
            readable: Arc::default(),
            writable: Arc::default(),
        }
    }

    fn wake(&self) {
        self.readable.notify_one();
        self.writable.notify_one();
    }
}

/// A connection to a server as its task and the streams which use it share it.
pub(crate) struct Conn {
    /// What the traces need of it, and what they would be made from.
    tracing: Traced,
    origin: Origin,
    shared: Arc<Shared>,
    /// How far HTTP has come (`qcm::APP_*`).
    app_state: u8,
    /// What carries the streams.
    quic: Wire<host::Host>,
    /// To ask the system about a TCP connection (`bc_rtt`).
    probe: Option<hap_net::Probe>,
    h3: h3::Connection,
    /// The streams carry HTTP/0.9, and `h3` says nothing (`hq_interop_ops`).
    hq: bool,
    /// By stream ID. A held one is removed by [`Handle`]'s drop, one of the
    /// server's own once the mux has forgotten it ([`Conn::forget_freed`]).
    streams: HashMap<u64, Exchange>,
    listing: Listing,
    /// Streams of the proxy which use it (`nb_hreq`).
    attached: usize,
    /// Streams it has had (`tot_sc`).
    stream_count: u32,
    /// `max-reuse`
    max_reuse: i32,
    /// `tune.quic.be.stream.max-concurrent`
    max_concurrent: usize,
    /// Room for one message.
    capacity: usize,
    /// The statistics of the server's backend, and what a QUIC connection adds to them.
    totals: Arc<Totals>,
    account: Option<Account>,
    wake: Rc<Notify>,
    /// The connection is over: nothing more arrives or leaves.
    gone: bool,
    /// The connection is to be closed with this error of HTTP/3.
    closing: Option<Code>,
    /// It ends without a word.
    silent: bool,
    /// A GOAWAY of ours is out.
    shutting: bool,
    /// It is to be closed by the transport, with no error and nothing of the
    /// streams said ([`Hangup`]).
    bare: bool,
    /// The server has closed it with an alert of TLS (`CRYPTO_ERROR`).
    alerted: bool,
    out: Vec<Vec<u8>>,
    pace: Option<Instant>,
    /// The pacer's wait which nothing but time ends.
    held: Option<Instant>,
    /// The datagrams of the last turn the pacer counted, for `show quic`.
    paced: usize,
    /// [`Mux::freed`] when the streams were last looked at.
    freed: u64,
    /// When something last happened, for `timeout server`.
    active: Instant,
}

impl Drop for Conn {
    /// The lines of `qcc_release()`.
    fn drop(&mut self) {
        // A connection which HTTP was never started on has no mux in C.
        if let Some(tracing) = &self.tracing
            && self.app_state != qcm::APP_NULL
        {
            let mux = self.quic.streams();
            mux.tell_release();
            tracing.say(mux, qcm::APP_RELEASED, None);
            tracing.say(mux, qcm::RELEASE, None);
        }
    }
}

impl Conn {
    /// Whether further streams may ever be opened (`qcc_be_is_reusable`).
    fn reusable(&self) -> bool {
        self.quic.is_open()
            && !self.gone
            && self.closing.is_none()
            && !self.shutting
            && self.h3.goaway_received().is_none()
            && !self.listing.closed
            && !(self.max_reuse >= 0 && self.stream_count > self.max_reuse as u32)
    }

    /// `qcm_avail_streams()`
    fn avail(&self) -> u32 {
        if !self.reusable() {
            return 0;
        }
        let free = self.max_concurrent.saturating_sub(self.attached);
        let free = (self.quic.streams_ref().openable()).min(free as u64) as u32;
        if free > 1 && self.max_reuse >= 0 && self.stream_count == self.max_reuse as u32 {
            return 1;
        }
        free
    }

    /// Has `quic`, `h3` and `mux` tell what they do while their sources are
    /// on, and keeps what that needs only so long.
    #[cold]
    #[inline(never)]
    fn watch(&mut self) {
        if !crate::trace::quic::wanted(&self.shared) {
            self.tracing = None;
            self.quic.streams().watch(None);
            self.h3.watch(None);
            if let Some(quic) = self.quic.quic() {
                quic.watch(None);
            }
            return;
        }
        if self.tracing.is_none() {
            let tracing = self.origin.tracing(&self.shared);
            let facts = &tracing.facts;
            facts.state.set(if self.shutting {
                qcm::APP_SHUT
            } else {
                self.app_state
            });
            facts.attached.set(self.attached as u32);
            let held = self.streams.iter().filter(|(_, s)| s.held);
            facts.sessions.borrow_mut().extend(held.map(|(&id, _)| id));
            self.tracing = Some(tracing);
        }
        let Some(tracing) = &self.tracing else {
            return;
        };
        tracing.watch(self.quic.streams());
        let on = h3trace::on(&self.shared);
        if on != self.h3.watched() {
            let watch = on.then(|| h3trace::watch(&self.shared, tracing.ids));
            self.h3.watch(watch);
        }
        if let Some(quic) = self.quic.quic() {
            tracing.watch_transport(quic);
        }
    }

    /// Writes what `line` says of the stream `id` while `h3` is on.
    #[inline]
    pub(super) fn trace_h3(&self, id: u64, line: impl FnOnce(&Shared, h3trace::About)) {
        if let Some(tracing) = &self.tracing {
            tracing.h3(line, Some(id));
        }
    }

    /// Acts on what the transport has to tell of the streams.
    fn process(&mut self) -> Result<(), Code> {
        if self.tracing.is_some() || crate::trace::quic::wanted(&self.shared) {
            self.watch();
        }
        while let Some(event) = self.quic.streams().poll_event() {
            self.active = Instant::now();
            match event {
                StreamEvent::Opened(id) => {
                    // A server may open unidirectional streams only, which
                    // the mux sees to.
                    let (rx, _) = self.h3.open(id);
                    self.streams.insert(id, Exchange::new(rx, 0, false));
                    self.receive(id)?;
                }
                StreamEvent::Readable(id) => self.receive(id)?,
                StreamEvent::Writable(id) => {
                    if let Some(stream) = self.streams.get(&id) {
                        stream.writable.notify_one();
                    }
                }
                StreamEvent::Reset { id, .. } => {
                    self.receive(id)?;
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.reset = true;
                        stream.wake();
                    }
                }
                StreamEvent::StopSending { id, code } => {
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.stopped = true;
                        stream.abort.get_or_insert(code);
                        stream.wake();
                    }
                }
            }
        }
        self.quic.streams().process();
        self.forget_freed();
        Ok(())
    }

    /// Drops what is kept of the server's streams which the mux has forgotten
    /// (`qcs_free()`).
    fn forget_freed(&mut self) {
        let mux = self.quic.streams();
        if mux.freed() == self.freed {
            return;
        }
        self.freed = mux.freed();
        self.streams.retain(|&id, s| s.held || mux.has(id));
    }

    /// Decodes what has arrived on `id`, as far as there is room for it
    /// (`qcc_decode_qcs()`).
    fn receive(&mut self, id: u64) -> Result<(), Code> {
        let mux = self.quic.streams();
        let Some(stream) = self.streams.get_mut(&id) else {
            // The request is over: what still comes is dropped.
            while let Some(length) = mux.read(id).map(|(data, _)| data.len()) {
                if length == 0 {
                    break;
                }
                mux.consume(id, length);
            }
            return Ok(());
        };
        if self.hq {
            // The server's own streams carry nothing.
            if id & 2 != 0 {
                while let Some(length) = mux.read(id).map(|(data, _)| data.len()) {
                    if length == 0 {
                        break;
                    }
                    mux.consume(id, length);
                }
            } else {
                while !stream.ended {
                    let Some((data, fin)) = mux.read(id) else {
                        break;
                    };
                    if data.is_empty() && !fin {
                        break;
                    }
                    let length = data.len();
                    let consumed =
                        super::hq::response(data, fin, &mut stream.began, &mut stream.message);
                    mux.consume(id, consumed);
                    if fin && consumed == length {
                        stream.ended = true;
                    } else if consumed == 0 {
                        // Any byte is of use: there is no room.
                        break;
                    }
                }
            }
            stream.readable.notify_one();
            return Ok(());
        }
        let totals = self.totals.clone();
        let mut given_up = None;
        let before = stream.ended;
        while !stream.ended {
            let Some((data, fin)) = mux.read(id) else {
                break;
            };
            if data.is_empty() && !fin {
                break;
            }
            let length = data.len();
            let received =
                self.h3
                    .receive(&mut stream.rx, data, fin, &mut stream.message, &totals.h3);
            mux.consume(id, received.consumed);
            match received.outcome {
                Outcome::Head => {}
                Outcome::More => {
                    if fin && received.consumed == length {
                        stream.ended = true;
                    } else if received.consumed == 0 && !(length > 0 && mux.need_more(id)) {
                        break;
                    }
                }
                Outcome::Full => break,
                Outcome::Reset(code) => {
                    given_up = Some(code);
                    break;
                }
                Outcome::StopReading(code) => {
                    mux.stop_sending(id, code.0);
                    break;
                }
                Outcome::Close(code) => return Err(code),
            }
        }
        // The end of a response which a task reads.
        if !before
            && stream.ended
            && let Some(tracing) = &self.tracing
        {
            tracing.say(mux, qcm::REPORT_EOI, Some(id));
        }
        if let Some(code) = given_up {
            mux.stop_sending(id, code.0);
            mux.reset(id, code.0);
            stream.failed = true;
            stream.writable.notify_one();
        }
        stream.readable.notify_one();
        Ok(())
    }

    /// Tells the streams that nothing more will happen.
    fn abandon(&mut self) {
        self.gone = true;
        self.listing.closed = true;
        for stream in self.streams.values() {
            stream.wake();
        }
    }

    /// Says goodbye and closes (`qcc_app_shutdown()`, `qcc_release()`).
    fn shut_down(&mut self, control: u64) {
        if std::mem::replace(&mut self.shutting, true) {
            return;
        }
        if let Some(tracing) = &self.tracing {
            tracing.say(self.quic.streams(), qcm::GRACEFUL, None);
        }
        if let Some(goaway) = self.h3.goaway() {
            self.quic.streams().write(control, &goaway, false);
        }
    }

    fn flush(&mut self, time: hap_quic::recovery::Time) {
        let freed = &mut self.freed;
        let streams = &mut self.streams;
        // Records leave as the socket takes them (`qmux::run`).
        let Some(quic) = self.quic.quic() else {
            return;
        };
        // A mux which waits for the pacer is not woken by what arrives. One
        // which began to wait during the handshake, when the round trip is
        // only guessed, sends nothing new for a long while: what early data
        // the server refused goes again first.
        let held = self
            .held
            .is_some_and(|at| !crate::runtime::timer::is_over(at));
        let pace = transmit(quic, &mut self.out, time, held, |mux| {
            *freed = mux.freed();
            streams.retain(|&id, s| s.held || mux.has(id));
        });
        if held {
            self.pace = self.held;
        } else {
            self.pace = pace;
            self.held = pace.filter(|_| quic.state() < Handshake::Complete);
        }
        if quic.stream_datagrams() > 0 {
            self.paced = quic.stream_datagrams();
        }
        if let Some(account) = &mut self.account {
            account.update(quic);
        }
    }

    /// Answers `show quic`.
    fn show(
        &mut self,
        shared: &Shared,
        socket: &Datagrams,
        member: &Membership,
        question: show::Question,
    ) {
        let time = now(shared);
        let Wire::Quic(quic) = &mut self.quic else {
            return;
        };
        let snapshot = quic.snapshot(time.ms);
        let place = self.listing.place;
        let mux = if self.gone {
            MuxView::Released
        } else {
            MuxView::Ready {
                attached: self.attached,
                shut: self.h3.goaway_received().is_some(),
                paced: quic
                    .recovery()
                    .pacing()
                    .then(|| (quic.recovery().pacing_interruptions(), self.paced)),
                streams: quic.streams_ref(),
            }
        };
        let view = View {
            back: true,
            owner: &shared.proxies[place.backend].servers[place.server].name,
            snapshot,
            descriptor: socket.descriptor(),
            local: socket.local_address().ok(),
            mux,
        };
        question.answer(member, &view, time.ms);
    }
}

impl Multiplexed for Conn {
    fn listing(&self) -> Option<&Listing> {
        Some(&self.listing)
    }

    fn listing_mut(&mut self) -> Option<&mut Listing> {
        Some(&mut self.listing)
    }

    fn room(&self) -> u32 {
        self.avail()
    }

    fn done_for(&self) -> bool {
        !self.reusable()
    }

    /// C closes such a connection by the transport: a `CONNECTION_CLOSE` with
    /// no error, and no `GOAWAY`.
    fn destroy(&mut self) {
        self.bare = true;
    }

    fn attached(&self) -> usize {
        self.attached
    }

    fn fail_silently(&mut self) {
        self.silent = true;
    }

    fn wake(&self) {
        self.wake.notify_one();
    }
}

/// Takes a stream of the connection for a stream of the proxy (`qcm_attach`).
pub(crate) fn attach(server: &Rc<Server>, link: &Link, thread: ThreadInfo) -> Option<Handle> {
    let mut conn = link.borrow_mut();
    let conn = &mut *conn;
    if conn.avail() < 1 {
        return None;
    }
    let mux = conn.quic.streams();
    // The connection may have been idle since its last datagram.
    mux.set_time(now(server.shared()).ms);
    let id = mux.open(true).ok()?;
    mux.attach(id);
    if let Some(tracing) = &conn.tracing {
        tracing.attached(id);
    }
    conn.trace_h3(id, |shared, about| {
        h3trace::entered(shared, &about, h3trace::ATTACH);
        h3trace::left(shared, &about, h3trace::ATTACH);
    });
    let (rx, _) = conn.h3.open(id);
    conn.streams
        .insert(id, Exchange::new(rx, conn.capacity, true));
    conn.attached += 1;
    conn.stream_count += 1;
    Some(Handle::new(server.clone(), link.clone(), thread, id))
}

/// `quic-cc-algo` of the `server` line and `tune.quic.be.*`.
fn recovery_settings(shared: &Shared, place: Place) -> Settings {
    let tune = &shared.global.quic.be;
    let line = &shared.proxies[place.backend].servers[place.server].settings;
    let congestion = line.quic_cc.as_ref();
    Settings {
        algorithm: congestion
            .and_then(|c| Algorithm::from_name(c.algorithm))
            .unwrap_or_default(),
        max_window: congestion
            .and_then(|c| c.max_window)
            .unwrap_or(tune.max_window),
        initial_rtt: tune.initial_rtt_ms,
        reorder_ratio: tune.reorder_ratio,
        cubic_min_losses: tune.cubic_min_losses,
        hystart: tune.hystart,
        pacing: tune.pacing,
        random: crate::runtime::random,
    }
}

/// What a new connection to a server is made with.
pub(crate) struct Dial<'a> {
    pub shared: &'a Arc<Shared>,
    pub place: Place,
    /// The server's address and port, which are of the internet.
    pub peer: SocketAddr,
    pub options: &'a ConnectOptions,
}

/// Why no connection was made.
pub(crate) struct Refused {
    pub failure: Failure,
    pub error: hap_net::ErrorCode,
}

impl From<Failure> for Refused {
    fn from(failure: Failure) -> Refused {
        Refused {
            failure,
            error: hap_net::ErrorCode::None,
        }
    }
}

/// A connection for the proxy's streams, not yet of any backend's lists:
/// its handshake is done, or they do not wait for it.
pub(crate) struct Made {
    conn: Conn,
    member: Member,
    socket: Datagrams,
    control: u64,
    after: After,
}

/// What a connection's task still has to do for the handshake.
struct After {
    /// `None` for a connection of a health check, which keeps nothing of the
    /// handshake.
    tls: Option<Attempt>,
    /// Its end is still to be told of, with the protocol it is to agree to.
    pending: Option<Vec<u8>>,
    /// The server's parameters are still to be kept.
    learning: bool,
}

impl After {
    /// Acts on how far the handshake of `conn` has come; `over` if nothing
    /// more will come of it.
    fn look(&mut self, conn: &mut Conn, over: bool) {
        if self.pending.is_none() && !self.learning {
            return;
        }
        let Some(tls) = &mut self.tls else {
            return;
        };
        let Some(quic) = conn.quic.quic() else {
            return;
        };
        // The TLS stack of C ends its handshake also where the transport
        // parameters have it close the connection.
        let complete = quic.state() >= Handshake::Complete || quic.closed_quietly();
        // A connection which is over with no handshake and nothing refused
        // by TLS leaves no error behind.
        if (complete || over && quic.tls_error().is_some())
            && let Some(protocol) = self.pending.take()
        {
            let transcript = std::mem::take(&mut quic.host().transcript);
            let agreed = quic.tls().and_then(|t| t.alpn_protocol());
            let other = complete && agreed != Some(protocol.as_slice());
            let completed = quic.tls().filter(|_| complete && !other);
            tls.quic_ended(transcript, completed, quic.tls_error());
            self.learning &= completed.is_some();
            if other {
                conn.closing.get_or_insert(Code::H3_NO_ERROR);
            }
        }
        if self.learning && complete {
            let protocol = quic.tls().and_then(|t| t.alpn_protocol());
            self.learning = !tls.learnt(protocol, quic.peer_parameters());
        }
    }
}

impl Made {
    /// The address of our end.
    pub(crate) fn local_address(&self) -> Option<SocketAddr> {
        self.socket.local_address().ok()
    }

    /// What TLS has to say of the connection.
    pub(crate) fn tls(&self) -> Option<&rustls::CommonState> {
        self.conn.quic.quic_ref().and_then(Connection::tls)
    }

    /// Lists the connection with `lease` and starts its task.
    pub(crate) fn launch(self, shared: &Arc<Shared>, lease: Lease) -> Option<Rc<Server>> {
        Some(self.start(shared, lease).0)
    }

    fn start(mut self, shared: &Arc<Shared>, lease: Lease) -> (Rc<Server>, Link) {
        self.conn.listing.lease = Some(lease);
        let link: Link = Rc::new(RefCell::new(self.conn));
        let server = Server::quic(shared, link.clone());
        spawn_local(run(
            server.clone(),
            link.clone(),
            self.socket,
            self.control,
            self.member,
            self.after,
        ));
        (server, link)
    }
}

/// Ends the connection of a health check which is done with it. C shuts such
/// a connection by the transport: a `CONNECTION_CLOSE` with no error, and no
/// `GOAWAY`.
pub(crate) struct Hangup(Link);

impl Hangup {
    pub(crate) fn hang_up(self) {
        let mut conn = self.0.borrow_mut();
        conn.bare = true;
        conn.wake.notify_one();
    }
}

/// Why a handshake came to nothing.
#[derive(Default)]
pub(crate) struct Broken {
    /// What it saw.
    pub transcript: Transcript,
    /// What TLS refused, if it did.
    pub tls: Option<rustls::Error>,
    /// The server's host answered that nothing listens there.
    pub unreachable: bool,
    /// The server refused the handshake with an alert of TLS.
    pub alerted: bool,
    /// The socket could not be connected.
    pub socket: Option<hap_net::ConnectError>,
}

/// A connection whose handshake is over, and nothing above it yet.
pub(crate) struct Shaken {
    conn: Conn,
    member: Member,
    socket: Datagrams,
    /// What the handshake saw.
    pub transcript: Transcript,
}

impl Shaken {
    /// What TLS has to say of the connection.
    pub(crate) fn tls(&self) -> Option<&rustls::CommonState> {
        self.conn.quic.quic_ref().and_then(Connection::tls)
    }

    /// The address of our end.
    pub(crate) fn local_address(&self) -> Option<SocketAddr> {
        self.socket.local_address().ok()
    }

    /// Starts HTTP/3 for a health check: the connection, not yet listed, and
    /// what ends it. `None` if it did not agree on HTTP/3.
    pub(crate) async fn h3_for_check(
        mut self,
        shared: &Arc<Shared>,
        lease: Lease,
    ) -> Option<(Rc<Server>, Hangup)> {
        let quic = self.conn.quic.quic()?;
        let alpn = quic.tls().and_then(|t| t.alpn_protocol());
        let alpn = alpn.map(<[u8]>::to_vec);
        let peer_uni = quic.peer_parameters().initial_max_streams_uni;
        let peer = quic.peer_address();
        let control = start_app(&mut self.conn, alpn.as_deref(), peer_uni)?;
        self.conn.flush(now(shared));
        let out = std::mem::take(&mut self.conn.out);
        if !send(shared, &self.socket, peer, out).await {
            return None;
        }
        let after = After {
            tls: None,
            pending: None,
            learning: false,
        };
        let made = Made {
            conn: self.conn,
            member: self.member,
            socket: self.socket,
            control,
            after,
        };
        let (server, link) = made.start(shared, lease);
        Some((server, Hangup(link)))
    }

    /// Closes the connection, which was made for its handshake only.
    pub(crate) async fn close(mut self, shared: &Arc<Shared>) {
        let Some(quic) = self.conn.quic.quic() else {
            return;
        };
        let peer = quic.peer_address();
        quic.close(ConnectionError::transport(0));
        self.conn.flush(now(shared));
        send(
            shared,
            &self.socket,
            peer,
            std::mem::take(&mut self.conn.out),
        )
        .await;
    }
}

/// Starts what speaks on the streams of a connection which agreed on
/// `protocol`: the number of our control stream, or none with HTTP/0.9, which
/// has none (`quic_alpn_to_app_ops()`).
fn start_app(conn: &mut Conn, protocol: Option<&[u8]>, peer_uni: u64) -> Option<u64> {
    match protocol {
        Some(b"h3") => start_h3(conn, peer_uni),
        Some(protocol) if super::hq::is_alpn(protocol) => {
            conn.hq = true;
            Some(NO_CONTROL)
        }
        _ => None,
    }
}

/// The number [`start_app`] gives where there is no control stream; nothing is
/// written to it, as no GOAWAY is made without SETTINGS.
const NO_CONTROL: u64 = u64::MAX;

/// Our control stream with SETTINGS, on a connection whose server lets us
/// open `peer_uni` unidirectional streams (`h3_finalize()`).
fn start_h3(conn: &mut Conn, peer_uni: u64) -> Option<u64> {
    let settings = conn.h3.start(peer_uni).ok()?;
    if let Some(tracing) = &conn.tracing {
        tracing.h3(
            |shared, about| h3trace::entered(shared, &about, h3trace::FINALIZE),
            None,
        );
    }
    let mux = conn.quic.streams();
    let id = mux.open(false).ok()?;
    mux.set_unrestricted(id);
    mux.set_critical(id, Code::H3_CLOSED_CRITICAL_STREAM.0);
    conn.trace_h3(id, |shared, about| {
        for fun in [h3trace::ATTACH, h3trace::CONTROL_SEND] {
            h3trace::entered(shared, &about, fun);
            h3trace::left(shared, &about, fun);
        }
    });
    conn.quic.streams().write(id, &settings, false);
    conn.app_state = qcm::APP_INIT;
    if let Some(tracing) = &conn.tracing {
        tracing.h3(
            |shared, about| h3trace::left(shared, &about, h3trace::FINALIZE),
            None,
        );
        tracing.facts.state.set(qcm::APP_INIT);
        // `qcm_init()` of a connection to a server which takes no request.
        if conn.avail() < 1 {
            tracing.say(conn.quic.streams(), qcm::NO_BIDI, None);
        }
    }
    Some(id)
}

/// A connection to a server for the proxy's streams: the handshake, and
/// HTTP/3 started on it. `tls` sees what becomes of it. With
/// [`Attempt::ahead`] the handshake is begun only, and goes on with the
/// connection.
pub(crate) async fn connect(dial: Dial<'_>, tls: &mut Attempt) -> Result<Made, Refused> {
    let shared = dial.shared;
    if let Some((protocol, parameters)) = tls.ahead().cloned() {
        return connect_ahead(dial, tls, protocol, parameters).await;
    }
    let shaken = match shake(dial, |version, params| tls.quic(version, params)).await {
        Ok(shaken) => shaken,
        Err(broken) => {
            if let Some(why) = broken.socket {
                return Err(Refused {
                    failure: Failure::of_unbegun(why),
                    error: why.code(),
                });
            }
            let failure = tls
                .quic_done(broken.transcript, None, broken.tls.as_ref())
                .unwrap_or(Failure::Refused);
            return Err(Refused {
                failure,
                error: tls.error(),
            });
        }
    };
    let Shaken {
        mut conn,
        member,
        socket,
        transcript,
    } = shaken;
    let Some(quic) = conn.quic.quic() else {
        return Err(Failure::Refused.into());
    };
    if let Some(failure) = tls.quic_done(transcript, quic.tls(), None) {
        return Err(Refused {
            failure,
            error: tls.error(),
        });
    }
    let alpn = quic.tls().and_then(|t| t.alpn_protocol());
    let alpn = alpn.map(<[u8]>::to_vec);
    let peer_uni = quic.peer_parameters().initial_max_streams_uni;
    let control = start_app(&mut conn, alpn.as_deref(), peer_uni);
    let Some(control) = control else {
        return Err(Failure::Refused.into());
    };
    let time = now(shared);
    conn.flush(time);
    let Some(peer) = conn.quic.quic().map(|quic| quic.peer_address()) else {
        return Err(Failure::Refused.into());
    };
    let out = std::mem::take(&mut conn.out);
    if !send(shared, &socket, peer, out).await {
        return Err(Failure::Refused.into());
    }
    let after = After {
        tls: Some(tls.follow()),
        pending: None,
        learning: true,
    };
    Ok(Made {
        conn,
        member,
        socket,
        control,
        after,
    })
}

/// [`connect`] with HTTP/3 started on what the server said before: the first
/// datagrams leave with what there is to say, the streams' own with the rest
/// (`qc_send_mux()`).
async fn connect_ahead(
    dial: Dial<'_>,
    tls: &mut Attempt,
    protocol: Vec<u8>,
    parameters: TransportParameters,
) -> Result<Made, Refused> {
    let shared = dial.shared;
    let peer_uni = parameters.initial_max_streams_uni;
    let began = begin(dial, Some(parameters), |version, params| {
        tls.quic(version, params)
    });
    let (mut conn, socket) = match began {
        Ok(began) => began,
        Err(broken) => {
            return Err(match broken.socket {
                Some(why) => Refused {
                    failure: Failure::of_unbegun(why),
                    error: why.code(),
                },
                None => Failure::Refused.into(),
            });
        }
    };
    let Some(control) = start_app(&mut conn, Some(&protocol), peer_uni) else {
        return Err(Failure::Refused.into());
    };
    let (mut membership, asks) = Membership::new(shared, crate::runtime::current_thread().index);
    membership.belong(Some(List::Backend));
    // The first datagram leaves with the task, which by then has what the
    // stream writes.
    let after = After {
        tls: Some(tls.follow()),
        pending: Some(protocol),
        learning: true,
    };
    Ok(Made {
        conn,
        member: (membership, asks),
        socket,
        control,
        after,
    })
}

/// The socket of the connection is made, and the handshake is done on it with
/// what `tls` makes of our transport parameters.
pub(crate) async fn shake(
    dial: Dial<'_>,
    tls: impl FnOnce(
        rustls::quic::Version,
        Vec<u8>,
    ) -> Result<rustls::quic::ClientConnection, rustls::Error>,
) -> Result<Shaken, Broken> {
    let (shared, place) = (dial.shared, dial.place);
    let (conn, socket) = begin(dial, None, tls)?;
    handshake(shared, place, conn, socket).await
}

/// The socket and the connection, with nothing sent yet. `early` is what the
/// server is known to allow, for data ahead of the handshake.
// What its callers give is as large: the handshake returns the same.
#[allow(clippy::result_large_err)]
fn begin(
    dial: Dial<'_>,
    early: Option<TransportParameters>,
    tls: impl FnOnce(
        rustls::quic::Version,
        Vec<u8>,
    ) -> Result<rustls::quic::ClientConnection, rustls::Error>,
) -> Result<(Conn, Datagrams), Broken> {
    let Dial {
        shared,
        place,
        peer,
        options,
    } = dial;
    let address = match peer.ip() {
        std::net::IpAddr::V4(ip) => hap_core::addr::Address::V4(ip),
        std::net::IpAddr::V6(ip) => hap_core::addr::Address::V6(ip),
    };
    let socket = hap_net::connect_datagrams(&address, peer.port(), options).map_err(|why| {
        // C says why where the connection is begun, whoever begins it.
        crate::server::connect::report(shared, &shared.proxies[place.backend], why);
        Broken {
            socket: Some(why),
            ..Broken::default()
        }
    })?;
    let global = &shared.global;
    let tune = &global.quic.be;
    let timeouts = &shared.proxies[place.backend].timeouts;
    let memory = tx_memory(shared);
    let bufsize = global.tune.bufsize;
    let config = Config {
        recovery: recovery_settings(shared, place),
        secret: &shared.quic.secret,
        max_frame_loss: tune.max_frame_loss,
        bufsize,
        // `quic_conn_init_idle_timer_task()` takes the client's timeouts,
        // which a `listen` section has.
        handshake_timeout: match timeouts.client_hs {
            0 => timeouts.client,
            limit => limit,
        },
        memory: &memory,
    };
    let local = TransportParameters::local(
        &LocalSettings {
            bufsize,
            max_idle_timeout: tune.max_idle_timeout_ms,
            max_concurrent_streams: tune.max_concurrent_streams,
            max_total_streams: 0,
            stream_rxbuf: tune.stream_rxbuf,
            data_ratio: tune.stream_data_ratio,
        },
        Side::Client,
    );
    let mux = Mux::new(
        Side::Client,
        &local,
        MuxSettings {
            bufsize,
            small: global.tune.bufsize_small,
            max_frame_loss: tune.max_frame_loss,
            max_total_streams: 0,
            elasticity: None,
        },
    );
    let mut bytes = [0; 8];
    if !random_bytes(&mut bytes) {
        return Err(Broken::default());
    }
    let cid = Cid::random(bytes);
    let version = Version::V1;
    let transport = Connection::<Mux, host::Host>::client_parameters(&local, cid, version)
        .ok_or_else(Broken::default)?;
    let client = tls(version.tls(), transport).map_err(|error| Broken {
        tls: Some(error),
        ..Broken::default()
    })?;
    let current = revision(shared, place);
    let token = TOKENS.with_borrow(|tokens| {
        tokens
            .get(&(place.backend, place.server))
            .filter(|(of, _)| *of == current)
            .map(|(_, token)| token.clone())
    });
    let quic = Connection::connect(
        &config,
        &local,
        Connect {
            version,
            cid,
            peer,
            token: token.unwrap_or_default(),
            tls: client,
            early,
        },
        host::Host::default(),
        mux,
        now(shared),
    );
    let conn = new_conn(shared, place, Wire::Quic(Box::new(quic)));
    Ok((conn, socket))
}

/// A connection to the server of `place` on what `wire` carries.
fn new_conn(shared: &Arc<Shared>, place: Place, mut wire: Wire<host::Host>) -> Conn {
    let global = &shared.global;
    let server = &shared.proxies[place.backend].servers[place.server];
    let h3 = h3::Connection::new(
        true,
        h3::Settings {
            options: crate::h1::response_options(
                shared.server_parser,
                &shared.proxies[place.backend],
                server.settings.hardening.as_ref(),
                global,
            ),
            max_rewrite: global.tune.max_rewrite.max(0) as usize,
            relaxed: false,
        },
    );
    let totals = shared.quic.totals(place.backend, true);
    let account = matches!(wire, Wire::Quic(_))
        .then(|| Account::new(totals.clone()).gaps_to(shared.quic.totals(place.backend, false)));
    let quic = matches!(wire, Wire::Quic(_));
    let origin = Origin::server(place.backend, place.server, quic);
    let tracing = crate::trace::quic::wanted(shared).then(|| origin.tracing(shared));
    if let Some(tracing) = &tracing {
        tracing.watch(wire.streams());
        if let Some(quic) = wire.quic() {
            tracing.watch_transport(quic);
        }
    }
    let mut conn = Conn {
        tracing,
        origin,
        shared: shared.clone(),
        app_state: qcm::APP_NULL,
        account,
        totals,
        quic: wire,
        probe: None,
        h3,
        hq: false,
        streams: HashMap::new(),
        listing: Listing::new(place, None),
        attached: 0,
        stream_count: 0,
        max_reuse: server.settings.max_reuse,
        max_concurrent: global.quic.be.max_concurrent_streams as usize,
        capacity: shared.message_capacity(),
        wake: Rc::default(),
        gone: false,
        closing: None,
        silent: false,
        shutting: false,
        bare: false,
        alerted: false,
        out: Vec::new(),
        pace: None,
        held: None,
        paced: 0,
        freed: 0,
        active: Instant::now(),
    };
    if conn.tracing.is_some() {
        conn.watch();
    }
    if let Some(tracing) = &conn.tracing {
        tracing.h3(
            |shared, about| {
                h3trace::entered(shared, &about, h3trace::INIT);
                h3trace::left(shared, &about, h3trace::INIT);
            },
            None,
        );
    }
    conn
}

/// Takes in what has arrived on `socket`. `false` if the server's host says
/// that nothing listens there (`qc_kill_conn()`).
fn read(shared: &Shared, conn: &mut Conn, socket: &Datagrams) -> bool {
    let mut buffer = [0; DATAGRAM_LIMIT];
    let time = now(shared);
    let Some(quic) = conn.quic.quic() else {
        return true;
    };
    // The turn in which the server confirms the handshake is traced.
    let unconfirmed = conn.tracing.is_some() && quic.state() == Handshake::Complete;
    for _ in 0..OWN_BURST {
        match socket.try_receive(&mut buffer) {
            Ok(Some(got)) => quic.receive(&buffer[..got.length], got.from, time),
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => return false,
            Ok(None) | Err(_) => break,
        }
    }
    if unconfirmed
        && quic.state() == Handshake::Confirmed
        && let Some(tracing) = &conn.tracing
    {
        tracing.turned(Handshake::Confirmed);
    }
    true
}

/// Runs what is due and takes the events of the transport. `true` once the
/// handshake is complete.
fn advance(shared: &Shared, place: Place, conn: &mut Conn) -> bool {
    let time = now(shared);
    let Some(quic) = conn.quic.quic() else {
        return true;
    };
    if quic
        .timeout()
        .is_some_and(|at| tick::is_expired(at, time.ms))
    {
        quic.on_timeout(time);
    }
    let mut complete = false;
    while let Some(event) = quic.poll_event() {
        match event {
            Event::Complete => complete = true,
            Event::NewToken(token) => TOKENS.with_borrow_mut(|tokens| {
                tokens.insert(
                    (place.backend, place.server),
                    (revision(shared, place), token),
                );
            }),
            Event::PeerClosed(error) => {
                if !error.application {
                    conn.alerted |= (0x100..0x200).contains(&error.code);
                    conn.totals.peer_error(error.code);
                } else if conn.listing.lease.is_some() {
                    conn.totals.h3.peer_error(error.code);
                }
            }
            Event::TimedOut => {}
        }
    }
    complete || quic.state() >= Handshake::Complete
}

/// When the transport wants to be looked at again.
fn timer(shared: &Shared, conn: &Conn) -> Option<Instant> {
    let time = now(shared);
    conn.quic
        .quic_ref()?
        .timeout()
        .map(|at| Instant::now() + Duration::from_millis(tick::remain(time.ms, at).max(0) as u64))
}

/// A connection's place among those `show quic` names.
type Member = (Membership, show::Asks);

async fn send(shared: &Shared, socket: &Datagrams, peer: SocketAddr, out: Vec<Vec<u8>>) -> bool {
    if out.is_empty() {
        return true;
    }
    let segment = shared.global.quic.be.udp_gso.then_some(full_datagram(peer));
    let sent = socket.send_all(&out, peer, None, segment).await;
    if let Err(error) = &sent
        && crate::trace::quic::transport::on(shared)
    {
        // The connection is not at hand here: its lines name none.
        let ids = crate::trace::quic::Ids::new();
        crate::trace::quic::transport::send_failed(shared, ids, false, error);
    }
    sent.is_ok()
}

/// The bytes of a full datagram to `peer`.
fn full_datagram(peer: SocketAddr) -> usize {
    if peer.is_ipv4() {
        recovery::MTU_IPV4 as usize
    } else {
        recovery::MTU_IPV6 as usize
    }
}

async fn sleep_to(deadline: Option<Instant>) {
    match deadline {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Drives a new connection until its handshake is over
/// (`qc_ssl_do_hanshake`).
async fn handshake(
    shared: &Arc<Shared>,
    place: Place,
    mut conn: Conn,
    socket: Datagrams,
) -> Result<Shaken, Broken> {
    let Some(peer) = conn.quic.quic().map(|quic| quic.peer_address()) else {
        return Err(Broken::default());
    };
    let broken = |conn: &mut Conn, unreachable: bool| {
        let quic = conn.quic.quic();
        let (transcript, tls) = quic.map_or_else(Default::default, |quic| {
            (
                std::mem::take(&mut quic.host().transcript),
                quic.tls_error().cloned(),
            )
        });
        Broken {
            transcript,
            tls,
            unreachable,
            alerted: conn.alerted,
            socket: None,
        }
    };
    let (mut membership, mut asks) =
        Membership::new(shared, crate::runtime::current_thread().index);
    membership.belong(Some(List::Backend));
    loop {
        let done = advance(shared, place, &mut conn);
        let time = now(shared);
        conn.flush(time);
        if let Some(tracing) = &conn.tracing
            && let Some(quic) = conn.quic.quic_ref()
        {
            tracing.turned(quic.state());
        }
        let out = std::mem::take(&mut conn.out);
        if !send(shared, &socket, peer, out).await {
            return Err(broken(&mut conn, false));
        }
        if !conn.quic.is_open() {
            return Err(broken(&mut conn, false));
        }
        if done {
            break;
        }
        let deadline = timer(shared, &conn).into_iter().chain(conn.pace).min();
        tokio::select! {
            biased;
            readable = socket.readable() => {
                // C computes what CRYPTO data ask for in a heavy tasklet.
                hap_net::handshake_turn().await;
                if readable.is_err() || !read(shared, &mut conn, &socket) {
                    return Err(broken(&mut conn, true));
                }
                yield_now().await;
            }
            question = asks.next() => conn.show(shared, &socket, &membership, question),
            () = sleep_to(deadline) => {}
        }
    }
    let transcript = conn
        .quic
        .quic()
        .map(|quic| std::mem::take(&mut quic.host().transcript))
        .unwrap_or_default();
    Ok(Shaken {
        conn,
        member: (membership, asks),
        socket,
        transcript,
    })
}

/// Takes the name of a waiting connection off the lists.
fn forget(server: &Server, link: &Link) {
    mux::unparked(server.id);
    let (parked, place) = {
        let mut conn = link.borrow_mut();
        (conn.listing.parked.take(), conn.listing.place)
    };
    if let Some((_, id)) = parked {
        idle::unpark(server.shared(), place, id);
    }
}

/// The task of a connection.
async fn run(
    server: Rc<Server>,
    link: Link,
    socket: Datagrams,
    control: u64,
    (mut member, mut asks): Member,
    mut after: After,
) {
    // For the addresses of `show sess`: C's connection has none either.
    let _listed = crate::cli::muxes::list(socket.descriptor(), &link);
    let shared = server.shared().clone();
    let (place, peer, wake) = {
        let conn = link.borrow();
        (
            conn.listing.place,
            conn.quic.quic_ref().map(Connection::peer_address),
            conn.wake.clone(),
        )
    };
    let Some(peer) = peer else {
        return;
    };
    let proxy = &shared.proxies[place.backend];
    let idle = millis(proxy.timeouts.server);
    let fin = millis(proxy.timeouts.server_fin).or(idle);
    let mut announced = false;
    loop {
        let (out, deadline, parked, over) = {
            let mut conn = link.borrow_mut();
            let conn = &mut *conn;
            advance(&shared, place, conn);
            after.look(conn, false);
            if conn.quic.is_open()
                && let Err(code) = conn.process()
            {
                conn.closing.get_or_insert(code);
            }
            // `_qcc_report_glitch()`
            let global = &shared.global;
            let most = global.quic.be.glitches_threshold;
            if most != 0
                && conn.h3.glitches() >= most
                && load::idle_percent() <= global.tune.glitch_kill_max_idle
            {
                conn.closing.get_or_insert(Code::H3_EXCESSIVE_LOAD);
            }
            let now_instant = Instant::now();
            let expired = conn.attached == 0
                && idle.is_some_and(|limit| {
                    let limit = if conn.shutting {
                        fin.unwrap_or(limit)
                    } else {
                        limit
                    };
                    conn.active + limit <= now_instant
                });
            // Without a stream the connection is left once it is of no more
            // use, or wanted no more. One which closes already is left to its
            // closing period.
            if !conn.quic.is_open() {
            } else if conn.bare {
                if let Some(quic) = conn.quic.quic() {
                    quic.close(ConnectionError::transport(0));
                }
            } else if conn.attached == 0 && (conn.listing.closing || expired || !conn.reusable()) {
                conn.shut_down(control);
                let streams = conn.quic.streams();
                if !streams.wants_to_send() && !streams.unacked() || expired {
                    conn.closing.get_or_insert(Code::H3_NO_ERROR);
                }
            }
            let time = now(&shared);
            if !conn.silent {
                conn.flush(time);
                // What the sending has made room for is written at once, not
                // when something arrives.
                if conn.quic.is_open()
                    && let Err(code) = conn.process()
                {
                    conn.closing.get_or_insert(code);
                }
                if let Some(code) = conn.closing.take()
                    && let Some(quic) = conn.quic.quic()
                {
                    // HTTP/0.9 has no codes of its own.
                    quic.close(if conn.hq && (code == Code::H3_NO_ERROR || code.0 == 0) {
                        ConnectionError::transport(0)
                    } else {
                        ConnectionError::application(code.0)
                    });
                    conn.flush(time);
                }
            }
            let out = std::mem::take(&mut conn.out);
            let phase = conn.quic.quic_ref().map_or(Phase::Dead, Connection::phase);
            let quiet = conn.quic.quic_ref().is_some_and(Connection::closed_quietly);
            if phase != Phase::Open && !conn.gone && !quiet {
                conn.abandon();
            }
            let deadline = timer(&shared, conn)
                .into_iter()
                .chain(conn.pace)
                .chain(
                    (conn.attached == 0 && !conn.gone)
                        .then(|| idle.map(|limit| conn.active + limit))
                        .flatten(),
                )
                .min();
            // A closing connection is named only while streams hold it.
            member.belong(match phase {
                Phase::Open => Some(List::Backend),
                Phase::Closing | Phase::Draining => (conn.attached > 0).then_some(List::Closing),
                Phase::Dead => None,
            });
            // Streams which were told nothing wait for their timeouts.
            let over = conn.silent || phase == Phase::Dead && !(quiet && conn.attached > 0);
            (out, deadline, conn.listing.parked.take(), over)
        };
        if link.borrow().gone && !std::mem::replace(&mut announced, true) {
            server.unlist();
            forget(&server, &link);
        }
        let mut parked = parked.filter(|_| !announced);
        if shared.global.quic.be.udp_gso
            && let Some(quic) = link.borrow_mut().quic.quic()
        {
            quic.count_segmented(hap_net::segmented_bytes(&out, full_datagram(peer)));
        }
        if !send(&shared, &socket, peer, out).await || over {
            break;
        }
        // A connection without streams which the server cannot use again is
        // let go once its goodbye has left, unless it is one of ours: in the
        // closing period what the server still sends is answered with it
        // again (C: `quic_conn_closed`).
        {
            let conn = link.borrow();
            let closing = conn.quic.quic_ref().map(Connection::phase) == Some(Phase::Closing);
            if conn.gone && conn.attached == 0 && !closing {
                break;
            }
        }
        let claim = tokio::select! {
            biased;
            claimed = async {
                match &mut parked {
                    Some((receiver, _)) => receiver.await.ok(),
                    None => std::future::pending::<Option<Claim>>().await,
                }
            } => Some(claimed),
            readable = socket.readable() => {
                let mut conn = link.borrow_mut();
                if readable.is_err() || !read(&shared, &mut conn, &socket) {
                    conn.silent = true;
                }
                None
            }
            () = wake.notified() => None,
            question = asks.next() => {
                link.borrow_mut().show(&shared, &socket, &member, question);
                None
            }
            () = sleep_to(deadline) => None,
        };
        {
            let mut conn = link.borrow_mut();
            // A stream of the thread has taken the connection back: what was
            // listened with is stale.
            if !std::mem::take(&mut conn.listing.reclaimed) {
                match claim {
                    // Purged or cleared. Other threads do not ask: C's mux
                    // has no takeover, and the lease is bound.
                    Some(_) => conn.listing.closing = true,
                    None => {
                        if let Some(parked) = parked.take() {
                            conn.listing.parked = Some(parked);
                        }
                    }
                }
            }
        }
        yield_now().await;
    }
    after.look(&mut link.borrow_mut(), true);
    server.unlist();
    link.borrow_mut().abandon();
    forget(&server, &link);
}

/// The request streams among `ids`, the client's two-way ones, without `own`.
fn other_requests<'a>(ids: impl Iterator<Item = &'a u64>, own: u64) -> usize {
    ids.filter(|&&id| id & 3 == 0 && id != own).count()
}

/// What the fetches ask of a connection to a server and of its stream `id`.
pub(crate) fn facts(link: &Link, id: u64) -> Option<MuxFacts> {
    let conn = link.try_borrow().ok()?;
    Some(MuxFacts {
        http: Some(conn.quic.http_major()),
        id: i64::try_from(id).unwrap_or(i64::MAX),
        abort: conn.streams.get(&id).and_then(|s| s.abort),
        // Request streams alone, not the server's own one-way ones
        // (`nb_hreq`). The one asked about is among them until the proxy's
        // stream has ended, the log included.
        streams: u32::try_from(1 + other_requests(conn.streams.keys(), id)).unwrap_or(u32::MAX),
        // None over QUIC, but QMux lets the server open some.
        limit: u32::try_from(conn.quic.streams_ref().bidi_window()).unwrap_or(u32::MAX),
    })
}

/// What `TCP_INFO` would say of a QUIC connection to a server.
pub(crate) fn info(link: &Link, what: ConnInfo) -> Option<Option<i64>> {
    let Ok(mut conn) = link.try_borrow_mut() else {
        return Some(None);
    };
    let quic = conn.quic.quic()?;
    Some(crate::quic::figure(quic.recovery(), what))
}

/// The socket of a connection over TCP.
pub(crate) fn probe(link: &Link) -> Option<hap_net::Probe> {
    link.try_borrow().ok()?.probe.clone()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_server_s_streams_are_no_requests() {
        // Its own request, another one, and the server's control stream.
        assert_eq!(super::other_requests([0, 4, 3, 7].iter(), 0), 1);
        assert_eq!(super::other_requests([3].iter(), 0), 0);
    }
}
