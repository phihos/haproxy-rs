//! The task of one connection: it moves datagrams through the transport,
//! accepts the connection once the handshake is complete and gives each
//! request a task.
//! C: quic_conn.c: qc_new_conn; quic_ssl.c: qc_ssl_do_hanshake;
//! listener.c: listener_accept; session.c: session_accept_fd;
//! mux_quic.c: qcc_init, qcc_io_cb

use std::cell::RefCell;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::runtime::timer::sleep_until;
use hap_config::bind::QuicSocket;
use hap_config::global::Global;
use hap_config::proxy::options::Flags;
use hap_core::freq::tick;
use hap_http::h3::{self, Code};
use hap_net::{Datagrams, EarlyData, Transcript};
use hap_quic::connection::accept::Initial;
use hap_quic::connection::{Accept, Config, Connection, Event, Phase, State as Handshake, Streams};
use hap_quic::error::{CONNECTION_REFUSED, NO_ERROR};
use hap_quic::recovery::{Algorithm, Settings, Time};
use hap_quic::streams::{Elasticity, Load, Mux, Settings as MuxSettings};
use hap_quic::transport_params::{LocalSettings, TransportParameters};
use hap_quic::{Cid, ConnectionError, Side};
use hap_stick::Event as Counted;
use hap_tls::connection::Early;
use rustls::HandshakeKind;
use tokio::sync::mpsc;
use tokio::task::{spawn_local, yield_now};
use tokio::time::Instant;

use super::host::Host;
use super::pass::Pass;
use super::qmux::Wire;
use super::show::{self, List, Membership, MuxView, View};
use super::stats::{Account, Totals};
use super::stream::{self, Sending};
use super::streams::{self, App, Timeouts};
use super::{
    DATAGRAM_LIMIT, Datagram, Listener, Listening, OWN_BURST, Wake, burst, next_change, tx_memory,
};
use crate::filters::load;
use crate::h2::within;
use crate::listener::{self, Admitted, Reserved, Socket};
use crate::runtime::{Shared, ThreadInfo};
use crate::server::millis;
use crate::session::{self, ClientMux, Session};
use crate::tls::Permit;
use crate::trace::quic::{Ids, h3 as h3trace, qcm, transport};
use crate::watchdog::watched;

/// What a connection is made from.
pub(super) struct New {
    pub(super) shared: Arc<Shared>,
    pub(super) thread: ThreadInfo,
    pub(super) socket: Socket,
    pub(super) proxy: usize,
    pub(super) bind: usize,
    /// The listener's reader, whose socket serves a connection without its
    /// own, and where datagrams go which are for other connections.
    pub(super) reader: Rc<Listener>,
    pub(super) listening: Arc<Listening>,
    pub(super) frontend: Arc<Totals>,
    pub(super) initial: Initial,
    /// The first connection ID of ours, in the table.
    pub(super) cid: Cid,
    pub(super) peer: SocketAddr,
    /// The address the client sent to.
    pub(super) destination: Option<SocketAddr>,
    pub(super) inbox: mpsc::Sender<Datagram>,
    pub(super) origin: Origin,
}

/// A connection as its task and those of its requests share it.
pub(crate) struct Conn {
    /// What carries the streams.
    pub(super) quic: Wire<Host>,
    /// The HTTP/3 side, once the connection is accepted.
    pub(super) app: Option<App>,
    /// Told when a request's task has something for the connection.
    pub(super) wake: Rc<Wake>,
    /// Nothing more can be sent or received.
    pub(super) gone: bool,
    /// The connection is to be closed with this error of HTTP/3.
    pub(super) closing: Option<Code>,
    /// The closing is a stream's which takes its connection along: what is not
    /// out yet is not sent.
    pub(super) killed: bool,
    /// `silent-drop`: nothing more is said.
    pub(super) silent: bool,
    /// The TTL which `silent-drop` wants a TCP connection left with.
    pub(super) drop_ttl: u8,
    /// The counts of a connection which ended with requests still at work:
    /// they are left when the last of them is.
    pub(super) held: Option<(Admitted, Permit)>,
    /// Datagrams which are to leave.
    pub(super) out: Vec<Vec<u8>>,
    /// When the pacer lets more go.
    pub(super) pace: Option<Instant>,
    /// The datagrams of the last turn the pacer counted, for `show quic`.
    pub(super) paced: usize,
    /// What it adds to the statistics, over QUIC only.
    pub(super) account: Option<Account>,
    /// What the traces need of the connection until `app` has it.
    pub(super) tracing: Traced,
}

pub(crate) type Link = Rc<RefCell<Conn>>;

thread_local! {
    /// An empty list of datagrams with room, for the next turn.
    static SPARE: std::cell::Cell<Vec<Vec<u8>>> = const { std::cell::Cell::new(Vec::new()) };
}

impl Conn {
    /// What the traces need of the connection, wherever it is.
    fn traced(&self) -> Option<&Tracing> {
        let of_app = self.app.as_ref().and_then(|app| app.tracing.as_deref());
        of_app.or(self.tracing.as_deref())
    }

    #[cold]
    fn trace_send_failed(&self, error: &std::io::Error) {
        if let (Some(tracing), Wire::Quic(quic)) = (self.traced(), &self.quic) {
            let closing = quic.phase() != Phase::Open;
            crate::trace::quic::transport::send_failed(
                &tracing.shared,
                tracing.ids,
                closing,
                error,
            );
        }
    }

    /// [`Self::flush`] while a stream is let go, which forgets what is freed
    /// by itself.
    pub(super) fn flush_detaching(&mut self, time: Time) {
        // Records leave as the socket takes them (`super::qmux`), in the
        // order the streams have them then.
        let Wire::Quic(quic) = &mut self.quic else {
            return;
        };
        self.pace = flush(quic, &mut None, &mut self.out, time);
        if quic.stream_datagrams() > 0 {
            self.paced = quic.stream_datagrams();
        }
    }
}

fn flush(
    quic: &mut Connection<Mux, Host>,
    app: &mut Option<App>,
    out: &mut Vec<Vec<u8>>,
    time: Time,
) -> Option<Instant> {
    transmit(quic, out, time, false, |streams| {
        if let Some(app) = app.as_mut() {
            app.forget_freed(streams);
        }
    })
}

/// Puts what `quic` has to send now into `out`, as the pacer allows; when it
/// lets more go. `freed` is told when streams have ended with what left.
pub(super) fn transmit<H: hap_quic::connection::Host>(
    quic: &mut Connection<Mux, H>,
    out: &mut Vec<Vec<u8>>,
    time: Time,
    held: bool,
    mut freed: impl FnMut(&Mux),
) -> Option<Instant> {
    let paced = quic.recovery().pacing();
    let mut pace = None;
    loop {
        let limit = if held {
            0
        } else if paced {
            quic.recovery().pace(time, 0) as usize
        } else {
            usize::MAX
        };
        quic.transmit_into(time, limit, out);
        if paced && !held {
            let sent = quic.stream_datagrams();
            quic.recovery().paced(sent as u32);
            if sent >= limit && quic.streams().wants_to_send() && quic.recovery().room() > 0 {
                let delay = quic.recovery().interrupt_pacing();
                // C polls for the whole delay: a turn of the pacer is never shorter,
                // and a shorter one is more turns of fewer datagrams.
                pace = Some(crate::clock::now() + Duration::from_millis(u64::from(delay) + 1));
            }
        }
        hap_net::count_sent(quic.streams().take_sent() as usize);
        // What left may have ended streams, which the peer is then allowed
        // more of (`qcc_io_cb()`: send, then purge).
        let mux = quic.streams();
        let before = mux.freed();
        mux.process();
        if mux.freed() == before {
            return pace;
        }
        freed(quic.streams());
    }
}

/// One of the counts a connection is in until it leaves a stage.
struct Gauge {
    /// Adds to it.
    add: Box<dyn Fn(i32)>,
    held: bool,
}

impl Gauge {
    fn new<T: 'static>(owner: Arc<T>, of: fn(&T) -> &AtomicU32) -> Gauge {
        Gauge {
            add: Box::new(move |n| {
                of(&owner).fetch_add(n as u32, Ordering::Relaxed);
            }),
            held: false,
        }
    }

    fn enter(&mut self) {
        if !std::mem::replace(&mut self.held, true) {
            (self.add)(1);
        }
    }

    fn leave(&mut self) {
        if std::mem::replace(&mut self.held, false) {
            (self.add)(-1);
        }
    }
}

impl Drop for Gauge {
    fn drop(&mut self) {
        self.leave();
    }
}

/// The clock of a connection.
/// `ssl_sock_update_counters()` for a connection of this `bind` line.
fn count(new: &New, resumed: Option<bool>) {
    crate::tls::count(&new.shared, new.proxy, new.socket.place(), resumed);
}

pub(super) fn now(shared: &Shared) -> Time {
    Time {
        ms: shared.clock.now() as u32,
        ns: u64::try_from(crate::clock::since(shared.started).as_nanos()).unwrap_or(u64::MAX),
    }
}

/// `quic-cc-algo` of the line and `tune.quic.fe.*`.
fn recovery_settings(global: &Global, line: &hap_config::bind::BindLine) -> Settings {
    let tune = &global.quic.fe;
    let congestion = line.quic.congestion.as_ref();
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

/// `tune.streams-elasticity` for a connection of `thread`.
pub(crate) fn elasticity(shared: &Arc<Shared>, thread: ThreadInfo) -> Option<Elasticity> {
    let percent = shared.global.tune.streams_elasticity;
    (percent != 0).then(|| {
        let counted = shared.clone();
        Elasticity {
            percent: u32::try_from(percent).unwrap_or(u32::MAX),
            thread_groups: shared.thread_groups,
            committed: shared.quic.committed(thread.group),
            load: Arc::new(move || Load {
                hard_max_connections: counted.hard_max_connections,
                connections: counted.connections.load(Ordering::Relaxed),
            }),
        }
    })
}

/// What the streams of a client's connection need beside the transport
/// parameters.
pub(super) fn mux_settings(global: &Global, elasticity: Option<Elasticity>) -> MuxSettings {
    MuxSettings {
        bufsize: global.tune.bufsize,
        small: global.tune.bufsize_small,
        max_frame_loss: global.quic.fe.max_frame_loss,
        max_total_streams: u64::from(global.quic.max_total_streams),
        elasticity,
    }
}

/// The transport of a new connection (`qc_new_conn()`).
fn connection(new: &New, tracing: &Traced) -> Connection<Mux, Host> {
    let shared = &new.shared;
    let global = &shared.global;
    let tune = &global.quic.fe;
    let line = &shared.proxies[new.proxy].binds[new.bind];
    let timeouts = &shared.proxies[new.proxy].timeouts;
    let memory = tx_memory(shared);
    let bufsize = global.tune.bufsize;
    let config = Config {
        recovery: recovery_settings(global, line),
        secret: &shared.quic.secret,
        max_frame_loss: tune.max_frame_loss,
        bufsize,
        handshake_timeout: match timeouts.client_hs {
            0 => timeouts.client,
            limit => limit,
        },
        memory: &memory,
    };
    let mut local = TransportParameters::local(
        &LocalSettings {
            bufsize,
            max_idle_timeout: tune.max_idle_timeout_ms,
            max_concurrent_streams: tune.max_concurrent_streams,
            max_total_streams: global.quic.max_total_streams,
            stream_rxbuf: tune.stream_rxbuf,
            data_ratio: tune.stream_data_ratio,
        },
        Side::Server,
    );
    let elasticity = elasticity(shared, new.thread);
    if let Some(elasticity) = &elasticity {
        elasticity.cap(&mut local);
    }
    let mut streams = Mux::new(Side::Server, &local, mux_settings(global, elasticity));
    if let Some(tracing) = tracing {
        tracing.watch(&mut streams);
    }
    let host = Host {
        shared: shared.clone(),
        inbox: new.inbox.clone(),
        proxy: new.proxy,
        bind: new.bind,
        chosen: None,
        served: None,
        hello: Vec::new(),
        answer: Vec::new(),
    };
    let accept = Accept {
        version: new.initial.version,
        dcid: new.initial.dcid,
        scid: new.initial.scid,
        cid: new.cid,
        retry_original: new.initial.retry_original,
        validated: new.initial.validated,
        peer: new.peer,
    };
    let mut quic = Connection::accept(&config, &local, accept, host, streams, now(shared));
    quic.hold_early();
    if let Some(tracing) = tracing {
        tracing.watch_transport(&mut quic);
    }
    if new.initial.refuse {
        quic.close(ConnectionError::transport(CONNECTION_REFUSED));
    }
    quic
}

/// What accepting came to.
enum Taken {
    /// A limit is reached; the wait a limit on a rate asks for, if one does.
    Wait(Reserved, Option<Duration>),
    Accepted(Box<App>, Admitted),
    /// The rules refused it.
    Refused,
}

/// Accepts the connection (`listener_accept()`, `session_accept_fd()`,
/// `conn_complete_session()`) and starts HTTP/3 on it.
fn accept(new: &New, link: &mut Conn, process: Reserved) -> Taken {
    let shared = &new.shared;
    let (slot, arriving) = match listener::admit(shared, &new.socket, process) {
        Ok(admitted) => admitted,
        Err((process, wait)) => return Taken::Wait(process, wait),
    };
    let proxy = &shared.proxies[new.proxy];
    let line = &proxy.binds[new.bind];
    let addresses = hap_sample::Addresses {
        source: Some(new.peer),
        destination: new.destination,
    };
    let Wire::Quic(quic) = &mut link.quic else {
        return Taken::Refused;
    };
    let host = quic.host();
    let chosen = host.chosen.take();
    let transcript = Transcript {
        received: std::mem::take(&mut host.hello),
        sent: std::mem::take(&mut host.answer),
    };
    let data = crate::tls::data(shared, &transcript, chosen.as_ref(), quic.tls(), true);
    // What goes with the connection lasts as long as it does.
    quic.host().served = chosen;
    let path = super::Figures::of(quic.recovery());
    let mut session = Session {
        early: None,
        frontend: new.proxy,
        hardening: line.hardening.clone(),
        thread: new.thread,
        source: addresses.source,
        destination: addresses.destination,
        connected: Some(Box::new(addresses)),
        accepted: session::now(),
        accepted_at: crate::clock::now(),
        handshake: 0,
        idle: None,
        client_socket: None,
        client_fd: None,
        listener: line.id.map_or(new.bind as i64 + 1, i64::from),
        socket: new.socket.place(),
        vars: Default::default(),
        counters: Rc::new(shared.tables.slots()),
        glitches: Arc::default(),
        private: Default::default(),
        prefer_last: Default::default(),
        tlvs: Vec::new(),
        tls: Some(Rc::new(data)),
        mux: ClientMux::H1(0),
        probe: None,
        rcvd_proxy: false,
        attach: None,
    };
    drop(arriving);
    // `silent-drop` closes as `reject` does: the connection says so.
    if crate::tcp::handshake::admit(shared, &mut session, true, Some(path)).is_err()
        || session.attach.is_some()
    {
        return Taken::Refused;
    }
    session::count(shared, &session);
    session.counters.count(Counted::Session, shared.clock);
    session::count_mux(shared, &session, 3);
    // Its rules have seen nothing of the early data yet; the requests do.
    if quic.early_ready() {
        serve_early(&mut session);
    }

    let peer_uni = quic.peer_parameters().initial_max_streams_uni;
    let hq = quic
        .tls()
        .and_then(|tls| tls.alpn_protocol())
        .is_some_and(super::hq::is_alpn);
    let tracing = link.tracing.take();
    let origin = new.origin;
    match http3(
        shared,
        session,
        new.frontend.clone(),
        peer_uni,
        hq,
        origin,
        tracing,
    ) {
        Ok(app) => Taken::Accepted(Box::new(app), (slot, None)),
        Err(code) => {
            link.closing = Some(code);
            Taken::Refused
        }
    }
}

/// The connection is served while its handshake goes on: the requests say so,
/// and may wait for its end (`qcc_init()`, `qcc_recv()`: `CO_FL_EARLY_SSL_HS`
/// and `CO_FL_EARLY_DATA`).
fn serve_early(session: &mut Session) {
    let early = Arc::<EarlyData>::default();
    if let Some(data) = session.tls.as_mut() {
        Rc::make_mut(data).early = Some(Early {
            complete: early.complete.clone(),
            stays: true,
        });
    }
    session.early = Some(early);
}

/// Where a connection is, for what the traces need of it should they be
/// switched on.
#[derive(Clone, Copy)]
pub(super) struct Origin {
    proxy: usize,
    /// The bind line's socket, or the server's place in its backend.
    at: usize,
    /// Over QUIC, not QMux.
    quic: bool,
    /// To a server.
    back: bool,
}

impl Origin {
    /// Of a connection of a client, accepted on the socket `listener` of the
    /// frontend `proxy`.
    pub(super) fn client(proxy: usize, listener: usize, quic: bool) -> Origin {
        Origin {
            proxy,
            at: listener,
            quic,
            back: false,
        }
    }

    /// Of a connection to the server `server` of the backend `proxy`.
    pub(super) fn server(proxy: usize, server: usize, quic: bool) -> Origin {
        Origin {
            proxy,
            at: server,
            quic,
            back: true,
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn tracing(self, shared: &Arc<Shared>) -> Box<Tracing> {
        let mut ids = Ids::new();
        if self.back {
            ids.backend = self.proxy + 1;
            ids.server = self.at + 1;
        } else {
            ids.frontend = self.proxy + 1;
            ids.listener = self.at + 1;
        }
        let tracing = Box::new(Tracing {
            shared: shared.clone(),
            ids,
            facts: Rc::default(),
            quic: self.quic,
            back: self.back,
            released: false,
        });
        // A connection to a server is the proxy's from the start.
        tracing.facts.accepted.set(self.back);
        tracing
    }
}

/// What only the traces need of a connection: `None` while none of their
/// sources has been seen on.
pub(super) type Traced = Option<Box<Tracing>>;

/// What the traces need of a connection.
pub(super) struct Tracing {
    pub(super) shared: Arc<Shared>,
    pub(super) ids: Ids,
    pub(super) facts: Rc<qcm::Facts>,
    /// Over QUIC, not QMux.
    pub(super) quic: bool,
    /// To a server.
    back: bool,
    /// The traces have been told that the connection is gone.
    pub(super) released: bool,
}

impl Tracing {
    pub(super) fn ids(&self) -> Ids {
        self.ids
    }

    fn qcm(&self) -> qcm::Conn {
        qcm::Conn {
            ids: self.ids,
            facts: self.facts.clone(),
            back: self.back,
            quic: self.quic,
        }
    }

    /// Has `mux` tell what it does while the source `qcm` is on.
    #[inline]
    pub(super) fn watch(&self, mux: &mut Mux) {
        let on = qcm::on(&self.shared);
        if on != mux.watched() {
            mux.watch(on.then(|| qcm::watch(&self.shared, self.qcm())));
        }
    }

    /// Has `quic` tell what it does while the source `quic` is on.
    pub(super) fn watch_transport<H: hap_quic::connection::Host>(
        &self,
        quic: &mut Connection<Mux, H>,
    ) {
        let on = transport::on(&self.shared);
        if on != quic.watched() {
            let facts = self.facts.clone();
            let back = self.back;
            quic.watch(on.then(|| transport::watch(&self.shared, self.ids, facts, back)));
        }
    }

    /// The end of a turn of the connection.
    #[cold]
    #[inline(never)]
    pub(super) fn turned(&self, state: hap_quic::connection::State) {
        if transport::on(&self.shared) {
            transport::ssl_status(&self.shared, self.ids, &self.facts, self.back, state);
        }
    }

    /// The connection is forgotten.
    pub(super) fn freed(&self) {
        if transport::on(&self.shared) {
            transport::freed(&self.shared, self.ids);
        }
    }

    /// A task has the request stream `id` now.
    pub(super) fn attached(&self, id: u64) {
        // Only the lines tell the streams apart, and their mux forgets them.
        if qcm::on(&self.shared) {
            self.facts.sessions.borrow_mut().insert(id);
        }
        self.facts.attached.set(self.facts.attached.get() + 1);
    }

    /// ... no more.
    pub(super) fn detached(&self, id: u64) {
        if !qcm::on(&self.shared) {
            self.facts.sessions.borrow_mut().remove(&id);
        }
        self.facts
            .attached
            .set(self.facts.attached.get().saturating_sub(1));
    }

    /// The beginning and the end of a function of the source `qcm`.
    #[cold]
    #[inline(never)]
    pub(super) fn step(&self, mux: &Mux, fun: qcm::Fun, begins: bool, id: Option<u64>) {
        if !qcm::on(&self.shared) {
            return;
        }
        if begins {
            qcm::entered(&self.shared, &self.qcm(), mux, fun, id);
        } else {
            qcm::left(&self.shared, &self.qcm(), mux, fun, id);
        }
    }

    /// A line of the source `qcm` about `mux` and, with `id`, a stream of it.
    #[cold]
    #[inline(never)]
    pub(super) fn say(&self, mux: &Mux, line: qcm::Line, id: Option<u64>) {
        if qcm::on(&self.shared) {
            qcm::line(&self.shared, &self.qcm(), mux, line, id);
        }
    }

    /// Writes what `line` says of the stream `id` while `h3` is on.
    #[cold]
    #[inline(never)]
    pub(super) fn h3(&self, line: impl FnOnce(&Shared, h3trace::About), id: Option<u64>) {
        if h3trace::on(&self.shared) {
            line(&self.shared, h3trace::About::of(self.ids, id));
        }
    }

    /// The lines of `h3_init()`.
    pub(super) fn h3_started(&self) {
        if !h3trace::on(&self.shared) {
            return;
        }
        let shared = &self.shared;
        let about = h3trace::About::of(self.ids, None);
        h3trace::entered(shared, &about, h3trace::INIT);
        h3trace::left(shared, &about, h3trace::INIT);
    }
}

/// Puts in place or takes away what the traces need of a connection over
/// QUIC, as their sources are now.
#[cold]
#[inline(never)]
fn retrace(
    shared: &Arc<Shared>,
    origin: Origin,
    quic: &mut Connection<Mux, Host>,
    app: &mut Option<App>,
    tracing: &mut Traced,
    gone: bool,
) {
    let slot = match app {
        Some(app) => {
            app.watch(shared, origin, quic.streams(), gone);
            &app.tracing
        }
        None => {
            if !crate::trace::quic::wanted(shared) {
                *tracing = None;
                quic.streams().watch(None);
            } else {
                let tracing = tracing.get_or_insert_with(|| origin.tracing(shared));
                tracing.watch(quic.streams());
            }
            &*tracing
        }
    };
    match slot {
        Some(tracing) => tracing.watch_transport(quic),
        None => quic.watch(None),
    }
}

/// Starts HTTP/3 on a client's connection, whose peer lets us open `peer_uni` unidirectional ones.
pub(super) fn http3(
    shared: &Arc<Shared>,
    session: Session,
    frontend: Arc<Totals>,
    peer_uni: u64,
    hq: bool,
    origin: Origin,
    mut tracing: Traced,
) -> Result<App, Code> {
    let proxy = &shared.proxies[session.frontend];
    let mut options = shared.client_parser;
    crate::session::harden(shared, &mut options, &session);
    let relaxed = proxy.options.on.contains(Flags::ACCEPT_UNSAFE_REQUEST);
    options.accept = crate::h1::client_violations(proxy, &shared.global);
    let profile = crate::session::profile(shared, &session).clone();
    let h3 = h3::Connection::new(
        false,
        h3::Settings {
            options,
            max_rewrite: shared.global.tune.max_rewrite.max(0) as usize,
            relaxed,
        },
    );
    let capacity = shared.message_capacity();
    if tracing.is_none() && crate::trace::quic::wanted(shared) {
        tracing = Some(origin.tracing(shared));
    }
    let mut app = App::start(h3, session, frontend, capacity, peer_uni, hq)?;
    if let Some(tracing) = &tracing {
        tracing.facts.accepted.set(true);
        if !hq {
            tracing.h3_started();
        }
    }
    app.tracing = tracing;
    app.hardening = Some(profile);
    Ok(app)
}

/// How the responses of a frontend are sent.
pub(super) fn sending(shared: &Shared, proxy: usize) -> Sending {
    Sending {
        max_headers: shared.client_parser.max_headers,
        drop_trailers: shared.proxies[proxy]
            .options
            .on
            .contains(Flags::HTTP_DROP_RESPONSE_TRAILERS),
        room: shared.message_capacity(),
    }
}

/// The frontend's timeouts.
pub(super) fn timeouts(shared: &Shared, proxy: usize) -> Timeouts {
    let timeouts = &shared.proxies[proxy].timeouts;
    let client = millis(timeouts.client);
    Timeouts {
        client,
        fin: millis(timeouts.client_fin).or(client),
        request: millis(timeouts.http_request),
        keep_alive: millis(timeouts.http_keep_alive),
    }
}

/// Counts the glitches HTTP/3 has seen since `counted`
/// (`_qcc_report_glitch()`). The error the connection is closed with for
/// having too many.
pub(super) fn glitches(shared: &Shared, app: &App, counted: &mut u32) -> Option<Code> {
    let glitches = app.h3.glitches();
    if glitches == *counted {
        return None;
    }
    let more = glitches - *counted;
    *counted = glitches;
    app.session.glitches.fetch_add(more, Ordering::Relaxed);
    app.session
        .counters
        .count(Counted::Glitches(more), shared.clock);
    let global = &shared.global;
    let most = global.quic.fe.glitches_threshold;
    (most != 0 && glitches >= most && load::idle_percent() <= global.tune.glitch_kill_max_idle)
        .then_some(Code::H3_EXCESSIVE_LOAD)
}

/// A job of the process (`jobs`).
struct OwnedJob(Arc<Shared>);

impl OwnedJob {
    fn new(shared: Arc<Shared>) -> Self {
        shared.jobs.fetch_add(1, Ordering::AcqRel);
        OwnedJob(shared)
    }
}

impl Drop for OwnedJob {
    fn drop(&mut self) {
        self.0.jobs.fetch_sub(1, Ordering::AcqRel);
        self.0.released.notify_waiters();
    }
}

/// The task of one connection.
struct Task {
    new: New,
    /// Its place among the connections `show quic` names.
    member: Membership,
    link: Link,
    /// The process's count, until the connection is accepted.
    process: Option<Reserved>,
    /// HTTP/3 is done with the connection.
    over: bool,
    /// The socket of its own, and the peer it is connected to.
    own: Option<Rc<Datagrams>>,
    /// The peer's address it was last tried to make one for.
    connected_for: Option<SocketAddr>,
    /// The end of the window of `close-spread-time`.
    spread_end: Option<Instant>,
    /// Held while a connection with a socket of its own is open: a stopping
    /// process serves it on, from its handshake.
    job: Option<OwnedJob>,
    /// The counts of an accepted connection.
    slot: Option<Admitted>,
    tls: Option<Permit>,
    handshake: Gauge,
    unaccepted: Gauge,
    half_open: Gauge,
    timeouts: Timeouts,
    sending: Sending,
    complete: bool,
    /// Of a connection which is served with early data: whoever waits for
    /// the handshake is told of it.
    early: Option<Arc<EarlyData>>,
    /// A handshake which ended with an alert has been counted.
    alerted: bool,
    /// A limit keeps the connection from being accepted; when to look again,
    /// for a limit on a rate.
    full: bool,
    retry: Option<Instant>,
    /// When the streams last had something, for `timeout client`.
    active: Instant,
    /// When a datagram last came.
    heard: Instant,
    /// The glitches of the connection which have been counted.
    glitches: u32,
}

/// What a turn of the task leaves to be done outside of the connection.
#[derive(Default)]
struct Turn {
    datagrams: Vec<Vec<u8>>,
    /// How many of the requests whose head is there are to be spawned.
    requests: usize,
    /// The handshake of a connection served with early data is complete:
    /// its requests are to be told once these have begun.
    completed: Option<Arc<EarlyData>>,
    /// When to wake up without anything happening.
    deadline: Option<Instant>,
}

impl Task {
    /// Does all there is to do with the connection now. `None` once it is to
    /// be dropped.
    fn turn(&mut self) -> Option<Turn> {
        let shared = self.new.shared.clone();
        let time = now(&shared);
        let mut turn = Turn::default();
        let link = self.link.clone();
        let mut conn = link.borrow_mut();
        let conn = &mut *conn;
        let Wire::Quic(quic) = &mut conn.quic else {
            return None;
        };
        // What requests have said until now is seen by this turn.
        conn.wake.clear();
        // What has not finished its handshake says how it is left (`ssl status`).
        let shaking = quic.state() < hap_quic::connection::State::Complete;
        // Asked once a wakeup: everything else looks at what this leaves.
        if conn.tracing.is_some()
            || conn.app.as_ref().is_some_and(|app| app.tracing.is_some())
            || crate::trace::quic::wanted(&shared)
        {
            retrace(
                &shared,
                self.new.origin,
                quic,
                &mut conn.app,
                &mut conn.tracing,
                conn.gone,
            );
        }
        if quic
            .timeout()
            .is_some_and(|at| tick::is_expired(at, time.ms))
        {
            quic.on_timeout(time);
        }
        while let Some(event) = quic.poll_event() {
            match event {
                Event::Complete => {
                    let resumed = quic
                        .tls()
                        .is_some_and(|tls| tls.handshake_kind() == Some(HandshakeKind::Resumed));
                    count(&self.new, Some(resumed));
                    // A certificate is not chosen for a session taken up.
                    if !resumed {
                        let stapled = quic.host().chosen.as_ref().and_then(|c| c.ocsp_staple);
                        let at = self.new.socket.place();
                        crate::tls::count_staple(&self.new.shared, self.new.proxy, at, stapled);
                    }
                    self.complete = true;
                    self.handshake.leave();
                    turn.completed = self.early.clone();
                    if conn.app.is_none() {
                        self.unaccepted.enter();
                    }
                }
                Event::PeerClosed(error) => {
                    // C releases a connection the peer closes at once, and
                    // with it what goes with it.
                    if let Some(chosen) = quic.host().served.take() {
                        chosen.drop_session();
                    }
                    if !error.application {
                        self.new.frontend.peer_error(error.code);
                    } else if conn.app.is_some() {
                        self.new.frontend.h3.peer_error(error.code);
                    }
                }
                Event::TimedOut | Event::NewToken(_) => {}
            }
        }
        // An alert ends a handshake (`ha_quic_send_alert()`).
        let error = quic.error();
        if !self.complete
            && !self.alerted
            && quic.phase() != Phase::Open
            && !error.application
            && (0x100..0x200).contains(&error.code)
        {
            self.alerted = true;
            count(&self.new, None);
        }
        if quic.state() != Handshake::Initial {
            self.half_open.leave();
        }
        let early = !self.complete && quic.early_ready();
        if (self.complete || early) && conn.app.is_none() && quic.phase() == Phase::Open {
            // `quic_accept_push_qc()`
            if early {
                self.unaccepted.enter();
            }
            // What ends the handshake leaves before the connection is looked
            // at further.
            conn.pace = flush(quic, &mut conn.app, &mut conn.out, time);
            self.try_accept(conn);
        }
        let Wire::Quic(quic) = &mut conn.quic else {
            return None;
        };
        if let Some(app) = conn.app.as_mut() {
            if quic.phase() == Phase::Open {
                match app.process(quic.streams()) {
                    // Acknowledgements alone renew nothing; with output
                    // waiting they let it move.
                    Ok(any) => {
                        if any || quic.streams().wants_to_send() {
                            self.active = self.heard;
                        }
                    }
                    Err(code) => {
                        conn.closing.get_or_insert(code);
                    }
                }
                turn.requests = app.heads.len();
                let expired = app
                    .deadline(&self.timeouts, quic.streams().wants_to_send(), self.active)
                    .is_some_and(crate::runtime::timer::is_over);
                if expired {
                    app.shut_down(quic.streams());
                    self.over = true;
                } else if shared.closing(self.new.proxy) {
                    if self.own.is_none() && shared.stopping() {
                        // The listener's socket is closed with the process's
                        // listeners: there is nothing to say it on.
                        conn.silent = true;
                    } else if self.own.is_none() {
                        app.shut_down(quic.streams());
                        self.over = true;
                    } else {
                        self.spread_end = shared.close_spread_end.lock().map(Into::into);
                        if shared.closes_now() {
                            app.shut_down(quic.streams());
                        }
                    }
                }
                // The connection closes once what was said has arrived
                // (`qc_check_close_on_released_mux()`).
                let streams = quic.streams();
                if (self.over || app.shutting && app.attached == 0)
                    && !streams.wants_to_send()
                    && !streams.unacked()
                {
                    conn.closing.get_or_insert(Code::H3_NO_ERROR);
                }
            }
            if let Some(code) = glitches(&shared, app, &mut self.glitches) {
                if let Some(tracing) = &app.tracing {
                    tracing.say(quic.streams(), qcm::GLITCHED, None);
                }
                conn.closing.get_or_insert(code);
            }
        }
        if conn.silent {
            return None;
        }
        // The list of the datagrams of the last turn, on any connection.
        if conn.out.capacity() == 0 {
            conn.out = SPARE.take();
        }
        // What the streams have said leaves before the connection closes,
        // unless an error closes it: C's mux sends nothing more then
        // (`QC_CF_ERRL`).
        let failed = conn
            .closing
            .is_some_and(|code| code != Code::H3_NO_ERROR && code.0 != 0);
        if !conn.killed && !failed {
            conn.pace = flush(quic, &mut conn.app, &mut conn.out, time);
            // What has left may have made room for a stream which waits for
            // it: its task is told now, not when something next arrives,
            // which a peer with one packet to acknowledge delays.
            if quic.phase() == Phase::Open
                && let Some(app) = conn.app.as_mut()
            {
                match app.process(quic.streams()) {
                    Ok(true) => self.active = self.heard,
                    Ok(false) => {}
                    Err(code) => {
                        conn.closing.get_or_insert(code);
                    }
                }
            }
        }
        if let Some(code) = conn.closing.take() {
            // HTTP/0.9 has no codes of its own.
            let hq = conn.app.as_ref().is_some_and(|app| app.hq);
            quic.close(if hq && (code == Code::H3_NO_ERROR || code.0 == 0) {
                ConnectionError::transport(0)
            } else {
                ConnectionError::application(code.0)
            });
            conn.pace = flush(quic, &mut conn.app, &mut conn.out, time);
        }
        turn.datagrams = std::mem::take(&mut conn.out);
        if quic.stream_datagrams() > 0 {
            conn.paced = quic.stream_datagrams();
        }
        if let Some(account) = &mut conn.account {
            account.update(quic);
        }
        let phase = quic.phase();
        if phase != Phase::Open
            && !conn.gone
            && let Some(app) = conn.app.as_mut()
        {
            conn.gone = true;
            app.abandon(quic.streams());
        }
        // What the connection counts in is free as soon as it is closed and its
        // requests are over: the transport alone lasts for the closing period
        // (`quic_conn_release()`).
        if phase != Phase::Open && conn.app.as_ref().is_none_or(|app| app.attached == 0) {
            if let Some(account) = &mut conn.account {
                account.settle();
            }
            if let Some(chosen) = &quic.host().served {
                chosen.drop_session();
            }
            self.release();
        }
        // A closing connection is named only while its requests hold it.
        self.member.belong(match phase {
            Phase::Open => Some(List::Frontend),
            Phase::Closing | Phase::Draining => conn
                .app
                .as_ref()
                .is_some_and(|app| app.attached > 0)
                .then_some(List::Closing),
            Phase::Dead => None,
        });
        if phase == Phase::Dead {
            // The last words are still to be sent.
            return (!turn.datagrams.is_empty()).then_some(turn);
        }
        let now_instant = crate::clock::now();
        let transport = quic
            .timeout()
            .map(|at| now_instant + Duration::from_millis(tick::remain(time.ms, at).max(0) as u64));
        let mux = conn
            .app
            .as_ref()
            .filter(|_| !conn.gone && !self.over)
            .and_then(|app| {
                let sending = quic.streams().wants_to_send();
                app.deadline(&self.timeouts, sending, self.active)
            });
        // A connection which waits for a soft stop's window looks again in it.
        let spread = self
            .spread_end
            .filter(|_| conn.app.as_ref().is_some_and(|app| !app.shutting))
            .map(|end| now_instant + within(end.saturating_duration_since(now_instant)));
        turn.deadline = [transport, mux, spread, conn.pace, self.retry]
            .into_iter()
            .flatten()
            .min();
        let of_app = conn.app.as_ref().and_then(|app| app.tracing.as_deref());
        if shaking && let Some(tracing) = of_app.or(conn.tracing.as_deref()) {
            tracing.turned(quic.state());
        }
        Some(turn)
    }

    /// Gives the first `count` requests whose head is there a task each.
    fn spawn_requests(&self, count: usize, shared: &Arc<Shared>) {
        let mut conn = self.link.borrow_mut();
        let Some(app) = conn.app.as_mut() else {
            return;
        };
        let count = count.min(app.heads.len());
        for head in app.heads.drain(..count) {
            let mut session = app.session.for_stream();
            session.mux = ClientMux::Quic(self.link.clone(), head.id);
            spawn_local(watched(stream::serve(
                self.link.clone(),
                head,
                shared.clone(),
                session,
                self.sending,
            )));
        }
        streams::keep_heads(&mut app.heads);
    }

    fn segmented(&self, bytes: u64) {
        if let Wire::Quic(quic) = &mut self.link.borrow_mut().quic {
            quic.count_segmented(bytes);
        }
    }

    /// Answers `show quic`.
    fn show(&self, question: show::Question) {
        let time = now(&self.new.shared);
        let mut conn = self.link.borrow_mut();
        let conn = &mut *conn;
        let Wire::Quic(quic) = &mut conn.quic else {
            return;
        };
        let snapshot = quic.snapshot(time.ms);
        let mux = match &conn.app {
            _ if conn.gone => MuxView::Released,
            None => MuxView::None,
            Some(app) => MuxView::Ready {
                attached: app.attached,
                shut: app.h3.goaway_received().is_some(),
                paced: quic
                    .recovery()
                    .pacing()
                    .then(|| (quic.recovery().pacing_interruptions(), conn.paced)),
                streams: quic.streams_ref(),
            },
        };
        let view = View {
            back: false,
            owner: &self.new.shared.proxies[self.new.proxy].name,
            snapshot,
            descriptor: self.own.as_ref().map_or(-1, |s| s.descriptor()),
            local: self.new.destination,
            mux,
        };
        question.answer(&self.member, &view, time.ms);
    }

    /// The peer's address and how far the connection is.
    fn transport(&self) -> Option<(SocketAddr, Phase)> {
        match &self.link.borrow().quic {
            Wire::Quic(quic) => Some((quic.peer_address(), quic.phase())),
            Wire::Qmux(_) => None,
        }
    }

    /// Leaves the counts of the process, the listener and the frontend.
    fn release(&mut self) {
        self.process = None;
        self.slot = None;
        self.tls = None;
        self.handshake.leave();
        self.unaccepted.leave();
        self.half_open.leave();
    }

    /// Gives the connection a socket of its own where it may have one, for
    /// the peer it talks to now.
    fn connect_socket(&mut self, peer: SocketAddr) {
        // One try for each address of the peer.
        if self.connected_for == Some(peer) {
            return;
        }
        let first = self.connected_for.is_none();
        self.connected_for = Some(peer);
        let global = &self.new.shared.global;
        let line = &self.new.shared.proxies[self.new.proxy].binds[self.new.bind];
        let wanted = global.quic.sock_per_conn && line.quic.socket == QuicSocket::Connection;
        if first
            && transport::on(&self.new.shared)
            && let conn = self.link.borrow()
            && let Some(tracing) = conn.traced()
            && let Wire::Quic(quic) = &conn.quic
        {
            let (shared, facts) = (&tracing.shared, &tracing.facts);
            if wanted {
                transport::own_socket(shared, tracing.ids, facts, quic.connection_ids());
            }
            transport::local_parameters(shared, tracing.ids, facts, quic.local_parameters());
        }
        // Without one the listener's serves.
        self.own = self
            .new
            .destination
            .filter(|_| wanted)
            .and_then(|local| Datagrams::connected(local, peer).ok())
            .map(Rc::new);
        match &self.own {
            Some(_) if self.job.is_none() => {
                self.job = Some(OwnedJob::new(self.new.shared.clone()));
            }
            Some(_) => {}
            None => self.job = None,
        }
    }

    fn try_accept(&mut self, conn: &mut Conn) {
        if self
            .retry
            .is_some_and(|at| !crate::runtime::timer::is_over(at))
        {
            return;
        }
        let Some(process) = self.process.take() else {
            return;
        };
        self.retry = None;
        self.full = false;
        match accept(&self.new, conn, process) {
            Taken::Wait(process, wait) => {
                self.process = Some(process);
                self.full = true;
                self.retry = wait.map(|w| crate::clock::now() + w);
            }
            Taken::Accepted(app, admitted) => {
                self.early = app.session.early.clone();
                self.unaccepted.leave();
                self.slot = Some(admitted);
                self.active = crate::clock::now();
                conn.app = Some(*app);
                if let Wire::Quic(quic) = &mut conn.quic {
                    quic.release_early();
                }
            }
            Taken::Refused => {
                self.unaccepted.leave();
                if conn.closing.is_none()
                    && let Wire::Quic(quic) = &mut conn.quic
                {
                    quic.close(ConnectionError::transport(NO_ERROR));
                }
            }
        }
    }

    /// Reads what has arrived on the connection's own socket. It goes the way
    /// of the listener's: some may have arrived before the socket was
    /// connected, for others.
    /// `false` if the peer's host says that nothing listens there any more,
    /// which ends the connection without a word (`qc_kill_conn()`).
    fn read_own(&self) -> bool {
        let Some(socket) = &self.own else {
            return true;
        };
        let mut buffer = [0; DATAGRAM_LIMIT];
        for _ in 0..OWN_BURST {
            match socket.try_receive(&mut buffer) {
                Ok(Some(got)) => {
                    let to = got.to.or(self.new.destination.map(|a| a.ip()));
                    let bytes = &buffer[..got.length];
                    self.new.reader.datagram(bytes, got.from, to);
                }
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => return false,
                Ok(None) | Err(_) => break,
            }
        }
        true
    }

    /// A turn among the handshakes of the thread, as long as this connection is
    /// in its own.
    async fn handshake_turn(&self) {
        if !self.complete {
            hap_net::handshake_turn().await;
        }
    }

    /// Gives the transport a datagram and those which wait behind it.
    fn receive(&mut self, first: Datagram, inbox: &mut mpsc::Receiver<Datagram>) {
        let time = now(&self.new.shared);
        let mut conn = self.link.borrow_mut();
        let Wire::Quic(quic) = &mut conn.quic else {
            return;
        };
        quic.receive(&first.bytes, first.from, time);
        for _ in 1..burst(self.new.shared.global.no_effect.max_poll_events) {
            let Ok(datagram) = inbox.try_recv() else {
                break;
            };
            quic.receive(&datagram.bytes, datagram.from, time);
        }
        self.heard = crate::clock::now();
    }

    /// Takes the connection out of the table.
    fn forget(&mut self) {
        let mut conn = self.link.borrow_mut();
        conn.gone = true;
        let both = &mut *conn;
        if let Some(app) = both.app.as_mut() {
            app.abandon(both.quic.streams());
            if app.attached > 0 {
                conn.held = self.slot.take().zip(self.tls.take());
            }
        }
        if let Some(tracing) = conn.traced() {
            tracing.freed();
        }
        let mut table = self.new.shared.quic.table.lock();
        table.remove(&self.new.cid);
        if let Wire::Quic(quic) = &conn.quic {
            for (_, issued) in quic.local_cids().iter() {
                table.remove(&issued.cid);
            }
        }
    }
}

/// Whether a turn which sends `datagrams` has sent much of a buffer of a stream:
/// the congestion window or the pacer may hold a part of one back.
fn is_long(datagrams: &[Vec<u8>], bufsize: u32) -> bool {
    datagrams.iter().map(Vec::len).sum::<usize>() >= bufsize as usize / 2
}

/// Waits until the connection's own socket, if it has one, can be read.
async fn receivable(socket: Option<Rc<Datagrams>>) -> std::io::Result<()> {
    match socket {
        Some(socket) => socket.readable().await,
        None => std::future::pending().await,
    }
}

/// [`super::set_alarm`] for a timer which its caller looks at when it rings: it
/// is moved only to ring earlier, as C's `task_queue()` does, and one which was
/// left too early is set again then.
fn arm(alarm: std::pin::Pin<&mut crate::runtime::timer::Sleep>, deadline: Option<Instant>) -> bool {
    let Some(at) = deadline else {
        return false;
    };
    if alarm.rings_after(at) || alarm.is_elapsed() {
        alarm.reset(at);
    }
    true
}

/// Drives the connection until it is over.
pub(super) async fn run(
    new: New,
    process: Reserved,
    tls: Permit,
    mut inbox: mpsc::Receiver<Datagram>,
) {
    let shared = new.shared.clone();
    let wake: Rc<Wake> = Rc::default();
    let tracing = crate::trace::quic::wanted(&new.shared).then(|| new.origin.tracing(&new.shared));
    let link: Link = Rc::new(RefCell::new(Conn {
        quic: Wire::Quic(Box::new(connection(&new, &tracing))),
        tracing,
        app: None,
        wake: wake.clone(),
        gone: false,
        closing: None,
        killed: false,
        silent: false,
        drop_ttl: 0,
        held: None,
        out: Vec::new(),
        pace: None,
        paced: 0,
        account: Some(Account::new(new.frontend.clone())),
    }));
    let _listed = crate::cli::muxes::list(-1, &link);
    let (mut member, mut asks) = Membership::new(&shared, new.thread.index);
    member.belong(Some(List::Frontend));
    let mut half_open = Gauge::new(new.frontend.clone(), |f| &f.half_open);
    if !new.initial.validated {
        half_open.enter();
    }
    let mut handshake = Gauge::new(new.listening.clone(), |l| &l.handshakes);
    handshake.enter();
    let mut task = Task {
        member,
        link,
        process: Some(process),
        over: false,
        own: None,
        connected_for: None,
        spread_end: None,
        job: None,
        slot: None,
        tls: Some(tls),
        handshake,
        unaccepted: Gauge::new(new.listening.clone(), |l| &l.unaccepted),
        half_open,
        timeouts: timeouts(&shared, new.proxy),
        sending: sending(&shared, new.proxy),
        complete: false,
        early: None,
        alerted: false,
        full: false,
        retry: None,
        active: crate::clock::now(),
        heard: crate::clock::now(),
        glitches: 0,
        new,
    };
    let source: Option<IpAddr> = task.new.destination.map(|a| a.ip());
    // Kept from turn to turn: making them anew would register each with the
    // runtime, or with all threads, once for every datagram.
    let changed = next_change(shared.state.subscribe());
    tokio::pin!(changed);
    let mut watching = true;
    let alarm = sleep_until(crate::clock::now());
    tokio::pin!(alarm);
    // Datagrams have just been given to the transport.
    let mut heard = false;
    // A stream of C fills its next buffer in a task of its own, which is run
    // behind a look for events: C sends one buffer of each stream between two.
    // Ours would go on with the next one at once, and with several such
    // connections a small exchange waits behind all their buffers.
    let mut pass = Pass::default();
    // The wait for the connection's own socket, enrolled once for as many
    // turns as pass without a datagram on it.
    let mut read_from = None;
    let readable = receivable(None);
    tokio::pin!(readable);
    'connection: loop {
        // Registered before looking, so that no release is missed; only a
        // connection which is not accepted yet may wait for one.
        let released = shared.released.notified();
        tokio::pin!(released);
        if task.link.borrow().app.is_none() {
            released.as_mut().enable();
        }
        let Some(turn) = task.turn() else {
            break;
        };
        if turn.requests != 0 {
            task.spawn_requests(turn.requests, &shared);
        }
        // `qcc_wait_for_hs()` runs after the streams of the same datagrams,
        // which see the handshake still going on (`ssl_fc_has_early`).
        if let Some(early) = turn.completed {
            spawn_local(async move { early.finish() });
        }
        let Some((peer, _)) = task.transport() else {
            break;
        };
        task.connect_socket(peer);
        // C gives the job up as the connection begins to close.
        // `hard-stop-after` leaves a handshake to end by itself.
        let closes = task
            .transport()
            .is_none_or(|(_, phase)| phase != Phase::Open);
        let hard = *shared.state.borrow() == crate::runtime::State::HardStop;
        if closes || hard && task.slot.is_some() {
            task.job = None;
        }
        let own = task.own.clone();
        // The listener's socket is gone once it stops, and with it the way out.
        let (socket, source) = match own.clone() {
            Some(socket) => (Some(socket), None),
            None => (task.new.reader.datagrams.borrow().clone(), source),
        };
        if let Some(socket) = &socket {
            let gso = shared.global.quic.fe.udp_gso;
            let sent = socket.send_all(&turn.datagrams, peer, source, gso).await;
            // `qc_send_ppkts()`: it kills the connection.
            if let Err(error) = sent {
                task.link.borrow().trace_send_failed(&error);
                if let Some(account) = &task.link.borrow().account {
                    account.send_failed();
                }
                break;
            }
            if gso {
                task.segmented(hap_net::segmented_bytes(&turn.datagrams));
            }
        }
        let long = is_long(&turn.datagrams, shared.global.tune.bufsize);
        let mut sent = turn.datagrams;
        hap_quic::connection::recycle(&mut sent);
        if sent.capacity() <= 64 {
            SPARE.set(sent);
        }
        if task
            .transport()
            .is_none_or(|(_, phase)| phase == Phase::Dead)
        {
            break;
        }
        // Requests get their turn between bursts, once what arrived has been
        // decoded for them: a stream of C runs after `qc_treat_rx_pkts()`
        // has seen all that was read, and before anything which comes later.
        // C sends one buffer of each stream between two looks for events: the
        // stream fills the next one in a task of its own. Ours would go on with
        // the next one at once, and with several such connections a small
        // exchange waits behind all their buffers.
        if long && crate::h1::small_ones_wait() {
            pass.wait().await;
            heard = false;
        } else if std::mem::take(&mut heard) {
            yield_now().await;
        }
        let armed = arm(alarm.as_mut(), turn.deadline);
        if own.as_ref().map(Rc::as_ptr) != read_from {
            read_from = own.as_ref().map(Rc::as_ptr);
            readable.set(receivable(own.clone()));
        }
        // `false` for a timer which was set for an earlier time than is due
        // now: there is nothing to look at.
        while !tokio::select! {
            biased;
            datagram = inbox.recv() => {
                if let Some(datagram) = datagram {
                    // C computes what CRYPTO data ask for in a heavy tasklet.
                    task.handshake_turn().await;
                    task.receive(datagram, &mut inbox);
                    heard = true;
                }
                true
            }
            ready = &mut readable => {
                readable.set(receivable(own.clone()));
                if ready.is_ok() {
                    if !task.read_own() {
                        if let Wire::Quic(quic) = &task.link.borrow().quic {
                            quic.peer_refused();
                        }
                        // No more is read or sent.
                        break 'connection;
                    }
                    // What was for this connection is in its inbox now, and
                    // is taken at once (`qc_rcv_buf()`).
                    if let Ok(datagram) = inbox.try_recv() {
                        task.handshake_turn().await;
                        task.receive(datagram, &mut inbox);
                        heard = true;
                    }
                }
                true
            }
            question = asks.next() => {
                task.show(question);
                true
            }
            () = wake.notified() => true,
            () = &mut released, if task.full => true,
            (state, alive) = &mut changed, if watching => {
                watching = alive;
                changed.set(next_change(state));
                true
            }
            () = &mut alarm, if armed => {
                let early = turn.deadline.filter(|&at| !crate::runtime::timer::is_over(at));
                if let Some(at) = early {
                    alarm.as_mut().reset(at);
                }
                early.is_none()
            }
        } {}
    }
    task.forget();
}
