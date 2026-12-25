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

use hap_config::bind::QuicSocket;
use hap_config::global::Global;
use hap_config::proxy::options::Flags;
use hap_core::freq::tick;
use hap_http::h3::{self, Code};
use hap_net::{Datagrams, Transcript};
use hap_quic::connection::accept::Initial;
use hap_quic::connection::{Accept, Config, Connection, Event, Phase, State as Handshake, Streams};
use hap_quic::error::{CONNECTION_REFUSED, NO_ERROR};
use hap_quic::recovery::{Algorithm, Settings, Time};
use hap_quic::streams::{Elasticity, Load, Mux, Settings as MuxSettings};
use hap_quic::transport_params::{LocalSettings, TransportParameters};
use hap_quic::{Cid, ConnectionError, Side};
use hap_stick::Event as Counted;
use rustls::HandshakeKind;
use tokio::sync::{Notify, mpsc};
use tokio::task::{spawn_local, yield_now};
use tokio::time::{Instant, sleep_until};

use super::host::Host;
use super::stream::{self, Sending};
use super::streams::{App, Head, Timeouts};
use super::{BURST, DATAGRAM_LIMIT, Datagram, Frontend, Listener, Listening, tx_memory};
use crate::filters::load;
use crate::h2::within;
use crate::listener::{self, Admitted, Reserved, Socket};
use crate::runtime::{Shared, ThreadInfo};
use crate::server::millis;
use crate::session::{self, ClientMux, Session};
use crate::tls::Permit;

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
    pub(super) frontend: Arc<Frontend>,
    pub(super) initial: Initial,
    /// The first connection ID of ours, in the table.
    pub(super) cid: Cid,
    pub(super) peer: SocketAddr,
    /// The address the client sent to.
    pub(super) destination: Option<SocketAddr>,
    pub(super) inbox: mpsc::Sender<Datagram>,
}

/// A connection as its task and those of its requests share it.
pub(crate) struct Conn {
    pub(super) quic: Connection<Mux, Host>,
    /// The HTTP/3 side, once the connection is accepted.
    pub(super) app: Option<App>,
    /// Told when a request's task has something for the connection.
    pub(super) wake: Rc<Notify>,
    /// Nothing more can be sent or received.
    pub(super) gone: bool,
    /// The connection is to be closed with this error of HTTP/3.
    pub(super) closing: Option<Code>,
    /// `silent-drop`: nothing more is said.
    pub(super) silent: bool,
    /// Datagrams which are to leave.
    pub(super) out: Vec<Vec<u8>>,
    /// When the pacer lets more go.
    pub(super) pace: Option<Instant>,
}

pub(crate) type Link = Rc<RefCell<Conn>>;

impl Conn {
    /// Gathers what is to be sent now, as the pacer allows.
    pub(super) fn flush(&mut self, time: Time) {
        let app = &mut self.app;
        self.pace = transmit(&mut self.quic, &mut self.out, time, |streams| {
            if let Some(app) = app.as_mut() {
                app.forget_freed(streams);
            }
        });
    }
}

/// Puts what `quic` has to send now into `out`, as the pacer allows; when it
/// lets more go. `freed` is told when streams have ended with what left.
pub(super) fn transmit<H: hap_quic::connection::Host>(
    quic: &mut Connection<Mux, H>,
    out: &mut Vec<Vec<u8>>,
    time: Time,
    mut freed: impl FnMut(&Mux),
) -> Option<Instant> {
    let paced = quic.recovery().pacing();
    let mut pace = None;
    loop {
        let limit = if paced {
            quic.recovery().pace(time, 0) as usize
        } else {
            usize::MAX
        };
        let datagrams = quic.transmit(time, limit);
        if paced {
            let sent = quic.stream_datagrams();
            quic.recovery().paced(sent as u32);
            if sent >= limit && quic.streams().wants_to_send() && quic.recovery().room() > 0 {
                let delay = quic.recovery().pacing_delay_ms();
                pace = Some(Instant::now() + Duration::from_millis(delay.into()));
            }
        }
        out.extend(datagrams);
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
        ns: u64::try_from(shared.started.elapsed().as_nanos()).unwrap_or(u64::MAX),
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

/// The transport of a new connection (`qc_new_conn()`).
fn connection(new: &New) -> Connection<Mux, Host> {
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
    let elasticity = (global.tune.streams_elasticity != 0).then(|| {
        let counted = shared.clone();
        Elasticity {
            percent: u32::try_from(global.tune.streams_elasticity).unwrap_or(u32::MAX),
            thread_groups: shared.thread_groups,
            committed: shared.quic.committed(new.thread.group),
            load: Arc::new(move || Load {
                hard_max_connections: counted.hard_max_connections,
                connections: counted.connections.load(Ordering::Relaxed),
            }),
        }
    });
    if let Some(elasticity) = &elasticity {
        elasticity.cap(&mut local);
    }
    let streams = Mux::new(
        Side::Server,
        &local,
        MuxSettings {
            bufsize,
            small: global.tune.bufsize_small,
            max_frame_loss: tune.max_frame_loss,
            max_total_streams: u64::from(global.quic.max_total_streams),
            elasticity,
        },
    );
    let host = Host {
        shared: shared.clone(),
        inbox: new.inbox.clone(),
        proxy: new.proxy,
        bind: new.bind,
        chosen: None,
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
    if new.initial.refuse {
        quic.close(ConnectionError::transport(CONNECTION_REFUSED));
    }
    quic
}

/// Whether a connection of a stopping frontend says goodbye now: at once,
/// more likely the further the window of `close-spread-time` is gone, or never
/// where the client is to close (`qcc_io_process()`).
fn says_goodbye(shared: &Shared, spread_end: &mut Option<Instant>) -> bool {
    let spread = Duration::from_millis(shared.global.close_spread_ms.into());
    if spread.is_zero() {
        return shared.global.active_close;
    }
    let end = *spread_end.get_or_insert(Instant::now() + spread);
    end.saturating_duration_since(Instant::now()) <= within(spread)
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
    let host = link.quic.host();
    let chosen = host.chosen.take();
    let transcript = Transcript {
        received: std::mem::take(&mut host.hello),
        sent: std::mem::take(&mut host.answer),
    };
    let data = crate::tls::data(shared, &transcript, chosen.as_ref(), link.quic.tls(), true);
    let mut session = Session {
        frontend: new.proxy,
        hardening: line.hardening,
        thread: new.thread,
        source: addresses.source,
        destination: addresses.destination,
        connection: addresses,
        accepted: session::now(),
        accepted_at: Instant::now(),
        handshake: 0,
        idle: None,
        client_socket: None,
        client_fd: None,
        listener: line.id.map_or(new.bind as i64 + 1, i64::from),
        socket: new.socket.place(),
        vars: Rc::default(),
        counters: Rc::new(shared.tables.slots()),
        glitches: Arc::default(),
        private: Default::default(),
        prefer_last: Rc::default(),
        tlvs: Vec::new(),
        tls: Some(Rc::new(data)),
        mux: ClientMux::H1(0),
        probe: None,
        rcvd_proxy: false,
    };
    drop(arriving);
    // `silent-drop` closes as `reject` does: the connection says so.
    if crate::tcp::handshake::admit(shared, &mut session).is_err() {
        return Taken::Refused;
    }
    session::count(shared, &session);
    session.counters.count(Counted::Session, shared.clock);
    session::count_mux(shared, &session, 3);

    let mut options = shared.client_parser;
    crate::session::harden(shared, &mut options, &session);
    let relaxed = proxy.options.on.contains(Flags::ACCEPT_UNSAFE_REQUEST);
    options.accept = crate::h1::client_violations(proxy, &shared.global);
    let h3 = h3::Connection::new(
        false,
        h3::Settings {
            options,
            max_rewrite: shared.global.tune.max_rewrite.max(0) as usize,
            relaxed,
        },
    );
    let peer_uni = link.quic.peer_parameters().initial_max_streams_uni;
    let mux = link.quic.streams();
    let started = App::start(
        mux,
        h3,
        session,
        new.frontend.clone(),
        shared.message_capacity(),
        peer_uni,
    );
    match started {
        Ok(app) => Taken::Accepted(Box::new(app), (slot, None)),
        Err(code) => {
            link.closing = Some(code);
            Taken::Refused
        }
    }
}

/// The task of one connection.
struct Task {
    new: New,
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
    /// The counts of an accepted connection.
    slot: Option<Admitted>,
    tls: Option<Permit>,
    handshake: Gauge,
    unaccepted: Gauge,
    half_open: Gauge,
    timeouts: Timeouts,
    sending: Sending,
    complete: bool,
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
    /// Requests to spawn, each with its session.
    requests: Vec<(Head, Session)>,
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
        if conn
            .quic
            .timeout()
            .is_some_and(|at| tick::is_expired(at, time.ms))
        {
            conn.quic.on_timeout(time);
        }
        while let Some(event) = conn.quic.poll_event() {
            match event {
                Event::Complete => {
                    let resumed = conn
                        .quic
                        .tls()
                        .is_some_and(|tls| tls.handshake_kind() == Some(HandshakeKind::Resumed));
                    count(&self.new, Some(resumed));
                    self.complete = true;
                    self.handshake.leave();
                    self.unaccepted.enter();
                }
                Event::PeerClosed(error) => {
                    if error.application {
                        self.new.frontend.h3.peer_error(error.code);
                    }
                }
                Event::TimedOut | Event::NewToken(_) => {}
            }
        }
        // An alert ends a handshake (`ha_quic_send_alert()`).
        let error = conn.quic.error();
        if !self.complete
            && !self.alerted
            && conn.quic.phase() != Phase::Open
            && !error.application
            && (0x100..0x200).contains(&error.code)
        {
            self.alerted = true;
            count(&self.new, None);
        }
        if conn.quic.state() != Handshake::Initial {
            self.half_open.leave();
        }
        if self.complete && conn.app.is_none() && conn.quic.phase() == Phase::Open {
            // What ends the handshake leaves before the connection is looked
            // at further.
            conn.flush(time);
            self.try_accept(conn);
        }
        if let Some(app) = conn.app.as_mut() {
            if conn.quic.phase() == Phase::Open {
                match app.process(conn.quic.streams()) {
                    // Acknowledgements alone renew nothing; with output
                    // waiting they let it move.
                    Ok(any) => {
                        if any || conn.quic.streams().wants_to_send() {
                            self.active = self.heard;
                        }
                    }
                    Err(code) => {
                        conn.closing.get_or_insert(code);
                    }
                }
                for head in std::mem::take(&mut app.heads) {
                    turn.requests.push((head, app.session.for_stream()));
                }
                let expired = app
                    .deadline(
                        &self.timeouts,
                        conn.quic.streams().wants_to_send(),
                        self.active,
                    )
                    .is_some_and(|at| at <= Instant::now());
                if expired {
                    app.shut_down(conn.quic.streams());
                    self.over = true;
                } else if shared.closing(self.new.proxy) {
                    if self.own.is_none() && shared.stopping() {
                        // The listener's socket is closed with the process's
                        // listeners: there is nothing to say it on.
                        conn.silent = true;
                    } else if self.own.is_none() {
                        app.shut_down(conn.quic.streams());
                        self.over = true;
                    } else if says_goodbye(&shared, &mut self.spread_end) {
                        app.shut_down(conn.quic.streams());
                    }
                }
                // The connection closes once what was said has arrived
                // (`qc_check_close_on_released_mux()`).
                let streams = conn.quic.streams();
                if (self.over || app.shutting && app.attached == 0)
                    && !streams.wants_to_send()
                    && !streams.unacked()
                {
                    conn.closing.get_or_insert(Code::H3_NO_ERROR);
                }
            }
            let glitches = app.h3.glitches();
            if glitches != self.glitches {
                let more = glitches - self.glitches;
                self.glitches = glitches;
                app.session.glitches.fetch_add(more, Ordering::Relaxed);
                app.session
                    .counters
                    .count(Counted::Glitches(more), shared.clock);
                // `_qcc_report_glitch()`
                let global = &shared.global;
                let most = global.quic.fe.glitches_threshold;
                if most != 0
                    && glitches >= most
                    && load::idle_percent() <= global.tune.glitch_kill_max_idle
                {
                    conn.closing.get_or_insert(Code::H3_EXCESSIVE_LOAD);
                }
            }
        }
        if conn.silent {
            return None;
        }
        // What the streams have said leaves before the connection closes.
        conn.flush(time);
        if let Some(code) = conn.closing.take() {
            conn.quic.close(ConnectionError::application(code.0));
            conn.flush(time);
        }
        turn.datagrams = std::mem::take(&mut conn.out);
        let phase = conn.quic.phase();
        if phase != Phase::Open
            && !conn.gone
            && let Some(app) = conn.app.as_mut()
        {
            conn.gone = true;
            app.abandon();
        }
        // What the connection counts in is free as soon as it is closed and its
        // requests are over: the transport alone lasts for the closing period
        // (`quic_conn_release()`).
        if phase != Phase::Open && conn.app.as_ref().is_none_or(|app| app.attached == 0) {
            self.release();
        }
        if phase == Phase::Dead {
            // The last words are still to be sent.
            return (!turn.datagrams.is_empty()).then_some(turn);
        }
        let now_instant = Instant::now();
        let transport = conn
            .quic
            .timeout()
            .map(|at| now_instant + Duration::from_millis(tick::remain(time.ms, at).max(0) as u64));
        let mux = conn
            .app
            .as_ref()
            .filter(|_| !conn.gone && !self.over)
            .and_then(|app| {
                let sending = conn.quic.streams().wants_to_send();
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
        Some(turn)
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
        self.connected_for = Some(peer);
        let global = &self.new.shared.global;
        let line = &self.new.shared.proxies[self.new.proxy].binds[self.new.bind];
        let wanted = global.quic.sock_per_conn && line.quic.socket == QuicSocket::Connection;
        // Without one the listener's serves.
        self.own = self
            .new
            .destination
            .filter(|_| wanted)
            .and_then(|local| Datagrams::connected(local, peer).ok())
            .map(Rc::new);
    }

    fn try_accept(&mut self, conn: &mut Conn) {
        if self.retry.is_some_and(|at| at > Instant::now()) {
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
                self.retry = wait.map(|w| Instant::now() + w);
            }
            Taken::Accepted(app, admitted) => {
                self.unaccepted.leave();
                self.slot = Some(admitted);
                self.active = Instant::now();
                conn.app = Some(*app);
            }
            Taken::Refused => {
                self.unaccepted.leave();
                if conn.closing.is_none() {
                    conn.quic.close(ConnectionError::transport(NO_ERROR));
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
        for _ in 0..BURST {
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

    /// Gives the transport a datagram and those which wait behind it.
    fn receive(&mut self, first: Datagram, inbox: &mut mpsc::Receiver<Datagram>) {
        let time = now(&self.new.shared);
        let mut conn = self.link.borrow_mut();
        conn.quic.receive(&first.bytes, first.from, time);
        for _ in 1..BURST {
            let Ok(datagram) = inbox.try_recv() else {
                break;
            };
            conn.quic.receive(&datagram.bytes, datagram.from, time);
        }
        self.heard = Instant::now();
    }

    /// Takes the connection out of the table.
    fn forget(&self) {
        let mut conn = self.link.borrow_mut();
        conn.gone = true;
        if let Some(app) = conn.app.as_mut() {
            app.abandon();
        }
        let mut table = self.new.shared.quic.table.lock();
        table.remove(&self.new.cid);
        for (_, issued) in conn.quic.local_cids().iter() {
            table.remove(&issued.cid);
        }
    }
}

/// Drives the connection until it is over.
pub(super) async fn run(
    new: New,
    process: Reserved,
    tls: Permit,
    mut inbox: mpsc::Receiver<Datagram>,
) {
    let shared = new.shared.clone();
    let proxy = &shared.proxies[new.proxy];
    let wake: Rc<Notify> = Rc::default();
    let link: Link = Rc::new(RefCell::new(Conn {
        quic: connection(&new),
        app: None,
        wake: wake.clone(),
        gone: false,
        closing: None,
        silent: false,
        out: Vec::new(),
        pace: None,
    }));
    let client = millis(proxy.timeouts.client);
    let mut half_open = Gauge::new(new.frontend.clone(), |f| &f.half_open);
    if !new.initial.validated {
        half_open.enter();
    }
    let mut handshake = Gauge::new(new.listening.clone(), |l| &l.handshakes);
    handshake.enter();
    let mut task = Task {
        link,
        process: Some(process),
        over: false,
        own: None,
        connected_for: None,
        spread_end: None,
        slot: None,
        tls: Some(tls),
        handshake,
        unaccepted: Gauge::new(new.listening.clone(), |l| &l.unaccepted),
        half_open,
        timeouts: Timeouts {
            client,
            fin: millis(proxy.timeouts.client_fin).or(client),
            request: millis(proxy.timeouts.http_request),
            keep_alive: millis(proxy.timeouts.http_keep_alive),
        },
        sending: Sending {
            max_headers: shared.client_parser.max_headers,
            drop_trailers: proxy
                .options
                .on
                .contains(Flags::HTTP_DROP_RESPONSE_TRAILERS),
            room: shared.message_capacity(),
        },
        complete: false,
        alerted: false,
        full: false,
        retry: None,
        active: Instant::now(),
        heard: Instant::now(),
        glitches: 0,
        new,
    };
    let source: Option<IpAddr> = task.new.destination.map(|a| a.ip());
    let mut state = shared.state.subscribe();
    let mut watching = true;
    loop {
        // Registered before looking, so that no release is missed.
        let released = shared.released.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        let Some(turn) = task.turn() else {
            break;
        };
        for (head, mut session) in turn.requests {
            session.mux = ClientMux::Quic(task.link.clone(), head.id);
            spawn_local(stream::serve(
                task.link.clone(),
                head,
                shared.clone(),
                session,
                task.sending,
            ));
        }
        let peer = task.link.borrow().quic.peer_address();
        task.connect_socket(peer);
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
            if sent.is_err() {
                break;
            }
        }
        if task.link.borrow().quic.phase() == Phase::Dead {
            break;
        }
        let deadline = turn.deadline;
        tokio::select! {
            biased;
            datagram = inbox.recv() => {
                if let Some(datagram) = datagram {
                    task.receive(datagram, &mut inbox);
                    // Requests get their turn between bursts.
                    yield_now().await;
                }
            }
            readable = async {
                match &own {
                    Some(socket) => socket.readable().await,
                    None => std::future::pending().await,
                }
            } => {
                if readable.is_ok() {
                    if !task.read_own() {
                        break;
                    }
                    yield_now().await;
                }
            }
            () = wake.notified() => {}
            () = &mut released, if task.full => {}
            changed = state.changed(), if watching => watching = changed.is_ok(),
            () = async {
                match deadline {
                    Some(at) => sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
    }
    task.forget();
}
