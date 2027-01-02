//! The HTTP/3 side of the streams of one connection: what arrives on them is
//! decoded into messages, and each request gets a task which runs the stream
//! engine.
//! C: mux_quic.c: qcc_decode_qcs, qcs_attach_sc, qcc_refresh_timeout,
//! qcc_app_shutdown; h3.c: h3_attach, h3_finalize

use std::collections::BTreeMap;
use std::io::Write as _;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use hap_http::h1::{Hardening, LiveHardening};
use hap_http::h3::{self, Code, Outcome, StreamKind};
use hap_http::message::Message;
use hap_quic::id_map::IdMap;
use hap_quic::streams::{Event, Mux};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::Totals;
use super::conn::{Origin, Traced};
use crate::runtime::Shared;
use crate::session::Session;
use crate::trace::quic::{h3 as traced, qcm};
use hap_quic::streams::State;

/// One stream on which the peer sends, or we answer.
pub(super) struct H3Stream {
    pub(super) rx: h3::Stream,
    /// What has been decoded and not taken yet.
    pub(super) message: Message,
    /// The head of the request has been decoded.
    pub(super) head: bool,
    /// A task serves the request.
    pub(super) served: bool,
    /// The end of the stream has been decoded.
    pub(super) ended: bool,
    /// Trailers are next and what was before them has just been taken. C only decodes them
    /// into an empty buffer (`h3_trailers_to_htx()`), in the connection's next turn, so who
    /// only looks for what is there already does not get them.
    pub(super) late_trailers: bool,
    /// Reading was given up.
    pub(super) failed: bool,
    /// The peer's RESET_STREAM.
    pub(super) reset: bool,
    /// The peer's STOP_SENDING.
    pub(super) stopped: bool,
    /// Its code (`abort_info`).
    pub(super) abort: Option<u64>,
    /// Told when there is more of the request, or none will come.
    pub(super) readable: Rc<Notify>,
    /// Told when the response can go on, or never will.
    pub(super) writable: Rc<Notify>,
}

impl H3Stream {
    fn new(rx: h3::Stream, capacity: usize) -> H3Stream {
        H3Stream {
            rx,
            message: Message::new(capacity),
            head: false,
            served: false,
            late_trailers: false,
            ended: false,
            failed: false,
            reset: false,
            stopped: false,
            abort: None,
            readable: Rc::default(),
            writable: Rc::default(),
        }
    }
}

/// A request whose head has just been decoded.
pub(super) struct Head {
    pub(super) id: u64,
    pub(super) message: Message,
    pub(super) hardening: (Hardening, Hardening),
    pub(super) length: Option<u64>,
}

/// The HTTP/3 state of a connection which has been accepted.
pub(super) struct App {
    pub(super) h3: h3::Connection,
    /// The streams carry HTTP/0.9 instead, and nothing of HTTP/3 is used.
    pub(super) hq: bool,
    pub(super) streams: IdMap<u64, Box<H3Stream>>,
    /// That of the connection; each request has its own copy.
    pub(super) session: Session,
    pub(super) frontend: Arc<Totals>,
    /// Room for one message.
    pub(super) capacity: usize,
    /// Requests to be given a task.
    pub(super) heads: Vec<Head>,
    /// Streams which have a task (`nb_sc`).
    pub(super) attached: usize,
    /// Request streams which wait for their head, since when.
    pub(super) opening: BTreeMap<u64, Instant>,
    /// Whether any request stream has been opened.
    pub(super) requested: bool,
    /// When the last request left (`idle_start`).
    pub(super) idle_start: Instant,
    /// A GOAWAY is out: the connection closes once the requests are done.
    pub(super) shutting: bool,
    /// Our control stream.
    control: Option<u64>,
    /// What it is to say first, until it is open.
    settings: Option<Vec<u8>>,
    /// [`Mux::freed`] when the streams were last looked at.
    freed: u64,
    /// The `http-hardening` profile, whose checks may change.
    pub(super) hardening: Option<LiveHardening>,
    /// What the traces need of the connection.
    pub(super) tracing: Traced,
}

impl App {
    /// Takes up HTTP/3 (`h3_finalize()`): our control stream with SETTINGS.
    /// `peer_uni` is how many unidirectional streams the client lets us open.
    pub(super) fn start(
        h3: h3::Connection,
        session: Session,
        frontend: Arc<Totals>,
        capacity: usize,
        peer_uni: u64,
        hq: bool,
    ) -> Result<App, Code> {
        let mut app = App {
            h3,
            hq,
            streams: IdMap::default(),
            session,
            frontend,
            capacity,
            heads: Vec::new(),
            attached: 0,
            opening: BTreeMap::new(),
            requested: false,
            idle_start: crate::clock::now(),
            shutting: false,
            control: None,
            settings: None,
            freed: 0,
            hardening: None,
            tracing: None,
        };
        if hq {
            return Ok(app);
        }
        app.settings = Some(app.h3.start(peer_uni)?);
        Ok(app)
    }

    /// Opens our control stream and sends SETTINGS (`h3_finalize()`). C does
    /// so once it has read what came with the handshake, before it sends.
    #[inline]
    pub(super) fn open_control(&mut self, mux: &mut Mux) -> Result<(), Code> {
        if self.settings.is_none() {
            return Ok(());
        }
        self.open_control_now(mux)
    }

    #[cold]
    #[inline(never)]
    fn open_control_now(&mut self, mux: &mut Mux) -> Result<(), Code> {
        let Some(settings) = self.settings.take() else {
            return Ok(());
        };
        if self.tracing.is_some() {
            self.trace_opening(mux);
        }
        let Ok(id) = mux.open(false) else {
            if self.tracing.is_some() {
                self.trace(
                    |shared, about| {
                        traced::refused(shared, &about, traced::NO_CONTROL_STREAM);
                    },
                    None,
                );
                if let Some(tracing) = &self.tracing {
                    tracing.say(mux, qcm::FINALIZE_FAILED, None);
                }
            }
            return Err(Code::H3_INTERNAL_ERROR);
        };
        mux.set_unrestricted(id);
        mux.set_critical(id, Code::H3_CLOSED_CRITICAL_STREAM.0);
        self.traced(traced::ATTACH, Some(id));
        self.traced(traced::CONTROL_SEND, Some(id));
        mux.write(id, &settings, false);
        self.control = Some(id);
        if self.tracing.is_some() {
            self.trace_opened(mux);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn trace_opening(&self, mux: &Mux) {
        if let Some(tracing) = &self.tracing {
            tracing.step(mux, qcm::F_APP_INIT, true, None);
        }
        self.trace(
            |shared, about| traced::entered(shared, &about, traced::FINALIZE),
            None,
        );
    }

    #[cold]
    #[inline(never)]
    fn trace_opened(&self, mux: &Mux) {
        self.trace(
            |shared, about| traced::left(shared, &about, traced::FINALIZE),
            None,
        );
        if let Some(tracing) = &self.tracing {
            tracing.facts.state.set(qcm::APP_INIT);
            tracing.step(mux, qcm::F_APP_INIT, false, None);
        }
    }

    /// Acts on what the mux has to tell. An error closes the connection.
    /// True if there was something, which renews `timeout client`.
    pub(super) fn process(&mut self, mux: &mut Mux) -> Result<bool, Code> {
        let mut any = false;
        while let Some(event) = mux.poll_event() {
            any = true;
            match event {
                Event::Opened(id) => self.open(mux, id)?,
                Event::Readable(id) => self.receive(mux, id)?,
                Event::Writable(id) => {
                    if let Some(stream) = self.streams.get(&id) {
                        stream.writable.notify_one();
                    }
                }
                Event::Reset { id, .. } => {
                    // What came before the reset is decoded first.
                    self.receive(mux, id)?;
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.reset = true;
                        stream.readable.notify_one();
                    }
                }
                Event::StopSending { id, code } => {
                    if let Some(stream) = self.streams.get_mut(&id) {
                        // The stream is over for the application, which may
                        // be waiting to read.
                        stream.stopped = true;
                        stream.abort.get_or_insert(code);
                        stream.readable.notify_one();
                        stream.writable.notify_one();
                    }
                }
            }
        }
        mux.process();
        self.forget_freed(mux);
        self.open_control(mux)?;
        Ok(any)
    }

    /// Has `h3` and `mux` tell what they do while their sources are on, and
    /// keeps what that needs only so long. `gone`: the connection is.
    #[cold]
    #[inline(never)]
    pub(super) fn watch(
        &mut self,
        shared: &Arc<Shared>,
        origin: Origin,
        mux: &mut Mux,
        gone: bool,
    ) {
        if !crate::trace::quic::wanted(shared) {
            self.tracing = None;
            mux.watch(None);
            self.h3.watch(None);
            return;
        }
        if self.tracing.is_none() {
            let mut tracing = origin.tracing(shared);
            tracing.released = gone;
            let facts = &tracing.facts;
            facts.accepted.set(true);
            facts.state.set(if gone {
                qcm::APP_NULL
            } else if self.shutting {
                qcm::APP_SHUT
            } else if self.control.is_some() {
                qcm::APP_INIT
            } else {
                qcm::APP_NULL
            });
            facts.attached.set(self.attached as u32);
            let served = self.streams.iter().filter(|(_, s)| s.served);
            facts
                .sessions
                .borrow_mut()
                .extend(served.map(|(&id, _)| id));
            self.tracing = Some(tracing);
        }
        let Some(tracing) = &self.tracing else {
            return;
        };
        tracing.watch(mux);
        let on = traced::on(&tracing.shared);
        if on != self.h3.watched() {
            let watch = on.then(|| traced::watch(&tracing.shared, tracing.ids));
            self.h3.watch(watch);
        }
    }

    /// Writes what `line` says of the stream `id` while `h3` is on.
    #[inline]
    fn trace(&self, line: impl FnOnce(&Shared, traced::About), id: Option<u64>) {
        if let Some(tracing) = &self.tracing {
            tracing.h3(line, id);
        }
    }

    /// The `h3_attach()`, `h3_detach()` or `h3_send_goaway()` of a stream or,
    /// without one, of the connection.
    #[inline]
    fn traced(&self, fun: traced::Fun, id: Option<u64>) {
        self.trace(
            move |shared, about| {
                traced::entered(shared, &about, fun);
                traced::left(shared, &about, fun);
            },
            id,
        );
    }

    /// Drops what is kept for streams the mux has forgotten and no task has
    /// (`qcs_free()`): not every stream becomes a request.
    pub(super) fn forget_freed(&mut self, mux: &Mux) {
        if mux.freed() == self.freed {
            return;
        }
        self.freed = mux.freed();
        self.streams.retain(|&id, s| s.served || mux.has(id));
        self.opening.retain(|&id, _| mux.has(id));
    }

    fn open(&mut self, mux: &mut Mux, id: u64) -> Result<(), Code> {
        let (rx, refused) = self.h3.open(id);
        let request = rx.kind() == StreamKind::Request;
        let capacity = if request { self.capacity } else { 0 };
        self.streams
            .insert(id, Box::new(H3Stream::new(rx, capacity)));
        self.traced(traced::ATTACH, Some(id));
        if request {
            self.requested = true;
            self.opening.insert(id, crate::clock::now());
        }
        if let Some(code) = refused.filter(|_| !self.hq) {
            self.abort(mux, id, code);
        }
        self.receive(mux, id)
    }

    /// Gives up the stream in both directions.
    fn abort(&mut self, mux: &mut Mux, id: u64, code: Code) {
        mux.stop_sending(id, code.0);
        mux.reset(id, code.0);
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.failed = true;
            stream.readable.notify_one();
            stream.writable.notify_one();
        }
    }

    /// Decodes what has arrived on `id`, as far as there is room for it
    /// (`qcc_decode_qcs()`).
    pub(super) fn receive(&mut self, mux: &mut Mux, id: u64) -> Result<(), Code> {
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
            self.receive_hq(mux, id);
            return Ok(());
        }
        if let Some(profile) = &self.hardening {
            self.h3.set_hardening(profile.get());
        }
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
            let received = self.h3.receive(
                &mut stream.rx,
                data,
                fin,
                &mut stream.message,
                &self.frontend.h3,
            );
            mux.consume(id, received.consumed);
            // `h3_close()`: the client may not reset what HTTP/3 runs on.
            if let Some(code) = stream.rx.critical() {
                mux.set_critical(id, code.0);
                if let Some(tracing) = &self.tracing
                    && stream.rx.is_control()
                {
                    tracing.facts.control.set(Some(id));
                }
            }
            match received.outcome {
                Outcome::Head => {
                    stream.head = true;
                    // The end came with the head, which has said so.
                    stream.ended |= fin && received.consumed == length;
                }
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
                    stream.failed = true;
                    break;
                }
                Outcome::Close(code) => {
                    if let Some(tracing) = &self.tracing {
                        tracing.say(mux, qcm::DECODE_FAILED, Some(id));
                    }
                    return Err(code);
                }
            }
        }
        stream.readable.notify_one();
        // The end of a request which a task reads already.
        if !before
            && stream.ended
            && stream.served
            && let Some(tracing) = &self.tracing
        {
            tracing.say(mux, qcm::REPORT_EOI, Some(id));
        }
        if let Some(code) = given_up {
            self.abort(mux, id, code);
            return Ok(());
        }
        self.serve(mux, id);
        Ok(())
    }

    /// Gives a request whose head is there to a task.
    fn serve(&mut self, mux: &mut Mux, id: u64) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.head && !stream.served && !stream.failed {
            stream.served = true;
            let message = std::mem::replace(&mut stream.message, Message::new(self.capacity));
            if self.heads.capacity() == 0 {
                self.heads = HEADS.take();
            }
            self.heads.push(Head {
                id,
                message,
                hardening: stream.rx.hardening(),
                length: stream.rx.declared_length(),
            });
            self.opening.remove(&id);
            self.attached += 1;
            if let Some(tracing) = &self.tracing {
                tracing.step(mux, qcm::F_ATTACH, true, Some(id));
            }
            let last = mux.attach(id);
            if let Some(tracing) = &self.tracing {
                tracing.attached(id);
                if stream.ended {
                    tracing.say(mux, qcm::END_OF_INPUT, Some(id));
                }
                tracing.step(mux, qcm::F_ATTACH, false, Some(id));
            }
            if last {
                self.shut_down(mux);
            }
        }
    }

    /// Reads an HTTP/0.9 request (`hq_interop_rcv_buf_req()`). Nothing is
    /// read on unidirectional streams, and nothing after the request.
    fn receive_hq(&mut self, mux: &mut Mux, id: u64) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        while !stream.failed {
            let Some((data, fin)) = mux.read(id) else {
                break;
            };
            let length = data.len();
            if length == 0 && !fin {
                break;
            }
            if id & 2 == 0 && !stream.head && length != 0 {
                match super::hq::request(data) {
                    super::hq::Request::Path(path) => {
                        stream.head = super::hq::head(path, fin, &mut stream.message);
                        stream.failed = !stream.head;
                    }
                    super::hq::Request::Truncated => {
                        // What C writes on its standard error.
                        if length >= self.capacity {
                            let _ = writeln!(std::io::stderr(), "content too big");
                            stream.failed = true;
                        } else {
                            let _ = writeln!(std::io::stderr(), "truncated stream");
                        }
                        break;
                    }
                    super::hq::Request::Malformed => {
                        let _ = writeln!(std::io::stderr(), "malformed stream");
                        stream.failed = true;
                        break;
                    }
                }
            } else if fin && stream.served {
                stream.message.set_eom();
            }
            mux.consume(id, length);
            if fin {
                stream.ended = true;
                break;
            }
        }
        stream.readable.notify_one();
        self.serve(mux, id);
    }

    /// Says goodbye (`qcc_app_shutdown()`, `h3_shutdown()`).
    pub(super) fn shut_down(&mut self, mux: &mut Mux) {
        if std::mem::replace(&mut self.shutting, true) {
            return;
        }
        // A connection which cannot have it is closed already.
        let _ = self.open_control(mux);
        if self.tracing.is_some() {
            self.trace_shutting(mux);
        }
        if let Some(goaway) = self.h3.goaway()
            && let Some(control) = self.control
        {
            mux.write(control, &goaway, false);
        }
        if self.tracing.is_some() {
            self.trace_shut(mux);
        }
    }

    #[cold]
    #[inline(never)]
    fn trace_shutting(&self, mux: &Mux) {
        if let Some(tracing) = &self.tracing {
            tracing.step(mux, qcm::F_APP_SHUTDOWN, true, None);
            tracing.say(mux, qcm::GRACEFUL, None);
        }
        self.trace(
            |shared, about| traced::entered(shared, &about, traced::SHUTDOWN),
            None,
        );
        self.traced(traced::GOAWAY_SEND, None);
    }

    #[cold]
    #[inline(never)]
    fn trace_shut(&self, mux: &Mux) {
        self.trace(
            |shared, about| traced::left(shared, &about, traced::SHUTDOWN),
            None,
        );
        if let Some(tracing) = &self.tracing {
            tracing.facts.state.set(qcm::APP_SHUT);
            tracing.step(mux, qcm::F_APP_SHUTDOWN, false, None);
        }
    }

    /// The task of `id` has left.
    pub(super) fn detach(&mut self, mux: &mut Mux, id: u64) {
        if self.tracing.is_some() {
            self.trace_detaching(mux, id);
        }
        mux.detach(id);
        if let Some(tracing) = &self.tracing {
            tracing.step(mux, qcm::F_DETACH, false, Some(id));
        }
        mux.process();
        self.streams.remove(&id);
        self.attached = self.attached.saturating_sub(1);
        self.idle_start = crate::clock::now();
    }

    #[cold]
    #[inline(never)]
    fn trace_detaching(&self, mux: &Mux, id: u64) {
        self.traced(traced::DETACH, Some(id));
        if let Some(tracing) = &self.tracing {
            tracing.step(mux, qcm::F_DETACH, true, Some(id));
            tracing.detached(id);
            if matches!(mux.state(id), Some(State::Open | State::HalfClosedRemote)) {
                tracing.say(mux, qcm::DETACHING, Some(id));
            }
        }
    }

    /// The lines of `qcc_release()`, once.
    #[cold]
    #[inline(never)]
    fn trace_release(&mut self, mux: &Mux) {
        let Some(tracing) = &mut self.tracing else {
            return;
        };
        let released = std::mem::replace(&mut tracing.released, true);
        if !released {
            tracing.say(mux, qcm::DEAD, None);
            tracing.step(mux, qcm::F_RELEASE, true, None);
            mux.tell_release();
        }
        if !self.hq {
            // `qcc_release()` frees every stream.
            let ids = self.streams.keys().copied().chain(self.control);
            let mut ids: Vec<u64> = ids.collect();
            ids.sort_unstable();
            for id in ids {
                self.traced(traced::DETACH, Some(id));
            }
        }
        if !released && let Some(tracing) = &self.tracing {
            tracing.say(mux, qcm::APP_RELEASED, None);
            tracing.say(mux, qcm::RELEASE, None);
            tracing.step(mux, qcm::F_RELEASE, false, None);
            tracing.facts.state.set(qcm::APP_NULL);
        }
    }

    /// The connection is gone: the tasks are told.
    pub(super) fn abandon(&mut self, mux: &Mux) {
        if self.tracing.is_some() {
            self.trace_release(mux);
        }
        for stream in self.streams.values_mut() {
            stream.reset = true;
            stream.stopped = true;
            stream.readable.notify_one();
            stream.writable.notify_one();
        }
    }

    /// When the connection is closed for having had nothing to do
    /// (`qcc_refresh_timeout()`). `active` is when something last happened.
    pub(super) fn deadline(
        &self,
        timeouts: &Timeouts,
        sending: bool,
        active: Instant,
    ) -> Option<Instant> {
        let fallback = timeouts.client.map(|t| active + t);
        if self.attached != 0 {
            return None;
        }
        if sending {
            return fallback;
        }
        if self.shutting {
            return timeouts.fin.map(|t| active + t);
        }
        let started = self.opening.values().min().copied();
        let own = if started.is_some() || !self.requested {
            let since = started.unwrap_or(self.idle_start);
            timeouts.request.map(|t| since + t)
        } else {
            let limit = timeouts.keep_alive.or(timeouts.request);
            limit.map(|t| self.idle_start + t)
        };
        own.or(fallback)
    }
}

thread_local! {
    /// An empty list of requests to spawn with room, for the next of any
    /// connection: one which waits holds none.
    static HEADS: std::cell::Cell<Vec<Head>> = const { std::cell::Cell::new(Vec::new()) };
}

/// Takes the list of a connection for the next, once all of it is spawned.
pub(super) fn keep_heads(heads: &mut Vec<Head>) {
    if heads.is_empty() && heads.capacity() <= 4 {
        HEADS.set(std::mem::take(heads));
    }
}

/// The frontend's timeouts which a connection runs on.
#[derive(Clone, Copy, Debug)]
pub(super) struct Timeouts {
    pub(super) client: Option<Duration>,
    pub(super) fin: Option<Duration>,
    pub(super) request: Option<Duration>,
    pub(super) keep_alive: Option<Duration>,
}

#[cfg(test)]
mod tests {
    use crate::session::ClientMux;
    use hap_quic::Side;
    use hap_quic::connection::Streams;
    use hap_quic::frame::{self, Frame};
    use hap_quic::streams::Settings;
    use hap_quic::transport_params::{LocalSettings, TransportParameters};

    use super::*;
    use crate::runtime::ThreadInfo;

    /// The HTTP/3 and stream sides of a server's connection.
    fn server() -> (Mux, App) {
        let local = TransportParameters::local(
            &LocalSettings {
                bufsize: 16384,
                max_idle_timeout: 30_000,
                max_concurrent_streams: 100,
                max_total_streams: 0,
                stream_rxbuf: 0,
                data_ratio: 90,
            },
            Side::Server,
        );
        let mut mux = Mux::new(
            Side::Server,
            &local,
            Settings {
                bufsize: 16384,
                small: 1024,
                max_frame_loss: 10,
                max_total_streams: 0,
                elasticity: None,
            },
        );
        mux.peer_parameters(&local);
        mux.set_window(1 << 20);
        let addresses = hap_sample::Addresses {
            source: None,
            destination: None,
        };
        let session = Session {
            frontend: 0,
            hardening: None,
            thread: ThreadInfo { index: 0, group: 0 },
            source: None,
            destination: None,
            connected: Some(Box::new(addresses)),
            accepted: (0, 0),
            accepted_at: Instant::now(),
            handshake: 0,
            idle: None,
            client_socket: None,
            client_fd: None,
            listener: 1,
            socket: 0,
            vars: Default::default(),
            counters: Rc::default(),
            glitches: Arc::default(),
            private: Default::default(),
            prefer_last: Default::default(),
            tlvs: Vec::new(),
            tls: None,
            early: None,
            mux: ClientMux::H1(0),
            probe: None,
            rcvd_proxy: false,
            attach: None,
        };
        let h3 = h3::Connection::new(
            false,
            h3::Settings {
                options: Default::default(),
                max_rewrite: 1024,
                relaxed: false,
            },
        );
        let app = App::start(h3, session, Arc::default(), 16384, 3, false).expect("HTTP/3");
        (mux, app)
    }

    /// Sends what the mux has and acknowledges it at once.
    fn flush(mux: &mut Mux) {
        loop {
            let (mut bytes, mut records) = (Vec::new(), Vec::new());
            mux.fill(1200, &mut bytes, &mut records);
            if records.is_empty() {
                break;
            }
            for record in records {
                mux.acked(record);
            }
        }
    }

    #[tokio::test]
    async fn streams_which_never_become_requests_are_forgotten() {
        let (mut mux, mut app) = server();
        // Half a HEADERS frame, nothing, and a head with two `:method`.
        let kinds: [&[u8]; 3] = [&[1, 40, 0, 0], &[], &[1, 4, 0, 0, 0xd1, 0xd1]];
        for n in 0..90 {
            let (id, data) = (n * 4, kinds[n as usize % 3]);
            if !data.is_empty() {
                mux.receive(&Frame::Stream(frame::Stream {
                    id,
                    offset: 0,
                    data,
                    fin: false,
                    with_length: true,
                }))
                .expect("taken");
                app.process(&mut mux).expect("open");
            }
            mux.receive(&Frame::ResetStream {
                id,
                code: 0x10c,
                final_size: data.len() as u64,
            })
            .expect("taken");
            app.process(&mut mux).expect("open");
            flush(&mut mux);
            app.process(&mut mux).expect("open");
        }
        assert_eq!(app.streams.len(), 0);
        assert_eq!(app.opening.len(), 0);
    }
}
