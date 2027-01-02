//! HTTP/2 from clients: a task for the connection, which reads and writes the
//! frames, and one per stream, which runs the stream engine as for HTTP/1.
//! C: mux_h2.c, the frontend side

pub(crate) mod backend;
mod conn;
mod demux;
pub(crate) mod load;
mod ping;
mod show;
mod stream;
#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::os::fd::AsRawFd;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::runtime::timer::{Sleep, sleep_until, timeout};
use hap_config::global::H2LogErrors;
use hap_config::proxy::options::Flags;
use hap_core::term_events::{TermLog, event};
use hap_http::h1::Options;
use hap_net::Transport;
use hap_stick::Event as Counted;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::coop::has_budget_remaining;
use tokio::task::{spawn_local, yield_now};
use tokio::time::Instant;

use crate::Owner;
use crate::h1::spare;
use crate::h1::split::split;
use crate::h1::{next_turn, read_lent};
use crate::log;
use crate::runtime::counters::{H2_COUNTERS, h2};
use crate::runtime::{Shared, State, discard_arrived};
use crate::server::millis;
use crate::session::{ClientMux, MuxFacts, Session};
use crate::trace::h2 as h2t;
use crate::watchdog::watched_in_place;

pub(crate) use backend::Ties;
pub(crate) use conn::State as StreamState;
pub(crate) use conn::{Config, Conn, Link, OTHER_ERR, Phase, Turn};
use conn::{Direct, Writer};
use conn::{ErrorCode, OUTPUT_KEPT, retire};
pub(crate) use demux::{Demux, Events, Parsing};
pub(crate) use ping::{Expiry, Ping};
use stream::Sending;

pub use hap_http::h2::PREFACE;
pub(crate) use show::left;

/// What the fetches ask of the connection and of its stream `sid`, unless it
/// is being worked on (`h2_ctl`, `h2_sctl`).
pub(crate) fn facts(link: &Link, sid: u32) -> Option<MuxFacts> {
    let conn = link.try_borrow().ok()?;
    Some(MuxFacts {
        http: Some(2),
        id: sid.into(),
        abort: conn.streams.get(&sid).and_then(|s| s.abort).map(u64::from),
        streams: conn.open,
        limit: conn
            .server
            .as_ref()
            .map_or(conn.config.streams, |s| s.limit),
    })
}

/// What the multiplexer of `link` has noted, if it has noted anything.
pub(crate) fn term_log(link: &Link) -> Option<TermLog> {
    let log = link.try_borrow().ok()?.term;
    (log != TermLog::default()).then_some(log)
}

/// Whether a protocol error of its stream `sid` has had it reset.
pub(crate) fn refused_stream(link: &Link, sid: u32) -> bool {
    let conn = link.try_borrow().ok();
    conn.as_ref()
        .and_then(|c| c.streams.get(&sid))
        .is_some_and(|s| s.seen.events.has(event::PROTO_ERR))
}

/// Whether what a client of an HTTP/1 connection sent first is the preface of
/// HTTP/2, all of it or so far (`h1_match_h2_preface`).
pub fn preface(buffer: &[u8]) -> Option<bool> {
    let length = buffer.len().min(PREFACE.len());
    (length != 0 && buffer[..length] == PREFACE[..length]).then_some(length == PREFACE.len())
}

/// Further off than any timeout: the kept timer of a connection starts here.
const LONG: Duration = Duration::from_secs(86400 * 365);

/// Waits for `deadline`, if there is one, with `sleep`, which is left as it is
/// where it ends no later.
async fn expired(mut sleep: Pin<&mut Sleep>, deadline: Option<Instant>) {
    let Some(at) = deadline else {
        return std::future::pending().await;
    };
    if sleep.rings_after(at) {
        sleep.as_mut().reset(at);
    }
    loop {
        sleep.as_mut().await;
        if !sleep.rings_before(at) {
            return;
        }
        sleep.as_mut().reset(at);
    }
}

/// What a connection waits for.
enum Event {
    Read(usize),
    Wrote(usize),
    Woken,
    /// The other tasks of the thread had their turn since the last read.
    Turn,
    /// The state of the process changed; false once it cannot again.
    Stopping(bool),
    TimedOut,
}

/// The timers of a connection without streams (`h2c_update_timeout`).
struct Timers {
    client: Option<Duration>,
    fin: Option<Duration>,
    request: Option<Duration>,
    keep_alive: Option<Duration>,
    deadline: Option<Instant>,
    /// The deadline as it was last set with nothing left to write. C sends
    /// before it looks at its timer, so output which goes out at once leaves
    /// that one in place.
    settled: Option<Instant>,
    /// Some output could not be written at once.
    blocked: bool,
    /// By when a soft stop wants idle connections gone (`close-spread-time`).
    spread_end: Option<Instant>,
    /// The frontend is stopped.
    stopped: bool,
    /// The connection has had a handshake to do, TLS or a PROXY header.
    handshaken: bool,
}

impl Timers {
    fn update(&mut self, conn: &mut Conn, buffered: bool) {
        let now = Instant::now();
        let after = |limit: Option<Duration>| limit.map(|l| now + l);
        conn.ping.disarm();
        // Nothing has arrived: the timer of `h2_init` runs on, unless the end
        // of a handshake wakes the connection, which has C look at it.
        let untouched = !conn.preface_seen && !buffered && !self.handshaken;
        self.deadline = if conn.attached != 0 {
            None
        } else if conn.pending() != 0 || !conn.senders.is_empty() {
            // What waits to go out, a GOAWAY included, has the full time.
            after(self.client)
        } else if conn.goaway_sent || conn.goaway_failed {
            // Not reset if it is running already: C looks once the GOAWAY is
            // out, and more of the client's frames renew nothing.
            let fin = after(self.fin);
            let running = if self.blocked {
                self.deadline
            } else {
                self.settled
            };
            fin.into_iter().chain(running).min().or(after(self.client))
        } else {
            let idle = if untouched {
                None
            } else if conn.max_id > 0 && !buffered && self.keep_alive.is_some() {
                self.keep_alive
            } else {
                self.request
            };
            let other = idle.map(|l| conn.idle_start + l).or(after(self.client));
            if untouched {
                other
            } else {
                conn.ping.arm(other, self.client, self.stopped)
            }
        };
        // Idle connections are closed all over the window of a soft stop.
        if conn.attached == 0
            && conn.pending() == 0
            && let Some(end) = self.spread_end
        {
            if crate::runtime::timer::is_over(end) {
                self.deadline = Some(now);
            } else if self.deadline.is_none_or(|d| d >= end) {
                self.deadline = Some(now + within(end.saturating_duration_since(now)));
            }
        }
        if conn.pending() == 0 {
            self.settled = self.deadline;
            self.blocked = false;
        }
    }

    /// Whether a connection of a stopping frontend says goodbye now (see
    /// [`Shared::closes_now`]), and if not, by when it is to be gone.
    fn says_goodbye(&mut self, shared: &Shared) -> bool {
        self.spread_end = shared.close_spread_end.lock().map(Instant::from_std);
        shared.closes_now()
    }
}

/// Returns `time` after the frontend has begun to stop: C's GOAWAY cannot be
/// written either, so the connection has the client's time from then on.
async fn stopped_for(shared: &Shared, frontend: usize, time: Option<Duration>) {
    let mut state = shared.state.subscribe();
    while !shared.closing(frontend) {
        // `shutdown frontend` is not announced.
        tokio::select! {
            Ok(()) = state.changed() => {}
            () = crate::runtime::timer::sleep(Duration::from_secs(1)) => {}
        }
    }
    match time {
        Some(time) => crate::runtime::timer::sleep(time).await,
        None => std::future::pending().await,
    }
}

/// `read`, noting in `waited` that it did not have what it wanted at once. A
/// task which has used up its turn is told so too, which says nothing about the
/// socket.
async fn noting_waits<F: Future>(read: F, waited: &mut bool) -> F::Output {
    let mut read = pin!(read);
    poll_fn(|context| {
        let had_turn = has_budget_remaining();
        let polled = read.as_mut().poll(context);
        *waited |= had_turn && polled.is_pending();
        polled
    })
    .await
}

/// A time below `limit`, any of them.
pub(crate) fn within(limit: Duration) -> Duration {
    let millis = u64::try_from(limit.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(u64::from(crate::runtime::random()) % millis.max(1))
}

/// Where a connection stands when it is taken up.
enum Start {
    /// Nothing is known but what has been read and whether there was a
    /// handshake.
    New(Vec<u8>, bool),
    /// It has been a connection to a server until the two SETTINGS were
    /// exchanged ([`crate::rhttp`]).
    Turned(Box<(Conn, Demux, Vec<u8>)>),
}

/// Serves the connection `transport` of `session`, of which `received` has
/// been read already. `handshaken` says that it had a handshake to do.
pub(crate) async fn run(
    shared: Arc<Shared>,
    session: Box<Session>,
    transport: Transport,
    (received, handshaken): (Vec<u8>, bool),
) {
    if shared.global.tune.h2_frontend {
        serve(shared, session, transport, Start::New(received, handshaken)).await;
    } else if shared.logs.trace.on(h2t::SOURCE) {
        h2t::bare(&shared, &h2t::DISABLED_ON_FRONTENDS);
    }
}

thread_local! {
    /// Where what a closing connection still brings is read to. Zeroing 4 kB
    /// for each one was a seventh of the instructions of a connection with one
    /// request.
    static SCRATCH: RefCell<[u8; 4096]> = const { RefCell::new([0; 4096]) };
}

/// [`watch::Receiver::changed`] as a future which gives the receiver back, so
/// that one wait can last across the turns of a loop.
async fn state_changed(mut state: watch::Receiver<State>) -> (watch::Receiver<State>, bool) {
    let open = state.changed().await.is_ok();
    (state, open)
}

/// Serves a reversed connection, `output` of which is still to be written.
pub(crate) async fn turned(
    shared: Arc<Shared>,
    session: Session,
    transport: Transport,
    conn: Conn,
    demux: Demux,
    output: Vec<u8>,
) {
    let start = Start::Turned(Box::new((conn, demux, output)));
    serve(shared, Box::new(session), transport, start).await;
}

///
/// Not an `async fn`, whose future would hold what it is given twice.
#[expect(
    clippy::manual_async_fn,
    reason = "an `async fn` would hold its arguments twice"
)]
fn serve(
    shared: Arc<Shared>,
    mut session: Box<Session>,
    mut transport: Transport,
    start: Start,
) -> impl Future<Output = ()> {
    async move {
        let frontend = &shared.proxies[session.frontend];
        let turned_round = matches!(start, Start::Turned(_));
        let handshaken = matches!(start, Start::New(_, true));
        let (made, mut demux, mut output) = match start {
            Start::New(received, _) => {
                let mut conn = Conn::new(Config::new(&shared));
                let elasticity = crate::quic::elasticity(&shared, session.thread);
                conn.limit_concurrency(&shared, elasticity);
                conn.tracing = Some(h2t::Tracing {
                    shared: shared.clone(),
                    session: usize::try_from(transport.as_raw_fd()).map_or(0, |fd| fd + 1),
                    proxy: session.frontend,
                    listener: session.socket + 1,
                });
                if conn.traced() {
                    conn.trace(&h2t::IN_INIT, None);
                    conn.trace(&h2t::NEW_CONNECTION, None);
                    conn.trace(&h2t::OUT_INIT, None);
                }
                (conn, Demux::new(received), Vec::new())
            }
            Start::Turned(turned) => {
                let (mut conn, demux, output) = *turned;
                // One which was dialled out is a client's from here on, with
                // the streams it had as a connection to a server.
                if let Some(elasticity) = crate::quic::elasticity(&shared, session.thread) {
                    conn.commit_streams(elasticity);
                }
                (conn, demux, output)
            }
        };
        let config = made.config;
        // In a scope of their own: the connection's future holds what outlives one.
        let (parsing, sending) = {
            let mut options: Options = shared.client_parser;
            crate::session::harden(&shared, &mut options, &session);
            let relaxed = frontend.options.on.contains(Flags::ACCEPT_UNSAFE_REQUEST);
            options.accept = crate::h1::client_violations(frontend, &shared.global);
            let parsing = Parsing {
                options,
                hardening: crate::session::profile(&shared, &session).clone(),
                relaxed,
                max_rewrite: shared.global.tune.max_rewrite.max(0) as usize,
                capacity: shared.message_capacity(),
            };
            let sending = Sending {
                max_headers: options.max_headers,
                drop_trailers: frontend
                    .options
                    .on
                    .contains(Flags::HTTP_DROP_RESPONSE_TRAILERS),
                zero_copy: shared.global.tune.h2_zero_copy_send && shared.global.tune.fast_forward,
            };
            (parsing, sending)
        };
        let timeouts = frontend.timeouts;
        let client = millis(timeouts.client);
        let mut timers = Timers {
            client,
            fin: millis(timeouts.client_fin).or(client),
            request: millis(timeouts.http_request),
            keep_alive: millis(timeouts.http_keep_alive),
            deadline: None,
            settled: None,
            blocked: false,
            spread_end: None,
            stopped: false,
            handshaken,
        };
        let interval = bind_ping(&shared, &session).interval;
        // C: without `timeout client` and a handshake the timer of a new connection
        // with `idle-ping` ends at once, which leaves a connection that can say nothing
        // and is closed when something arrives.
        let mute = interval.is_some()
            && timers.client.is_none()
            && !handshaken
            && output.is_empty()
            && demux.buffer.is_empty();
        // Unsent data is not waited for with more.
        let _ = transport.more_flag();
        let mut made = made;
        made.haterm = frontend.haterm;
        let link: Link = Rc::new(RefCell::new(made));
        let _listed = crate::cli::muxes::list(session.client_fd.unwrap_or(-1), &link);
        // `session_add_glitch_ctr`: what has been counted of them.
        let mut glitches_counted = 0;
        session.glitches = link.borrow().glitches.clone();
        let attach = session.attach.take();
        {
            let mut conn = link.borrow_mut();
            conn.ping.interval = interval;
            // One which is to turn around is counted by the side it ends up on.
            if attach.is_some() {
                conn.turn = Turn::Asked;
            } else {
                conn.count(h2::OPEN_CONNECTIONS);
                // A turned one has been counted as it changed sides.
                if !turned_round {
                    conn.count(h2::CONNECTIONS);
                }
            }
        }
        let wake = link.borrow().wake.clone();
        let (mut reader, writer) = split(transport);
        let mut writer = Writer::new(writer);
        let direct: Direct = Rc::new(RefCell::new(writer.shared()));
        let state = shared.state.subscribe();
        let mut watching = true;
        // The client has closed its side, or the connection broke.
        let mut closed = false;
        let mut aborted = false;
        let mut written = 0;
        link.borrow_mut().writing = output.len();
        let limit = config.bufsize + hap_http::h2::FRAME_HEADER_SIZE + 1;
        // C looks at a stopped frontend when it is at work on the connection, and
        // wakes it for that once, as the process begins to stop: with `grace` no
        // proxy is stopped yet then. `shutdown frontend` wakes none.
        let mut looks = true;
        let mut woken_for_stop = shared.stopping();
        // A GOAWAY for a stopped frontend is on its way out.
        let mut farewell = false;
        if mute {
            flush_counts(&shared, session.frontend, &link);
            let _ = reader.read(&mut [0; 1]).await;
        }
        // A PING has just been put among the output: its timer is already set.
        let mut pinged = false;
        // `silent-drop` has put the socket in repair mode.
        let mut repaired = false;
        let mut reads = ReadTurn::default();
        // Nothing is left to do but what a last read may still bring.
        let mut last_look;
        // Waited for across the turns of the loop, not anew in each: that registers
        // and unregisters a waiter in a list behind a lock.
        let woken = wake.notified();
        let changed = state_changed(state);
        // The timer too. It is moved to an earlier deadline at once and to a later
        // one when it ends, not for each request.
        let sleep = sleep_until(Instant::now() + LONG);
        tokio::pin!(woken, changed, sleep);
        let turned = !mute
            && loop {
                let mut events = Events::default();
                {
                    let mut conn = link.borrow_mut();
                    let conn = &mut *conn;
                    // C: h2_detach, h2c_is_dead: where the last stream leaves
                    // a connection whose input has ended, nothing of what is
                    // left over is taken. A demultiplexer which only gave up
                    // its turn goes on: there C's streams seldom run first.
                    if closed
                        && demux.blocked
                        && conn.closed_streams
                        && conn.streams.is_empty()
                        && conn.pending() == 0
                    {
                        break false;
                    }
                    if demux.too_many && conn.attached <= config.streams {
                        demux.too_many = false;
                    }
                    let running = conn.phase < Phase::Error;
                    demux.run(conn, &parsing, closed, &mut events);
                    reads.looked_at(demux.in_progress());
                    // What the end of the input was to the multiplexer, ahead of
                    // any GOAWAY of ours.
                    events.term = conn.term;
                    if closed && running && demux.exhausted {
                        conn.note_end(demux.in_progress());
                    }
                    // One which was due before anything could be said goes out now.
                    if conn.ping.is_waiting() && conn.phase == Phase::Open {
                        conn.send_ping();
                    }
                    // A frontend which stops says so once.
                    if std::mem::take(&mut looks)
                        && shared.closing(session.frontend)
                        && timers.says_goodbye(&shared)
                        && !conn.goaway_sent
                        && !conn.goaway_failed
                        && conn.phase < Phase::Error
                    {
                        // C says so with every later read too.
                        conn.trace(&h2t::PROXY_STOPPED_SENDING_GOAWAY, None);
                        conn.last_sid.get_or_insert((1 << 31) - 1);
                        conn.goaway();
                        farewell = true;
                        pinged = false;
                        // C sets its timer with this still to be written, which
                        // then stands until something else happens.
                        timers.blocked = true;
                    }
                    if conn.phase == Phase::Error {
                        conn.goaway();
                        conn.phase = Phase::Failed;
                    }
                }
                if link.borrow().turn == Turn::Now {
                    break true;
                }
                // Ahead of what the stream which was dropped still has to say. In
                // repair mode that fails to be written, which ends the connection
                // at once; else it goes on.
                let dropped = link.borrow_mut().silent_drop.take();
                if let Some(ttl) = dropped {
                    let mut transport = reader.unsplit(writer.into_half());
                    repaired = transport.mute(ttl);
                    let halves = split(transport);
                    reader = halves.0;
                    writer = Writer::new(halves.1);
                    *direct.borrow_mut() = writer.shared();
                }
                let (log_errors, preface_seen) = (config.log, link.borrow().preface_seen);
                let mut lines = 0;
                if log_errors != H2LogErrors::None {
                    lines += events.logs;
                }
                if log_errors == H2LogErrors::Stream {
                    lines += events.stream_logs;
                }
                if let Some(data) = events.bad_preface {
                    let options = &shared.proxies[session.frontend].options.on;
                    let mut conn = link.borrow_mut();
                    if data || !options.contains(Flags::HTTP_IGNORE_PROBES) {
                        conn.count(h2::CONNECTION_ERRORS);
                    }
                    // Said once by the preface's reader and once by its caller.
                    if data || !options.intersects(Flags::DONTLOGNULL | Flags::HTTP_IGNORE_PROBES) {
                        conn.glitch(1);
                    }
                }
                for _ in 0..lines {
                    let empty = demux.buffer.is_empty();
                    let ignored = shared.proxies[session.frontend]
                        .options
                        .on
                        .contains(Flags::HTTP_IGNORE_PROBES);
                    if preface_seen || !empty || !ignored {
                        let received = preface_seen || !empty;
                        log::mux_error(&shared, &mut session, events.term, received);
                    }
                }
                let counters = &session.counters;
                for _ in 0..events.refused {
                    counters.count(Counted::HttpReq, shared.clock);
                }
                for _ in 0..events.refused + events.errors {
                    counters.count(Counted::HttpErr, shared.clock);
                }
                let glitches = session.glitches.load(Ordering::Relaxed);
                if glitches != glitches_counted {
                    counters.count(Counted::Glitches(glitches - glitches_counted), shared.clock);
                    glitches_counted = glitches;
                }
                for head in events.new.drain(..) {
                    let mut stream_session = session.for_stream();
                    stream_session.mux = ClientMux::H2(link.clone(), head.sid);
                    let (link, shared) = (link.clone(), shared.clone());
                    let direct = direct.clone();
                    spawn_local(watched_in_place(|| {
                        stream::serve(link, direct, head, shared, stream_session, sending)
                    }));
                }
                {
                    let mut conn = link.borrow_mut();
                    let conn = &mut *conn;
                    conn.discard_output();
                    // A close counts once the demultiplexer is through with what
                    // came before it (`H2_CF_END_REACHED`): the streams of all of
                    // that are there then, to be told together.
                    let ended = closed && demux.exhausted;
                    // C: h2_send: a write which failed before is an error from
                    // here on.
                    conn.goaway_failed |= ended && conn.err_pending;
                    if !aborted && (ended || conn.phase == Phase::Failed || conn.goaway_failed) {
                        aborted = true;
                        conn.abort_streams(conn.phase == Phase::Failed);
                    }
                    if repaired {
                        break false;
                    }
                    let over = ended || conn.phase == Phase::Failed || conn.goaway_failed;
                    let done = conn.streams.is_empty() && conn.reached_last_stream();
                    let idle = conn.attached == 0 && conn.pending() == 0;
                    // C looks whether the last stream is gone once it has
                    // read on to the end of the frame at hand (`h2_process`).
                    last_look = !over && done && idle && reads.reads_on(demux.in_progress());
                    if (over || done) && idle && !last_look {
                        break false;
                    }
                    if written == output.len() && !conn.out.is_empty() {
                        // The room of what has been written is the next one's,
                        // unless a transfer has made it large.
                        if output.capacity() <= OUTPUT_KEPT {
                            output.clear();
                            std::mem::swap(&mut output, &mut conn.out);
                        } else {
                            output = std::mem::take(&mut conn.out);
                        }
                        written = 0;
                        conn.writing = output.len();
                    }
                    // With frames left over behind the end, that a stream has
                    // left is kept until what is written for it has gone.
                    if !(closed && !demux.exhausted)
                        && std::mem::take(&mut conn.closed_streams)
                        && conn.attached == 0
                        && conn.pending() == 0
                    {
                        conn.idle_start = Instant::now();
                        conn.stream_output = false;
                    }
                    timers.stopped = shared.closing(session.frontend);
                    if !std::mem::take(&mut pinged) {
                        timers.update(conn, demux.in_frame());
                    }
                    conn.in_frame = demux.in_progress();
                    conn.unread = demux.buffer.len();
                    conn.expires = timers.deadline;
                }
                flush_counts(&shared, session.frontend, &link);
                // Not kept over the wait, and the new heads of a usual turn with it
                // are none or one.
                let yielded = events.yielded;
                drop(events);
                let room = read_room(config.bufsize, demux.buffer.len());
                let mut waited = false;
                let reading =
                    !closed && !reads.spent && room != 0 && link.borrow().phase < Phase::Error;
                let writing = written < output.len();
                let deadline = timers.deadline;
                let event = tokio::select! {
                    biased;
                    // The write is asked first: where it has to wait the client takes
                    // nothing now, and no more room is held than what waits.
                    wrote = poll_fn(|cx| {
                        let wrote = Pin::new(&mut writer).poll_write(cx, &output[written..]);
                        if wrote.is_pending() {
                            hold_what_waits(&link, &mut output, &mut written);
                        }
                        wrote
                    }), if writing => Event::Wrote(wrote.unwrap_or(0)),
                    () = &mut woken => {
                        woken.set(wake.notified());
                        // What was said again before now is looked at in the same
                        // turn: a stream which answers and ends says it twice.
                        if woken.as_mut().enable() {
                            woken.set(wake.notified());
                        }
                        Event::Woken
                    }
                    // Frames are left over: the rest of the thread gets a turn first.
                    () = yield_now(), if yielded && !reads.spent => Event::Woken,
                    () = next_turn(), if reads.spent => Event::Turn,
                    read = noting_waits(read_lent(&mut reader, &mut demux.buffer, room, limit), &mut waited), if reading => {
                        if read.is_err() {
                            link.borrow_mut().broken = true;
                        }
                        Event::Read(read.unwrap_or(0))
                    }
                    () = std::future::ready(()), if last_look => break false,
                    (state, open) = &mut changed, if watching => {
                        changed.set(state_changed(state));
                        Event::Stopping(open)
                    }
                    () = expired(sleep.as_mut(), deadline) => Event::TimedOut,
                };
                if writing && !matches!(event, Event::Wrote(n) if written + n == output.len()) {
                    timers.blocked = true;
                }
                match event {
                    Event::Read(0) => {
                        closed = true;
                        demux.ended_with_data = !waited;
                    }
                    Event::Read(n) => {
                        let mut conn = link.borrow_mut();
                        conn.read_waited = waited;
                        looks = true;
                        reads.read(n, room, config.bufsize);
                        // C: raw_sock_from_buf marks the socket as read out
                        // where a write fails: one more read, and no other.
                        if conn.err_pending {
                            conn.broken = true;
                            closed = true;
                            demux.ended_with_data = true;
                        }
                    }
                    Event::Turn => reads = ReadTurn::default(),
                    // A stream has something to say, which C's connection is at
                    // work on too.
                    Event::Woken => looks |= timers.stopped,
                    // The channel goes with the process.
                    Event::Stopping(open) => {
                        watching = open;
                        let stopping = shared.stopping();
                        if stopping && !woken_for_stop {
                            looks = true;
                        } else if !stopping {
                            // Not for this connection: its timer stays as it is.
                            pinged = true;
                        }
                        woken_for_stop = stopping;
                    }
                    // What has arrived is still read and dealt with.
                    Event::Wrote(0) => {
                        link.borrow_mut().send_failed();
                        output.clear();
                        written = 0;
                    }
                    Event::Wrote(n) => {
                        written += n;
                        let mut conn = link.borrow_mut();
                        conn.writing = output.len() - written;
                        if written == output.len() {
                            conn.blocked = false;
                            retire(&mut output);
                            written = 0;
                            // Nothing is left to look at the timer again for.
                            if std::mem::take(&mut farewell) && conn.attached == 0 {
                                timers.settled = timers.deadline;
                                timers.blocked = false;
                                pinged = true;
                            }
                            // Only what the streams send counts as activity.
                            if conn.out.is_empty()
                                && conn.attached == 0
                                && std::mem::take(&mut conn.stream_output)
                            {
                                conn.idle_start = Instant::now();
                            }
                        }
                        conn.wake_sender();
                    }
                    Event::TimedOut => {
                        let expiry = link.borrow_mut().ping.expired();
                        // What is said below goes out over several waits: no
                        // stream may write into it.
                        if !matches!(expiry, Expiry::Ping) {
                            *direct.borrow_mut() = std::rc::Weak::new();
                        }
                        match expiry {
                            Expiry::Ping => {
                                let mut conn = link.borrow_mut();
                                if conn.phase == Phase::Open {
                                    conn.send_ping();
                                }
                                timers.deadline = conn.ping.interval.map(|i| Instant::now() + i);
                                // Not to be set anew before something happens.
                                pinged = true;
                                looks |= timers.stopped;
                            }
                            Expiry::Unanswered => {
                                link.borrow().trace(&h2t::EXPIRED_ON_IDLE_PING, None);
                                // One GOAWAY, unless output is stuck, and the end.
                                let last = {
                                    let mut conn = link.borrow_mut();
                                    (conn.pending() == 0).then(|| {
                                        conn.error = ErrorCode::NoError;
                                        conn.last_sid = Some(conn.max_id);
                                        conn.goaway();
                                        std::mem::take(&mut conn.out)
                                    })
                                };
                                if let Some(goaway) = last {
                                    drop(last_words(&mut writer, goaway).await);
                                }
                                break false;
                            }
                            Expiry::Other => {
                                let (reader, writer) = (&mut reader, &mut writer);
                                Box::pin(time_out(&link, &mut demux, reader, writer, &timers))
                                    .await;
                                break false;
                            }
                        }
                    }
                }
            };
        if turned && let Some(attach) = attach {
            flush_counts(&shared, session.frontend, &link);
            let mut conn = std::mem::replace(&mut *link.borrow_mut(), Conn::new(config));
            conn.turn = Turn::No;
            // Only a client's connection is counted.
            conn.committed = None;
            conn.writing = 0;
            conn.blocked = false;
            output.drain(..written);
            output.append(&mut conn.out);
            conn.writing = output.len();
            let transport = reader.unsplit(writer.into_half());
            crate::rhttp::attached(&shared, &session, *attach, transport, conn, demux, output);
            return;
        }
        // The buffer of the reads, which the next connection would else ask for anew.
        spare::give(spare::Use::Read, std::mem::take(&mut demux.buffer));
        if closed {
            crate::session::behind_what_is_ready().await;
        }
        let mut transport = reader.unsplit(writer.into_half());
        if repaired {
            // In repair mode C closes it when its socket is looked at again.
            flush_counts(&shared, session.frontend, &link);
            tokio::select! {
                _ = transport.readable() => {}
                () = stopped_for(&shared, session.frontend, timers.client) => {}
            }
        }
        if attach.is_none() {
            let mut conn = link.borrow_mut();
            conn.counts[h2::OPEN_CONNECTIONS] -= 1;
        }
        flush_counts(&shared, session.frontend, &link);
        if repaired {
            // In repair mode nothing is said as it closes.
            return;
        }
        let _ = transport.shutdown().await;
        // What the client has sent already is taken, so that closing does not
        // reset what it has not read yet.
        SCRATCH.with_borrow_mut(|scratch| discard_arrived(&mut transport, scratch, 16));
    }
}

/// Keeps no more room than what waits for a client which takes nothing: C frees each
/// buffer as it is sent.
fn hold_what_waits(link: &Link, output: &mut Vec<u8>, written: &mut usize) {
    let mut conn = link.borrow_mut();
    conn.blocked = true;
    let bufsize = conn.config.bufsize;
    // Two buffers, each as large as the connection may fill, would hold twice what C's do.
    // Not where little waits: a write which was only put off, for the other tasks, says
    // nothing of the client.
    if !conn.out.is_empty() && conn.pending() > bufsize {
        output.drain(..std::mem::take(written));
        output.reserve_exact(conn.out.len());
        output.extend_from_slice(&conn.out);
        conn.writing = output.len();
        conn.out.clear();
    }
    if conn.out.is_empty() {
        retire(&mut conn.out);
    }
    // One buffer is what C holds of what it has sent a part of. More room than that, and
    // than what waits, was for what has gone.
    let waits = output.len() - *written;
    if output.capacity() > bufsize + bufsize / 4 && output.capacity() > waits + waits / 4 {
        let rest = output[*written..].to_vec();
        spare::give(spare::Use::Output, std::mem::replace(output, rest));
        *written = 0;
    }
}

/// What one read takes beside the `held` bytes of the buffer. Into an empty
/// one C reads less than it holds, so that what follows is aligned for the
/// streams' buffers: a frame as large as a buffer arrives in two reads.
/// C: h2_recv, buf_room_for_htx_data
fn read_room(bufsize: usize, held: usize) -> usize {
    // `struct htx` and two `struct htx_blk`, but for a frame's header.
    const ASIDE: usize = 56 - 9;
    match held {
        0 => bufsize.saturating_sub(ASIDE),
        held => bufsize.saturating_sub(held),
    }
}

/// The reads of one turn of a connection's task. C's `h2_io_cb` reads once per
/// wakeup, and again while that ends within a frame (`h2_process`,
/// `extra_reads`): what has arrived since waits until the others had their turn.
/// Here a read is what fills a buffer: less than that leaves nothing to read, but
/// for the end of the input, which C is told of along with the last bytes.
struct ReadTurn {
    /// What has been read since the others last had a turn.
    held: usize,
    /// A read has not been looked at yet.
    fresh: bool,
    /// Nothing more is read before the others had their turn.
    spent: bool,
    /// The reads which may still follow one that ends within a frame.
    extra: u32,
    /// The last read took all there was room for.
    full: bool,
}

impl Default for ReadTurn {
    fn default() -> ReadTurn {
        ReadTurn {
            held: 0,
            fresh: false,
            spent: false,
            extra: 12,
            full: false,
        }
    }
}

impl ReadTurn {
    /// `n` bytes of `room` have been read, of buffers of `size`.
    fn read(&mut self, n: usize, room: usize, size: usize) {
        self.held += n;
        self.full = n >= room;
        self.fresh = self.full || self.held >= size;
        // C reads one buffer for each connection between two looks for events,
        // and what more of it the frame asks for: a small exchange waits that often
        // behind all of them, so beside such ones a turn ends here behind two buffers.
        if self.held > 2 * size && crate::h1::small_ones_wait() {
            self.extra = 0;
        }
    }

    /// Whether C reads again at once, the demultiplexer being `within` a frame,
    /// and may find something.
    fn reads_on(&self, within: bool) -> bool {
        within && self.full && !self.spent
    }

    /// The demultiplexer has been over what there is, and is `within` a frame
    /// or not.
    fn looked_at(&mut self, within: bool) {
        if std::mem::take(&mut self.fresh) {
            if within && self.extra > 0 {
                self.extra -= 1;
            } else {
                self.spent = true;
            }
        }
    }
}

/// `idle-ping` of the `bind` line the session came in by.
fn bind_ping(shared: &Shared, session: &Session) -> Ping {
    let owner = shared.listeners.get(session.socket).map(|l| l.owner);
    match owner {
        Some(Owner::Frontend { proxy, bind }) => {
            Ping::new(shared.proxies[proxy].binds[bind].idle_ping)
        }
        _ => Ping::default(),
    }
}

/// Adds what the connection has counted to its frontend's statistics.
fn flush_counts(shared: &Shared, frontend: usize, link: &Link) {
    // Looked at before it is taken out: most turns have counted nothing.
    let mut conn = link.borrow_mut();
    if conn.counts == [0; H2_COUNTERS] {
        return;
    }
    let counts = std::mem::take(&mut conn.counts);
    drop(conn);
    let mut counters = shared.states[frontend].front.lock();
    for (total, n) in counters.h2.iter_mut().zip(counts) {
        // A gauge goes below zero after `clear counters`, as C's does.
        *total = total.wrapping_add_signed(n);
    }
}

/// The connection has had nothing to do for too long (`h2_timeout_task`): a
/// GOAWAY, which is given some time, then another and the end.
async fn time_out<R, W>(
    link: &Link,
    demux: &mut Demux,
    reader: &mut R,
    writer: &mut W,
    timers: &Timers,
) where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    // Output which is stuck ends the connection as it is.
    if link.borrow().pending() != 0 {
        return;
    }
    let first = {
        let mut conn = link.borrow_mut();
        (!conn.goaway_sent && !conn.goaway_failed).then(|| {
            conn.fail(ErrorCode::NoError);
            conn.goaway();
            std::mem::take(&mut conn.out)
        })
    };
    if let Some(goaway) = first {
        // With bytes of a frame at hand it is over at once; part of a preface
        // is waited out as no bytes are.
        if demux.in_frame() && link.borrow().preface_seen {
            drop(last_words(writer, goaway).await);
            return;
        }
        if !linger(demux, reader, writer, goaway, timers).await {
            return;
        }
    }
    let last = {
        let mut conn = link.borrow_mut();
        if !conn.preface_seen {
            return;
        }
        conn.error = ErrorCode::NoError;
        conn.last_sid = Some(conn.max_id);
        conn.goaway();
        std::mem::take(&mut conn.out)
    };
    drop(last_words(writer, last).await);
}

/// Writes what is left, without insisting.
async fn last_words<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    data: Vec<u8>,
) -> std::io::Result<()> {
    timeout(Duration::from_millis(100), writer.write_all(&data))
        .await
        .unwrap_or(Ok(()))
}

/// Sends the GOAWAY of an idle connection and waits for the client to do
/// something, as long as `timeout client-fin` allows.
async fn linger<R, W>(
    demux: &mut Demux,
    reader: &mut R,
    writer: &mut W,
    goaway: Vec<u8>,
    timers: &Timers,
) -> bool
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    if last_words(writer, goaway).await.is_err() {
        return false;
    }
    demux.buffer.clear();
    let mut scratch = [0; 1024];
    let read = reader.read(&mut scratch);
    match timers.fin {
        Some(limit) => timeout(limit, read).await.is_err(),
        None => {
            drop(read.await);
            false
        }
    }
}
