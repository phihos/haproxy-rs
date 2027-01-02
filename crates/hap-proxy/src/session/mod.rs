//! A session: one client connection and the streams on it, one after the
//! other while it is kept alive.
//! C: session.c, mux_h1.c: h1_process, h1_timeout_task

use crate::stream::rarely::rarely;
use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::hint::cold_path;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use hap_config::proxy::Mode;
use hap_config::proxy::options::Flags;
use hap_http::h1::{LiveHardening, MsgFlags, Options, ParseError, Parser, Snapshot};
use hap_http::message::Message;
use hap_http::method::Method;
use hap_net::{Tlv, Transport};
use hap_sample::Addresses;
use hap_sample::vars::Vars;
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;

use crate::cli::errors as show_errors;
use crate::errors;
use crate::h1::{
    Front, GlitchLimit, Glitched, ReadError, Reader, Refused, Sockets, client_modes,
    client_violations, write_all,
};
use crate::h2;
use crate::log;
use crate::runtime::counters::{H1Connection, H1Stream};
use crate::runtime::{Shared, ThreadInfo, is_untrusted};
use crate::server::{idle, millis};
use crate::stick;
use crate::stream::client::Client as _;
use crate::stream::{Outcome, Parked, Stream, run_tunnel};
use crate::tcp::{self, handshake};
use crate::trace::h1 as h1t;
use hap_stick::Event;

pub(crate) mod listed;
pub(crate) mod recycled;
mod shares;
mod wait;
use listed::{Noted, Stands};
use recycled::recycled;
pub use shares::Lazily;
use wait::Waited;

/// In place of the socket of a session which no listener accepted: that of a
/// stream of the proxy's own client.
pub(crate) const NO_LISTENER: usize = usize::MAX;

/// What a connection keeps from one stream to the next. The streams of an
/// HTTP/2 connection each have their own copy, which shares what lives on.
#[derive(Clone)]
pub struct Session {
    pub frontend: usize,
    /// `http-hardening` of the `bind` line.
    pub hardening: Option<LiveHardening>,
    pub thread: ThreadInfo,
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    /// Those of the connection itself ([`Session::connection`]) where they are not `source` and
    /// `destination`, which is after a PROXY protocol header.
    pub(crate) connected: Option<Box<Addresses>>,
    /// When it was accepted, or the previous response ended.
    pub accepted: (i64, u32),
    /// The same moment on the clock which the timers of the logs use.
    pub accepted_at: Instant,
    /// Milliseconds from then to the end of the handshakes (`t_handshake`).
    pub handshake: i64,
    /// And from there to the first byte of the request (`t_idle`).
    pub idle: Option<i64>,
    /// The client's socket, for `set-fc-mark` and `set-fc-tos`.
    pub client_socket: Option<hap_net::SocketOptions>,
    /// The descriptor of the client's connection, for `-d`.
    pub client_fd: Option<i32>,
    /// The number of the socket within the frontend.
    pub listener: i64,
    /// Its place in [`Shared::listeners`].
    pub socket: usize,
    /// `sess` variables.
    pub vars: Lazily<RefCell<Vars>>,
    /// What the `tcp-request connection` and `session` rules track, which the
    /// streams see and count in.
    pub(crate) counters: Rc<stick::Slots>,
    /// The glitches of the connection's mux (`fc_glitches`).
    pub(crate) glitches: Arc<AtomicU32>,
    /// Server connections only this session may use (`sess->priv_conns`).
    pub private: idle::Private,
    /// A server asked for authentication which ties it to the connection:
    /// the next request goes there too (`SESS_FL_PREFER_LAST`).
    pub prefer_last: Lazily<Cell<bool>>,
    /// What a PROXY protocol header carried besides the addresses.
    pub tlvs: Vec<Tlv>,
    /// Of a connection with TLS.
    pub tls: Option<Rc<hap_tls::connection::ConnectionData>>,
    /// The handshake of a connection whose client sent early data.
    pub(crate) early: Option<Arc<hap_net::EarlyData>>,
    /// The multiplexer of the client's connection and the stream's place in
    /// it.
    pub(crate) mux: ClientMux,
    /// To ask the system about the client's connection, if it is a socket of
    /// TCP or UNIX.
    pub(crate) probe: Option<hap_net::Probe>,
    /// A PROXY protocol header has come (`CO_FL_RCVD_PROXY`).
    pub(crate) rcvd_proxy: bool,
    /// What `attach-srv` asked for: the connection is to be a server's.
    pub(crate) attach: Option<Box<crate::rhttp::Attach>>,
}

/// What carries the streams of a client (`fc_*`, `fs.*`). Those of `mode tcp`
/// are told by their pipe.
#[derive(Clone)]
pub(crate) enum ClientMux {
    /// HTTP/1: the requests before this one on the connection.
    H1(u32),
    H2(crate::h2::Link, u32),
    Quic(crate::quic::Link, u64),
}

/// What a multiplexer says of a connection and of one of its streams.
pub(crate) struct MuxFacts {
    /// The HTTP version; none for the pass-through multiplexer.
    pub http: Option<u8>,
    /// The stream's identifier.
    pub id: i64,
    /// The code with which the other side gave the stream up.
    pub abort: Option<u64>,
    /// Streams the connection has now, and how many it may have.
    pub streams: u32,
    pub limit: u32,
}

impl MuxFacts {
    /// With the code `left` behind by a stream which is gone.
    pub fn or_abort(mut self, left: &Cell<Option<u64>>) -> MuxFacts {
        self.abort = self.abort.or(left.get());
        self
    }

    /// HTTP/1 carries one stream at a time, numbered by those before it.
    pub fn h1(before: u32) -> MuxFacts {
        MuxFacts {
            http: Some(1),
            id: before.into(),
            abort: None,
            streams: 1,
            limit: 1,
        }
    }

    /// And `mode tcp` one stream for good.
    pub fn raw() -> MuxFacts {
        MuxFacts {
            http: None,
            ..MuxFacts::h1(0)
        }
    }
}

impl ClientMux {
    pub fn facts(&self) -> Option<MuxFacts> {
        match self {
            ClientMux::H1(before) => Some(MuxFacts::h1(*before)),
            ClientMux::H2(link, sid) => crate::h2::facts(link, *sid),
            ClientMux::Quic(link, id) => crate::quic::facts(link, *id),
        }
    }
}

impl ClientMux {
    /// What `show sess` asks the connection by: none for HTTP/1.
    pub(crate) fn carried(&self) -> (usize, u64) {
        use crate::cli::muxes::carrier;
        match self {
            ClientMux::H1(_) => (0, 0),
            ClientMux::H2(link, sid) => (carrier(link), (*sid).into()),
            ClientMux::Quic(link, id) => (carrier(link), *id),
        }
    }
}

impl std::fmt::Debug for ClientMux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientMux::H1(before) => write!(f, "H1({before})"),
            ClientMux::H2(_, sid) => write!(f, "H2({sid})"),
            ClientMux::Quic(_, id) => write!(f, "Quic({id})"),
        }
    }
}

impl Session {
    /// The addresses of the connection itself, which `fc_src` and `fc_dst` see.
    pub fn connection(&self) -> Addresses {
        self.connected.as_deref().map_or(
            Addresses {
                source: self.source,
                destination: self.destination,
            },
            |apart| *apart,
        )
    }

    /// The connection has these, whatever the session is told of them.
    pub(crate) fn set_connection(&mut self, to: Addresses) {
        let same = to.source == self.source && to.destination == self.destination;
        self.connected = (!same).then(|| Box::new(to));
    }

    /// Changes `source` and `destination`; the connection keeps what it has.
    pub(crate) fn set_ends(&mut self, source: Option<SocketAddr>, destination: Option<SocketAddr>) {
        let connection = self.connection();
        (self.source, self.destination) = (source, destination);
        self.set_connection(connection);
    }

    /// Notes where the connection stands, for `show fd`.
    pub(crate) fn note(&self, stands: Stands) {
        listed::note(
            self.client_fd,
            Noted {
                thread: self.thread.index,
                rcvd_proxy: self.rcvd_proxy,
                stands,
                glitches: self.glitches.load(Ordering::Relaxed),
            },
        );
    }

    /// The session as the next stream of a multiplexed connection sees it: it
    /// has the accept date and the handshake time, and the one after counts
    /// from now (`h2c_frt_stream_new`).
    pub(crate) fn for_stream(&mut self) -> Session {
        // What the streams share is there before they are parted.
        self.vars.make();
        self.prefer_last.make();
        self.private.make();
        let mut stream = self.clone();
        let taken = crate::clock::since(self.accepted_at).as_millis() as i64;
        stream.idle = Some(taken - self.handshake);
        self.accepted = now();
        self.accepted_at = crate::clock::now();
        self.handshake = 0;
        self.idle = None;
        stream
    }
}

/// A connection which has had the thread for this long without waiting gives
/// the others their turn before its next request.
const LONG_HELD: Duration = Duration::from_millis(1);

/// Deadlines this close count as one: C's clock has milliseconds.
const TIE: Duration = Duration::from_millis(5);

/// A connection which has had this many requests answered without waiting
/// gives the others their turn as well.
const MANY_SERVED: u32 = 32;

thread_local! {
    /// The requests the session being polled has had answered in this poll,
    /// and since when it has had more than one.
    static SERVED: Cell<u32> = const { Cell::new(0) };
    static SINCE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Counts a request answered in this poll and says whether the others are due:
/// the clock is read only for a connection which has a second one at once.
fn held_too_long() -> bool {
    let served = SERVED.get() + 1;
    SERVED.set(served);
    match served {
        1 => false,
        2 => {
            SINCE.set(Some(Instant::now()));
            false
        }
        _ => served >= MANY_SERVED || SINCE.get().is_some_and(|at| at.elapsed() >= LONG_HELD),
    }
}

/// How the wait for a request ended.
enum Request {
    /// A head, which stays in `h1s` until the stream takes it: a future which passed it on would
    /// keep its place for the whole request.
    Head,
    /// The connection speaks HTTP/2 from here on.
    Preface,
    /// Refused with this status, the session ending as `termination` says.
    Refused {
        status: u16,
        termination: [u8; 2],
        /// Something of a request had arrived.
        received: bool,
    },
    /// Nothing to answer.
    Gone,
}

pub(crate) fn now() -> (i64, u32) {
    let date = crate::clock::date();
    (date.as_secs() as i64, date.subsec_micros())
}

/// Faults of the client which its multiplexer counts, on the connection and
/// in what the session tracks (`session_add_glitch_ctr`).
fn count_glitches(shared: &Shared, session: &Session, count: u32) -> u32 {
    let total = session.glitches.fetch_add(count, Ordering::Relaxed) + count;
    session.counters.count(Event::Glitches(count), shared.clock);
    listed::note_glitches(session.client_fd, total);
    total
}

/// `tune.h1.fe.glitches-threshold`
fn glitch_limit(shared: &Shared) -> GlitchLimit {
    GlitchLimit {
        threshold: shared.global.h1.fe_glitches_threshold,
        max_idle: shared.global.tune.glitch_kill_max_idle,
    }
}

/// Keeps for `show errors` a body which was refused once the stream had its
/// backend.
fn capture_body(
    shared: &Shared,
    session: &Session,
    (first, backend): (bool, usize),
    refused: Refused,
) {
    use crate::cli::errors::stream_flags as flag;
    shared
        .error_count
        .fetch_add(refused.error.overtaken, Ordering::Relaxed);
    let mut stream = refused.stream | flag::PARSING_ERROR;
    if !first {
        stream |= flag::NOT_FIRST;
    }
    show_errors::capture(
        shared,
        &show_errors::Report {
            response: false,
            proxy: session.frontend,
            other: show_errors::Other::Proxy(backend),
            server: None,
            source: session.connection().source,
            data: &refused.data,
            head: refused.head,
            at: refused.error.at,
            mux: show_errors::Mux::H1 { stream },
        },
    );
}

/// Keeps for `show errors` what the parser says of a request head which it
/// refused or accepted in spite of a violation.
fn capture_request(
    shared: &Shared,
    session: &Session,
    front: &Front,
    (first, upgraded): (bool, Option<usize>),
    (at, refused): (Snapshot, Option<ParseError>),
) {
    use crate::cli::errors::stream_flags as flag;
    if let Some(error) = refused {
        shared
            .error_count
            .fetch_add(error.overtaken, Ordering::Relaxed);
    }
    // The mode of the connection is set once a head is taken.
    let framing = refused.is_some_and(|error| error.in_body);
    let kept = at.flags.has(MsgFlags::VER_11 | MsgFlags::CONN_KAL);
    let closes = framing && (!kept || at.flags.has(MsgFlags::CONN_CLO));
    let mut stream = if closes {
        flag::WANT_CLO
    } else {
        flag::WANT_KAL
    };
    if !first {
        stream |= flag::NOT_FIRST;
    }
    if refused.is_some_and(|error| !error.unmarked) {
        stream |= flag::PARSING_ERROR;
    }
    let method = front.h1s.as_ref().and_then(|h1s| h1s.parser.method());
    if framing && method == Some(Method::Head) {
        stream |= flag::BODYLESS_RESP;
    }
    show_errors::capture(
        shared,
        &show_errors::Report {
            response: false,
            proxy: session.frontend,
            other: upgraded.map_or(show_errors::Other::None, show_errors::Other::Proxy),
            server: None,
            source: session.connection().source,
            data: &front.reader.buffer,
            head: front.reader.head(),
            at,
            mux: show_errors::Mux::H1 { stream },
        },
    );
}

/// The parser of a request which begins now on `session`'s connection: `http-hardening` as it is, and the
/// violations the frontend accepts. The hardening goes by the real peer, not what the PROXY protocol says.
fn request_parser(shared: &Shared, session: &Session) -> Parser {
    let mut options = shared.client_parser;
    harden(shared, &mut options, session);
    options.accept = client_violations(&shared.proxies[session.frontend], &shared.global);
    Parser::request(options)
}

/// Waits for a request head, with `timeout http-request`, `http-keep-alive`
/// and `client` as C arms them.
///
/// Every waiting connection holds this future: an `async fn` would keep the
/// arguments beside what it makes of them.
#[expect(
    clippy::manual_async_fn,
    reason = "an `async fn` would hold each of them twice"
)]
fn read_request(
    conn: &mut Connection,
    first: bool,
    mux: Mux,
    stopped: bool,
) -> impl Future<Output = Request> + '_ {
    async move {
        // Nothing is kept here which `conn` can be asked for again: every waiting connection holds this
        // future.
        let after = |limit: Option<Duration>| limit.map(|l| crate::clock::now() + l);

        let Connection {
            shared,
            session,
            front,
            ..
        } = &mut *conn;
        let timeouts = &shared.proxies[session.frontend].timeouts;
        let mut waiting = !first && front.reader.buffer.is_empty();
        // `timeout http-request` starts anew with the first byte of a request.
        let mut begun = !front.reader.buffer.is_empty();
        let mut deadline = after(if waiting {
            millis(timeouts.http_keep_alive).or_else(|| millis(timeouts.http_request))
        } else {
            millis(timeouts.http_request)
        });
        if shared.logs.trace.on(h1t::SOURCE) && front.reader.trace.is_none() {
            front.traced(traced_client(shared, session));
        }
        // When a soft stop wants this connection gone, if it waits for a request
        // or for the rest of a head. C draws that at each look at its timer
        // (`h1_refresh_timeout`): as the wait begins, as bytes come, and as the
        // proxies stop, which it wakes all for once.
        let mut leave_by = None;
        let mut draw = true;
        // Whether C has had that one wake, which closes some of the idle ones
        // at once; one which is idle later is kept as any other (`h1_process`).
        let mut looked = stopped;
        loop {
            let Connection {
                shared,
                session,
                front,
                upgrade,
            } = &mut *conn;
            let frontend = session.frontend;
            let proxy = &shared.proxies[frontend];
            // What a TCP stream turned into this one had chosen already.
            let upgraded = upgrade.as_ref().and_then(|switch| switch.3);
            // The preface of HTTP/2 may come where a request would.
            // Nothing of a head has been taken into a message.
            let preface = if front.h1s.as_ref().is_none_or(|h1s| h1s.message.is_empty()) {
                h2::preface(&front.reader.buffer)
            } else {
                None
            };
            if preface == Some(true) {
                let options = &shared.proxies[frontend].options;
                if first
                    && mux == Mux::Either
                    && shared.global.tune.h2_frontend
                    && !options.on.contains(Flags::DISABLE_H2_UPGRADE)
                {
                    return Request::Preface;
                }
                return Request::Refused {
                    status: 405,
                    termination: *b"PR",
                    received: true,
                };
            }
            // What a request needs is made with its first byte, its checks as they are then.
            if front.h1s.is_none() && !front.reader.buffer.is_empty() {
                let message = Message::new(shared.message_capacity());
                front.begin(request_parser(shared, session), message);
            }
            if preface.is_none()
                && !front.reader.buffer.is_empty()
                && let Some(h1s) = front.h1s.as_deref_mut()
            {
                // The stream of the request begins with its first byte.
                h1s.counted
                    .get_or_insert_with(|| H1Stream::new(&shared.states[frontend].h1_front));
                session.idle.get_or_insert_with(|| {
                    crate::clock::since(session.accepted_at).as_millis() as i64 - session.handshake
                });
                if let Some(side) = &front.reader.trace {
                    side.begins();
                    side.parses_head();
                }
                let parsed = h1s.parser.parse(
                    &mut front.reader.buffer,
                    &mut h1s.message,
                    shared.payload_limit(),
                );
                match parsed {
                    Ok(parsed) => {
                        if let Some(at) = parsed.capture {
                            shared
                                .error_count
                                .fetch_add(parsed.overtaken, Ordering::Relaxed);
                            capture_request(shared, session, front, (first, upgraded), (at, None));
                        }
                        if parsed.glitches != 0 {
                            let total = count_glitches(shared, session, parsed.glitches);
                            if let Some(h1s) = &mut front.h1s {
                                h1s.head_glitched = glitch_limit(shared).judge(total);
                            }
                        }
                        front.reader.consume(parsed.consumed);
                        if let Some(side) = &front.reader.trace
                            && let Some(h1s) = &front.h1s
                        {
                            if h1s.message.request_line().is_some() {
                                side.head(&h1s.parser, &h1s.message);
                            } else {
                                side.incomplete(&h1s.parser);
                            }
                        }
                    }
                    Err(error @ ParseError { status, .. }) => {
                        if let Some(side) = &front.reader.trace
                            && let Some(h1s) = &front.h1s
                        {
                            side.refuses(&h1s.parser);
                        }
                        capture_request(
                            shared,
                            session,
                            front,
                            (first, upgraded),
                            (error.at, Some(error)),
                        );
                        return Request::Refused {
                            status,
                            termination: *b"PR",
                            received: true,
                        };
                    }
                }
                if let Some(h1s) = &mut front.h1s
                    && h1s.message.request_line().is_some()
                {
                    front.reader.read_behind_head = false;
                    return Request::Head;
                }
            }
            // A soft stop closes connections that wait for a next request, unless
            // `option idle-close-on-response` leaves that to the next response.
            // With `close-spread-time` it takes them one by one.
            let closes_idle = !proxy.options.on.contains(Flags::IDLE_CLOSE_ON_RESPONSE);
            // With half a head the connection goes whatever the option says.
            let spreads = closes_idle || front.h1s.is_some() || !front.reader.buffer.is_empty();
            let changes = spreads.then(|| wait::changes(shared));
            if spreads && !looked && shared.stopping() {
                looked = true;
                // With `grace` no proxy is stopped as C looks, so nothing goes.
                if shared.stops_proxies() {
                    if waiting && shared.closes_now() {
                        return Request::Gone;
                    }
                    draw = true;
                }
            }
            if front.reader.owes_turn() {
                tokio::task::yield_now().await;
                conn.front.reader.turn_had();
            }
            let Connection {
                shared,
                session,
                front,
                upgrade,
            } = &mut *conn;
            let proxy = &shared.proxies[session.frontend];
            // What the deadlines are made of is not kept over the wait.
            let (until, silent) = {
                // Without a deadline of its own an idle connection has that of the
                // client.
                let inactivity = if waiting && deadline.is_some() {
                    None
                } else {
                    millis(proxy.timeouts.client)
                };
                // The stream's deadline ends the wait in silence where it comes before
                // the mux's own; both armed at the same moment, the mux's is first.
                // It counts from the last bytes, or from when the request was turned
                // to: a wait which something else has ended does not begin it anew.
                let idle = inactivity.map(|limit| front.reader.heard + limit);
                let own = deadline.into_iter().chain(idle).min();
                if std::mem::take(&mut draw) && spreads && shared.stops_proxies() {
                    let end = shared.close_spread_end.lock().map(Instant::from_std);
                    leave_by = end.and_then(|end| spread_deadline(end, own));
                }
                // It takes the place of the deadline: what it ends is timed out.
                let own = leave_by.into_iter().chain(own).min();
                // For `show fd`, which has no stream to ask.
                let held = front.reader.buffer.len();
                if held != 0
                    && let Some(h1s) = &front.h1s
                {
                    let part = listed::Part {
                        held,
                        head: front.reader.head(),
                        state: h1s.parser.state(),
                    };
                    listed::note_part(session.client_fd, part);
                }
                session.note(Stands::H1 {
                    next: waiting,
                    expires: own,
                    partial: held != 0,
                });
                let give_up = upgrade.as_ref().and_then(|switch| switch.1);
                let give_up = give_up.filter(|&at| own.is_none_or(|own| at + TIE < own));
                // This ends the wait in silence where it comes first. One timer
                // serves it and the deadline: every waiting connection holds it.
                if held == 0
                    && let Some(side) = &front.reader.trace
                {
                    side.awaits();
                }
                (give_up.or(own), give_up.is_some())
            };
            let waited = {
                let mut listening = changes.map(wait::Listening::new);
                let mut timer = pin!(until.map(crate::runtime::timer::sleep_until));
                let reader = &mut conn.front.reader;
                poll_fn(|context| wait::poll(reader, &mut listening, timer.as_mut(), context)).await
            };
            let read = match waited {
                Waited::Read(Err(ReadError::TimedOut)) if silent => return Request::Gone,
                Waited::Read(read) => read,
                Waited::Changed => continue,
            };
            let Connection {
                shared,
                session,
                front,
                ..
            } = &mut *conn;
            let proxy = &shared.proxies[session.frontend];
            let nothing = front.reader.buffer.is_empty();
            match read {
                Ok(_) => {
                    draw = true;
                    if !std::mem::replace(&mut begun, true) {
                        waiting = false;
                        deadline = after(millis(proxy.timeouts.http_request));
                    }
                }
                // `option http-ignore-probes` says nothing of a connection which
                // sent nothing (`h1_handle_req_tout`).
                Err(_) if nothing && proxy.options.on.contains(Flags::HTTP_IGNORE_PROBES) => {
                    return Request::Gone;
                }
                Err(ReadError::TimedOut) if waiting && nothing => return Request::Gone,
                Err(ReadError::TimedOut) => {
                    return Request::Refused {
                        status: 408,
                        termination: *b"cR",
                        received: !nothing,
                    };
                }
                Err(_) if waiting && nothing => return Request::Gone,
                Err(_) => {
                    return Request::Refused {
                        status: 400,
                        termination: *b"CR",
                        received: !nothing,
                    };
                }
            }
        }
    }
}

/// A moment within the window of `close-spread-time`, which ends at `end`, for
/// a connection which waits, unless its own deadline comes before that.
fn spread_deadline(end: Instant, own: Option<Instant>) -> Option<Instant> {
    let now = Instant::now();
    (!crate::runtime::timer::is_over(end) && own.is_none_or(|own| end <= own))
        .then(|| now + h2::within(end.saturating_duration_since(now)))
}

/// The side of `session`'s connection, for the source `h1`.
#[cold]
fn traced_client(shared: &Arc<Shared>, session: &Session) -> Arc<h1t::Side> {
    let number = session.client_fd.map_or(0, |fd| fd as usize + 1);
    h1t::client(shared, number, session.frontend, session.socket + 1)
}

/// The line's profile, or the one for where the client comes from.
pub(crate) fn harden(shared: &Shared, options: &mut Options, session: &Session) {
    options.hardening = profile(shared, session).get();
}

/// The `http-hardening` profile of the session's connection.
pub(crate) fn profile<'a>(shared: &'a Shared, session: &'a Session) -> &'a LiveHardening {
    match &session.hardening {
        Some(hardening) => hardening,
        None if session.source.is_some_and(|a| is_untrusted(a.ip())) => {
            &shared.global.hardening_untrusted
        }
        None => &shared.global.hardening_trusted,
    }
}

/// Counts a new session (`session_new`).
pub(crate) fn count(shared: &Shared, session: &Session) {
    let now = shared.clock.now();
    let mut front = shared.states[session.frontend].front.lock();
    front.sessions += 1;
    front.session_rate.count(now);
    drop(front);
    shared.listeners[session.socket].counters.lock().sessions += 1;
}

/// A connection gets the mux of its version of HTTP (`h1_init`, `h2_init`,
/// `qmux_init`).
pub(crate) fn count_mux(shared: &Shared, session: &Session, version: u8) {
    for counters in [
        &shared.states[session.frontend].front,
        &shared.listeners[session.socket].counters,
    ] {
        let mut counters = counters.lock();
        match version {
            1 => counters.h1_sessions += 1,
            2 => counters.h2_sessions += 1,
            _ => counters.h3_sessions += 1,
        }
    }
}

/// Which protocol of HTTP a connection to an HTTP frontend starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mux {
    /// HTTP/1, which the preface may turn into HTTP/2.
    Either,
    /// `proto h1`
    Http1,
    Http2,
}

/// `proto` on the `bind` line, else what ALPN settled on
/// (`conn_install_mux_fe`).
fn mux(shared: &Shared, session: &Session, bind: usize, negotiated: bool) -> Mux {
    let line = &shared.proxies[session.frontend].binds[bind];
    match line.mux.map(|m| m.name) {
        Some("h2") => Mux::Http2,
        Some("h1") => Mux::Http1,
        _ if negotiated => Mux::Http2,
        _ => Mux::Either,
    }
}

/// Counts a request which never made a stream (`h1_handle_bad_req`).
fn count_refused(shared: &Shared, session: &Session, status: u16) {
    let now = shared.clock.now();
    for counters in [
        &shared.states[session.frontend].front,
        &shared.listeners[session.socket].counters,
    ] {
        let mut counters = counters.lock();
        counters.failed_requests += 1;
        // A connection which closes without a word has made a request too.
        counters.requests[1] += 1;
    }
    // Listeners count no responses and no rates.
    let mut front = shared.states[session.frontend].front.lock();
    front.responses[crate::stream::class(status)] += 1;
    front.request_rate.count(now);
}

/// `h1_handle_internal_err` of a request whose stream could not be made: 500,
/// its counters, and the line of a session which has failed.
async fn refuse_unmade<W: tokio::io::AsyncWrite + Unpin>(
    shared: &Shared,
    session: &mut Session,
    writer: &mut W,
) {
    let proxy = &shared.proxies[session.frontend];
    let case = proxy
        .options
        .on
        .contains(Flags::H1_CASE_ADJUST_BOGUS_CLIENT)
        .then_some(&*shared.case_map);
    let reply = errors::raw(500, proxy, shared.limits, case);
    let timeout = millis(proxy.timeouts.client);
    let now = shared.clock.now();
    {
        let mut front = shared.states[session.frontend].front.lock();
        front.requests[1] += 1;
        front.responses[5] += 1;
        front.internal_errors += 1;
        front.request_rate.count(now);
    }
    {
        let mut listener = shared.listeners[session.socket].counters.lock();
        listener.requests[1] += 1;
        listener.internal_errors += 1;
    }
    let _ = write_all(writer, &reply, timeout).await;
    session.counters.count(Event::HttpReq, shared.clock);
    log::session_error(shared, session, 500, *b"IR", true);
}

/// Starts the session of a connection accepted on the `bind` line `bind` of the
/// frontend of `session`, as far as C does it within the accept
/// (`session_accept_fd`): nothing here waits. The future serves what is left;
/// `None` if nothing is, the connection being gone.
pub fn run(
    shared: Arc<Shared>,
    mut session: Box<Session>,
    bind: usize,
    transport: Transport,
) -> Option<Run> {
    session.accepted = now();
    session.accepted_at = crate::clock::now();
    let line = &shared.proxies[session.frontend].binds[bind];
    let (proxy, cip) = (line.accept_proxy, line.netscaler_cip.is_some());
    if proxy || cip || line.tls.enabled {
        session.note(Stands::Shaking { proxy, cip });
    }
    let (transport, handshakes) = handshake::begin(&shared, &mut session, bind, transport)?;
    let Some(handshakes) = handshakes else {
        return complete(shared, session, bind, transport, (None, false)).map(Run);
    };
    Some(Run(Stage::Accepting(Box::pin(async move {
        let (transport, opened) =
            handshake::finish(&shared, &mut session, bind, transport, *handshakes).await?;
        match complete(shared, session, bind, transport, (opened, true))? {
            Stage::Accepting(accepting) => accepting.await,
            Stage::Serving(served) => Some(served),
        }
    }))))
}

/// What serves a connection once it is accepted.
type Served = Pin<Box<dyn Future<Output = ()>>>;

/// The future of a connection: that of the accepting, which is gone once it is
/// done, so that nothing of it is held while requests are waited for, and then
/// what it has returned.
pub struct Run(Stage);

enum Stage {
    Accepting(Pin<Box<dyn Future<Output = Option<Served>>>>),
    Serving(Served),
}

impl Future for Run {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        SERVED.set(0);
        loop {
            match &mut self.0 {
                Stage::Accepting(accepting) => match ready!(accepting.as_mut().poll(context)) {
                    Some(served) => self.0 = Stage::Serving(served),
                    None => return Poll::Ready(()),
                },
                Stage::Serving(served) => return served.as_mut().poll(context),
            }
        }
    }
}

/// What a connection of HTTP/1 keeps from one request to the next, which the
/// future of each takes along and hands back.
struct Connection {
    shared: Arc<Shared>,
    session: Box<Session>,
    front: Front,
    upgrade: Option<Box<Upgrade>>,
}

/// The stream of TCP which turns into the first one of HTTP/1.
type Upgrade = (
    tcp::stream::Pending,
    Option<Instant>,
    Vec<u8>,
    Option<usize>,
    Vars,
    Vars,
    log::Record,
    crate::stream::Captured,
    stick::Slots,
    Option<crate::stream::registry::Listing>,
);

/// What `conn_complete_session` does once the handshakes and the rules are
/// passed: the session is counted and its connection gets a mux.
fn complete(
    shared: Arc<Shared>,
    session: Box<Session>,
    bind: usize,
    mut transport: Transport,
    (opened, handshaken): (Option<crate::quic::qmux::Opened>, bool),
) -> Option<Stage> {
    let negotiated = transport
        .tls()
        .is_some_and(|c| c.alpn_protocol() == Some(b"h2"));
    count(&shared, &session);
    session.counters.count(Event::Session, shared.clock);
    // There is no mux of the client's side for `mode spop`: the connection is
    // closed once it is counted.
    if shared.proxies[session.frontend].mode == Mode::Spop {
        return None;
    }
    if let Some(opened) = opened {
        // Only a connection of HTTP/2 can be turned around.
        if session.attach.is_none() {
            count_mux(&shared, &session, 3);
            return Some(Stage::Serving(Box::pin(crate::quic::qmux::serve(
                shared, *session, transport, opened,
            ))));
        }
        return None;
    }
    // A frontend of `mode log` with a `bind` line passes bytes on as one of
    // `mode tcp` does.
    if matches!(shared.proxies[session.frontend].mode, Mode::Tcp | Mode::Log) {
        return Some(Stage::Accepting(Box::pin(passed_on(
            shared,
            session,
            bind,
            transport,
            (negotiated, handshaken),
        ))));
    }
    let mux = if shared.proxies[session.frontend].mode == Mode::Http {
        mux(&shared, &session, bind, negotiated)
    } else {
        Mux::Either
    };
    // Only a connection of HTTP/2 can be turned around (`MX_FL_REVERSABLE`):
    // any other is closed without a word.
    if mux != Mux::Http2 && session.attach.is_some() {
        return None;
    }
    if mux == Mux::Http2 {
        count_mux(&shared, &session, 2);
        session.note(Stands::H2);
        transport.register();
        return Some(Stage::Serving(Box::pin(h2::run(
            shared,
            session,
            transport,
            (Vec::new(), handshaken),
        ))));
    }
    count_mux(&shared, &session, 1);
    Some(Stage::Serving(http1(shared, session, transport, None, mux)))
}

/// The stream of a frontend which passes bytes on, and the mux of its
/// connection if the stream is switched to HTTP.
async fn passed_on(
    shared: Arc<Shared>,
    mut session: Box<Session>,
    bind: usize,
    transport: Transport,
    (negotiated, handshaken): (bool, bool),
) -> Option<Served> {
    let line = &shared.proxies[session.frontend].binds[bind];
    let fixed = line.mux.is_some_and(|m| m.name == "none");
    let next = Box::pin(tcp::stream::run(
        shared.clone(),
        &mut session,
        transport,
        negotiated,
        fixed,
        handshaken,
    ))
    .await;
    let next = next?;
    let mut transport = next.client;
    // The connection gets a mux now.
    if next.h2 || next.qmux {
        count_mux(&shared, &session, if next.h2 { 2 } else { 3 });
        // All the stream held is let go before the connection is served.
        let received = next.received;
        next.pending.replaced();
        drop((next.counters, next.vars, next.message_vars));
        drop((next.record, next.captured, next.listing));
        return Some(if next.h2 {
            session.note(Stands::H2);
            transport.register();
            Box::pin(h2::run(shared, session, transport, (received, handshaken)))
        } else {
            Box::pin(crate::quic::qmux::upgraded(
                shared, *session, transport, received,
            ))
        });
    }
    count_mux(&shared, &session, 1);
    let mux = if next.http1_only {
        Mux::Http1
    } else {
        Mux::Either
    };
    let upgrade = Some(Box::new((
        next.pending,
        next.deadline,
        next.received,
        next.backend,
        next.vars,
        next.message_vars,
        next.record,
        next.captured,
        next.counters,
        next.listing,
    )));
    Some(http1(shared, session, transport, upgrade, mux))
}

/// What serves a connection of HTTP/1.
fn http1(
    shared: Arc<Shared>,
    session: Box<Session>,
    mut transport: Transport,
    upgrade: Option<Box<Upgrade>>,
    mux: Mux,
) -> Served {
    let more = transport.more_flag();
    let splice = transport.splice_handle();
    let hang_up = transport.hang_up_handle();
    transport.set_meter(Some(H1Connection::new(
        &shared.states[session.frontend].h1_front,
    )));
    let (read, writer) = crate::h1::split::split(transport);
    let mut front = Front::new(
        Reader::new(read, shared.global.tune.bufsize as usize),
        writer,
        shared.payload_limit(),
    );
    front.corked_by(more);
    front.limit_glitches(glitch_limit(&shared), session.glitches.clone());
    front.socket = Sockets {
        splice,
        hang_up: Some(hang_up),
    };
    if let Some(switch) = &upgrade {
        front.reader.buffer.extend_from_slice(&switch.2);
    }
    let connection = Connection {
        shared,
        session,
        front,
        upgrade,
    };
    Box::pin(requests(Box::new(connection), mux))
}

/// The requests of a connection of HTTP/1, one after the other.
#[expect(
    clippy::manual_async_fn,
    reason = "an `async fn` would hold each of them twice"
)]
fn requests(mut conn: Box<Connection>, mux: Mux) -> impl Future<Output = ()> {
    // What it takes along is used where it is, not moved once more.
    async move {
        let mut first = true;
        // Whether the soft stop had begun as the last response was done.
        let mut stopped = conn.shared.stopping();
        loop {
            conn.front.reset();
            conn.front
                .reader
                .read_at_most(conn.shared.head_read_limit());
            // Nothing of the end is held by the wait for a request, or the request
            // beside its head.
            match read_request(&mut conn, first, mux, stopped).await {
                Request::Head => {}
                end => return rarely(finish(conn, end)).await,
            }
            conn.front.reader.read_at_most(usize::MAX);
            // All a request needs is made with it and goes with its response.
            let (served, mut outcome, parked) = recycled(|| serve_request(conn, first)).await;
            conn = served;
            // The exchange has made way for its tunnel, which takes far less.
            if let Some(parked) = parked {
                (conn, outcome) = tunnelled(conn, first, parked).await;
            }
            conn.front.end();
            stopped = conn.front.stopped;
            if let Some(side) = &conn.front.reader.trace {
                h1t::finished(side, matches!(outcome, Outcome::KeepAlive));
            }
            match outcome {
                Outcome::KeepAlive => {}
                // `tunnelled` has run it to another end.
                Outcome::Close | Outcome::Tunnel => break,
                Outcome::Unmade => {
                    let writer = &mut conn.front.writer;
                    rarely(refuse_unmade(&conn.shared, &mut conn.session, writer)).await;
                    break;
                }
                Outcome::Drop(ttl) => {
                    conn.front.into_transport().silent_drop(ttl);
                    return;
                }
            }
            first = false;
            // A client which sends its next request at once would otherwise keep
            // the thread; C queues the connection behind what is ready, where
            // other connections may have been sent to. A turn of the poller after
            // every request would cost too much.
            if held_too_long() {
                tokio::task::yield_now().await;
            }
            let session = &mut conn.session;
            session.accepted = now();
            session.accepted_at = crate::clock::now();
            session.handshake = 0;
            session.idle = None;
            if let ClientMux::H1(before) = &mut session.mux {
                *before += 1;
            }
        }
        close(&mut conn).await;
    }
}

/// What the client has sent and nobody has read stays where it is, so that the
/// close resets the connection, and what is still to be sent is lost
/// (C: h1_shutw_conn, no `CO_FL_WANT_DRAIN`).
async fn close(conn: &mut Connection) {
    let _ = conn.front.writer.shutdown().await;
}

/// Lets the tasks which are ready go first, without looking for new events:
/// the one which accepts is among them if the same poll brought a connection.
/// C accepts as it handles the events (`listener_accept`) and ends a session
/// only in the run of its tasklets, so a client which closes and comes back at
/// once is counted twice.
pub(crate) fn behind_what_is_ready() -> impl Future<Output = ()> {
    let mut waited = false;
    poll_fn(move |context| {
        if std::mem::replace(&mut waited, true) {
            return Poll::Ready(());
        }
        context.waker().wake_by_ref();
        Poll::Pending
    })
}

/// Ends a connection whose wait has brought no request: it closes, is refused,
/// or speaks HTTP/2.
async fn finish(mut conn: Box<Connection>, end: Request) {
    conn.front.reader.read_at_most(usize::MAX);
    if matches!(end, Request::Gone) {
        behind_what_is_ready().await;
    }
    let Connection {
        shared,
        session,
        front,
        upgrade,
    } = &mut *conn;
    match end {
        Request::Head => {}
        Request::Gone => {
            if let Some(side) = &front.reader.trace {
                side.ends_idle();
            }
        }
        Request::Preface => {
            cold_path();
            let received = std::mem::take(&mut front.reader.buffer);
            count_mux(shared, session, 2);
            // The stream of the switch makes way, and as its HTTP/1 stream is
            // destroyed the session's times start again (`h1s_destroy`).
            if let Some(switch) = upgrade.take() {
                switch.0.replaced();
                session.accepted = now();
                session.accepted_at = crate::clock::now();
                session.handshake = 0;
                session.idle = None;
            }
            let Connection {
                shared,
                session,
                front,
                ..
            } = *conn;
            let mut transport = front.into_transport();
            // The connection is HTTP/1's no longer.
            transport.set_meter(None);
            session.note(Stands::H2);
            transport.register();
            rarely(h2::run(shared, session, transport, (received, false))).await;
            return;
        }
        Request::Refused {
            status,
            termination,
            received,
        } => {
            cold_path();
            if let Some(side) = &front.reader.trace {
                side.refused(status != 408);
            }
            let proxy = &shared.proxies[session.frontend];
            let case = proxy
                .options
                .on
                .contains(Flags::H1_CASE_ADJUST_BOGUS_CLIENT)
                .then_some(&*shared.case_map);
            let reply = errors::raw(status, proxy, shared.limits, case);
            // `h1_report_glitch`: the parser has refused something. At the
            // threshold the connection gets no answer.
            let refused_by_parser = termination == *b"PR";
            let mut verdict = Glitched::Tolerated;
            if refused_by_parser {
                let total = session.glitches.fetch_add(1, Ordering::Relaxed) + 1;
                verdict = glitch_limit(shared).judge(total);
            }
            let timeout = millis(shared.proxies[session.frontend].timeouts.client);
            if verdict != Glitched::Fails {
                let _ = write_all(&mut front.writer, &reply, timeout).await;
            }
            count_refused(shared, session, status);
            // `session_inc_http_req_ctr` and, for what the client got wrong,
            // `session_inc_http_err_ctr`.
            session.counters.count(Event::HttpReq, shared.clock);
            if !matches!(status, 408 | 500 | 501) {
                session.counters.count(Event::HttpErr, shared.clock);
            }
            // A frontend of `mode tcp` asks its mux for no status.
            let (status, termination) = if shared.proxies[session.frontend].mode == Mode::Tcp {
                (0, *b"PR")
            } else {
                (status, termination)
            };
            log::session_error(shared, session, status, termination, received);
            if refused_by_parser {
                // Only now: the line above does not see it in the table.
                session.counters.count(Event::Glitches(1), shared.clock);
            }
        }
    }
    close(&mut conn).await;
}

/// Serves the request whose head is `message`, and hands the connection back.
#[expect(
    clippy::manual_async_fn,
    reason = "an `async fn` would hold each of them twice"
)]
fn serve_request(
    mut conn: Box<Connection>,
    first: bool,
) -> impl Future<Output = (Box<Connection>, Outcome, Option<Box<Parked>>)> {
    async move {
        let Connection {
            shared,
            session,
            front,
            upgrade,
        } = &mut *conn;
        front.close_with(shared.clone(), session.frontend);
        if shared.proxies[session.frontend]
            .options
            .on
            .contains(Flags::H1_CASE_ADJUST_BOGUS_CLIENT)
        {
            front.adjust_case(shared.case_map.clone());
        }
        let options = &shared.proxies[session.frontend].options;
        front.exchange().modes = client_modes(&shared.proxies[session.frontend], &shared.global);
        if let Some(h1s) = &mut front.h1s {
            h1s.ignore_close = options.off.contains(Flags::ABORTONCLOSE);
            h1s.no_delay = options.on.contains(Flags::HTTP_NO_DELAY);
        }
        if options.on.contains(Flags::HTTP_DROP_RESPONSE_TRAILERS) {
            front.drop_trailers();
        }
        let mut glitched = Glitched::Tolerated;
        if let Some(h1s) = &mut front.h1s {
            if let Some(line) = h1s.message.request_line() {
                h1s.exchange.client_request(
                    line.method,
                    h1s.parser.flags(),
                    shared.closes(session.frontend),
                );
            }
            glitched = h1s.head_glitched;
        }
        front.glitched(glitched);
        if let Some(h1s) = &mut front.h1s
            && h1s.parser.is_done()
            && !front.reader.buffer.is_empty()
        {
            h1s.exchange.early_data();
        }
        // The stream which was upgraded keeps what it had, its number too.
        let unused = AtomicU32::new(0);
        let numbers = match upgrade {
            Some(_) => &unused,
            None => &shared.logs.requests,
        };
        // Looked at before there is a stream, which would be held twice over
        // a wait.
        let broken = front.is_broken();
        // Where the head came with the first read of the connection, C has not asked its poller yet and does not
        // see a close behind it: to look for one here would ask for nothing.
        let unwaited = front.socket.splice.as_ref();
        let left = match broken || unwaited.is_some_and(|socket| socket.is_unwaited()) {
            true => None,
            false => front.left_already().await,
        };
        // A connection which stays is going to be waited on; one which does not may end without ever being.
        if front.keeps_alive()
            && let Some(socket) = &front.socket.splice
        {
            socket.register();
        }
        // The stream is made in the future which runs it, and changed there:
        // it is large.
        let make = {
            let shared = &*shared;
            let session = &mut *session;
            move |front: &mut Front| {
                // The head has waited where it was read.
                let message = front.h1s.as_mut().map_or_else(
                    || Message::new(0),
                    |h1s| std::mem::replace(&mut h1s.message, Message::new(0)),
                );
                // Given away rather than lent on, which makes this run once.
                let session = std::convert::identity(session);
                Stream::numbered(shared, session, message, first, numbers)
            }
        };
        let prepare = {
            let (broken_holds, left) = (broken.then(|| front.holds_request()), left);
            move |stream: &mut Stream<'_>| {
                if let Some(switch) = upgrade.take() {
                    let (
                        pending,
                        _,
                        _,
                        backend,
                        vars,
                        message_vars,
                        record,
                        captured,
                        counters,
                        listing,
                    ) = *switch;
                    pending.taken_over();
                    // The same stream, which `show sess` knows already.
                    stream.listing = listing;
                    stream.upgraded(backend, vars, message_vars, record, captured, counters);
                }
                // A connection in error gives its stream up before anything is
                // looked at.
                if let Some(holds) = broken_holds {
                    stream.broken_by_client(holds);
                } else if let Some(complete) = left {
                    stream.abandoned_by_client(complete);
                }
            }
        };
        let mut parked = None;
        let outcome = Stream::run_prepared(make, prepare, front, Some(&mut parked)).await;
        // Of a tunnel, once it is over.
        if parked.is_none() {
            stream_over(shared, session, front, first);
        }
        (conn, outcome, parked)
    }
}

/// What the connection does once the stream of a request is over.
#[inline]
fn stream_over(shared: &Arc<Shared>, session: &mut Session, front: &mut Front, first: bool) {
    let (mut refused, mut backend) = (None, 0);
    if let Some(h1s) = &mut front.h1s {
        h1s.counted = None;
        (refused, backend) = (h1s.refused_body.take(), h1s.backend);
    }
    // `h1_report_glitch`
    if let Some(refused) = refused {
        capture_body(shared, session, (first, backend), *refused);
        // The connection has counted it as it was refused.
        session.counters.count(Event::Glitches(1), shared.clock);
    }
}

/// Runs the tunnel a request has ended with, and hands the connection back. In a box of its
/// own, which the connections without one do not know of.
#[cold]
#[inline(never)]
fn tunnelled(
    mut conn: Box<Connection>,
    first: bool,
    parked: Box<Parked>,
) -> Pin<Box<dyn Future<Output = (Box<Connection>, Outcome)>>> {
    Box::pin(async move {
        let Connection {
            shared,
            session,
            front,
            ..
        } = &mut *conn;
        let outcome = run_tunnel(parked, shared, session, front).await;
        stream_over(shared, session, front, first);
        (conn, outcome)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_takes_the_place_of_a_deadline_which_lies_behind_it() {
        let now = Instant::now();
        let end = now + Duration::from_secs(60);
        let later = end + Duration::from_secs(1);
        assert!(spread_deadline(end, Some(later)).is_some_and(|at| at >= now));
        assert!(spread_deadline(end, None).is_some());
        assert_eq!(
            spread_deadline(end, Some(now + Duration::from_secs(30))),
            None
        );
        assert_eq!(spread_deadline(now, Some(later)), None);
    }

    #[tokio::test]
    async fn an_ended_connection_lets_the_ready_tasks_go_first() {
        let order = Rc::new(RefCell::new(Vec::new()));
        tokio::task::LocalSet::new()
            .run_until(async {
                let seen = order.clone();
                let ending = tokio::task::spawn_local(async move {
                    behind_what_is_ready().await;
                    seen.borrow_mut().push("ended");
                });
                let seen = order.clone();
                let accepting = tokio::task::spawn_local(async move {
                    seen.borrow_mut().push("accepted");
                });
                let (a, b) = (ending.await, accepting.await);
                assert!(a.is_ok() && b.is_ok());
            })
            .await;
        assert_eq!(*order.borrow(), ["accepted", "ended"]);
    }
}
