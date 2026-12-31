//! What a stream adds to the counters of its frontend, listener, backend and
//! server, at the places C counts.
//! C: stream.c: stream_process_counters, stream_update_time_stats and the end
//! of process_stream; http_ana.c; backend.c: connect_server

use crate::session::ClientMux;
use hap_http::message::Text;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::Instant;

use hap_config::global::Global;
use hap_config::proxy::options::Flags;
use hap_config::proxy::{Caps, Mode};
use hap_sample::Direction;
use hap_stick::Event;

use super::Stream;
use super::registry::{Doing, Front, Identity, Listing, Mux as Protocol, ServerSide};
use crate::http_rules::{Phase, Verdict};
use crate::persistence::ClientCookie;
use crate::runtime::Shared;
use crate::runtime::counters::{self, epoch_seconds};
use crate::server::Failure;
use crate::server::handle::Handle;
use crate::stream::client::Response;
use crate::tcp::pipe::Side;

/// How often C looks at a running stream for its counters.
const REFRESH: Duration = Duration::from_secs(5);
/// Set in what a stream has seen once it has been run.
const WOKEN_ONCE: u8 = 0x80;

/// When a running stream was last counted and is to be again.
#[derive(Default)]
pub(crate) struct Wakes {
    /// The task's expiry, and `analyse_exp` of the request.
    next: Option<Instant>,
    analyser: Option<Instant>,
    seen: u8,
}

/// The class of a status, 0 for one outside 100 to 599.
pub(crate) fn class(status: u16) -> usize {
    match status / 100 {
        n @ 1..=5 => usize::from(n),
        _ => 0,
    }
}

/// The multiplexer a body is forwarded to.
#[derive(Clone, Copy)]
pub(crate) enum Mux {
    H1,
    H2,
    Quic,
}

impl Mux {
    /// Of the server's side. None forwards to FastCGI.
    pub(crate) fn of_server(stream: Option<&Handle>) -> Option<Mux> {
        match stream {
            None => Some(Mux::H1),
            Some(Handle::H2(_)) => Some(Mux::H2),
            Some(Handle::Quic(_)) => Some(Mux::Quic),
            Some(Handle::Fcgi(_)) => None,
        }
    }

    pub(crate) fn of_client(client: &impl Response) -> Mux {
        match (client.multiplexed(), client.over_quic()) {
            (false, _) => Mux::H1,
            (true, false) => Mux::H2,
            (true, true) => Mux::Quic,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Consumer<'a> {
    H1(&'a counters::H1),
    H2,
    Quic,
}

/// What `h1_bytes_in` and `h1_bytes_out` count twice of a body which C passes
/// from one multiplexer to the other without its stream (C: h1_fastfwd,
/// h1_done_ff). The sockets' meters count every byte once; this adds the rest:
/// for an HTTP/1 consumer all of it, for an HTTP/1 producer what its
/// multiplexer had read by itself when the forwarding began.
pub(crate) struct Forwarding<'a> {
    producer: &'a counters::H1,
    consumer: Consumer<'a>,
    /// The last read was forwarded and ended inside the data it began in.
    inside: bool,
    /// What one read takes, and what of the data which follows forwarded data
    /// C still passes through the stream.
    buffer: u64,
    through: u64,
    /// Of the last read, the bytes which went past the stream.
    passed: u64,
}

impl<'a> Forwarding<'a> {
    /// `None` where the settings have C pass the data through the stream.
    /// The caller sees to it that no filter looks at it.
    pub(crate) fn new(
        global: &Global,
        producer: &'a counters::H1,
        consumer: Consumer<'a>,
    ) -> Option<Forwarding<'a>> {
        let takes = match consumer {
            Consumer::H1(_) => global.tune.h1_zero_copy_send,
            Consumer::H2 => global.tune.h2_zero_copy_send,
            Consumer::Quic => global.tune.quic_zero_copy_send,
        };
        let forwards = global.tune.fast_forward
            && global.tune.zero_copy_forwarding
            && global.tune.h1_zero_copy_recv
            && takes;
        forwards.then_some(Forwarding {
            producer,
            consumer,
            inside: false,
            // Less `HTX_BUF_OVERHEAD`, which is 56 bytes.
            buffer: u64::from(global.tune.bufsize).saturating_sub(56),
            through: 0,
            passed: 0,
        })
    }

    /// C takes a buffer of what comes next through the stream first, as it
    /// does of what a client sends into a tunnel.
    pub(crate) fn late(mut self) -> Forwarding<'a> {
        self.through = self.buffer;
        self
    }

    /// The bytes of the last read which C forwards past its stream; 0 if any
    /// of its data goes through it first.
    pub(crate) fn passed(&self) -> u64 {
        self.passed
    }

    /// `n` bytes have been read behind a head which has been passed on, `left`
    /// being what was then to be read of the data under way, if there was one.
    ///
    /// Whether forwarding reached the end of that data.
    pub(crate) fn read(&mut self, n: usize, left: Option<u64>) -> bool {
        self.passed = 0;
        let n = n as u64;
        let ended = std::mem::replace(&mut self.inside, false);
        let Some(left) = left.filter(|_| n != 0) else {
            return false;
        };
        // C reads no further than the end of the data while it forwards, so
        // its next read begins there and takes a buffer through the stream.
        let through = match self.through {
            through if left > through => through,
            _ => 0,
        };
        let data = n.min(left).saturating_sub(through);
        self.through = through.saturating_sub(n.min(left));
        if data == 0 {
            return false;
        }
        self.inside = n < left;
        if through == 0 {
            self.passed = data;
        }
        if let Consumer::H1(consumer) = self.consumer {
            consumer.sent(data);
        }
        if !ended {
            self.producer.received(data);
        }
        if !self.inside {
            self.through = self.buffer.saturating_sub(n - left.min(n));
        }
        !self.inside
    }
}

/// What the server's counters said of its sessions before one was counted.
#[derive(Clone, Copy)]
pub(crate) struct ServerSessions {
    sessions: u64,
    max: u64,
    rate: counters::Rate,
    last: u64,
}

impl Stream<'_> {
    /// The [`Forwarding`] of a body which comes over HTTP/1 and goes to
    /// `consumer`, unless a filter looks at it.
    pub(crate) fn forwarding<'s>(
        &self,
        shared: &'s Shared,
        direction: Direction,
        consumer: Option<Mux>,
    ) -> Option<Forwarding<'s>> {
        let filtered = self
            .filters
            .as_ref()
            .is_some_and(|f| f.filters_data(direction));
        if filtered {
            return None;
        }
        let front = &shared.states[self.session.frontend].h1_front;
        let back = &shared.states[self.backend].h1_back;
        let (producer, to) = match direction {
            Direction::Request => (front, back),
            Direction::Response => (back, front),
        };
        let consumer = match consumer? {
            Mux::H1 => Consumer::H1(to),
            Mux::H2 => Consumer::H2,
            Mux::Quic => Consumer::Quic,
        };
        Forwarding::new(&shared.global, producer, consumer)
    }

    /// What `h1_bytes_out` counts twice of an applet's response: all but the
    /// first buffer, which goes through the stream.
    pub(crate) fn count_applet_forwarding(&self) {
        let global = &self.shared.global;
        let filtered = self
            .filters
            .as_ref()
            .is_some_and(|f| f.filters_data(Direction::Response));
        let front = &self.shared.states[self.session.frontend].h1_front;
        if !filtered
            && global.tune.applet_zero_copy
            && Forwarding::new(global, front, Consumer::H1(front)).is_some()
        {
            let first = global
                .tune
                .bufsize
                .saturating_sub(global.tune.max_rewrite.max(0).unsigned_abs());
            front.sent(self.record.bytes_out.saturating_sub(first.into()));
        }
    }

    /// What only the frontend counts, not its listeners: responses, rates
    /// and what is intercepted.
    pub(crate) fn frontend(&self, change: impl FnOnce(&mut counters::Frontend)) {
        change(&mut self.shared.states[self.session.frontend].front.lock());
    }

    pub(crate) fn front(&self, change: impl Fn(&mut counters::Frontend)) {
        let shared = &self.shared;
        change(&mut shared.states[self.session.frontend].front.lock());
        // A stream of the proxy's own client has no listener.
        if let Some(listener) = shared.listeners.get(self.session.socket) {
            change(&mut listener.counters.lock());
        }
    }

    pub(crate) fn back(&self, change: impl FnOnce(&mut counters::Backend)) {
        change(&mut self.shared.states[self.backend].back.lock());
    }

    /// The counters of the server, if one is chosen.
    fn server_counters(&self, change: impl FnOnce(&mut counters::Backend)) {
        if let Some(server) = self.server {
            change(
                &mut self.shared.states[self.backend].servers[server]
                    .counters
                    .lock(),
            );
        }
    }

    /// Changes the counters of the backend and of the server alike.
    pub(crate) fn both(&self, change: impl Fn(&mut counters::Backend)) {
        self.back(&change);
        self.server_counters(&change);
    }

    pub(crate) fn count_internal_error(&self) {
        self.front(|c| c.internal_errors += 1);
        if self.assigned {
            self.both(|c| c.internal_errors += 1);
        }
    }

    /// The same from an analyser of the response (C: `return_int_err`), which
    /// asks whether there are backend counters: a `listen` has them before a
    /// backend is chosen.
    pub(crate) fn count_response_error(&self) {
        self.front(|c| c.internal_errors += 1);
        self.both(|c| c.internal_errors += 1);
    }

    /// Counts `srv_abrt`, which C also keeps for the frontend and the
    /// listener: no column shows theirs, but a `stats-file` does.
    pub(crate) fn server_abort(&self) {
        self.front(|c| c.server_aborts += 1);
        self.both(|c| c.server_aborts += 1);
    }

    /// The client's side, as the stream finds it.
    fn front_side(&self) -> Front {
        let line = self.request.request_line();
        let flags = line.map_or(0, |line| super::message_flags(line.flags));
        let version = line.map_or(&[][..], |line| &line.version);
        let mux = if self.shared.proxies[self.session.frontend].mode != Mode::Http {
            Protocol::Pass
        } else if version.starts_with(b"HTTP/2") {
            Protocol::H2
        } else if version.starts_with(b"HTTP/3") {
            Protocol::Quic
        } else {
            Protocol::H1
        };
        Front {
            later: matches!(self.session.mux, ClientMux::H1(before) if before > 0),
            mux,
            tls: self.session.tls.is_some(),
            flags,
            unfinished: flags & 0x40 == 0 && !self.request.eom(),
        }
    }

    /// Takes a place in the lists of streams.
    fn list(&self) -> Listing {
        let session = &*self.session;
        let begun = self.record.handshake + self.record.idle.max(0);
        let identity = Identity {
            number: self.record.number,
            thread: session.thread.index,
            accepted: self.record.accept,
            begun: session.accepted_at + Duration::from_millis(begun.max(0) as u64),
            source: session.connection().source,
            destination: session.connection().destination,
            socket: session.socket,
            frontend: session.frontend,
            client_fd: session.client_fd,
            front: self.front_side(),
            internal: None,
            cli: false,
        };
        let doing = Doing {
            backend: self.assigned.then_some(self.backend),
            http: self.shared.proxies[self.backend].mode == Mode::Http,
            method: self
                .request_method
                .as_ref()
                .map(Text::as_slice)
                .map_or(8, super::method_number),
            uri: self.uri.clone(),
            ..Doing::default()
        };
        let listing = self.shared.streams.add(identity, self.kill.clone(), doing);
        listing.entry.client.store(self.session.mux.carried());
        listing
    }

    /// A stream starts and ends (`stream_new`, `stream_free`).
    pub(crate) fn count_stream(&mut self, begins: bool) {
        self.listing = if begins { Some(self.list()) } else { None };
        let mut totals = self.shared.totals.lock();
        if begins {
            totals.current_streams += 1;
            totals.streams += 1;
        } else {
            totals.current_streams -= 1;
        }
    }

    /// A request head has been read (`proxy_inc_fe_req_ctr`).
    pub(super) fn count_request(&self) {
        let now = self.shared.clock.now();
        let version = match self.request.request_line() {
            Some(line) if line.version.starts_with(b"HTTP/2") => 2,
            Some(line) if line.version.starts_with(b"HTTP/3") => 3,
            None if self.bad_head => 2,
            _ => 1,
        };
        {
            let mut front = self.shared.states[self.session.frontend].front.lock();
            front.requests[version] += 1;
            front.request_rate.count(now);
        }
        if let Some(listener) = self.shared.listeners.get(self.session.socket) {
            listener.counters.lock().requests[version] += 1;
        }
        // `stream_inc_http_req_ctr`, and for a head which cannot be.
        self.count_tracked(Event::HttpReq);
        if self.bad_head {
            self.count_tracked(Event::HttpErr);
        }
    }

    /// Counts `event` in what the stream and its session track.
    pub(crate) fn count_tracked(&self, event: Event) {
        let clock = self.shared.clock;
        self.counters
            .count_with(&self.session.counters, event, clock);
    }

    /// The server has answered with `status`, which may be one of
    /// `http-err-codes` or `http-fail-codes`.
    pub(crate) fn count_status(&self, status: u16) {
        let global = &self.shared.global;
        if global.http_err_codes.contains(status.into()) {
            self.count_tracked(Event::HttpErr);
        }
        if global.http_fail_codes.contains(status.into()) {
            self.count_tracked(Event::HttpFail);
        }
    }

    /// Makes the log show a status of 0, as a script's `txn:done` without a reply does.
    pub(crate) fn close_without_status(&mut self) {
        self.no_status = true;
    }

    /// Notes that `act.ABORT` alone ended the rules of `phase`, rather than `act.DONE`.
    pub(crate) fn count_abandoned(&mut self, phase: Phase) {
        self.abandoned[usize::from(phase != Phase::Request)] = true;
    }

    /// What a rule that ends the processing counts.
    pub(super) fn count_verdict(&mut self, verdict: &Verdict<'_>, phase: Phase) {
        let request = phase == Phase::Request;
        // A request which is denied or challenged is the client's error.
        match verdict {
            Verdict::Deny(_) | Verdict::Forbid | Verdict::Tarpit(_) if request => {
                self.count_tracked(Event::HttpErr);
            }
            // `auth` counts once its reply has been made, so that the rules
            // which see it do not see it counted (`http_action_auth`).
            Verdict::Respond(message) if request => {
                let status = message.status_line().map(|line| line.status);
                self.challenged = matches!(status, Some(401 | 407));
            }
            _ => {}
        }
        match verdict {
            // `silent-drop` refuses the request whichever way the rules run
            // (`tcp_exec_action_silent_drop`).
            Verdict::SilentDrop(_) if !request => {
                self.response_refused = true;
                self.count_content_refusal(true);
            }
            Verdict::Deny(_)
            | Verdict::Forbid
            | Verdict::Tarpit(_)
            | Verdict::Reject
            | Verdict::SilentDrop(_) => {
                if request {
                    self.front(|c| c.denied_requests += 1);
                    // `reject` counts the backend whether the stream has been
                    // given to it or not, which a `listen` section shows.
                    if self.assigned || matches!(verdict, Verdict::Reject) {
                        self.back(|c| c.denied_requests += 1);
                    }
                } else {
                    self.response_refused = true;
                    self.front(|c| c.denied_responses += 1);
                    self.both(|c| c.denied_responses += 1);
                }
            }
            // `txn:done` in a request rule of the frontend intercepts.
            Verdict::Answer(_) | Verdict::Quit => {
                self.no_status |= matches!(verdict, Verdict::Quit);
                if request && self.backend == self.session.frontend {
                    self.frontend(|c| c.intercepted += 1);
                }
            }
            // `return` intercepts, as a redirection does; other answers of
            // rules do not.
            Verdict::Return(_) if request && self.backend == self.session.frontend => {
                self.frontend(|c| c.intercepted += 1);
            }
            Verdict::Respond(message)
                if request
                    && message
                        .status_line()
                        .is_some_and(|line| matches!(line.status, 301..=303 | 307 | 308)) =>
            {
                self.frontend(|c| c.intercepted += 1);
            }
            Verdict::Invalid if request => self.front(|c| c.failed_requests += 1),
            Verdict::RewriteFailed => {
                self.response_refused |= !request;
                self.front(|c| {
                    c.failed_rewrites += 1;
                    c.internal_errors += 1;
                });
                if self.assigned {
                    self.both(|c| {
                        c.failed_rewrites += 1;
                        c.internal_errors += 1;
                    });
                }
            }
            // The frontend's is counted by the termination state, `I`.
            Verdict::Failed if self.assigned => {
                self.both(|c| c.internal_errors += 1);
            }
            _ => {}
        }
    }

    /// What a `tcp-request content` rule which refuses counts: the backend
    /// only with `silent-drop` (`tcp_exec_action_silent_drop`).
    pub(crate) fn count_content_refusal(&self, dropped: bool) {
        self.front(|c| c.denied_requests += 1);
        if dropped && self.assigned {
            self.back(|c| c.denied_requests += 1);
        }
    }

    /// And a `tcp-response content` rule.
    pub(crate) fn count_response_refusal(&self, dropped: bool) {
        if dropped {
            self.count_content_refusal(true);
        } else {
            self.front(|c| c.denied_responses += 1);
            self.both(|c| c.denied_responses += 1);
        }
    }

    /// The backend counts the stream from now on (`stream_set_backend`).
    pub(super) fn count_backend(&self) {
        let now = self.shared.clock.now();
        let state = &self.shared.states[self.backend];
        let current = u64::from(state.current.load(Ordering::Relaxed));
        self.back(|counters| {
            counters.sessions += 1;
            counters.session_rate.count(now);
            counters.max_connections = counters.max_connections.max(current);
        });
    }

    /// A service takes the place of a server (`be_set_sess_last`).
    pub(crate) fn count_service(&self) {
        self.back(|c| c.last_session = epoch_seconds());
    }

    /// There is no server to choose.
    pub(crate) fn count_no_server(&self) {
        self.back(|c| c.failed_connections += 1);
    }

    /// A server is chosen, by load balancing or not (`assign_server`).
    pub(crate) fn count_chosen(&self, balanced: bool) {
        self.back(|c| {
            c.balanced += u64::from(balanced);
            c.last_session = epoch_seconds();
        });
        if balanced {
            self.server_counters(|c| c.balanced += 1);
        }
    }

    /// The stream joins the queue of `server`, or of the backend, which now
    /// has `length` streams.
    pub(crate) fn count_queued(&self, server: Option<usize>, length: u32) {
        let state = &self.shared.states[self.backend];
        let mut counters = match server {
            Some(server) => state.servers[server].counters.lock(),
            None => state.back.lock(),
        };
        counters.max_queued = counters.max_queued.max(length);
        drop(counters);
        self.publish(Some(ServerSide::Queued));
    }

    /// A server is chosen anew for a stream which had `previous`
    /// (`assign_server_and_queue`).
    pub(crate) fn count_rechoice(&mut self, previous: usize, chosen: Option<usize>) {
        let moved = chosen != Some(previous);
        self.record.redispatched |= moved;
        if moved && self.persist.client == ClientCookie::Valid {
            self.persist.client = ClientCookie::Down;
        }
        let count = |c: &mut counters::Backend| {
            if moved {
                c.redispatches += 1;
            } else {
                c.retries += 1;
            }
        };
        self.back(count);
        count(
            &mut self.shared.states[self.backend].servers[previous]
                .counters
                .lock(),
        );
    }

    /// The server counts the connection of the stream no more.
    pub(crate) fn count_disconnection(&mut self) {
        if std::mem::take(&mut self.connected)
            && let Some(server) = self.server
        {
            self.shared.states[self.backend].servers[server]
                .current
                .fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// A connection to the server is about to be used (`connect_server`).
    pub(crate) fn count_connection(&mut self, reused: bool) -> Option<ServerSessions> {
        // C's flag stays with the stream: every later attempt of one which has
        // had a kept connection counts as reusing.
        // A kept connection is not being made: it has been published as
        // established already.
        if !reused {
            self.publish(Some(ServerSide::Connecting));
        }
        let reused = reused || self.record.reused;
        let attempt = move |c: &mut counters::Backend| {
            if reused {
                c.reuses += 1;
            } else {
                c.connects += 1;
            }
        };
        self.back(attempt);
        let server = self.server?;
        let now = self.shared.clock.now();
        let run = &self.shared.states[self.backend].servers[server];
        let current = run.current.fetch_add(1, Ordering::Relaxed) + 1;
        self.connected = true;
        let mut before = None;
        self.server_counters(|counters| {
            attempt(counters);
            before = Some(ServerSessions {
                sessions: counters.sessions,
                max: counters.max_sessions,
                rate: counters.session_rate,
                last: counters.last_session,
            });
            counters.max_sessions = counters.max_sessions.max(current.into());
            counters.sessions += 1;
            counters.session_rate.count(now);
            counters.last_session = epoch_seconds();
        });
        before
    }

    /// The connection [`Stream::count_connection`] told of could not even be
    /// begun: C has not counted it among the server's yet (`connect_server`),
    /// and counts the session alone if that was for an internal reason.
    pub(crate) fn count_unbegun(&mut self, before: Option<ServerSessions>, failure: Failure) {
        let Some(before) = before else {
            return;
        };
        self.server_counters(|counters| {
            // Nothing is taken back once others have been counted.
            if counters.sessions != before.sessions + 1 {
                return;
            }
            counters.max_sessions = before.max;
            if failure != Failure::Internal {
                counters.sessions = before.sessions;
                counters.session_rate = before.rate;
                counters.last_session = before.last;
            }
        });
    }

    /// A connection has failed for an internal reason (`connect_server`).
    pub(crate) fn count_internal_failure(&mut self) {
        self.count_disconnection();
        self.both(|c| c.failed_connections += 1);
        self.slot = None;
    }

    /// `usesrc` finds no address in the request: `connect_server` fails for
    /// good, and the server has had a connection all the same.
    pub(crate) fn count_no_address(&mut self) {
        self.count_redirected();
        self.both(|c| c.failed_connections += 1);
        self.slot = None;
    }

    /// The server has redirected the request (`http_perform_server_redirect`),
    /// or is one which nothing can connect to.
    pub(crate) fn count_redirected(&self) {
        let now = self.shared.clock.now();
        self.server_counters(|counters| {
            counters.sessions += 1;
            counters.session_rate.count(now);
            counters.last_session = epoch_seconds();
        });
    }

    /// The server has answered with `status`.
    pub(super) fn count_answer(&self, status: u16) {
        self.server_counters(|c| {
            c.responses[class(status)] += 1;
            c.requests += 1;
        });
    }

    /// The end of the stream: status, bytes, times and how it went wrong.
    pub(crate) fn count_end(&mut self) {
        let shared = self.shared.clone();
        let assigned = self.assigned;
        let http = |proxy: usize| shared.proxies[proxy].mode == Mode::Http;
        // An HTTP transaction which got no status has -1, which counts
        // among the others.
        let undecided = !self.no_status && (self.pipe.is_none() || self.http_seen.get());
        let answered = (self.status != 0 || undecided).then(|| class(self.status));
        let front_response = answered.filter(|_| http(self.session.frontend));
        let back_response = answered.filter(|_| assigned && http(self.backend));
        let bytes = counters::Bytes {
            req_in: self.record.bytes_in,
            res_in: self.record.bytes_out,
            ..self.sent
        };
        // A stream belongs to a `listen` section's backend from the start,
        // and to the server its cookie has named, although the request was
        // denied.
        let listen = self.backend == self.session.frontend
            && shared.proxies[self.backend].caps.contains(Caps::BE);
        let new = self.take_bytes(bytes);
        let backend_bytes = new.filter(|_| assigned || listen);
        // Each set of counters is locked once for all the stream tells it.
        if front_response.is_some() || new.is_some() {
            let mut front = shared.states[self.session.frontend].front.lock();
            if let Some(at) = front_response {
                front.responses[at] += 1;
            }
            if let Some(new) = new {
                front.bytes += new;
            }
        }
        if let Some(new) = new
            && let Some(listener) = shared.listeners.get(self.session.socket)
        {
            listener.counters.lock().bytes += new;
        }
        // Counted before the times, whose average goes by the requests.
        self.count_failure();
        let times = self.times();
        let add_times = |counters: &mut counters::Backend, times: [u64; 4]| {
            let samples = if http(self.backend) {
                counters.requests
            } else {
                counters.balanced
            };
            counters.times.add(samples, times);
        };
        let answer = |counters: &mut counters::Backend| {
            if let Some(new) = backend_bytes {
                counters.bytes += new;
            }
            if let Some(times) = times {
                add_times(counters, times);
            }
        };
        if back_response.is_some() || backend_bytes.is_some() || times.is_some() {
            self.back(|c| {
                if let Some(at) = back_response {
                    c.responses[at] += 1;
                    c.requests += 1;
                }
                answer(c);
            });
        }
        if backend_bytes.is_some() || times.is_some() {
            self.server_counters(answer);
        }
        self.release_server();
    }

    /// Tells the counters what has passed of `total` since they were last
    /// told (`stream_process_counters`).
    fn count_bytes(&mut self, total: counters::Bytes, backend: bool) {
        let Some(new) = self.take_bytes(total) else {
            return;
        };
        self.front(|c| c.bytes += new);
        if backend {
            self.both(|c| c.bytes += new);
        }
    }

    /// What has passed of `total` since the counters were last told, which
    /// what is tracked is told at once.
    fn take_bytes(&mut self, total: counters::Bytes) -> Option<counters::Bytes> {
        let new = total.since(self.counted);
        if new == counters::Bytes::default() {
            return None;
        }
        self.counted += new;
        if new.req_in != 0 {
            self.count_tracked(Event::BytesIn(new.req_in));
        }
        if new.res_in != 0 {
            self.count_tracked(Event::BytesOut(new.res_in));
        }
        Some(new)
    }

    /// Whether bytes are counted while the stream runs (`option contstats`).
    pub(crate) fn counts_running(&self) -> bool {
        let frontend = &self.shared.proxies[self.session.frontend];
        frontend.options.on.contains(Flags::CONTSTATS)
    }

    /// Whether C would have run the stream by now, which is when it counts a
    /// running one, and when it next does so for no reason but the time.
    /// `events` is what has happened to the stream which wakes it, `raw`
    /// whether no analyser looks at the request any more (`mode tcp` and
    /// tunnels).
    ///
    /// A transfer does not wake a C stream which has nothing to look at but
    /// the bytes (C: sc_notify), so the counters lag behind: they move at
    /// events, at every read for a data filter, and when the task's expiry is
    /// reached. That is five seconds (`analyse_exp` of `process_stream`,
    /// which without request analysers starts anew at every run) or the
    /// connection's timeout, and an earlier one set before stays.
    pub(crate) fn woken(&mut self, events: u8, raw: bool) -> (bool, Instant) {
        let now = Instant::now();
        let events = events | WOKEN_ONCE;
        // Boxed: only a stream which is counted while it runs has any.
        let mut wakes = self.wakes.take().unwrap_or_default();
        let changed = std::mem::replace(&mut wakes.seen, events) != events;
        let due = |at: Option<Instant>| at.is_none_or(crate::runtime::timer::is_over);
        let filtered = self.filters.as_ref().is_some_and(|chain| {
            chain.filters_data(Direction::Request) || chain.filters_data(Direction::Response)
        });
        if !changed
            && !filtered
            && let Some(next) = wakes.next.filter(|&at| !crate::runtime::timer::is_over(at))
        {
            self.wakes = Some(wakes);
            return (false, next);
        }
        let backend = &self.shared.proxies[self.backend].timeouts;
        let io = [self.timeouts.client(), self.timeouts.server(backend)]
            .into_iter()
            .flatten()
            .fold(REFRESH, Duration::min)
            .max(Duration::from_millis(1));
        let analyser = match wakes.analyser {
            Some(at) if !raw && !crate::runtime::timer::is_over(at) => at,
            _ => now + REFRESH,
        };
        wakes.analyser = Some(analyser);
        let mut next = analyser.min(now + io);
        // The timer of `connect` is among the task's expiries at first.
        if wakes.next.is_none()
            && let Some(limit) = self.timeouts.connect()
        {
            next = next.min(now + limit.max(Duration::from_millis(1)));
        }
        if let Some(before) = wakes.next
            && !due(Some(before))
        {
            next = next.min(before);
        }
        wakes.next = Some(next);
        self.wakes = Some(wakes);
        (true, next)
    }

    /// With `option contstats`: counts what has passed so far, `up` (read
    /// from the client and written to the server) and `down` being bytes of
    /// the two directions which are not in the stream's record yet.
    pub(crate) fn count_running(&mut self, up: (u64, u64), down: u64) {
        if self.assigned && self.counts_running() {
            let total = counters::Bytes {
                req_in: self.record.bytes_in + up.0,
                req_out: self.sent.req_out + up.1,
                res_in: self.record.bytes_out + down,
                res_out: self.sent.res_out + down,
            };
            self.count_bytes(total, true);
        }
    }

    /// The same of a `mode tcp` stream, whose pipe knows what has passed.
    /// Returns when the pipe is to be left alone no longer, for the count.
    pub(crate) fn count_piped(&mut self) -> Option<Instant> {
        if !self.assigned || !self.counts_running() {
            return None;
        }
        let pipe = self.pipe.as_ref()?;
        let ended = u8::from(pipe.ended(Side::Client)) | u8::from(pipe.ended(Side::Server)) << 1;
        let (due, next) = self.woken(ended, true);
        if due && let Some(pipe) = &self.pipe {
            let total = counters::Bytes {
                req_in: pipe.total(Side::Client),
                req_out: pipe.written(Side::Server),
                res_in: pipe.total(Side::Server),
                res_out: pipe.written(Side::Client),
            };
            self.count_bytes(total, true);
        }
        Some(next)
    }

    /// Aborts and errors, as the termination state tells them.
    fn count_failure(&self) {
        let [cause, state] = self.termination;
        let started = state != b'R';
        let shared_caps_backend = self.shared.proxies[self.backend].caps.contains(Caps::BE);
        // What ends in a queue is counted where it happens.
        if state == b'Q' {
            return;
        }
        // A `mode tcp` stream has no analyser which would count an abort of
        // its own: `process_stream` and `sess_set_term_flags` do.
        if self.pipe.is_some() {
            match cause {
                b'C' | b'c' if !started => {
                    self.front(|c| c.failed_requests += 1);
                    if shared_caps_backend {
                        self.back(|c| c.client_aborts += 1);
                    }
                    return;
                }
                b'S' if state == b'D' => self.both(|c| c.failed_responses += 1),
                _ => {}
            }
        }
        // A request whose client left before it was forwarded is the
        // backend's abort, and an error of the frontend's only if all of it
        // was here (`sess_set_term_flags`).
        if self.client_left && [cause, state] == *b"CR" {
            if self.unanswered {
                self.front(|c| c.failed_requests += 1);
            }
            if shared_caps_backend {
                self.back(|c| c.client_aborts += 1);
            }
            return;
        }
        match cause {
            // No analyser runs while the connection is being made.
            b'C' | b'c' if state == b'C' => {}
            b'C' | b'c' if started => {
                self.both(|c| c.client_aborts += 1);
            }
            b'C' | b'c' => self.front(|c| c.failed_requests += 1),
            b'S' | b's' if state == b'D' => self.server_abort(),
            // One which failed to connect has been counted.
            b'S' | b's'
                if state == b'C' && self.server.is_some() && self.record.failure.is_none() =>
            {
                self.both(|c| c.failed_connections += 1);
            }
            b'S' | b's' | b'P' if state == b'H' && self.status >= 500 && !self.response_refused => {
                self.both(|c| c.failed_responses += 1);
            }
            // Only analysers count it, none of which runs on a connect. Nor
            // does one for a `mode tcp` backend which an HTTP stream could not
            // be given to (`sw_failed`).
            b'I' if state != b'C'
                && (self.pipe.is_some()
                    || self.shared.proxies[self.backend].mode == Mode::Http) =>
            {
                self.front(|c| c.internal_errors += 1);
            }
            _ => {}
        }
    }

    /// The times of queue, connect, response and total, where the request
    /// got as far as a server's answer.
    fn times(&self) -> Option<[u64; 4]> {
        let record = &self.record;
        // A `mode tcp` backend has no response to wait for.
        let data = if self.shared.proxies[self.backend].mode == Mode::Http {
            record.data
        } else {
            record.connect
        };
        if record.connect < 0 || data < 0 {
            return None;
        }
        let request = record.request.max(0);
        let time = |from: i64| u64::try_from(from).unwrap_or(0);
        Some([
            time(record.queue - request),
            time(record.connect - record.queue),
            time(data - record.connect),
            time(self.elapsed()),
        ])
    }
}

/// Runs `work`, calling `count` each time it has run, which is each time
/// something may have happened, and when the time `count` has given last is
/// reached (`on` is `option contstats`). The caller pins `work`: one taken by
/// value would be held twice, a tunnel's in kilobytes.
// Not `async fn`, which would hold the arguments twice.
#[allow(clippy::manual_async_fn)]
pub(crate) fn counting<F: Future>(
    mut work: Pin<&mut F>,
    on: bool,
    mut count: impl FnMut() -> Option<Instant>,
) -> impl Future<Output = F::Output> {
    async move {
        if !on {
            return work.await;
        }
        // In a box: few proxies count while the exchange runs, and every one would hold the timer's place.
        let mut timer = Box::pin(crate::runtime::timer::sleep(REFRESH));
        std::future::poll_fn(|cx| {
            let done = work.as_mut().poll(cx);
            while let Some(next) = count() {
                if timer.rings_before(next) || timer.rings_after(next) {
                    timer.as_mut().reset(next);
                }
                if timer.as_mut().poll(cx).is_pending() {
                    break;
                }
            }
            done
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering::Relaxed;

    use super::*;

    fn counted(reads: &[(usize, Option<u64>)]) -> (u64, u64) {
        let (producer, consumer) = (counters::H1::default(), counters::H1::default());
        let mut forwarding = Forwarding {
            producer: &producer,
            consumer: Consumer::H1(&consumer),
            inside: false,
            buffer: 1000,
            through: 0,
            passed: 0,
        };
        for &(n, left) in reads {
            forwarding.read(n, left);
        }
        (
            producer.bytes_in.load(Relaxed),
            consumer.bytes_out.load(Relaxed),
        )
    }

    #[test]
    fn a_read_says_whether_forwarding_reached_the_end_of_the_data() {
        let (producer, consumer) = (counters::H1::default(), counters::H1::default());
        let mut forwarding = Forwarding {
            producer: &producer,
            consumer: Consumer::H1(&consumer),
            inside: false,
            buffer: 1000,
            through: 0,
            passed: 0,
        };
        assert!(!forwarding.read(400, Some(2000)));
        assert!(forwarding.read(1600, Some(1600)));
        assert!(!forwarding.read(5, None));
    }

    #[test]
    fn what_was_read_as_the_forwarding_began_counts_again() {
        let reads = [(400, Some(2000)), (900, Some(1600)), (700, Some(700))];
        assert_eq!(counted(&reads), (400, 2000));
    }

    #[test]
    fn what_follows_forwarded_data_goes_through_the_stream_for_a_buffer() {
        // The data ends 100 bytes into the second read.
        let reads = [(500, Some(600)), (400, Some(100)), (700, Some(5000))];
        assert_eq!(counted(&reads), (500, 600));
        let reads = [(500, Some(500)), (1200, Some(5000))];
        assert_eq!(counted(&reads), (700, 700));
    }
}
