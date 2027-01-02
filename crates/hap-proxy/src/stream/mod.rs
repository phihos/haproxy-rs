//! A stream: one request and its response, taken through the analysers in C's
//! order (`process_stream()`, stream.c).
//!
//! Request: filters start (FE), `tcp-request content` (FE), wait for the
//! request (done by the session), wait for the body, HTTP processing (FE),
//! `use_backend`, filters start (BE), `tcp-request content` (BE), HTTP
//! processing (BE), tarpit, `use-server`, inner processing, RDP cookie,
//! stickiness rules, filter headers, body forwarding.
//!
//! Response: filters start, `tcp-response content`, wait for the response,
//! `stick store-response`, HTTP processing (BE then FE), filter headers, body
//! forwarding.
//!
//! The phases that nothing fills yet are empty functions in [`phases`], where
//! their items plug in.
//!
//! The end of a request, in C's order (`process_stream()`, `stream_free()`):
//!
//! 1. The last bytes go to the client. HTTP/1 and a tunnel hand them to the socket before the log line is made;
//!    HTTP/2 and HTTP/3 queue them for the connection, whose task runs after the stream's turn, so here the
//!    line comes first; C's connection may get its turn before the line, with nothing else in between, which
//!    nobody can tell apart. `option logasap` makes the line before the head goes out.
//! 2. The server counts its connection no more and gives its slot back (`Stream::release_server`); under
//!    `strict-maxconn` it keeps the slot until the stream is gone.
//! 3. The counters of the proxies, then the line ([`Stream::run`]).
//! 4. What the stream tracks is let go, it leaves `show sess`, and a connection which carries nothing more
//!    leaves `actconn` and `feconn`.
//! 5. An HTTP/1 connection to the server which carries nothing more is closed ([`Stream::parting`];
//!    `stream_free()`), as is what a stream ended from outside had open. One which is kept has been
//!    listed by then: nothing tells.
//!
//! Nothing may wait between these, not even for a turn of the runtime: a stream which step 2 has woken from
//! a queue runs after all of them, and counts neither this one nor its connection (`%ac`, `%fc`).

#[macro_use]
mod park;

pub(crate) mod analyse;
mod captures;
pub mod client;
pub mod context;
mod count;
pub(crate) mod debug;
pub(crate) mod ends;
mod filtering;
mod monitor;
pub(crate) mod options;
mod phases;
pub(crate) mod queue;
pub(crate) mod registry;
mod service;
mod timeouts;
pub(crate) mod timing;
mod transfer;
mod tunnel;
mod turns;
mod upstream;

pub(crate) use count::class;

use crate::h1::Glitched;
use std::cell::Cell;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use hap_config::global::H2LogErrors;
use hap_http::h1::Hardening;
use hap_http::message::{LineFlags, Message, Text};
use hap_sample::Addresses;
use hap_sample::vars::Vars;

pub(crate) use captures::Captured;

use crate::errors::Sources;
use crate::filters;
use crate::log::{self, Record};
use crate::persistence;
use crate::runtime::Shared;
use crate::runtime::counters;
use crate::server::shutdown::Kill;
use crate::server::{ServerConn, millis};
use crate::session::Session;
use crate::stick;
use crate::tcp::pipe::Pipe;
use crate::tcp::prefetch::Head;
use client::{Client, Request};
pub(crate) use filtering::end as end_filters;
use hap_sample::Measure;
pub(crate) use phases::switching;
pub(crate) mod rarely;
pub(crate) use transfer::connect_options;

/// Whether the client connection goes on after the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    KeepAlive,
    Close,
    /// Closed without telling the client (`silent-drop`), with the TTL of
    /// `rst-ttl`.
    Drop(u8),
    /// An HTTP/1 connection's stream could not be made: the request is
    /// answered with 500 and the connection closed (`h1_handle_internal_err`).
    Unmade,
    /// The exchange is over and its tunnel is still to be run ([`run_tunnel`]). Only the
    /// connection of a client whose [`client::Client::PARKS`] sees it.
    Tunnel,
}

/// The server a stream of a client of the proxy's own goes to, whatever the
/// backend's algorithm and weights say (`stream_set_target` with
/// `SF_ASSIGNED`).
#[derive(Debug, Clone)]
pub(crate) struct ForcedServer {
    pub server: usize,
    /// Where to connect, in place of what the server's address comes to.
    pub address: Option<(hap_core::addr::Address, u16)>,
}

parkable_stream! {
    /// The request as far as the proxy still holds it, then the response.
    pub request: Message,
    pub response: Message,
    /// The frontend until a backend is chosen.
    pub backend: usize,
    pub server: Option<usize>,
    /// The connection to it, which stays known to the log after it has gone
    /// back to the pool.
    pub(crate) server_conn: Option<ServerConn>,
    /// The method the request came with (`txn->meth`).
    pub(crate) request_method: Option<Text>,
    /// The last rule or filter which interrupted the processing, and the one
    /// which waits to go on (`last_entity`, `waiting_entity`).
    pub(crate) entities: context::Named,
    /// The addresses as `src` and `dst` see them: those of the session, which
    /// rules may change for this stream.
    pub client: Addresses,
    /// The connections of a `mode tcp` stream, which has no messages.
    pub pipe: Option<Box<Pipe>>,
    /// Whether the frontend's `tcp-request content` rules have run, and the
    /// backend is chosen, in the `mode tcp` stream this one was.
    pub upgraded: bool,
    /// What the HTTP fetches make of the bytes of a `mode tcp` request, and
    /// how many of them that is for.
    pub head: Head,
    pub head_seen: usize,
    /// Whether an HTTP fetch has looked at the bytes of a `mode tcp` stream,
    /// which makes C give the stream a transaction.
    pub http_seen: Cell<bool>,
    pub backend_chosen: bool,
    /// What the rules of this stream track; what the session tracks is in
    /// [`Session`].
    pub(crate) counters: stick::Slots,
    /// The `tcp-request` rules running are those of a connection or a session,
    /// which this only stands in for.
    pub(crate) session_rules: bool,
    /// The path of a QUIC connection, while its rules run.
    pub(crate) path: Option<Box<crate::quic::Figures>>,
    /// The reply under way is a challenge to authenticate.
    pub(crate) challenged: bool,
    /// What `stick` rules have noted to store.
    pub(crate) stores: stick::Stores,
    /// `txn` variables.
    pub vars: Vars,
    /// `req` and then `res` variables.
    pub message_vars: Vars,
    pub captured: Captured,
    /// The announced length of the request's body and of the response's.
    pub body_sizes: [u64; 2],
    /// Bytes of a tunnel which arrived ahead of the response. In C they lie
    /// in the request's buffer; here they stay with the client.
    pub(crate) early: usize,
    /// The `http-hardening` conditions met and rules applied, of the client's
    /// request and of the server's response, once there is one.
    pub(crate) hardening: [Option<(Hardening, Hardening)>; 2],
    /// The request named a scheme or an authority where the frontend asks
    /// for proxy headers then (`option http-use-proxy-header`).
    pub(crate) to_proxy: bool,
    /// The request's `Authorization` header gave nothing when it was first
    /// read, which holds for the whole transaction (`HTTP_AUTH_WRONG`).
    pub(crate) no_credentials: bool,
    /// Whether this is the first request of the connection.
    pub first: bool,
    pub(crate) timeouts: timeouts::Timeouts,
    /// The request asks for a WebSocket (`SF_WEBSOCKET`).
    pub(crate) websocket: bool,
    /// The client left while its request was awaited. The rules still run,
    /// but nothing is connected to or sent (`abortonclose`).
    pub(crate) client_left: bool,
    /// The client's connection was put in error before the stream looked at
    /// anything; `client_left` is set with it.
    pub(crate) client_broken: bool,
    /// What its glitches have made of an HTTP/1 server connection, and
    /// whether the response was all there.
    pub(crate) server_glitched: (Glitched, bool),
    /// The client gave up on a complete request before anything was looked at:
    /// nothing was said, and no status is logged.
    pub(crate) unanswered: bool,
    /// The head of a multiplexed request was taken in and marked as bad: there
    /// is nothing of it to see (`HTX_FL_PARSING_ERROR`).
    pub(crate) bad_head: bool,
    /// The request line for logs.
    pub uri: Option<Arc<[u8]>>,
    /// The status the client gets.
    pub status: u16,
    /// Cause and state of the end, as logs show them.
    pub termination: [u8; 2],
    /// What the log line will say.
    pub(crate) record: Record,
    /// Whether the backend counts the stream.
    assigned: bool,
    /// Whether the client spoke HTTP/1.1, which the request no longer says once it is forwarded.
    client_is_11: bool,
    /// The version it spoke, for `req.ver` after that.
    client_version: Option<Text>,
    /// The response's, for `res.ver` once it has been sent: the server's, or
    /// the request's for an answer of the proxy's own.
    pub(crate) response_version: Option<[u8; 8]>,
    /// The request has been looked at, by `http_wait_for_request` or by a
    /// fetch before it (`smp_prefetch_htx`).
    analysed: std::cell::Cell<bool>,
    /// `txn:done` closed without a response, which logs show as status 0.
    pub(crate) no_status: bool,
    /// `act.ABORT` alone has ended the request rules, or the response rules.
    pub(crate) abandoned: [bool; 2],
    /// `act.DONE` in `http-response` or `act.ABORT` in `tcp-response content` has left the transaction.
    pub(crate) left_by_script: bool,
    /// The response was not all there when `act.DONE` left it.
    pub(crate) left_unfinished: bool,
    /// What `txn:done` of a `tcp-request` or `tcp-response` rule has to say: a response, or nothing.
    pub(crate) script_reply: Option<Box<Message>>,
    /// What Lua functions keep from one rule to the next.
    lua: Option<context::LuaKept>,
    /// See [`crate::http_rules::Target::lua_signal`].
    pub(crate) lua_signal: Option<Arc<crate::lua::Waker>>,
    /// What `set-retries` has set, in place of the backend's `retries`.
    pub(crate) max_retries: Option<u32>,
    /// `disable-l7-retry`
    pub(crate) no_l7_retry: bool,
    /// The request was not whole at what C has as its first write, unless it has to wait in a queue for
    /// its server: `no_l7_retry` is set for this alone.
    pub(crate) read_late: bool,
    /// `set-bc-mark` and `set-bc-tos`, for the connection to come.
    pub(crate) bc_mark: Option<u32>,
    pub(crate) bc_tos: Option<u8>,
    /// Told when a change of a server's state ends the stream.
    pub(crate) kill: Arc<crate::server::shutdown::Kill>,
    /// The slot it has of its server.
    slot: Option<queue::Slot>,
    /// The proxy has denied or could not rewrite the response, which is no
    /// error of the server whatever the status says.
    pub(crate) response_refused: bool,
    /// What keeps the requests of a user on one server.
    pub(crate) persist: persistence::Transaction,
    /// What has been passed on, to the server and to the client.
    pub(crate) sent: counters::Bytes,
    /// What of the bytes the counters have been told (`s->logs.req_in` and
    /// the like).
    counted: counters::Bytes,
    /// When a running one is counted (`option contstats`).
    wakes: Option<Box<count::Wakes>>,
    /// Whether the server counts a connection of the stream.
    connected: bool,
    /// The server's response ties its connection to this session.
    server_private: bool,
    /// The server's connection the stream is to close, once the access log is written.
    pub(crate) parting: Option<Box<transfer::Parting>>,
    /// The filters of the two proxies, if they have any.
    pub(crate) filters: Option<filters::Filters>,
    /// What answers in place of a server (`use-service`).
    pub(crate) service: Option<Box<dyn crate::service::Service>>,
    /// Its name, which logs show in the server's place.
    pub(crate) service_name: Option<Vec<u8>>,
    /// What the transaction says about caching.
    pub(crate) cache: hap_cache::Txn,
    /// The cache which answers it.
    pub(crate) cached: Option<Arc<hap_cache::Cache>>,
    /// A rule has closed the server connection inside a response which only
    /// the end of the connection delimits.
    pub(crate) server_cut: bool,
    /// The server's close is what ends the response.
    pub(crate) until_close: bool,
    /// The server's head had a status below 100 and a body of a length or in chunks. No
    /// multiplexer of C waits for another head then: the connections go on as after any answer.
    pub(crate) low_status_framed: bool,
    /// The server ended a response short of its length, which the mux of a
    /// client of HTTP/1 refuses to send.
    pub(crate) short_of_length: bool,
    /// What `term_events` says of the layers above the sockets.
    pub(crate) ends: ends::Ends,
    /// Nothing is to be said of how it ended: the client is to send the
    /// request again (C: http_wait_for_response, `abort_keep_alive`).
    pub(crate) unlogged: bool,
    /// What is left of the request is the connection's to read once the stream has ended.
    pub(crate) unread: bool,
    /// The `tcp-request content` rules of a `mode tcp` stream have waited.
    pub(crate) rules_waited: bool,
    /// The mux `switch-mode http proto` names.
    pub(crate) forced_mux: Option<Vec<u8>>,
    /// The descriptor of the server connection once there is one, for `-d`.
    pub(crate) server_fd: Option<i32>,
    /// Its place in the lists of streams.
    pub(crate) listing: Option<registry::Listing>,
    pub(crate) forced: Option<Box<ForcedServer>>,
    /// The tunnel the exchange has ended with, which is not run yet ([`Outcome::Tunnel`]).
    pub(crate) standing: Option<Box<tunnel::Standing>>,
}

impl<'a> Stream<'a> {
    pub fn new(
        shared: &'a Arc<Shared>,
        session: &'a mut Session,
        request: Message,
        first: bool,
    ) -> Stream<'a> {
        Stream::numbered(shared, session, request, first, &shared.logs.requests)
    }

    /// A stream which takes its number (`%rt`) from `numbers`. One which only
    /// serves to run rules before there is a stream, or which goes on as
    /// another, must not use up one of the process's.
    pub(crate) fn numbered(
        shared: &'a Arc<Shared>,
        session: &'a mut Session,
        request: Message,
        first: bool,
        numbers: &AtomicU32,
    ) -> Stream<'a> {
        let capacity = shared.message_capacity();
        let backend = session.frontend;
        // What haterm serves is no stream to C, and takes no number.
        let unused = AtomicU32::new(0);
        let numbers = if shared.proxies[backend].haterm {
            &unused
        } else {
            numbers
        };
        let mut record = Record::new(session, numbers);
        record.bytes_in = log::payload(&request);
        let client_is_11 = request
            .request_line()
            .is_some_and(|line| line.flags.has(LineFlags::VER_11));
        let frontend = &shared.proxies[session.frontend];
        let client_version = request.request_line().map(|line| line.version.clone());
        let captured = Captured::new(frontend);
        let request_method = request.request_line().map(|line| line.name.clone());
        let timeouts = timeouts::Timeouts::new(&frontend.timeouts);
        let client = Addresses {
            source: session.source,
            destination: session.destination,
        };
        let counters = shared.tables.slots();
        Stream {
            shared,
            session,
            counters,
            session_rules: false,
            path: None,
            challenged: false,
            stores: stick::Stores::default(),
            request,
            response: Message::new(capacity),
            backend,
            server: None,
            server_conn: None,
            request_method,
            entities: context::Named::default(),
            websocket: false,
            client,
            pipe: None,
            upgraded: false,
            head: Head::default(),
            head_seen: 0,
            http_seen: Cell::new(false),
            backend_chosen: false,
            vars: Vars::default(),
            message_vars: Vars::default(),
            captured,
            body_sizes: [0; 2],
            early: 0,
            hardening: [None; 2],
            first,
            timeouts,
            to_proxy: false,
            no_credentials: false,
            client_left: false,
            client_broken: false,
            server_glitched: (Glitched::Tolerated, false),
            unanswered: false,
            bad_head: false,
            uri: None,
            status: 0,
            termination: *b"--",
            record,
            assigned: false,
            client_is_11,
            client_version,
            response_version: None,
            analysed: Default::default(),
            no_status: false,
            abandoned: [false; 2],
            left_by_script: false,
            left_unfinished: false,
            script_reply: None,
            lua: None,
            lua_signal: None,
            max_retries: None,
            no_l7_retry: false,
            read_late: false,
            bc_mark: None,
            bc_tos: None,
            kill: Arc::default(),
            slot: None,
            response_refused: false,
            persist: persistence::Transaction::default(),
            sent: counters::Bytes::default(),
            counted: counters::Bytes::default(),
            wakes: Default::default(),
            connected: false,
            server_private: false,
            parting: None,
            filters: None,
            service: None,
            service_name: None,
            cache: hap_cache::Txn::default(),
            cached: None,
            server_cut: false,
            until_close: false,
            low_status_framed: false,
            short_of_length: false,
            ends: Default::default(),
            unlogged: false,
            unread: false,
            rules_waited: false,
            forced_mux: None,
            server_fd: None,
            listing: None,
            forced: None,
            standing: None,
        }
    }

    /// Keeps the version of the response head at hand.
    fn note_response_version(&mut self) {
        let line = self.response.status_line();
        self.response_version = line
            .filter(|line| !line.flags.has(LineFlags::NOT_HTTP))
            .and_then(|line| line.version.as_slice().try_into().ok());
    }

    /// The request of this multiplexed stream is one which cannot be.
    pub(crate) fn refuse_head(&mut self) {
        self.bad_head = true;
    }

    /// Whether [`Stream::abandoned_by_client`] was called.
    pub(crate) fn has_been_abandoned(&self) -> bool {
        self.client_left
    }

    /// Whether [`Stream::refuse_head`] was called.
    pub(crate) fn is_bad_head(&self) -> bool {
        self.bad_head
    }

    /// The client gave up before its request was looked at, with all of it
    /// sent or not.
    pub(crate) fn abandoned_by_client(&mut self, complete: bool) {
        self.client_left = true;
        self.unanswered = complete;
    }

    /// The same for a connection which its mux has put in error.
    pub(crate) fn broken_by_client(&mut self, complete: bool) {
        self.abandoned_by_client(complete);
        self.client_broken = true;
    }

    /// Notes how the stream ends; the first cause stays.
    pub fn end(&mut self, termination: &[u8; 2]) {
        if self.termination == *b"--" {
            self.termination = *termination;
        }
    }

    /// Where the responses of the proxy come from.
    pub fn reply_sources<'s>(&self, shared: &'s Shared) -> Sources<'s> {
        Sources {
            http_errors: &shared.http_errors,
            backend: &shared.proxies[self.backend],
            frontend: &shared.proxies[self.session.frontend],
            capacity: shared.message_capacity(),
            limits: shared.limits,
        }
    }

    /// The `req` variables are gone once the response is processed.
    pub fn enter_response_scope(&mut self) {
        if !self.message_vars.holds_response() {
            self.message_vars = Vars::of_response();
        }
    }

    /// Keeps the request line as it came, once the `tcp-request content`
    /// rules are done, for a frontend which wants it (`LW_REQ`). Without it
    /// `capture.req.*` give nothing.
    pub(crate) fn keep_request_line(&mut self) {
        if log::keeps_request_line(self) {
            let size = self.shared.uri_length;
            let line = self.request.request_line();
            self.uri = line.map(|line| context::format_request_line(line, size));
        }
    }

    /// Milliseconds since the session accepted this request.
    pub(crate) fn elapsed(&self) -> i64 {
        crate::clock::since(self.session.accepted_at).as_millis() as i64
    }

    /// A server has the stream: the timeouts no rule has set are the backend's.
    pub(crate) fn server_established(&mut self) {
        self.record.connect = self.elapsed();
        let timeouts = &self.shared.proxies[self.backend].timeouts;
        self.timeouts.connected(timeouts);
        self.publish(Some(registry::ServerSide::Established));
        log::connect_step(self);
    }

    /// The backend is chosen and counts the stream from now on.
    pub(crate) fn assign_backend(&mut self) {
        // One which was chosen before the switch to HTTP is counted already.
        let counted = std::mem::replace(&mut self.assigned, true);
        if !counted {
            let state = &self.shared.states[self.backend];
            state.streams.fetch_add(1, Ordering::Relaxed);
            state.current.fetch_add(1, Ordering::Relaxed);
        }
        // Another backend than the frontend brings its own `retries`.
        let another = self.backend != self.session.frontend;
        if another {
            self.max_retries = None;
        }
        let timeouts = &self.shared.proxies[self.backend].timeouts;
        self.timeouts.assign(timeouts, another);
        if !counted {
            self.count_backend();
        }
        self.publish(None);
    }

    /// A backend which counts the stream and then cannot take it is never told when it ends
    /// (`stream_set_backend`, `sw_failed`: no `SF_BE_ASSIGNED`).
    pub(crate) fn assign_backend_for_good(&mut self) {
        self.assign_backend();
        self.assigned = false;
    }

    /// The stream is over for the backend which counted it.
    pub(crate) fn release_backend(&mut self) {
        if std::mem::take(&mut self.assigned) {
            let state = &self.shared.states[self.backend];
            state.current.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Has `held` closed once the line is written. Where an exchange has left its
    /// connection, the future it was in had nothing open any more.
    pub(crate) fn keep_open(&mut self, held: hap_net::Held) {
        self.parting
            .get_or_insert_with(|| Box::new(transfer::Parting::Ended(held)));
    }

    /// Closes what the exchange has left open of the server's side.
    pub(crate) fn close_server_connection(&mut self) {
        self.parting = None;
    }

    /// Takes over the backend and the variables of the `mode tcp` stream this
    /// one was.
    pub(crate) fn upgraded(
        &mut self,
        backend: Option<usize>,
        vars: Vars,
        message_vars: Vars,
        record: Record,
        captured: Captured,
        counters: stick::Slots,
    ) {
        self.counters = counters;
        self.captured = captured;
        // The log line is that of the whole stream.
        let bytes_in = self.record.bytes_in;
        self.record = Record { bytes_in, ..record };
        self.backend = backend.unwrap_or(self.backend);
        self.assigned = backend.is_some();
        self.upgraded = true;
        self.backend_chosen = backend.is_some();
        self.vars = vars;
        self.message_vars = message_vars;
    }

    /// Starts to time the task if tasks are profiled.
    pub(crate) fn timed(&self) {
        if self.shared.profiled.load(Ordering::Relaxed) {
            self.kill.timing.get_or_init(timing::Timing::timed);
        }
    }

    /// The figures of the stream's task. Without profiling of tasks C does
    /// not time them.
    pub(crate) fn measure_task(&self, what: Measure) -> Option<i64> {
        match what {
            Measure::CpuCalls => Some(self.kill.calls().into()),
            Measure::CpuTime => Some(self.kill.timing.get().map_or(0, |(t, _)| t.cpu() as i64)),
            Measure::Latency => Some(
                self.kill
                    .timing
                    .get()
                    .map_or(0, |(t, _)| t.latency() as i64),
            ),
            _ => self.shared.measure(what),
        }
    }

    /// Says what the stream is doing, for `show sess`.
    pub(crate) fn publish(&self, server_side: Option<registry::ServerSide>) {
        let Some(listing) = &self.listing else {
            return;
        };
        let mut doing = listing.entry.doing.lock();
        doing.backend = self.assigned.then_some(self.backend);
        doing.server = self.server;
        doing.server_fd = self.server_fd;
        doing.retries = self.record.retries;
        doing.http = self.shared.proxies[self.backend].mode == hap_config::proxy::Mode::Http;
        doing.method = self
            .request_method
            .as_ref()
            .map(Text::as_slice)
            .map_or(8, method_number);
        doing.status = (self.status != 0).then_some(self.status);
        // Of a response which is all there nobody sees anything: it is gone
        // before one can ask, and requests are not to pay for it.
        // A tunnel stands for hours behind a head which is all there.
        let connect = || self.request_method.as_ref().map(Text::as_slice) == Some(b"CONNECT");
        if self.status != 0
            && (!self.response.eom() || self.status == 101 || self.status / 100 == 2 && connect())
            && let Some(line) = self.response.status_line()
        {
            doing.response_flags = message_flags(line.flags);
            doing.bytes[1] = log::payload(&self.response);
        }
        if let Some(conn) = &self.server_conn {
            doing.server_tls = conn.tls.is_some();
            doing.server_mux = server_mux(&conn.mux);
        }
        // The stream has the same one all along, or none.
        if doing.uri.as_ref().map(Arc::as_ptr) != self.uri.as_ref().map(Arc::as_ptr) {
            doing.uri.clone_from(&self.uri);
        }
        let Some(side) = server_side else {
            return;
        };
        // What shows with a connection is noted once it is made or used.
        doing.bytes[0] = self.record.bytes_in;
        doing.reused = self.record.reused;
        let backend = &self.shared.proxies[self.backend].timeouts;
        doing.limits = [
            hap_config::proxy::http_rules::TimeoutKind::Client,
            hap_config::proxy::http_rules::TimeoutKind::Server,
        ]
        .map(|kind| u32::try_from(self.timeouts.current(kind, backend)).unwrap_or(0));
        // `mode tcp` is a tunnel from here on, with `timeout tunnel` for both sides.
        let tunnel = self
            .timeouts
            .current(hap_config::proxy::http_rules::TimeoutKind::Tunnel, backend);
        // Not with a filter, whose analysers keep C from it.
        let plain = self.filters.is_none();
        if side == registry::ServerSide::Established && plain && !doing.http && tunnel > 0 {
            doing.limits = [u32::try_from(tunnel).unwrap_or(0); 2];
        }
        doing.server_side = side;
        doing.connect_by = None;
        doing.wait = registry::Wait::Nothing;
        let timeouts = &self.shared.proxies[self.backend].timeouts;
        let by = |limit| millis(limit).map(|limit| tokio::time::Instant::now() + limit);
        match side {
            registry::ServerSide::Connecting => {
                doing.connect_by = by(timeouts.connect);
                let begun = listing.entry.identity.begun;
                doing.connect_deadline = doing.connect_by.map(|by| registry::Stamp::new(begun, by));
            }
            // Rare enough for a look at the clock.
            registry::ServerSide::Queued => doing.connect_by = by(timeouts.queue),
            registry::ServerSide::Established => {
                doing.connected_at = u32::try_from(self.record.connect).unwrap_or_default();
            }
            _ => {}
        }
    }

    /// Says for `show sess` what has changed with the tunnel which now stands.
    pub(crate) fn publish_tunnel(&self) {
        let Some(listing) = &self.listing else {
            return;
        };
        let mut doing = listing.entry.doing.lock();
        let backend = &self.shared.proxies[self.backend].timeouts;
        // With a filter C keeps each side's own.
        if self.filters.is_none() {
            doing.limits = [
                hap_config::proxy::http_rules::TimeoutKind::Client,
                hap_config::proxy::http_rules::TimeoutKind::Server,
            ]
            .map(|kind| u32::try_from(self.timeouts.current(kind, backend)).unwrap_or(0));
        }
        doing.websocket = self.websocket;
    }

    /// Says for `show sess` which stream of a multiplexed connection the
    /// request is, once its head has gone to the server.
    pub(crate) fn note_carried(&self) {
        let conn = self.server_conn.as_ref();
        let carried = conn.and_then(|conn| conn.mux.carried());
        if let (Some(listing), Some(carried)) = (&self.listing, carried) {
            listing.entry.server.store(carried);
        }
    }

    /// Says for `show sess` that `name` answers in a server's place.
    pub(crate) fn publish_service(&self, name: &[u8]) {
        let Some(listing) = &self.listing else {
            return;
        };
        let mut doing = listing.entry.doing.lock();
        doing.wait = registry::Wait::Service;
        doing.service = Some(Box::new(name.into()));
        doing.bytes[0] = self.record.bytes_in;
    }

    /// Says for `show sess` what the stream waits for, and how long at most.
    pub(crate) fn publish_wait(&self, wait: registry::Wait, limit: Option<Duration>, held: u64) {
        let Some(listing) = &self.listing else {
            return;
        };
        let mut doing = listing.entry.doing.lock();
        doing.wait = wait;
        let begun = listing.entry.identity.begun;
        doing.wait_until =
            limit.map(|limit| registry::Stamp::new(begun, tokio::time::Instant::now() + limit));
        doing.bytes[0] = held;
    }

    /// Runs the stream to its end.
    pub fn run<C: Client>(self, client: &mut C) -> impl Future<Output = Outcome> {
        Stream::run_made(move || self, client)
    }

    /// `stream_new` has failed behind the log of its accept (`out_fail_accept`): what each
    /// multiplexer makes of that.
    fn unmade<C: Client>(mut self, client: &mut C) -> Outcome {
        // C takes it off the list of streams and leaves it in `CurrStreams`.
        self.listing = None;
        let (quic, multiplexed) = {
            use crate::stream::client::Response as _;
            let (_, response) = client.split();
            (response.over_quic(), response.multiplexed())
        };
        if quic {
            // The connection is closed for an internal error, without a line.
            client.fail_connection();
        } else if multiplexed {
            // The stream is refused (`h2c_frt_stream_new`), which `h2_sess_log_strm` tells of.
            if self.shared.global.h2.log_errors == H2LogErrors::Stream {
                log::unmade_stream(self.shared, self.session);
            }
        } else {
            return Outcome::Unmade;
        }
        Outcome::Close
    }

    /// [`Stream::run`] of the stream `make` returns. The future which is made
    /// with the stream holds it twice.
    pub fn run_made<C: Client>(
        make: impl FnOnce() -> Stream<'a>,
        client: &mut C,
    ) -> impl Future<Output = Outcome> {
        Stream::run_prepared(|_: &mut C| make(), |_| {}, client, None)
    }

    /// [`Stream::run_made`], with what is to be changed about the stream done where it is:
    /// `make` which changes what it has made returns a copy of it. `make` is given the client,
    /// which may hold the request.
    ///
    /// Where [`Client::PARKS`] and the exchange ends with a tunnel, the stream is put into
    /// `parked` and [`Outcome::Tunnel`] returned: [`run_tunnel`] goes on with it.
    #[expect(
        clippy::manual_async_fn,
        reason = "an `async fn` would hold the stream twice"
    )]
    pub(crate) fn run_prepared<C: Client>(
        make: impl FnOnce(&mut C) -> Stream<'a>,
        prepare: impl FnOnce(&mut Stream<'a>),
        client: &mut C,
        parked: Option<&mut Option<Box<Parked>>>,
    ) -> impl Future<Output = Outcome> {
        async move {
            let mut me = make(client);
            prepare(&mut me);
            let _watched = crate::watchdog::Stream::new();
            // A `mode haterm` frontend answers by itself: no analyser, no log.
            if me.shared.proxies[me.session.frontend].haterm {
                return rarely::rarely(crate::haterm::serve(me, client)).await;
            }
            // An upgraded stream has been counted and announced already.
            if !me.upgraded {
                me.count_stream(true);
                debug::accepted(&me);
                // C's HTTP/1 mux has read the head, and counted there what
                // `fs.hdng.*` of the line of `log-steps accept` tells.
                let frontend = me.session.frontend;
                if me.shared.logs.proxies[frontend].steps.is_some()
                    && matches!(me.session.mux, crate::session::ClientMux::H1(_))
                {
                    use crate::stream::client::Request as _;
                    let (request, _) = client.split();
                    me.hardening[0] = Some(request.hardening());
                }
                if !log::accepted(&mut me) {
                    return me.unmade(client);
                }
            }
            let kill = me.kill.clone();
            me.timed();
            let ran = supervised!(me, kill, phases::run(&mut me, client));
            if C::PARKS
                && matches!(ran, Ok(Outcome::Tunnel))
                && let Some(parked) = parked
            {
                *parked = Some(Box::new(me.park()));
                return Outcome::Tunnel;
            }
            let outcome = ending(&mut me, client, ran).await;
            if !me.unread {
                return outcome;
            }
            // The stream is over, with all it held. What is left of its request is
            // the connection's to read, which has the frontend's `timeout client`
            // whatever the stream had set.
            let shared = me.shared;
            let timeout = millis(shared.proxies[me.session.frontend].timeouts.client);
            drop(me);
            rarely::rarely(async move {
                if !transfer::drain_request(&mut client.split().0, shared, timeout).await {
                    return Outcome::Close;
                }
                if transfer::client_has_left(client).await {
                    Outcome::Close
                } else {
                    outcome
                }
            })
            .await
        }
    }
}

/// What `parked` holds, and its room given back: moved out of a box which stays in scope,
/// the room would stay for as long as the tunnel stands.
fn unboxed(parked: Box<Parked>) -> Parked {
    *parked
}

/// Runs the tunnel the exchange on `client` has ended with, and ends its stream: all that
/// is left of [`Stream::run_prepared`] behind the response. The future holds the stream and
/// the tunnel, and nothing of the exchange.
// Not `async fn`, which would hold the arguments twice, for as long as the tunnel stands.
#[expect(clippy::manual_async_fn)]
pub(crate) fn run_tunnel<'a, C: Client>(
    parked: Box<Parked>,
    shared: &'a Arc<Shared>,
    session: &'a mut Session,
    client: &'a mut C,
) -> impl Future<Output = Outcome> + 'a {
    async move {
        let mut me = unboxed(parked).resume(shared, session);
        let _watched = crate::watchdog::Stream::new();
        let kill = me.kill.clone();
        // The poll which has ended the exchange goes on into the tunnel: C counts it once.
        kill.ran_already();
        let ran = match me.standing.take() {
            Some(standing) => {
                let tunnel::Standing { server, kept } = *standing;
                let (request, response) = client.resumed(kept);
                supervised!(me, kill, tunnel::run(&mut me, request, response, server))
            }
            // Only a stream with one is set aside.
            None => Ok(Outcome::Close),
        };
        ending(&mut me, client, ran).await
    }
}

/// What follows the exchange of a stream, or its tunnel, up to the log and the closing of
/// the server's connection. `ran` is how it ended, or what has cut it short.
// Not `async fn`, which would hold the arguments twice.
#[expect(clippy::manual_async_fn)]
fn ending<'s, 'a, C: Client>(
    me: &'s mut Stream<'a>,
    client: &'s mut C,
    ran: Result<Outcome, u8>,
) -> impl Future<Output = Outcome> + use<'s, 'a, C> {
    async move {
        let outcome = match ran {
            Ok(outcome) => outcome,
            Err(cause) => {
                me.shut_down(cause);
                // With the response through, the rest of the request is the
                // connection's to read, which then serves on.
                use crate::stream::client::Response as _;
                let (through, left) = {
                    let (request, response) = client.split();
                    let through = response.complete() && !response.is_tunnel();
                    (through, through && !request.complete())
                };
                // A transaction a script has left goes on to the connection's next one, as if
                // it had ended by itself.
                let script = me.left_by_script || me.abandoned[1];
                if left && client.drains() && client.keeps_alive() {
                    me.unread = true;
                    Outcome::KeepAlive
                } else if through && !left && script && client.keeps_alive() {
                    Outcome::KeepAlive
                } else {
                    Outcome::Close
                }
            }
        };
        client.served_by(me.backend);
        if me.filters.is_some()
            && let Some(from) = filtering::end_at_once(me)
        {
            rarely::rarely(filtering::end_waiting(me, from)).await;
        }
        // What came for a tunnel which did not stand was still received.
        let early = client.split().0.early().min(me.request.free_data());
        me.record.bytes_in += early as u64;
        let client_first = matches!(me.termination[0], b'C' | b'c');
        debug::ended(me, client_first);
        me.count_end();
        me.release_backend();
        let closes = !matches!(outcome, Outcome::KeepAlive);
        let request_complete = {
            use crate::stream::client::Request as _;
            client.split().0.complete()
        };
        if matches!(outcome, Outcome::Close) && request_complete {
            read_behind_body(&mut client.split().0).await;
        }
        ends::conclude(me, request_complete, closes);
        if !me.unlogged {
            log::stream_ended(me);
        }
        me.count_stream(false);
        me.close_server_connection();
        // Before what is left of the request is read.
        me.lua = None;
        outcome
    }
}

/// C's multiplexer reads the connection again once it has taken the end of a body, whether or
/// not the connection is to be kept: what a client has sent behind it then does not turn the
/// close into a reset. One look, without waiting.
async fn read_behind_body(request: &mut impl crate::stream::client::Request) {
    if request.body_size() == 0 {
        return;
    }
    tokio::select! {
        biased;
        () = request.gone(None) => {}
        () = std::future::ready(()) => {}
    }
}

/// `HTTP_MSGF_*` of a message whose start line has `flags`.
pub(crate) fn message_flags(flags: LineFlags) -> u8 {
    let bit = |flag, value| if flags.has(flag) { value } else { 0 };
    bit(LineFlags::CLEN, 0x01)
        | bit(LineFlags::CHNK, 0x02)
        | bit(LineFlags::XFER_LEN, 0x04)
        | bit(LineFlags::VER_11, 0x08)
        | bit(LineFlags::CONN_UPG, 0x80)
        | bit(LineFlags::BODYLESS, 0x40)
}

fn server_mux(mux: &crate::server::ServerMux) -> registry::Mux {
    use crate::server::ServerMux;
    match mux {
        ServerMux::H1(_) => registry::Mux::H1,
        ServerMux::H2(..) => registry::Mux::H2,
        ServerMux::Quic(..) => registry::Mux::Quic,
        ServerMux::Fcgi(..) => registry::Mux::Fcgi,
        ServerMux::None | ServerMux::Raw | ServerMux::Unbegun => registry::Mux::Pass,
    }
}

/// `enum http_meth_t`
fn method_number(method: &[u8]) -> u8 {
    const KNOWN: [&[u8]; 8] = [
        b"OPTIONS", b"GET", b"HEAD", b"POST", b"PUT", b"DELETE", b"TRACE", b"CONNECT",
    ];
    KNOWN.iter().position(|&known| known == method).unwrap_or(8) as u8
}

/// Runs `task`, counting how often it is run, and timing it if it is timed.
/// It is taken where it is pinned: an `async fn` would hold one twice.
// Not `async fn`, which would hold the arguments twice.
#[allow(clippy::manual_async_fn)]
pub(crate) fn counted<F: Future>(
    kill: &Kill,
    mut task: Pin<&mut F>,
) -> impl Future<Output = F::Output> {
    async move {
        std::future::poll_fn(|context| {
            kill.ran();
            let timed = kill.timing.get();
            let waker = match timed {
                Some((timing, own)) => {
                    timing.begin(context.waker());
                    own
                }
                None => context.waker(),
            };
            // What a dump of the thread describes.
            let before = crate::watchdog::at_stream(std::ptr::from_ref(kill).addr());
            // One place which polls, so that the task's code stays inlined in it.
            let polled = task
                .as_mut()
                .poll(&mut std::task::Context::from_waker(waker));
            crate::watchdog::at_stream(before);
            if let Some((timing, _)) = timed {
                timing.account();
            }
            polled
        })
        .await
    }
}
