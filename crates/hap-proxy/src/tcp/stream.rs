//! A stream of a `mode tcp` frontend: the content rules look at what the
//! client sends, a backend is chosen, a server connected, and bytes pass both
//! ways until both sides have closed.
//! C: stream.c: process_stream, process_switching_rules;
//! backend.c: connect_server, back_handle_st_con

use crate::checks::Observed;
use crate::filters::analysers as ana;
use crate::trace::pt;
use std::os::fd::AsRawFd as _;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::runtime::timer::sleep;
use hap_config::proxy::options::Flags;
use hap_config::proxy::{Caps, Mode, Proxy};
use hap_http::message::Message;
use hap_net::Transport;
use hap_sample::Direction;
use hap_sample::vars::Vars;
use tokio::sync::Notify;
use tokio::task::yield_now;
use tokio::time::Instant;

use super::filtering;
use super::handshake::{content_lists, lists};
use super::header;
use super::pipe::{Pipe, Side, Timeouts};
use super::prefetch;
use super::rules::{self, Expect, Finality, Lists, Position, Verdict};
use crate::h1::write_all;
use crate::http_rules::Phase;
use crate::log::{self, Record};
use crate::lua::Wake;
use crate::persistence::stream as persistence;
use crate::runtime::Shared;
use crate::server::idle::{Extra, Key, Lease, Place};
use crate::server::{self, millis};
use crate::session::Session;
use crate::stick::{self, Slots};
use crate::stream::queue::{self, Assign, Refusal, Retry, Step};
use crate::stream::{Captured, Stream, connect_options, switching};

/// What goes on as HTTP (`stream_set_http_mode`): the connection, what it has
/// sent, and what the stream has so far.
pub(crate) struct Upgrade {
    pub client: Transport,
    pub received: Vec<u8>,
    /// The connection speaks HTTP/2 from here on.
    pub h2: bool,
    /// QMux, by `proto` or ALPN.
    pub qmux: bool,
    /// `switch-mode http proto h1`: no preface turns it into HTTP/2.
    pub http1_only: bool,
    /// When the stream gives up a client which sends no request: the
    /// deadline its last read set, which C leaves armed.
    pub deadline: Option<Instant>,
    /// What the stream keeps counted until an HTTP one takes over.
    pub pending: Pending,
    /// The backend, if it has been chosen.
    pub backend: Option<usize>,
    pub vars: Vars,
    pub message_vars: Vars,
    pub record: Record,
    pub captured: Captured,
    /// What the stream's rules have tracked.
    pub counters: Slots,
    /// Its place in the lists of streams.
    pub listing: Option<crate::stream::registry::Listing>,
}

/// The stream which is waiting to become an HTTP one, or to make way for
/// those of HTTP/2. Dropped, it is over without a word.
pub(crate) struct Pending {
    shared: Option<Arc<Shared>>,
    backend: Option<usize>,
    frontend: usize,
    listener: usize,
    /// HTTP/1 was to take over, and the stream ends without it: C counts a
    /// failed request then, and the backend a client which gave up
    /// (`sess_set_term_flags`, `process_stream`).
    failed: bool,
    /// The stream had seen its client end before the switch, so that no
    /// request is counted as failed.
    ended: bool,
}

impl Pending {
    /// HTTP/2 takes the connection: nothing has failed.
    pub fn replaced(mut self) {
        self.failed = false;
    }

    /// An HTTP stream goes on in its place.
    pub fn taken_over(mut self) {
        self.shared = None;
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let Some(shared) = self.shared.take() else {
            return;
        };
        shared.totals.lock().current_streams -= 1;
        if self.failed && !self.ended {
            shared.states[self.frontend].front.lock().failed_requests += 1;
            shared.listeners[self.listener]
                .counters
                .lock()
                .failed_requests += 1;
        }
        if let Some(backend) = self.backend {
            shared.states[backend]
                .current
                .fetch_sub(1, Ordering::Relaxed);
        }
        // A `listen` has backend counters before a backend is chosen.
        let counts = self.backend.or_else(|| {
            let caps = shared.proxies[self.frontend].caps;
            caps.contains(Caps::BE).then_some(self.frontend)
        });
        if self.failed
            && let Some(backend) = counts
        {
            shared.states[backend].back.lock().client_aborts += 1;
        }
    }
}

/// What the server counts of the stream while it lasts.
struct Held {
    _connection: Lease,
}

/// How the stream goes on after some rules.
enum Next {
    Go,
    ToHttp,
    /// To HTTP because the backend which was chosen is of that mode.
    ToHttpBackend,
    End,
}

fn pipe<'s>(stream: &'s mut Stream<'_>) -> Option<&'s mut Pipe> {
    stream.pipe.as_deref_mut()
}

/// Ends the stream in `phase`: `R` before the server, `C` while it is being
/// connected and `D` afterwards.
fn end(stream: &mut Stream<'_>, cause: u8, phase: u8) {
    stream.end(&[cause, phase]);
}

/// The `tcp-request content` rules of `proxy` (`tcp_inspect_request`).
async fn inspect_request(stream: &mut Stream<'_>, lists: Lists<'_>, proxy: &Proxy) -> Next {
    let poke = stream.filters.as_ref().map(|f| f.poke());
    if lists.iter().all(|rules| rules.is_empty()) {
        return Next::Go;
    }
    let delay = millis(proxy.tcp.request_inspect_delay);
    let mut deadline = None;
    let mut at = Position::default();
    let mut looked = false;
    loop {
        stream.rules_waited |= std::mem::replace(&mut looked, true);
        let expired = deadline.is_some_and(crate::runtime::timer::is_over);
        let last = delay.is_none() || expired;
        prefetch::request(stream);
        let Some(client) = pipe(stream) else {
            return Next::End;
        };
        let finality = Finality {
            conditions: client.ended(Side::Client) || client.full(Side::Client) || last,
            actions: client.closed(Side::Client) || last,
        };
        let verdict = rules::run(
            lists,
            &proxy.name,
            Direction::Request,
            finality,
            stream,
            &mut Expect::default(),
            &mut at,
        );
        let signal = stream.lua_signal.clone();
        if matches!(verdict, Verdict::Wait) && deadline.is_none() {
            let held = pipe(stream).map_or(0, |pipe| pipe.received(Side::Client).len());
            stream.publish_wait(crate::stream::registry::Wait::Inspect, delay, held as u64);
        }
        let Some(client) = pipe(stream) else {
            return Next::End;
        };
        match verdict {
            Verdict::Accept | Verdict::CloseServer => return Next::Go,
            Verdict::SwitchToHttp => return Next::ToHttp,
            Verdict::Abandon => {
                stream.count_abandoned(Phase::Request);
                stream.end(b"PR");
                return Next::Go;
            }
            Verdict::Scripted => {
                client.flush_to_client();
                client.abort();
                stream.close_without_status();
                end(stream, b'L', b'R');
                return Next::End;
            }
            Verdict::Broken { internal } => {
                client.abort();
                end(stream, if internal { b'I' } else { b'P' }, b'R');
                return Next::End;
            }
            Verdict::Reject => {
                client.abort();
                stream.count_content_refusal(false);
                end(stream, b'P', b'R');
                return Next::End;
            }
            Verdict::Drop(ttl) => {
                stream.count_content_refusal(true);
                silent_drop(stream, ttl);
                end(stream, b'P', b'R');
                return Next::End;
            }
            Verdict::Wait => {
                // The rules have had their last look at a client which failed
                // or ran out of time.
                if client.cause().is_some() || client.closed(Side::Client) {
                    return Next::Go;
                }
                if deadline.is_none() {
                    deadline = delay.map(|d| Instant::now() + d);
                }
                match woken_at(&at) {
                    // A function which only gives up its turn.
                    Some(None) => {
                        crate::lua::turn().await;
                        client.sync_receive(Side::Client);
                    }
                    until => {
                        let until = deadline.into_iter().chain(until.flatten()).min();
                        tokio::select! {
                            () = wait_on(client, Side::Client, until, at.wake, poke.clone()) => {}
                            () = crate::lua::signalled(signal) => {}
                            () = at.resolved() => {}
                        }
                    }
                }
            }
        }
    }
}

/// Lets bytes move until something happens. A Lua function is woken by its own side, `from`: by what that
/// sends and its end, not by the other side taking or sending bytes.
async fn wait_on(
    pipe: &mut Pipe,
    from: Side,
    until: Option<Instant>,
    function: Option<Wake>,
    poke: Option<Rc<Notify>>,
) {
    let other = match from {
        Side::Client => Side::Server,
        Side::Server => Side::Client,
    };
    // A function which waits for room to send also wakes when what goes its own way is taken. What it
    // sends the other way only the data and the delay of the rules wake it for.
    let taken = |pipe: &Pipe| match function {
        Some(Wake::Sent) => pipe.written(other),
        _ => 0,
    };
    let state = |pipe: &Pipe| {
        (
            pipe.total(from),
            pipe.ended(from),
            pipe.closed(from),
            taken(pipe),
        )
    };
    let before = state(pipe);
    let poked = crate::filters::poked(poke);
    tokio::pin!(poked);
    loop {
        let due = tokio::select! {
            biased;
            due = pipe.step(until) => due,
            () = &mut poked => return,
        };
        if function.is_none() || due || state(pipe) != before || pipe.closed(Side::Client) {
            return;
        }
    }
}

/// What a waiting Lua function of the rules wants: its turn at once (`Some(None)`), or a time. `None` when
/// only the data can wake it.
fn woken_at(at: &Position) -> Option<Option<Instant>> {
    match at.wake? {
        Wake::Now => Some(None),
        Wake::After(millis) => Some(Some(Instant::now() + Duration::from_millis(millis))),
        Wake::Event | Wake::Sent => None,
    }
}

fn silent_drop(stream: &mut Stream<'_>, ttl: u8) {
    if let Some(pipe) = stream.pipe.take() {
        stream.record.bytes_in = pipe.total(Side::Client);
        stream.record.bytes_out = pipe.total(Side::Server);
        stream.sent.req_out = pipe.written(Side::Server);
        stream.sent.res_out = pipe.written(Side::Client);
        if let (Some(client), _) = pipe.into_client() {
            client.silent_drop(ttl);
        }
    }
}

/// The `tcp-response content` rules (`tcp_inspect_response`). The server is
/// connected and what it sends is held.
async fn inspect_response(stream: &mut Stream<'_>, lists: Lists<'_>, proxy: &Proxy) -> Next {
    let poke = stream.filters.as_ref().map(|f| f.poke());
    let delay = millis(proxy.tcp.response_inspect_delay);
    let mut deadline = None;
    let mut at = Position::default();
    loop {
        let expired = deadline.is_some_and(crate::runtime::timer::is_over);
        let Some(server) = pipe(stream) else {
            return Next::End;
        };
        // A client which failed takes the response with it.
        if server.closed(Side::Client) {
            return Next::Go;
        }
        let last = delay.is_none() || expired;
        let finality = Finality {
            conditions: server.ended(Side::Server) || server.full(Side::Server) || last,
            actions: server.closed(Side::Server) || last,
        };
        let verdict = rules::run(
            lists,
            &proxy.name,
            Direction::Response,
            finality,
            stream,
            &mut Expect::default(),
            &mut at,
        );
        let signal = stream.lua_signal.clone();
        let Some(server) = pipe(stream) else {
            return Next::End;
        };
        // C counts a server in error whatever the rules then make of it
        // (`process_stream`); one which is accepted counts by how it ends.
        let failed = server.closed(Side::Server);
        if failed && matches!(verdict, Verdict::Reject | Verdict::Drop(_)) {
            stream.both(|c| c.failed_responses += 1);
        }
        let Some(server) = stream.pipe.as_deref_mut() else {
            return Next::End;
        };
        match verdict {
            Verdict::Accept | Verdict::SwitchToHttp => return Next::Go,
            Verdict::Abandon => {
                stream.count_abandoned(Phase::Response);
                stream.end(b"PD");
                return Next::Go;
            }
            Verdict::Scripted => {
                server.flush_to_client();
                server.abort();
                stream.close_without_status();
                end(stream, b'L', b'D');
                return Next::End;
            }
            Verdict::Broken { internal } => {
                server.abort();
                end(stream, if internal { b'I' } else { b'P' }, b'D');
                return Next::End;
            }
            Verdict::CloseServer => {
                server.close_server();
                return Next::Go;
            }
            Verdict::Reject => {
                server.abort();
                stream.count_response_refusal(false);
                end(stream, b'P', b'D');
                return Next::End;
            }
            Verdict::Drop(ttl) => {
                stream.count_response_refusal(true);
                stream.response_refused = true;
                stream.ends.server_dropped = true;
                silent_drop(stream, ttl);
                end(stream, b'P', b'R');
                return Next::End;
            }
            Verdict::Wait => {
                if deadline.is_none() {
                    deadline = delay.map(|d| Instant::now() + d);
                }
                server.note_passed(&stream.kill);
                match woken_at(&at) {
                    Some(None) => {
                        crate::lua::turn().await;
                        server.sync_receive(Side::Server);
                    }
                    until => {
                        let until = deadline.into_iter().chain(until.flatten()).min();
                        tokio::select! {
                            () = wait_on(server, Side::Server, until, at.wake, poke.clone()) => {}
                            () = crate::lua::signalled(signal) => {}
                        }
                    }
                }
            }
        }
    }
}

/// Where the `tcp-response content` rules over a service stand. C runs them
/// from before the service has said anything, on what it has written so far.
#[derive(Default)]
pub(super) struct ServiceRules {
    at: Position,
    /// When what there is has to do (`inspect-delay`).
    pub deadline: Option<Instant>,
    /// They have accepted: what the service says goes on its way.
    pub done: bool,
}

impl ServiceRules {
    /// Runs the rules; false if they end the stream. `ended` says that the
    /// service will say no more.
    pub fn judge(&mut self, stream: &mut Stream<'_>, ended: bool) -> bool {
        if self.done {
            return true;
        }
        let shared = stream.shared;
        let proxy = &shared.proxies[stream.backend];
        let response = lists(proxy, |p| &p.tcp.response);
        if response.iter().all(|rules| rules.is_empty()) {
            self.done = true;
            return true;
        }
        stream.enter_response_scope();
        let delay = millis(proxy.tcp.response_inspect_delay);
        let last = delay.is_none() || self.deadline.is_some_and(crate::runtime::timer::is_over);
        let full = stream.pipe.as_ref().is_some_and(|p| p.full(Side::Server));
        let verdict = rules::run(
            response,
            &proxy.name,
            Direction::Response,
            Finality {
                conditions: ended || full || last,
                actions: ended || last,
            },
            stream,
            &mut Expect::default(),
            &mut self.at,
        );
        let Some(client) = pipe(stream) else {
            return false;
        };
        let cause = match verdict {
            Verdict::Wait => {
                if self.deadline.is_none() {
                    self.deadline = delay.map(|d| Instant::now() + d);
                }
                return true;
            }
            Verdict::Reject => {
                client.abort();
                stream.count_response_refusal(false);
                b'P'
            }
            // C logs this one as refused at the request.
            Verdict::Drop(ttl) => {
                stream.count_response_refusal(true);
                stream.response_refused = true;
                stream.ends.server_dropped = true;
                silent_drop(stream, ttl);
                end(stream, b'P', b'R');
                return false;
            }
            // What is closed is the service: what it has said is lost with it.
            Verdict::CloseServer => {
                client.abort();
                return false;
            }
            Verdict::Scripted => {
                client.flush_to_client();
                client.abort();
                stream.close_without_status();
                b'L'
            }
            Verdict::Broken { internal } => {
                client.abort();
                if internal { b'I' } else { b'P' }
            }
            _ => {
                self.done = true;
                return true;
            }
        };
        end(stream, cause, b'D');
        false
    }
}

/// Completes once the client has failed, or has closed with nothing left to
/// send.
async fn client_gone(pipe: Option<&mut Pipe>) {
    let Some(pipe) = pipe else {
        return;
    };
    while !pipe.closed(Side::Client)
        && !(pipe.ended(Side::Client) && pipe.received(Side::Client).is_empty())
    {
        pipe.step(None).await;
    }
}

/// What a connection which is being made still hears of the client.
struct Watch {
    /// Its socket is still read: only until something of it arrives, unless
    /// the content rules had waited for it.
    on: bool,
    held: usize,
    /// Its end was known before the connection was begun: that is no news any
    /// more.
    shut: bool,
}

impl Watch {
    /// C: the stream reads what is there before it connects (`sc_sync_recv`), and an end which it
    /// learns of then shuts no connection which is being made (`back_handle_st_con`).
    fn new(stream: &mut Stream<'_>) -> Watch {
        let waited = stream.rules_waited;
        if let Some(client) = pipe(stream)
            && client.received(Side::Client).is_empty()
        {
            client.sync_receive(Side::Client);
        }
        let (held, ended) = pipe(stream).map_or((0, false), |p| {
            (p.received(Side::Client).len(), p.ended(Side::Client))
        });
        Watch {
            on: waited || held == 0,
            held,
            shut: ended,
        }
    }

    /// Whether the stream shuts the server's side before another attempt and so ends without a
    /// cause: its client had sent nothing and ended before the first one was begun (`sc_shutdown`
    /// of a stream connector which waits for its turn).
    fn over(&self, client: &Pipe) -> bool {
        self.shut && client.received(Side::Client).is_empty() && !client.closed(Side::Client)
    }

    /// Whether the client has given up: with nothing of it here its close
    /// does that, otherwise only a failure which is still heard of.
    fn gave_up(&mut self, client: &Pipe) -> bool {
        let data = client.received(Side::Client).len();
        if data > self.held {
            (self.held, self.on) = (data, false);
        }
        if data == 0 {
            (client.ended(Side::Client) && !self.shut) || client.closed(Side::Client)
        } else {
            self.on && client.closed(Side::Client)
        }
    }

    /// Completes once the client has given up.
    async fn gone(mut self, pipe: Option<&mut Pipe>) {
        let Some(client) = pipe else {
            return;
        };
        while !self.gave_up(client) {
            if !self.on && !client.received(Side::Client).is_empty() {
                return std::future::pending().await;
            }
            client.step(None).await;
        }
    }
}

/// A server for the stream, waited for in a queue if need be, while the client
/// is watched.
async fn server_for(stream: &mut Stream<'_>) -> Option<usize> {
    let known = Watch::new(stream).shut;
    let refused = loop {
        let ticket = match queue::assign(stream, None) {
            Assign::Ready(server) => return Some(server),
            Assign::Refused(why) => break why,
            Assign::Wait(ticket) => ticket,
        };
        // The pipe stays the stream's, which may be ended while it waits.
        let timeout = stream.queue_timeout();
        let waited = {
            let pipe = stream.pipe.as_deref_mut();
            let gone = std::pin::pin!(async {
                client_gone(pipe).await;
                false
            });
            ticket.wait(timeout, gone).await
        };
        match stream.leave_queue(waited) {
            Step::Connect(server) => return Some(server),
            Step::Choose => {}
            Step::Refused(why) => break why,
        }
    };
    // A client which failed or was silent for too long says so itself.
    let cause = pipe(stream).and_then(|p| p.cause());
    match (refused, cause) {
        // With no analyser left, C takes the client's error for one in the transfer, queued or not
        // (`process_stream`).
        // Ending so counts the abort.
        (Refusal::Gone, Some(b'C')) => {
            stream.end(b"CD");
            return None;
        }
        (Refusal::Gone, Some(cause)) => stream.end(&[cause, b'Q']),
        // One which closed in order is not counted as an abort.
        (Refusal::Gone, None) => {
            // Known before it was queued, its end shuts the server's side there, which is no
            // cause.
            if !known {
                stream.end(b"CQ");
            }
            return None;
        }
        _ => {}
    }
    stream.refused(refused);
    None
}

/// Picks a server and connects to it, while the client is watched.
async fn connect(
    stream: &mut Stream<'_>,
    shared: &Arc<Shared>,
    held: &mut Option<Box<Held>>,
) -> Next {
    let Some(mut server) = server_for(stream).await else {
        return Next::End;
    };
    let backend = &shared.proxies[stream.backend];
    let state = &shared.states[stream.backend];
    stream.record.queue = stream.elapsed();
    let mut watch = Watch::new(stream);
    let (mut transport, lease, with_tls) = loop {
        let line = &backend.servers[server];
        let Some(header) = header::build(line, stream) else {
            end(stream, b'S', b'C');
            return Next::End;
        };
        let Ok(source) = server::connect::taken_over_from(stream, server) else {
            end(stream, b'I', b'C');
            stream.count_no_address();
            return Next::End;
        };
        let data = stream
            .pipe
            .as_deref()
            .is_some_and(|p| !p.received(Side::Client).is_empty());
        let taken = source.and_then(|s| s.0);
        let options = connect_options(stream, server, taken, data, !header.is_empty());
        let settings = state.servers[server].settings();
        let before = stream.count_connection(false);
        let destination = stream.client.destination;
        // A connection of a TCP stream is never taken again, but it counts
        // among the server's.
        let (address, port) = server::destination(&settings, destination);
        let key = Key::new(address, port).with(Extra {
            name: None,
            proxy: header,
            source: source.and_then(|s| s.0),
            mark: stream.bc_mark,
            tos: stream.bc_tos,
        });
        let place = Place {
            backend: stream.backend,
            server,
        };
        // What is no HTTP is the session's own (`connect_server`).
        let private = true;
        let allowed = state.servers[server].may_connect(line);
        let mut tls = server::tls::attempt(shared, stream, server, key.proxy());
        let allowed =
            allowed && (tls.is_some() || !server::tls::lacking(shared, (stream.backend, server)));
        // Early data is what of the request is there to be written.
        let written = pipe(stream).is_some_and(|client| {
            !client.received(Side::Client).is_empty() || client.output(Side::Client) > 0
        });
        if let Some(attempt) = tls.as_mut().filter(|_| written && !line.settings.quic) {
            server::tls::allow_early(stream, server, &key, attempt);
        }
        let mut lease = Lease::new(shared, place, key, private);
        let mut opening = server::Opening::new(tls);
        opening.listed = stream.listing.as_ref().map(|l| l.entry.clone());
        let opened = if !allowed {
            Err(server::Failure::Refused)
        } else {
            let connect_limit = stream.timeouts.connect();
            let Stream { record, pipe, .. } = &mut *stream;
            let open = server::open(
                &settings,
                destination,
                &options,
                record,
                &mut opening,
                connect_limit,
                std::future::pending(),
            );
            tokio::pin!(open);
            let Some(client) = pipe.as_deref_mut() else {
                return Next::End;
            };
            // The connect is made before the client's end counts.
            let mut begun = false;
            loop {
                if begun && watch.gave_up(client) {
                    break Err(server::Failure::Aborted);
                }
                let heard = watch.on || client.received(Side::Client).is_empty();
                tokio::select! {
                    biased;
                    opened = &mut open => break opened,
                    () = std::future::ready(()), if !begun => begun = true,
                    _ = client.step(None), if begun && heard => {}
                }
            }
        };
        if let Some(taken) = source {
            stream.record.source_address = Some(taken.logged());
        }
        stream.server_conn = opening.connection(opened.as_ref().ok());
        if let Some(connection) = &mut stream.server_conn {
            connection.mux = crate::server::ServerMux::Raw;
        }
        if let Some(connection) = &stream.server_conn {
            lease.tls = connection.tls.clone();
            lease.late = connection.late.clone();
        }
        if let Some(error) = opening.unmade {
            let failure = server::Failure::of_unbegun(error);
            stream.count_unbegun(before, failure);
            server::connect::report(shared, backend, error);
            if failure == server::Failure::Unreached {
                stream.server_conn = Some(server::ServerConn::unbegun(error.code()));
            }
        }
        let failure = match opened {
            Ok(mut transport) => {
                if let Some(connection) = &mut stream.server_conn {
                    connection.probe = Some(transport.probe());
                }
                break (transport, lease, opening.tls.is_some());
            }
            Err(failure) => failure,
        };
        // The failed attempt counts among the server's no longer.
        drop(lease);
        let failure = if failure == server::Failure::Aborted {
            failure
        } else {
            match stream.connect_failed(failure) {
                Retry::GiveUp(first) => first,
                Retry::Again { delay, choose } => {
                    stream.server_conn = None;
                    let delay = delay.unwrap_or_default();
                    if !delay.is_zero() && pipe(stream).is_some_and(|client| watch.over(client)) {
                        return Next::End;
                    }
                    // Told once the client will send nothing and there is
                    // nothing to send: then no attempt is repeated.
                    let gone = Watch { ..watch }.gone(pipe(stream));
                    let abandoned = tokio::select! {
                        biased;
                        () = sleep(delay) => false,
                        () = gone, if !delay.is_zero() => true,
                    };
                    if !abandoned {
                        if choose {
                            match server_for(stream).await {
                                Some(chosen) => server = chosen,
                                None => return Next::End,
                            }
                            stream.record.queue = stream.elapsed();
                        }
                        continue;
                    }
                    server::Failure::Aborted
                }
            }
        };
        let (cause, phase) = match failure {
            server::Failure::Timeout => (b's', b'C'),
            server::Failure::Refused | server::Failure::Unreached | server::Failure::WrongName => {
                (b'S', b'C')
            }
            // A failed connection ends the stream as in its data phase.
            server::Failure::Aborted if pipe(stream).is_some_and(|p| p.closed(Side::Client)) => {
                (b'C', b'D')
            }
            server::Failure::Aborted => (b'C', b'C'),
            server::Failure::Internal => (b'I', b'C'),
        };
        end(stream, cause, phase);
        return Next::End;
    };
    let header = lease.key.proxy();
    // With TLS it went out ahead of the handshake.
    if !with_tls && !header.is_empty() {
        let limit = stream.timeouts.connect();
        if write_all(&mut transport, header, limit).await.is_err() {
            end(stream, b'S', b'C');
            return Next::End;
        }
    }
    let timeouts = Timeouts {
        idle: stream.timeouts.server(&backend.timeouts),
        fin: millis(backend.timeouts.server_fin),
        independent: backend.options.on.contains(Flags::INDEPENDENT_STREAMS),
    };
    let tunnel = stream.timeouts.tunnel(&backend.timeouts);
    let frontend = &shared.proxies[stream.session.frontend];
    let when = [Direction::Request, Direction::Response]
        .map(|from| shared.splicing.when(frontend, backend, from, false));
    let Some(pipe) = pipe(stream) else {
        return Next::End;
    };
    pipe.set_tunnel(tunnel);
    let server_fd = transport.as_raw_fd();
    pipe.connect(transport, timeouts);
    pipe.splice(shared.splicing.clone(), when);
    stream.server_fd = Some(server_fd);
    stream.server_established();
    stream.observe(Observed::Connected);
    if shared.logs.trace.on(pt::SOURCE) {
        pt::opened(shared, traced(stream, true));
    }
    *held = Some(Box::new(Held { _connection: lease }));
    Next::Go
}

/// One of `stream`'s two connections, for the source `pt`.
fn traced(stream: &Stream<'_>, back: bool) -> pt::Conn {
    pt::Conn {
        session: stream.session.client_fd.map_or(0, |fd| fd as usize + 1),
        frontend: stream.session.frontend,
        backend: stream.backend,
        listener: stream.session.socket + 1,
        back,
    }
}

/// The stream from the accepted connection to its end.
async fn serve(
    stream: &mut Stream<'_>,
    shared: &Arc<Shared>,
    held: &mut Option<Box<Held>>,
) -> Next {
    let frontend = &shared.proxies[stream.session.frontend];
    if !filtering::start(stream).await {
        return Next::End;
    }
    crate::stream::analyse::before(stream, ana::REQ_INSPECT_FE);
    if !filtering::pre_analyze(stream, ana::REQ_INSPECT_FE).await {
        return Next::End;
    }
    // Boxed, as what follows of the rules and services: a tunnel waits for
    // hours in this future, which each of them would make larger.
    match Box::pin(inspect_request(
        stream,
        content_lists(frontend, None),
        frontend,
    ))
    .await
    {
        Next::Go => {}
        next => return next,
    }
    crate::stream::analyse::after(stream, ana::REQ_INSPECT_FE);
    // The `use_backend` rules may look at the request. `act.ABORT` leaves the frontend as the backend.
    prefetch::request(stream);
    crate::stream::analyse::before(stream, ana::REQ_SWITCHING_RULES);
    if !filtering::pre_analyze(stream, ana::REQ_SWITCHING_RULES).await {
        return Next::End;
    }
    if !stream.abandoned[0] {
        switching(stream, frontend);
    }
    let backend = &shared.proxies[stream.backend];
    // The upgrade comes with the choice of an HTTP backend, before its rules.
    if backend.mode == Mode::Http {
        return Next::ToHttpBackend;
    }
    stream.assign_backend();
    if !filtering::set_backend(stream).await {
        return Next::End;
    }
    persistence::rules(stream);
    if stream.backend != stream.session.frontend && !stream.abandoned[0] {
        let lists = content_lists(backend, Some(frontend));
        crate::stream::analyse::before(stream, ana::REQ_INSPECT_BE);
        if !filtering::pre_analyze(stream, ana::REQ_INSPECT_BE).await {
            return Next::End;
        }
        match Box::pin(inspect_request(stream, lists, backend)).await {
            Next::Go => {}
            next => return next,
        }
        crate::stream::analyse::after(stream, ana::REQ_INSPECT_BE);
    }
    let Some(client) = pipe(stream) else {
        return Next::End;
    };
    if let Some(cause) = client.cause() {
        end(stream, cause, b'R');
        return Next::End;
    }
    if let Some(service) = stream.service.take() {
        stream.enter_response_scope();
        Box::pin(super::service::run(stream, service)).await;
        return Next::End;
    }
    // Before the server is chosen, what the request says of it.
    if !stream.abandoned[0] {
        persistence::use_server(stream);
        crate::stream::analyse::passes(stream, ana::REQ_SRV_RULES);
        persistence::rdp_cookie(stream);
        crate::stream::analyse::passes(stream, ana::REQ_PRST_RDP_COOKIE);
        crate::stream::analyse::before(stream, ana::REQ_STICKING_RULES);
        stick::request_rules(stream);
        crate::stream::analyse::after(stream, ana::REQ_STICKING_RULES);
    }
    // The `req` variables are gone once the server is looked for.
    stream.enter_response_scope();
    let response = lists(backend, |p| &p.tcp.response);
    let Some(client) = pipe(stream) else {
        return Next::End;
    };
    client.release_request();
    let inspects = response.iter().any(|rules| !rules.is_empty());
    if inspects {
        client.hold_response();
    }
    if !filtering::request(stream).await {
        return Next::End;
    }
    // In a box of its own, which goes once the server is there: what it holds
    // is the largest part of the stream's, and a tunnel waits for hours.
    match Box::pin(connect(stream, shared, held)).await {
        Next::Go => {}
        next => return next,
    }
    // Those which wait for the response are logged at the end anyway.
    log::server_connected(stream);
    if !filtering::response(stream).await {
        return Next::End;
    }
    if inspects {
        if let Some(server) = pipe(stream) {
            server.sync_receive(Side::Server);
        }
        match Box::pin(inspect_response(stream, response, backend)).await {
            Next::Go => {}
            next => return next,
        }
        stick::response_rules(stream);
        if stream.filters.is_none()
            && let Some(server) = pipe(stream)
        {
            server.release_response();
        }
    } else {
        stick::response_rules(stream);
    }
    if let Some(chain) = stream.filters.clone() {
        filtering::run(stream, chain).await;
    }
    loop {
        let counted_by = stream.count_piped();
        match stream.pipe.as_deref_mut() {
            Some(pipe) if !pipe.finished() => {
                pipe.note_passed(&stream.kill);
                pipe.step(counted_by).await;
            }
            _ => break,
        }
    }
    if let Some(cause) = pipe(stream).and_then(|pipe| pipe.cause()) {
        end(stream, cause, b'D');
    }
    Next::End
}

/// `proto none` leaves the connection a multiplexer which cannot be upgraded
/// (`MX_FL_NO_UPG`), and the stream ends without a word to the client.
fn refuse_upgrade(stream: &mut Stream<'_>, for_backend: bool) {
    if for_backend {
        stream.assign_backend_for_good();
        stream.status = 500;
        stream.end(b"RR");
    } else {
        // C: `stream_set_http_mode` had made the transaction already.
        stream.http_seen.set(true);
        stream.end(b"PR");
    }
}

/// The multiplexer could not make its stream: the connection is closed, and one
/// which had a handshake to do is logged as a session which was killed
/// (`session_kill_embryonic`).
fn unmade(mut stream: Stream<'_>, handshaken: bool) {
    // C takes it off the list of streams and leaves it in `CurrStreams`.
    stream.listing = None;
    let reset = stream
        .pipe
        .as_ref()
        .is_some_and(|p| p.total(Side::Client) > 0)
        .then(hap_net::ResetDropped::new);
    if handshaken {
        log::handshake_error(
            stream.shared,
            stream.session,
            hap_net::ErrorCode::None,
            None,
            None,
        );
    }
    drop(stream);
    drop(reset);
}

/// Serves a connection of a `mode tcp` frontend, on which HTTP/2 was
/// `negotiated` or not. Returns what goes on as HTTP.
pub(crate) async fn run(
    shared: Arc<Shared>,
    session: &mut Session,
    client: Transport,
    negotiated: bool,
    fixed: bool,
    handshaken: bool,
) -> Option<Upgrade> {
    let frontend = &shared.proxies[session.frontend];
    let bufsize = shared.global.tune.bufsize as usize;
    let reserve = shared.global.tune.max_rewrite.max(0) as usize;
    let timeouts = Timeouts {
        idle: millis(frontend.timeouts.client),
        fin: millis(frontend.timeouts.client_fin),
        independent: frontend.options.on.contains(Flags::INDEPENDENT_STREAMS),
    };
    // In its box from the start: moved into one later, its place in this
    // future would stay taken for as long as the connection lasts.
    let mut pipe = Box::new(Pipe::new(client, &[], timeouts, bufsize, reserve));
    // C runs a new stream as a task of its own, after the events which have
    // come in: what the client sent along with its connection is seen by the
    // first look of the rules.
    yield_now().await;
    pipe.sync_receive(Side::Client);
    let mut stream = Stream::new(&shared, session, Message::new(0), true);
    stream.pipe = Some(pipe);
    stream.count_stream(true);
    crate::stream::debug::accepted(&stream);
    if shared.logs.trace.on(pt::SOURCE) {
        pt::opened(&shared, traced(&stream, false));
    }
    if !log::accepted(&mut stream) {
        unmade(stream, handshaken);
        return None;
    }
    let mut held = None;
    let kill = stream.kill.clone();
    stream.timed();
    // A stream ended from outside closes its connections behind the line of the log too.
    let mut ended = None;
    let ran = {
        let served = std::pin::pin!(async {
            tokio::select! {
                next = serve(&mut stream, &shared, &mut held) => Ok(next),
                cause = kill.told() => Err(cause),
            }
        });
        let ran = crate::stream::counted(&kill, served).await;
        if ran.is_err() {
            ended = Some(hap_net::HoldDropped::new());
        }
        ran
    };
    let next = ran.unwrap_or_else(|cause| {
        stream.shut_down(cause);
        if let Some(pipe) = &mut stream.pipe {
            pipe.close_server();
        }
        Next::End
    });
    if let Some(ended) = ended {
        stream.keep_open(ended.take());
    }
    let switches = matches!(next, Next::ToHttp | Next::ToHttpBackend);
    if switches && fixed {
        refuse_upgrade(&mut stream, matches!(next, Next::ToHttpBackend));
    }
    if !switches || fixed {
        crate::stream::end_filters(&mut stream).await;
        if let Some(pipe) = &mut stream.pipe {
            pipe.abort();
            stream.record.bytes_in = pipe.total(Side::Client);
            stream.record.bytes_out = pipe.total(Side::Server);
            stream.sent.req_out = pipe.written(Side::Server);
            stream.sent.res_out = pipe.written(Side::Client);
        }
        // The two sides of a tunnel close in one go, the client's first,
        // unless the server's has failed.
        let client_first = !matches!(stream.termination[0], b'S' | b's');
        crate::stream::debug::ended(&stream, client_first);
        stream.count_end();
        if !(fixed && matches!(next, Next::ToHttpBackend)) {
            stream.release_backend();
        }
        if shared.logs.trace.on(pt::SOURCE) {
            if held.is_some() {
                pt::closed(&shared, traced(&stream, true));
            }
            pt::closed(&shared, traced(&stream, false));
        }
        crate::stream::ends::conclude(&mut stream, true, true);
        log::stream_ended(&mut stream);
        stream.count_stream(false);
        stream.close_server_connection();
        if let Some(pipe) = &mut stream.pipe {
            pipe.release_server();
        }
        drop(held);
        return None;
    }
    // C: `conn_upgrade_mux_fe` comes before the stream looks at its client.
    let forced = stream.forced_mux.take();
    let http1_only = forced.as_deref() == Some(b"h1");
    let h2 = match forced.as_deref() {
        Some(mux) => mux == b"h2",
        None => negotiated,
    };
    // A backend which the switching rules chose counts the stream already.
    let chosen = (stream.backend != stream.session.frontend).then_some(stream.backend);
    if chosen.is_some() {
        stream.assign_backend();
    }
    let pending = Pending {
        shared: Some(shared.clone()),
        backend: chosen,
        frontend: stream.session.frontend,
        listener: stream.session.socket,
        failed: true,
        ended: false,
    };
    let mut pending = pending;
    let pipe = stream.pipe.take()?;
    // C: `http_wait_for_request`: a client which has already ended or failed
    // leaves a stream which says nothing.
    // An end which came with the first bytes has not been read yet when the
    // switch is made at once.
    let ended = pipe.ended(Side::Client) && (stream.rules_waited || pipe.total(Side::Client) == 0);
    let gone = ended || pipe.cause().is_some();
    let deadline = pipe.client_expiry();
    let counters = std::mem::take(&mut stream.counters);
    let vars = std::mem::take(&mut stream.vars);
    let message_vars = std::mem::take(&mut stream.message_vars);
    let captured = stream.captured;
    let record = stream.record;
    let listing = stream.listing;
    let (client, received) = pipe.into_client();
    let client = client?;
    let qmux = match forced.as_deref() {
        Some(mux) => mux == b"qmux",
        None => client.alpn_protocol() == Some(b"h3"),
    };
    pending.ended = gone;
    if gone && !h2 && !qmux {
        crate::session::count_mux(&shared, session, 1);
        return None;
    }
    Some(Upgrade {
        client,
        received,
        h2,
        qmux,
        http1_only,
        deadline,
        pending,
        backend: chosen,
        vars,
        message_vars,
        record,
        captured,
        counters,
        listing,
    })
}
