//! One `NOTIFY` and its `ACK`, as a stream of its own to the agent's backend:
//! it has a server chosen, waits in its queue, connects with retries and is
//! counted as any stream is, and writes no log.
//! C: flt_spoe.c: spoe_create_appctx, spoe_release_appctx; the applet's stream
//! goes through stream.c, backend.c and mux_spop.c

use std::cell::Cell;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use hap_http::message::Message;
use hap_sample::Direction;
use hap_sample::vars::Parent;
use tokio::sync::oneshot::error::TryRecvError;
use tokio::sync::{Notify, oneshot};
use tokio::task::{spawn_local, yield_now};
use tokio::time::{Instant, sleep, sleep_until};

use super::conn::{self, Event, Settings, Timeouts};
use super::frame::error;
use crate::persistence::stream as persistence;
use crate::runtime::Shared;
use crate::server::idle::{self, Extra, Key, Lease, Place, Taken, Wanted};
use crate::server::{self, Failure, millis};
use crate::session::Session;
use crate::stick;
use crate::stream::{Stream, connect_options, queue};
use crate::tcp::handshake::{self, content_lists};
use crate::tcp::header;
use crate::tcp::rules::{self, Expect, Finality, Lists, Position, Verdict};

/// The actions of the `ACK`, or the status the filter is to report.
pub(crate) type Answer = Result<Vec<u8>, u32>;

/// What an SPOP error is to the filter (`status_code + 0x100`).
const fn status(code: u32) -> u32 {
    0x100 + if code == error::NONE { error::IO } else { code }
}

/// The status of a processing which has taken `timeout processing`.
pub(crate) const PROCESSING_TIMEOUT: u32 = 1;

/// An exchange under way. Dropping it gives it up.
pub(crate) struct Call {
    pub answer: oneshot::Receiver<Answer>,
    _cancel: oneshot::Sender<()>,
}

/// Sends `messages`, with what the asking stream has to say of its variables,
/// to a server of `backend`, for the session of a client's
/// stream. `poke` is told when the answer is there, or `deadline` has passed.
pub(crate) fn call(
    shared: &Arc<Shared>,
    origin: &Session,
    backend: usize,
    settings: Arc<Settings>,
    (messages, parent): (Vec<u8>, Option<Parent>),
    deadline: Option<Instant>,
    poke: Rc<Notify>,
) -> Call {
    let task = Task {
        backend,
        settings,
        messages,
        deadline,
        poke,
    };
    let (answer_in, answer) = oneshot::channel();
    let (cancel, cancelled) = oneshot::channel();
    let session = apart(origin);
    if let Some(parent) = parent {
        session.vars.borrow_mut().set_parent(parent);
    }
    // Made where it stays: it is large, and every exchange has one.
    let slot = Box::new_uninit();
    let exchange = run(shared.clone(), session, task, answer_in, cancelled);
    spawn_local(Box::into_pin(Box::write(slot, exchange)));
    Call {
        answer,
        _cancel: cancel,
    }
}

/// What an exchange is given to do.
struct Task {
    backend: usize,
    settings: Arc<Settings>,
    messages: Vec<u8>,
    deadline: Option<Instant>,
    poke: Rc<Notify>,
}

/// The session of an exchange: on the thread of the client's, and with nothing
/// of the client's.
fn apart(origin: &Session) -> Session {
    let mut session = origin.clone();
    session.source = None;
    session.destination = None;
    session.connected = None;
    session.vars = Default::default();
    session.counters = Default::default();
    session.private = Default::default();
    session.prefer_last = Default::default();
    session.tlvs = Vec::new();
    session.tls = None;
    session.probe = None;
    session.client_socket = None;
    session.client_fd = None;
    session.rcvd_proxy = false;
    session.idle = None;
    session.handshake = 0;
    session.accepted = crate::session::now();
    session.accepted_at = tokio::time::Instant::now();
    session
}

// Not an `async fn`: only the future of an `async` block is made in place.
#[allow(clippy::manual_async_fn)]
fn run(
    shared: Arc<Shared>,
    session: Session,
    task: Task,
    answer: oneshot::Sender<Answer>,
    cancelled: oneshot::Receiver<()>,
) -> impl Future<Output = ()> {
    async move {
        let mut session = session;
        let Task {
            backend,
            settings,
            messages,
            deadline,
            poke,
        } = task;
        let mut stream = Stream::new(shared.clone(), &mut session, Message::new(0), true);
        stream.count_stream(true);
        stream.backend = backend;
        stream.assign_backend();
        // The rules of the backend for the request side, which see a frame which
        // is there as a whole. C: AN_REQ_INSPECT_BE, SRV_RULES, STICKING_RULES
        let refused = !request_rules(&mut stream);
        let kill = stream.kill.clone();
        let progress = Progress::default();
        // `timeout processing`
        let expired = async {
            match deadline {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let mut cancelled = cancelled;
        let mut answer = Some(answer);
        // What the filter is told, once.
        let mut tell = |result: Answer| {
            if let Some(answer) = answer.take() {
                let _ = answer.send(result);
                poke.notify_one();
            }
        };
        // The stream of the connection, which is let go of once the filter has had
        // the answer and gone on: what it sends then finds the connection taken.
        let mut held = None;
        // One given up before it has begun connects all the same: C's stream has
        // its backend from the start. It sends if the connection is ready.
        let gone = matches!(cancelled.try_recv(), Err(TryRecvError::Closed));
        progress.stopped.set(gone);
        let (result, given_up) = {
            let mut attempts = pin!(attempts(
                &mut stream,
                refused,
                &settings,
                &messages,
                &progress,
                &mut held
            ));
            let (result, given_up) = tokio::select! {
                biased;
                result = &mut attempts => ((!gone).then_some(result), gone),
                _ = &mut cancelled, if !gone => (None, true),
                () = expired => (Some(Err(PROCESSING_TIMEOUT)), true),
                _ = kill.told() => (Some(Err(status(error::IO))), true),
            };
            // A connection under way is made all the same, and kept.
            if given_up && !gone && progress.connecting.get() {
                progress.stopped.set(true);
                // The filter does not wait for that.
                if let Some(result) = &result {
                    tell(result.clone());
                }
                let _ = attempts.await;
            }
            (result, given_up)
        };
        let mut bytes = stream.sent;
        // C counts the frame's type with what it sends, whether or not there is a
        // server to take it.
        bytes.req_in = messages.len() as u64 + 1;
        // An `ACK` with nothing in it is handed on as one `NOOP`.
        bytes.res_in = match &result {
            Some(Ok(actions)) => actions.len().max(1) as u64,
            _ => 0,
        };
        stream.both(|c| c.bytes += bytes);
        let gone_already = given_up && result.is_none();
        // C: the server is let go of as the `ACK` ends the exchange's side of the stream, and the
        // stream itself, with the backend's count, only behind the asking stream's next step.
        if matches!(result, Some(Ok(_))) {
            stream.release_server();
        }
        if let Some(result) = result {
            tell(result);
        }
        if !gone_already && !gone {
            let _ = cancelled.await;
        }
        yield_now().await;
        if let Some(call) = held.as_mut().filter(|_| given_up) {
            call.abandon();
        }
        drop(held);
        stream.release_server();
        stream.release_backend();
        stream.count_stream(false);
    }
}

/// The `tcp-request content` rules of the agents' backend and those which say
/// the server; false if the stream is refused.
fn request_rules(stream: &mut Stream<'_>) -> bool {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    let lists = content_lists(backend, None);
    let passed = inspect(stream, lists, &backend.name, Direction::Request);
    if passed {
        persistence::use_server(stream);
        stick::request_rules(stream);
    } else {
        stream.count_content_refusal(false);
    }
    passed
}

/// The `tcp-response content` rules, once the server is there.
fn response_rules(stream: &mut Stream<'_>) -> bool {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    stream.enter_response_scope();
    let lists = handshake::lists(backend, |p| &p.tcp.response);
    let passed = inspect(stream, lists, &backend.name, Direction::Response);
    if !passed {
        stream.count_response_refusal(false);
    }
    passed
}

/// One look at `lists`, the last one.
fn inspect(stream: &mut Stream<'_>, lists: Lists<'_>, proxy: &[u8], direction: Direction) -> bool {
    if lists.iter().all(|rules| rules.is_empty()) {
        return true;
    }
    let finality = Finality {
        conditions: true,
        actions: true,
    };
    let verdict = rules::run(
        lists,
        proxy,
        direction,
        finality,
        stream,
        &mut Expect::default(),
        &mut Position::default(),
    );
    !matches!(
        verdict,
        Verdict::Reject | Verdict::Drop(_) | Verdict::Scripted | Verdict::Broken { .. }
    )
}

/// How far the attempts of an exchange have got.
#[derive(Default)]
struct Progress {
    connecting: Cell<bool>,
    /// Nobody waits any more.
    stopped: Cell<bool>,
}

/// Connects, retrying as the backend says, until the `NOTIFY` is on its way,
/// and waits for the `ACK`.
async fn attempts(
    stream: &mut Stream<'_>,
    refused: bool,

    settings: &Settings,
    messages: &[u8],
    progress: &Progress,
    // The stream of the connection, which outlives this.
    held: &mut Option<conn::Stream>,
) -> Answer {
    if refused {
        return Err(status(error::IO));
    }
    let shared = stream.shared.clone();
    let mut server = match queue::obtain(stream, None, std::future::pending::<bool>()).await {
        Ok(server) => server,
        Err(why) => {
            stream.refused(why);
            return Err(status(error::IO));
        }
    };
    loop {
        // The stream of an attempt which has failed stays on its connection
        // until the next one begins, after the turnaround.
        drop(held.take());
        progress.connecting.set(true);
        // `timeout connect` is for the whole attempt on a new connection, the
        // agent's `HELLO` included.
        let connect_end = stream
            .timeouts
            .connect()
            .map(|limit| Instant::now() + limit);
        let attempt = connect(stream, server, settings, messages).await;
        progress.connecting.set(false);
        if progress.stopped.get() {
            *held = attempt.ok().map(|(call, _)| call);
            return Err(status(error::IO));
        }
        let failure = match attempt {
            Ok((call, reused)) => {
                let call = held.insert(call);
                let backend = stream.backend;
                let server_end = || {
                    let timeouts = &shared.proxies[backend].timeouts;
                    millis(timeouts.server).map(|limit| Instant::now() + limit)
                };
                let mut ready = false;
                // Once ready, `timeout server`: from then, and anew from the
                // `NOTIFY`. What the agent sends is no activity until its
                // `ACK` is whole. A connection kept from before counts as
                // established, ready or not.
                let mut end = if reused { server_end() } else { connect_end };
                // One given up while a later attempt waits on a connection kept from before which is not ready
                // waits for it all the same, within `timeout server`. A first attempt goes at once.
                // C: back_handle_st_con takes no abort while the stream connects and has data to send.
                progress.connecting.set(reused && stream.record.retries > 0);
                loop {
                    let expired = async {
                        match end {
                            Some(end) => sleep_until(end).await,
                            None => std::future::pending().await,
                        }
                    };
                    let event = tokio::select! {
                        biased;
                        event = call.event() => Some(event),
                        () = expired => None,
                    };
                    if matches!(event, Some(Event::Ready | Event::Sent)) {
                        progress.connecting.set(false);
                        if progress.stopped.get() {
                            return Err(status(error::IO));
                        }
                    }
                    match event {
                        Some(Event::Ready) => {
                            ready = true;
                            end = server_end();
                        }
                        Some(Event::Sent) => {
                            // C: AN_RES_INSPECT, which needs nothing from
                            // the agent without `inspect-delay`.
                            if !response_rules(stream) {
                                // C: tcp_inspect_response: sc_must_kill_conn
                                call.kill();
                                return Err(status(error::IO));
                            }
                            end = server_end();
                        }
                        Some(Event::Ack(actions)) => return Ok(actions),
                        Some(Event::Error(code)) if ready => {
                            stream.both(|c| c.failed_responses += 1);
                            return Err(status(code));
                        }
                        Some(Event::Error(_)) => break Failure::Refused,
                        Some(Event::Eos) => {
                            stream.both(|c| c.failed_responses += 1);
                            return Err(status(error::IO));
                        }
                        None if ready || reused => return Err(status(error::IO)),
                        None => break Failure::Timeout,
                    }
                }
            }
            Err(failure) => failure,
        };
        match stream.connect_failed(failure) {
            queue::Retry::GiveUp(_) => return Err(status(error::IO)),
            queue::Retry::Again { delay, choose } => {
                if let Some(delay) = delay {
                    sleep(delay).await;
                }
                if choose {
                    server = match queue::obtain(stream, None, std::future::pending::<bool>()).await
                    {
                        Ok(server) => server,
                        Err(why) => {
                            stream.refused(why);
                            return Err(status(error::IO));
                        }
                    };
                }
            }
        }
    }
}

/// A stream of a connection to `server`, one kept from before, which it says
/// with true, or a new one.
async fn connect(
    stream: &mut Stream<'_>,
    server: usize,
    settings: &Settings,
    messages: &[u8],
) -> Result<(conn::Stream, bool), Failure> {
    let shared = stream.shared.clone();
    let backend = &shared.proxies[stream.backend];
    let state = &shared.states[stream.backend];
    let line = &backend.servers[server];
    let address = state.servers[server].settings();
    let proxy = header::build(line, stream).ok_or(Failure::Refused)?;
    // C: spoe_postcheck_spop_proxy() gives every server of an SPOP backend the
    // engine's id as `pool-conn-name`, whatever it says.
    let name = Some(settings.engine.clone());
    let (destination, port) = server::destination(&address, None);
    // The stream to an agent has no client, and no request.
    let taken = server::connect::clientless_taken(Some(backend), &line.settings)
        .map_err(|_| Failure::Internal)?;
    let key = Key::new(destination, port).with(Extra {
        name,
        proxy: proxy.clone(),
        source: taken,
        ..Extra::default()
    });
    let place = Place {
        backend: stream.backend,
        server,
    };
    if let Some(found) = conn::find(place, &key) {
        stream.count_connection(true);
        stream.server_established();
        return Ok((found.attach(messages.to_vec()), true));
    }
    // Then one which waits on another thread (`conn_backend_get`).
    let thread = stream.session.thread;
    let pool = idle::pool(&shared, place);
    if line.settings.pool_max_conn != 0 && pool.counts().shared() > 0 {
        let low = line.settings.pool_low_conn;
        let taken = idle::take(&shared, place, low, &key, Wanted::Any, thread).await;
        if let Some(Taken::Offloaded(moving)) = taken
            && let Some(found) = conn::resume(&shared, thread, *moving)
        {
            if found.room() > 0 {
                stream.count_connection(true);
                stream.server_established();
                return Ok((found.attach(messages.to_vec()), true));
            }
            found.expect_nothing();
        }
    }
    if !state.servers[server].may_connect(line) {
        return Err(Failure::Refused);
    }
    let tls = server::tls::attempt(&shared, stream, server, &proxy);
    if tls.is_none() && server::tls::lacking(&shared, (stream.backend, server)) {
        return Err(Failure::Refused);
    }
    let lease = Lease::new(&shared, place, key, false);
    let options = connect_options(stream, server, taken, true, !proxy.is_empty());
    let before = stream.count_connection(false);
    let mut opening = server::Opening::new(tls);
    let limit = stream.timeouts.connect();
    let opened = server::open(
        &address,
        None,
        &options,
        &mut stream.record,
        &mut opening,
        limit,
        std::future::pending(),
    )
    .await;
    if let Some(error) = opening.unmade {
        stream.count_unbegun(before, Failure::of_unbegun(error));
        server::connect::report(&shared, backend, error);
    }
    let mut transport = opened?;
    if opening.tls.is_none() && !proxy.is_empty() {
        crate::h1::write_all(&mut transport, &proxy, limit)
            .await
            .map_err(|_| Failure::Refused)?;
    }
    stream.server_established();
    let timeouts = &backend.timeouts;
    let idle: Option<Duration> = millis(timeouts.server);
    let timeouts = Timeouts {
        idle,
        shut: millis(timeouts.server_fin).or(idle),
    };
    let max_reuse = line.settings.max_reuse;
    let made = conn::open(
        &shared, thread, lease, transport, settings, max_reuse, timeouts,
    );
    Ok((made.attach(messages.to_vec()), false))
}
