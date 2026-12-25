//! A session: one client connection and the streams on it, one after the
//! other while it is kept alive.
//! C: session.c, mux_h1.c: h1_process, h1_timeout_task

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use hap_config::proxy::Mode;
use hap_config::proxy::options::Flags;
use hap_http::h1::{Hardening, Options, ParseError, Parser};
use hap_http::message::Message;
use hap_net::{Tlv, Transport};
use hap_sample::Addresses;
use hap_sample::vars::Vars;
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;

use crate::errors;
use crate::h1::{Front, ReadError, Reader, client_modes, client_violations, write_all};
use crate::log;
use crate::runtime::{Shared, State, ThreadInfo, is_untrusted};
use crate::server::{idle, millis};
use crate::stream::{Outcome, Stream};
use crate::tcp::{self, handshake};

/// What a connection keeps from one stream to the next.
pub struct Session {
    pub frontend: usize,
    /// `http-hardening` of the `bind` line.
    pub hardening: Option<Hardening>,
    pub thread: ThreadInfo,
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    /// Those of the connection itself, which `fc_src` and `fc_dst` see.
    pub connection: Addresses,
    /// When it was accepted, or the previous response ended.
    pub accepted: (i64, u32),
    /// The same moment on the clock which the timers of the logs use.
    pub accepted_at: Instant,
    /// Milliseconds from then to the end of the handshakes (`t_handshake`).
    pub handshake: i64,
    /// And from there to the first byte of the request (`t_idle`).
    pub idle: Option<i64>,
    /// The number of the socket within the frontend.
    pub listener: i64,
    /// Its place in [`Shared::listeners`].
    pub socket: usize,
    /// `sess` variables.
    pub vars: Vars,
    /// Server connections only this session may use (`sess->priv_conns`).
    pub private: idle::Private,
    /// A server asked for authentication which ties it to the connection:
    /// the next request goes there too (`SESS_FL_PREFER_LAST`).
    pub prefer_last: bool,
    /// What a PROXY protocol header carried besides the addresses.
    pub tlvs: Vec<Tlv>,
    /// Of a connection with TLS.
    pub tls: Option<Box<hap_tls::connection::ConnectionData>>,
}

/// How the wait for a request ended.
enum Request {
    Head(Message),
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

fn now() -> (i64, u32) {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or((0, 0), |d| (d.as_secs() as i64, d.subsec_micros()))
}

/// Waits for a request head, with `timeout http-request`, `http-keep-alive`
/// and `client` as C arms them.
async fn read_request(
    shared: &Shared,
    front: &mut Front,
    session: &mut Session,
    first: bool,
) -> Request {
    let frontend = session.frontend;
    let timeouts = shared.proxies[frontend].timeouts;
    let client = millis(timeouts.client);
    let request = millis(timeouts.http_request);
    let keep_alive = millis(timeouts.http_keep_alive);
    let after = |limit: Option<std::time::Duration>| limit.map(|l| Instant::now() + l);

    let mut waiting = !first && front.reader.buffer.is_empty();
    let mut deadline = after(if waiting {
        keep_alive.or(request)
    } else {
        request
    });
    let ignores_probes = shared.proxies[frontend]
        .options
        .on
        .contains(Flags::HTTP_IGNORE_PROBES);
    let closes_idle = !shared.proxies[frontend]
        .options
        .on
        .contains(Flags::IDLE_CLOSE_ON_RESPONSE);
    let mut message = Message::new(shared.message_capacity());
    let mut state = shared.state.subscribe();
    loop {
        if !front.reader.buffer.is_empty() {
            session.idle.get_or_insert_with(|| {
                session.accepted_at.elapsed().as_millis() as i64 - session.handshake
            });
            let parsed = front.parser.parse(
                &mut front.reader.buffer,
                &mut message,
                shared.payload_limit(),
            );
            match parsed {
                Ok(parsed) => {
                    front.reader.buffer.drain(..parsed.consumed);
                }
                Err(ParseError { status, .. }) => {
                    return Request::Refused {
                        status,
                        termination: *b"PR",
                        received: true,
                    };
                }
            }
            if message.request_line().is_some() {
                return Request::Head(message);
            }
        }
        // A soft stop closes connections that wait for a next request, unless
        // `option idle-close-on-response` leaves that to the next response.
        if waiting && closes_idle && *state.borrow_and_update() == State::Stopping {
            return Request::Gone;
        }
        // Without a deadline of its own an idle connection has that of the
        // client.
        let inactivity = if waiting && deadline.is_some() {
            None
        } else {
            client
        };
        let read = tokio::select! {
            read = front.reader.fill_before(inactivity, deadline) => read,
            changed = state.changed(), if waiting && closes_idle => {
                if changed.is_ok() {
                    continue;
                }
                return Request::Gone;
            }
        };
        let nothing = front.reader.buffer.is_empty();
        match read {
            Ok(_) => {
                if waiting {
                    waiting = false;
                    deadline = after(request);
                }
            }
            // `option http-ignore-probes` says nothing of a connection which
            // sent nothing (`h1_handle_req_tout`).
            Err(_) if nothing && ignores_probes => return Request::Gone,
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

/// The line's profile, or the one for where the client comes from.
fn parser_options(
    shared: &Shared,
    hardening: Option<Hardening>,
    source: Option<SocketAddr>,
) -> Options {
    let mut options = shared.client_parser;
    if let Some(hardening) = hardening {
        options.hardening = hardening;
    } else if source.is_some_and(|a| is_untrusted(a.ip())) {
        options.hardening = shared.global.hardening_untrusted;
    }
    options
}

/// Counts a new session (`session_new`).
fn count(shared: &Shared, session: &Session) {
    let now = shared.clock.now();
    shared.totals.lock().session_rate.count(now);
    let http = shared.proxies[session.frontend].mode == Mode::Http;
    for counters in [
        &shared.states[session.frontend].front,
        &shared.listeners[session.socket].counters,
    ] {
        let mut counters = counters.lock();
        counters.sessions += 1;
        counters.h1_sessions += u64::from(http);
        counters.session_rate.count(now);
    }
}

/// Counts a request which never made a stream (`h1_handle_bad_req`).
fn count_refused(shared: &Shared, session: &Session, status: u16, received: bool) {
    let now = shared.clock.now();
    for counters in [
        &shared.states[session.frontend].front,
        &shared.listeners[session.socket].counters,
    ] {
        let mut counters = counters.lock();
        counters.failed_requests += 1;
        counters.responses[crate::stream::class(status)] += 1;
        if received {
            counters.requests[1] += 1;
            counters.request_rate.count(now);
        }
    }
}

/// Serves a connection accepted on the `bind` line `bind` of the frontend of
/// `session`.
pub async fn run(shared: Arc<Shared>, mut session: Session, bind: usize, transport: Transport) {
    // The hardening of the parser goes by the real peer, not what the PROXY
    // protocol says.
    let mut options = parser_options(&shared, session.hardening, session.source);
    options.accept = client_violations(&shared.proxies[session.frontend], &shared.global);
    session.accepted = now();
    session.accepted_at = Instant::now();
    let Some(mut transport) = handshake::accept(&shared, &mut session, bind, transport).await
    else {
        return;
    };
    count(&shared, &session);
    let mut upgrade = None;
    if shared.proxies[session.frontend].mode == Mode::Tcp {
        let Some(next) = tcp::stream::run(shared.clone(), &mut session, transport).await else {
            return;
        };
        transport = next.client;
        // The connection gets the HTTP/1 mux now and is counted as
        // one of its sessions.
        for counters in [
            &shared.states[session.frontend].front,
            &shared.listeners[session.socket].counters,
        ] {
            counters.lock().h1_sessions += 1;
        }
        upgrade = Some((
            next.received,
            next.backend,
            next.vars,
            next.message_vars,
            next.record,
            next.captured,
        ));
    }
    let more = transport.more_flag();
    let (read, writer) = tokio::io::split(transport);
    let mut front = Front::new(
        Reader::new(read, shared.global.tune.bufsize as usize),
        writer,
        Parser::request(options),
        shared.payload_limit(),
    );
    front.corked_by(more);
    if let Some((received, ..)) = &upgrade {
        front.reader.buffer.extend_from_slice(received);
    }
    let mut first = true;
    loop {
        front.reset(Parser::request(options));
        front.reader.read_at_most(shared.head_read_limit());
        let request = read_request(&shared, &mut front, &mut session, first).await;
        front.reader.read_at_most(usize::MAX);
        let message = match request {
            Request::Head(message) => message,
            Request::Gone => break,
            Request::Refused {
                status,
                termination,
                received,
            } => {
                let proxy = &shared.proxies[session.frontend];
                let case = proxy
                    .options
                    .on
                    .contains(Flags::H1_CASE_ADJUST_BOGUS_CLIENT)
                    .then_some(&*shared.case_map);
                let reply = errors::raw(status, proxy, shared.limits, case);
                let timeout = millis(shared.proxies[session.frontend].timeouts.client);
                let _ = write_all(&mut front.writer, &reply, timeout).await;
                count_refused(&shared, &session, status, received);
                log::session_error(&shared, &mut session, status, termination, received);
                break;
            }
        };
        front.close_with(shared.clone(), session.frontend);
        if shared.proxies[session.frontend]
            .options
            .on
            .contains(Flags::H1_CASE_ADJUST_BOGUS_CLIENT)
        {
            front.adjust_case(shared.case_map.clone());
        }
        let options = &shared.proxies[session.frontend].options;
        front.exchange.modes = client_modes(&shared.proxies[session.frontend], &shared.global);
        front.ignore_close = options.off.contains(Flags::ABORTONCLOSE);
        front.no_delay = options.on.contains(Flags::HTTP_NO_DELAY);
        if options.on.contains(Flags::HTTP_DROP_RESPONSE_TRAILERS) {
            front.drop_trailers();
        }
        if let Some(line) = message.request_line() {
            front.exchange.client_request(
                line.method,
                front.parser.flags(),
                shared.closing(session.frontend),
            );
        }
        if front.parser.is_done() && !front.reader.buffer.is_empty() {
            front.exchange.early_data();
        }
        // The stream which was upgraded keeps what it had, its number too.
        let unused = AtomicU32::new(0);
        let numbers = match upgrade {
            Some(_) => &unused,
            None => &shared.logs.requests,
        };
        let mut stream = Stream::numbered(shared.clone(), &mut session, message, first, numbers);
        if let Some((_, backend, vars, message_vars, record, captured)) = upgrade.take() {
            stream.upgraded(backend, vars, message_vars, record, captured);
        }
        match stream.run(&mut front).await {
            Outcome::KeepAlive => {}
            Outcome::Close => break,
            Outcome::Drop(ttl) => {
                front.into_transport().silent_drop(ttl);
                return;
            }
        }
        first = false;
        session.accepted = now();
        session.accepted_at = Instant::now();
        session.handshake = 0;
        session.idle = None;
    }
    let _ = front.writer.shutdown().await;
    front.reader.drain().await;
}
