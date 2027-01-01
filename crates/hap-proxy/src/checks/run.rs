//! One run of a check: the steps of a ruleset against one server, each within
//! the time the check has left, ending with a status.
//! C: tcpcheck.c: tcpcheck_main(), tcpcheck_eval_connect(), _send(), _recv(),
//! check.c: chk_report_conn_err()

use std::future::{Future as _, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Duration;

use crate::runtime::timer::{sleep_until, timeout_at};
use hap_config::proxy::checks::{
    self, Action, Connect, Protocol, Ruleset, Send, ServerCheck, Step,
};
use hap_config::proxy::options::{Flags, HttpMode};
use hap_config::proxy::server::ProxyProtocol;
use hap_core::addr::Address;
use hap_http::h1::Parser;
use hap_http::message::Message;
use hap_http::method::Method;
use hap_net::{
    ConnectErrorKind, ConnectOptions, ErrorCode, HandshakeError, ProxyV2, SslTlv, Transcript,
    Transport,
};
use hap_sample::{Data, SmpType, opt};
use hap_tls::client::{Client, Handshake};
use hap_tls::server::Keys;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use super::agent;
use super::context::CheckContext;
use super::expect::{self, About, Eval};
use super::load;
use super::request::{self, Request};
use super::status::{Outcome, Status};
use crate::h1::response_options;
use crate::h2::backend::{self, Taken};
use crate::quic::backend as quic;
use crate::runtime::Shared;
use crate::runtime::counters::{H1Connection, H1Stream};
use crate::server::handle::Handle;
use crate::server::idle::{self, Extra, Key, Lease, Place, count_use};
use crate::server::mux::Server;
use crate::server::reuse::{self, Demand, Found};
use crate::server::state::Operational;
use crate::server::{destination, millis, tls};
use crate::trace::check::event;
use crate::trace::{level, session};

mod trace;

/// What one run has to say, recorded as C records it: possibly more than once.
pub trait Recorder {
    /// Takes a result with the code and what came with it.
    fn record(&mut self, status: Status, description: &[u8], code: i32);
}

thread_local! {
    /// A check of the thread has taken a connection of reverse HTTP, after
    /// which `errno` is no longer what start-up left in it.
    static REVERSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Where the connection of the check stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Connecting,
    Handshake,
    Up,
}

/// Why the connection failed.
#[derive(Debug, Default, Clone, Copy)]
struct Fault {
    /// `conn_err_code_str()`
    code: Option<&'static str>,
    errno: Option<i32>,
}

/// `conn_set_errno()`
fn code_of(errno: i32) -> &'static str {
    match errno {
        libc::ECONNREFUSED => "ECONNREFUSED returned by OS",
        libc::ECONNRESET => "ECONNRESET returned by OS",
        libc::EHOSTUNREACH | libc::ENETUNREACH => "ENETUNREACH returned by OS",
        libc::ENOMEM => "ENOMEM returned by OS",
        libc::EBADF => "EBADF returned by OS",
        libc::EFAULT => "EFAULT returned by OS",
        libc::EINVAL => "EINVAL returned by OS",
        libc::ENOTCONN => "ENCONN returned by OS",
        libc::ENOTSOCK => "ENSOCK returned by OS",
        libc::ENOBUFS => "ENOBUFS returned by OS",
        libc::EPIPE => "EPIPE returned by OS",
        _ => "General socket error",
    }
}

/// What a check over HTTP/2 knows of the failure of its connection.
fn mux_fault(stream: Option<&Handle>) -> Fault {
    let Some(Handle::H2(stream)) = stream else {
        return Fault::default();
    };
    let Some(code) = stream.connection_error() else {
        return Fault::default();
    };
    let errno = [libc::ECONNRESET, libc::EPIPE, libc::ECONNREFUSED]
        .into_iter()
        .find(|&e| hap_net::ErrorCode::from_errno(e) == code);
    Fault {
        code: Some(code.text()),
        errno,
    }
}

/// The address of the internet which `address` and `port` name.
fn inet(address: &Address, port: u16) -> Option<SocketAddr> {
    match address {
        Address::V4(ip) => Some(SocketAddr::new((*ip).into(), port)),
        Address::V6(ip) => Some(SocketAddr::new((*ip).into(), port)),
        _ => None,
    }
}

/// Whether it names a host of its own.
fn usable(address: &Address) -> bool {
    match address {
        Address::Unresolved(_) => false,
        _ => address.ip().is_none_or(|ip| !ip.is_unspecified()),
    }
}

/// What a handshake which TLS refused, with `error`, is for the check.
fn tls_fault(error: Option<&rustls::Error>) -> Fault {
    // The name sent, or that of `verifyhost`.
    let code = match error.and_then(hap_tls::client::name_mismatch) {
        Some(true) => "Server presented an SSL certificate different from the expected one",
        Some(false) => "Server presented an SSL certificate different from the configured one",
        None => "SSL handshake failure",
    };
    Fault {
        code: Some(code),
        errno: None,
    }
}

/// `strerror()`
pub(crate) fn strerror(errno: i32) -> String {
    let mut text = io::Error::from_raw_os_error(errno).to_string();
    if let Some(at) = text.rfind(" (os error ") {
        text.truncate(at);
    }
    text
}

impl Fault {
    fn of(error: &io::Error) -> Fault {
        let errno = error.raw_os_error();
        // An error of TLS behind the handshake, such as the server's alert
        // (`CO_ER_SSL_FATAL`).
        let tls = error
            .get_ref()
            .is_some_and(|inner| inner.is::<rustls::Error>());
        Fault {
            code: match errno {
                Some(errno) => Some(code_of(errno)),
                None => tls.then_some("SSL fatal error"),
            },
            errno,
        }
    }

    /// The text of the error, with `step` behind it.
    fn message(self, step: &[u8]) -> Vec<u8> {
        let mut text = match (self.code, self.errno) {
            (Some(code), Some(errno)) => format!("{code} ({})", strerror(errno)),
            (Some(code), None) => code.to_string(),
            (None, Some(errno)) => strerror(errno),
            (None, None) => String::new(),
        }
        .into_bytes();
        text.extend_from_slice(step);
        text
    }
}

/// How a step ends the run, or not.
enum Flow {
    Next,
    /// The run is over: the result is recorded.
    Stop,
    /// Go back to this step, to read more.
    Again(usize),
}

pub struct Run<'a, R: Recorder> {
    shared: &'a Arc<Shared>,
    check: &'a ServerCheck,
    rules: &'a Ruleset,
    pub ctx: CheckContext<'a>,
    recorder: R,
    connection: Option<Transport>,
    /// In its place for one which goes among those of the server afterwards
    /// (`check-reuse-pool`).
    lease: Option<Box<Lease>>,
    /// Of a connection with a multiplexer which no lease counts.
    mux: Option<load::Mux>,
    /// The request of an HTTP/1 connection which others may have carried.
    h1_stream: Option<H1Stream>,
    /// The request sent on it would leave it open.
    keeps: bool,
    /// In its place for a check over HTTP/2, and the stream of the request.
    h2: Option<(Rc<Server>, Option<Handle>)>,
    /// The connection of `h2` is one of the server's, and its stream has not
    /// been used yet.
    pooled: bool,
    fresh: bool,
    /// The connection of `h2` speaks FastCGI.
    check_over_fcgi: bool,
    /// The connection was over QUIC and is no HTTP check's: it carries
    /// nothing, and is up once its handshake is over.
    quic: bool,
    /// Ends the connection of `h2` if it speaks HTTP/3 and serves the check
    /// alone.
    hangup: Option<quic::Hangup>,
    stage: Stage,
    /// The connection is encrypted.
    secure: bool,
    /// Traced, over TLS and not HTTP, whose multiplexer reads for itself: the
    /// server's ticket has yet to come, which wakes C's check once more.
    ticket: Option<Box<hap_tls::client::Connect>>,
    deadline: Instant,
    /// The step under way, which messages name.
    at: Option<usize>,
    code: i32,
    /// The first result which says something.
    pub result: Option<Outcome>,
    /// The response of an HTTP check as far as it has come.
    parser: Option<Parser>,
    unparsed: Vec<u8>,
    invalid: bool,
    /// What the request sent says of its stream, and how much of the answer
    /// has been taken, both for `show errors`.
    asked: u32,
    taken: usize,
    /// Nothing has been read since the last send or connect.
    must_read: bool,
    /// Where an agent check goes.
    agent: Option<agent::Target>,
    /// What broke the connection while something had come.
    broken: Option<Fault>,
    /// For the traces: where C's check would stand.
    phase: trace::Phase,
    /// An expect rule has asked for more, and C's next wake says it again.
    again: bool,
    /// The lines written before those of a read which found nothing.
    before: Option<u64>,
    /// For the traces: the result recorded which the server does not have yet.
    pending: Option<Status>,
}

/// What `send-state` tells the server (`httpchk_build_status_header`).
fn state_header(shared: &Shared, backend: usize, server: usize) -> Vec<u8> {
    let proxy = &shared.proxies[backend];
    let state = &shared.states[backend];
    let run = &state.servers[server];
    let check = run.health.snapshot();
    let settings = run.settings();
    let mut out = if !check.enabled {
        "no check".to_string()
    } else if settings.operational != Operational::Stopped {
        let full = check.health == check.rise + check.fall - 1;
        let what = if settings.operational == Operational::Stopping {
            "NOLB"
        } else {
            "UP"
        };
        if full {
            what.to_string()
        } else {
            let now = check.health - check.rise + 1;
            format!("{what} {now}/{}", check.fall)
        }
    } else if check.health != 0 {
        format!("DOWN {}/{}", check.health, check.rise)
    } else {
        "DOWN".to_string()
    };
    let (address, port) = match settings.address {
        Address::V4(ip) => (ip.to_string(), settings.port.to_string()),
        Address::V6(ip) => (
            hap_core::ip::format_ip(ip.into()),
            settings.port.to_string(),
        ),
        _ => (String::new(), String::new()),
    };
    let node = shared.global.node.as_deref().unwrap_or(&shared.hostname);
    let weight = state.balancer.weight(server, settings.weight);
    let queued = state.balancer.load().queued(server);
    let backend_streams = state.current.load(Ordering::Relaxed);
    let sessions = run.current.load(Ordering::Relaxed);
    out.push_str(&format!(
        "; address={address}; port={port}; name={}/{}; node={}; weight={weight}/{}; \
         scur={sessions}/{}; qcur={queued}",
        String::from_utf8_lossy(&proxy.name),
        String::from_utf8_lossy(&proxy.servers[server].name),
        String::from_utf8_lossy(node),
        state.balancer.total_weight(),
        backend_streams.saturating_sub(state.balancer.load().backend_queued()),
    ));
    let slow = run.settings().warming;
    if let Some(warming) = slow {
        let ratio = warming.percent().max(1);
        out.push_str(&format!("; throttle={ratio}%"));
    }
    out.into_bytes()
}

impl<'a, R: Recorder> Run<'a, R> {
    pub fn new(
        check: &'a ServerCheck,
        rules: &'a Ruleset,
        ctx: CheckContext<'a>,
        recorder: R,
    ) -> Run<'a, R> {
        Run {
            shared: ctx.shared,
            check,
            rules,
            ctx,
            recorder,
            connection: None,
            lease: None,
            mux: None,
            h1_stream: None,
            keeps: false,
            h2: None,
            pooled: false,
            fresh: false,
            check_over_fcgi: false,
            quic: false,
            hangup: None,
            stage: Stage::Connecting,
            secure: false,
            ticket: None,
            deadline: Instant::now(),
            at: None,
            code: 0,
            result: None,
            parser: None,
            unparsed: Vec::new(),
            invalid: false,
            must_read: true,
            agent: None,
            broken: None,
            asked: 0,
            taken: 0,
            phase: trace::Phase::default(),
            again: false,
            before: None,
            pending: None,
        }
    }

    /// This is the run of the agent check, which goes to `to`.
    pub fn for_agent(mut self, to: agent::Target) -> Run<'a, R> {
        self.agent = Some(to);
        self
    }

    fn record(&mut self, status: Status, description: &[u8]) {
        if let Some(outcome) = status.outcome() {
            self.result = Some(outcome);
        }
        self.devel(
            event::RUN,
            "src/check.c:458",
            "set_server_check_status",
            "in",
        );
        if status.outcome().is_some() && self.tracing() {
            self.pending = Some(status);
        }
        self.recorder.record(status, description, self.code);
    }

    fn backend(&self) -> &'a hap_config::proxy::Proxy {
        &self.shared.proxies[self.ctx.backend]
    }

    fn http(&self) -> bool {
        self.rules.protocol == Protocol::Http
    }

    /// The first step at `from` or later which talks to the server.
    fn talking(&self, from: usize) -> Option<usize> {
        let steps = &self.rules.steps;
        (from..steps.len())
            .find(|&i| !matches!(steps[i].action, Action::Variable(_) | Action::Comment(_)))
    }

    /// Where in a `tcp-check` ruleset a connection failed.
    fn step_text(&self) -> Vec<u8> {
        if self.rules.protocol != Protocol::Tcp {
            return Vec::new();
        }
        let step = self.at.map(|at| &self.rules.steps[at]);
        let number = step.map_or(1, |step| {
            let implicit = matches!(&step.action, Action::Connect(c) if c.implicit);
            expect::step_id(step, implicit)
        });
        let Some(step) = step.filter(|_| number != 0) else {
            return b" at initial connection step of tcp-check".to_vec();
        };
        let mut text = format!(" at step {number} of tcp-check").into_bytes();
        match &step.action {
            Action::Connect(connect) if connect.port != 0 => {
                text.extend_from_slice(format!(" (connect port {})", connect.port).as_bytes());
            }
            Action::Connect(_) => text.extend_from_slice(b" (connect)"),
            Action::Expect(rule) => describe(&mut text, &rule.matcher),
            Action::Send(_) => text.extend_from_slice(b" (send)"),
            _ => {}
        }
        if let Some(comment) = &step.comment {
            text.extend_from_slice(b" comment: '");
            text.extend_from_slice(comment);
            text.push(b'\'');
        }
        text
    }

    /// The connection failed, or with `expired` the time ran out
    /// (`chk_report_conn_err`).
    fn failed(&mut self, fault: Fault, expired: bool) {
        if self.result.is_some() {
            return;
        }
        // C takes `errno` after its line, which may have been the first of
        // standard error.
        let written = self.before.take().unwrap_or_else(hap_net::lines_written);
        self.failing(expired);
        let mut fault = fault;
        if !expired && hap_net::first_line_left_enotty(written) {
            fault.errno = Some(libc::ENOTTY);
        }
        let message = fault.message(&self.step_text());
        let status = match (self.stage, expired) {
            (Stage::Connecting, false) => Status::L4Connection,
            (Stage::Connecting, true) => Status::L4Timeout,
            (Stage::Handshake, false) => Status::L6Response,
            (Stage::Handshake, true) => Status::L6Timeout,
            (Stage::Up, false) => Status::SocketError,
            (Stage::Up, true) => {
                let step = self.at.map(|at| &self.rules.steps[at].action);
                match step {
                    Some(Action::Expect(rule)) => {
                        rule.timeout_status.map_or(Status::L7Timeout, Status::from)
                    }
                    _ => Status::L7Timeout,
                }
            }
        };
        self.report_error(|run| run.record(status, &message));
        self.failed_lines(expired);
    }

    fn expired(&mut self) -> Flow {
        self.failed(Fault::default(), true);
        Flow::Stop
    }

    /// Closes the connection as C does: a reset, unless the server has closed
    /// or the step says `linger`.
    fn close(&mut self) {
        self.h1_stream = None;
        if let Some((server, stream)) = self.h2.take() {
            let hangup = self.hangup.take();
            // One of the server's goes on without the stream.
            if !std::mem::take(&mut self.pooled) {
                match hangup {
                    Some(hangup) => hangup.hang_up(),
                    None => server.abort(),
                }
            } else if let Some(Handle::H2(stream)) = &stream {
                // C shuts the writing side only, silently, which says nothing
                // of a stream whose request has gone (`h2_do_shutw`).
                stream.leave_unshut();
            }
            drop(stream);
        }
        self.mux = None;
        if let Some(lease) = self.lease.take()
            && self.reusable()
            && let Some(connection) = self.connection.take()
        {
            idle::keep(self.shared, self.ctx.thread, connection, *lease);
        }
        let full = self.ctx.received.len() >= self.ctx.bufsize();
        if let Some(mut connection) = self.connection.take()
            && !full
        {
            // What did not fit is left, so the close resets.
            connection.drain_before_close();
        }
    }

    /// Whether the HTTP/1 connection of the check may serve another request
    /// once the check has its answer (`h1s_must_shut_conn`, `h1_detach`).
    fn reusable(&self) -> bool {
        use hap_http::h1::MsgFlags;
        let answered = self.parser.as_ref().is_some_and(|parser| {
            let flags = parser.flags().0;
            parser.is_done()
                && !parser.interim_close()
                && flags & MsgFlags::XFER_LEN != 0
                && flags & MsgFlags::CONN_CLO == 0
                && flags & (MsgFlags::VER_11 | MsgFlags::CONN_KAL) != 0
        });
        let switched = self.ctx.response.as_ref().and_then(Message::status_line);
        self.keeps
            && answered
            && switched.is_none_or(|line| line.status != 101)
            && self.unparsed.is_empty()
            && !self.ctx.ended
            && !self.invalid
            && !self.shared.closes(self.ctx.backend)
    }

    /// Whether a `connect` step may take one of the server's connections and
    /// leaves the one it makes to others (`check_reuse` of
    /// `tcpcheck_eval_connect`, `tcpcheck_use_nondefault_connect`).
    fn shares(&self, connect: &Connect) -> bool {
        let server = &self.backend().servers[self.ctx.server];
        let check = &server.settings.check;
        let run = &self.shared.states[self.ctx.backend].servers[self.ctx.server];
        let settings = run.settings();
        let given = |a: Option<&hap_core::addr::ParsedAddr>| {
            a.is_some_and(|a| usable(&a.address) || matches!(a.address, Address::Unix(_)))
        };
        let other_mux = self.check.mux.map(|m| m.name);
        let other_mux = other_mux.is_some_and(|m| server.settings.mux.is_none_or(|s| s.name != m));
        // A transparent server has none of its own.
        let transparent =
            server.map_ports || !usable(&settings.address) && settings.address != Address::Rhttp;
        self.agent.is_none()
            && self.http()
            && self.check.reuse_pool
            && !transparent
            && !other_mux
            && connect.mux.is_none()
            && !given(self.check.address.as_ref())
            && !given(connect.address.as_ref())
            && run.health.lock().port == 0
            && connect.port == 0
            && connect.port_expr.is_none()
            && check.use_ssl == 0
            && self.check.alpn.is_none()
            && connect.alpn.is_none()
            && !self.check.send_proxy
            && !self.check.via_socks4
            && !(connect.send_proxy || connect.tls || connect.linger || connect.via_socks4)
    }

    /// What names the connections a `connect` step would take.
    fn pool_key(&mut self, connect: &Connect) -> Key {
        let run = &self.shared.states[self.ctx.backend].servers[self.ctx.server];
        let (address, port) = destination(&run.settings(), None);
        let tls = connect.tls || (connect.default || connect.implicit) && self.check.tls;
        let name = match &self.check.pool_conn_name {
            Some(name) => Some(name.clone()),
            None if tls => self.server_name(connect),
            None => None,
        };
        Key::new(address, port).with(Extra {
            name: name.filter(|name| !name.is_empty()),
            ..Extra::default()
        })
    }

    /// Takes one of the server's connections for the step, if `http-reuse`
    /// lets a first request have one.
    async fn reuse(&mut self, key: &Key) -> Option<Flow> {
        let shared = self.shared;
        let place = Place {
            backend: self.ctx.backend,
            server: self.ctx.server,
        };
        let demand = Demand {
            place,
            key,
            thread: self.ctx.thread,
            first: true,
            unlooked: true,
        };
        let inet = |address: Option<hap_sample::logformat::LogAddress>| match address {
            Some(hap_sample::logformat::LogAddress::Ip(at)) => Some(at),
            _ => None,
        };
        let (addresses, tls) = match reuse::for_check(shared, demand).await? {
            Found::Single(transport, lease) => {
                let found = (lease.log_addresses, lease.tls.clone());
                let h1_back = &shared.states[self.ctx.backend].h1_back;
                self.h1_stream = Some(H1Stream::new(h1_back));
                self.connection = Some(transport);
                self.lease = Some(lease);
                found
            }
            Found::Stream(handle) => {
                let server = handle.server().clone();
                let found = (handle.log_addresses(), handle.tls());
                // Another may still be making the connection.
                let ready = timeout_at(self.deadline, server.established()).await;
                self.check_over_fcgi = matches!(*handle, Handle::Fcgi(_));
                self.h2 = Some((server, Some(*handle)));
                (self.pooled, self.fresh) = (true, true);
                match ready {
                    Ok(true) => {}
                    Ok(false) => {
                        self.failed(Fault::default(), false);
                        return Some(Flow::Stop);
                    }
                    Err(_) => return Some(self.expired()),
                }
                found
            }
        };
        if key.address == Address::Rhttp {
            REVERSED.set(true);
        }
        self.ctx.set_local(inet(addresses.0));
        self.ctx.peer = inet(addresses.1);
        self.secure = tls.is_some();
        self.ctx.server_tls = tls.map(|tls| Box::new((*tls).clone()));
        self.stage = Stage::Up;
        self.ctx.connected = true;
        if let Some(limit) = millis(self.backend().timeouts.check) {
            self.deadline = Instant::now() + limit;
        }
        Some(Flow::Next)
    }

    /// Counts a handshake of the check among those of its server: a check
    /// takes no session over (`CO_FL_SSL_NO_CACHED_INFO`).
    fn count_handshake(&self, done: bool) {
        let (backend, server) = (self.ctx.backend, self.ctx.server);
        tls::count_handshake(self.shared, backend, server, done.then_some(false));
    }

    /// The server's port for a `connect` step.
    fn port(&mut self, connect: &Connect, server_port: u16) -> u16 {
        let settings = &self.backend().servers[self.ctx.server].settings;
        let inet = |address: Option<&hap_core::addr::ParsedAddr>| {
            address
                .filter(|a| a.address.ip().is_some_and(|ip| !ip.is_unspecified()))
                .map_or(0, |a| a.port as u16)
        };
        if connect.port != 0 {
            return connect.port;
        }
        if let Some(to) = &self.agent {
            return match to.port {
                0 => server_port,
                port => port,
            };
        }
        if let Some(expr) = &connect.port_expr
            && let Some(sample) =
                expr.fetch_as(opt::DIR_REQ | opt::FINAL, SmpType::Sint, &mut self.ctx)
            && let Data::Sint(port) = sample.data
            && port as u16 != 0
        {
            return port as u16;
        }
        let checked = self.shared.states[self.ctx.backend].servers[self.ctx.server]
            .health
            .lock()
            .port;
        [
            inet(connect.address.as_ref()),
            checked,
            inet(settings.check.address.as_ref()),
        ]
        .into_iter()
        .find(|&port| port != 0)
        .unwrap_or(server_port)
    }

    /// The server name of a `connect` step with TLS.
    fn server_name(&mut self, connect: &Connect) -> Option<Vec<u8>> {
        if let Some(name) = &connect.sni {
            return Some(name.clone());
        }
        if connect.default
            && let Some(name) = &self.check.sni
        {
            return Some(name.clone());
        }
        let server = &self.backend().servers[self.ctx.server];
        if server.settings.ssl.no_check_auto_sni {
            return None;
        }
        // The `Host` header of the request, without its port.
        let format = connect.sni_format.as_ref()?;
        let size = self.ctx.bufsize();
        let mut name = format.render(&mut self.ctx, size);
        if let Some(at) = name.iter().rposition(|&c| c == b':' || c == b']')
            && name[at] == b':'
        {
            name.truncate(at);
        }
        (!name.is_empty()).then_some(name)
    }

    /// The PROXY protocol header of a check's own connection.
    fn proxy_header(&mut self) -> Vec<u8> {
        let server = &self.backend().servers[self.ctx.server];
        let options = server.settings.proxy_protocol;
        let addresses = self.ctx.local().zip(self.ctx.peer);
        let limit = self.ctx.bufsize();
        let header = if !options.contains(ProxyProtocol::V2) {
            hap_net::make_proxy_v1(addresses, limit)
        } else {
            let values: Vec<(u8, Option<Vec<u8>>)> = server
                .settings
                .tlvs
                .iter()
                .map(|tlv| {
                    let format = tlv.compiled.as_deref();
                    (tlv.id, format.map(|f| f.render(&mut self.ctx, limit)))
                })
                .collect();
            let custom: Vec<(u8, Option<&[u8]>)> = values
                .iter()
                .map(|(id, value)| (*id, value.as_deref()))
                .collect();
            hap_net::make_proxy_v2(
                &ProxyV2 {
                    // Our own connections are `LOCAL` ones.
                    addresses: addresses.filter(|_| self.shared.global.pp2_never_send_local),
                    custom: &custom,
                    crc32c: options.contains(ProxyProtocol::CRC32C),
                    ssl: options.contains(ProxyProtocol::SSL).then(SslTlv::default),
                    ..ProxyV2::default()
                },
                limit,
            )
        };
        header.unwrap_or_default()
    }

    /// Runs a `connect` step: the connection, the PROXY header and TLS.
    /// Sends the request as a new stream of the check's connection.
    async fn send_h2(&mut self, parts: request::Parts) -> Flow {
        let deadline = self.deadline;
        let max_headers = self.shared.client_parser.max_headers;
        let Some((server, stream)) = &mut self.h2 else {
            return Flow::Stop;
        };
        // The stream before has had its answer. One which a connection taken
        // from the server came with is still to be used.
        if !std::mem::take(&mut self.fresh) {
            *stream = None;
        }
        let thread = self.ctx.thread;
        let capacity = self.shared.message_capacity();
        let fcgi = self.check_over_fcgi;
        let mut message = if fcgi {
            parts.message_as_given(capacity)
        } else {
            parts.message(capacity)
        };
        if stream.is_none() {
            *stream = server.attach(thread);
        }
        let sent = match (stream.as_ref(), &mut message) {
            (Some(handle), Some(message)) => {
                if let Handle::Fcgi(request) = handle {
                    // There is no client: the parameters tell of the
                    // connection to the server.
                    request.describe(crate::fcgi::Client {
                        source: None,
                        destination: self.ctx.peer,
                        https: false,
                        check: true,
                    });
                }
                let send = async {
                    handle.send_head(message, None, max_headers, None).await?;
                    handle.send_body(message, false, max_headers, None).await
                };
                match timeout_at(deadline, send).await {
                    Ok(result) => result.is_ok(),
                    Err(_) => return self.expired(),
                }
            }
            _ => false,
        };
        if sent {
            Flow::Next
        } else {
            let fault = mux_fault(stream.as_ref());
            self.failed(fault, false);
            Flow::Stop
        }
    }

    /// Waits for more of the response of a check over HTTP/2.
    async fn receive_h2(&mut self) -> Result<(), Flow> {
        let deadline = self.deadline;
        let Some((_, Some(stream))) = &self.h2 else {
            return Err(Flow::Stop);
        };
        let Some(message) = &mut self.ctx.response else {
            return Err(Flow::Stop);
        };
        if self.ctx.ended || message.free_data() == 0 {
            sleep_until(deadline).await;
            return Err(self.expired());
        }
        if timeout_at(deadline, stream.readable()).await.is_err() {
            return Err(self.expired());
        }
        match stream.take(message, false, usize::MAX) {
            Taken::Invalid => {
                self.invalid = true;
                if let Some(invalid) = stream.take_invalid() {
                    use crate::cli::errors;
                    errors::capture(
                        self.shared,
                        &errors::Report {
                            response: true,
                            proxy: self.ctx.backend,
                            // C's mux of FastCGI finds no stream behind
                            // a check.
                            other: errors::Other::BareCheck,
                            server: Some(self.ctx.server),
                            source: None,
                            data: &invalid.data,
                            head: invalid.head,
                            at: invalid.error.at,
                            mux: errors::Mux::Fcgi {
                                connection: invalid.connection,
                                stream: invalid.stream,
                            },
                        },
                    );
                }
            }
            Taken::Failed => self.ctx.ended = true,
            Taken::Something | Taken::Nothing => {}
        }
        self.ctx.ended |= stream.complete();
        if (self.ctx.ended || self.invalid) && message.is_empty() && !self.invalid {
            let fault = mux_fault(Some(stream));
            self.failed(fault, false);
            return Err(Flow::Stop);
        }
        Ok(())
    }

    async fn connect(&mut self, at: usize, connect: &'a Connect) -> Flow {
        if self.connection.is_some() || self.h2.is_some() {
            self.closes_first();
        }
        self.proto(
            event::EVAL | event::CONNECT,
            "src/tcpcheck.c:2934",
            "eval connect rule",
        );
        self.devel(
            event::CONNECT,
            "src/tcpcheck.c:1673",
            "tcpcheck_eval_connect",
            "entering",
        );
        // Between two connections of an HTTP check the first is closed in
        // good order.
        if self.http()
            && !(self.lease.is_some() && self.reusable())
            && let Some(connection) = &mut self.connection
        {
            connection.set_linger_risk(false);
        }
        self.close();
        self.quic = false;
        let shared = self.shared;
        let proxy = self.backend();
        let server = &proxy.servers[self.ctx.server];
        let run = &shared.states[self.ctx.backend].servers[self.ctx.server];
        let settings = run.settings();
        self.stage = Stage::Connecting;
        self.secure = false;
        self.ctx.received.clear();
        self.ctx.ended = false;
        (self.ctx.server_tls, self.ctx.connected) = (None, false);
        self.ctx.set_local(None);
        self.ctx.peer = None;
        self.reset_response();
        self.must_read = true;

        let inter = match &self.agent {
            Some(_) => run.agent.lock().inter,
            None => run.health.lock().inter,
        };
        let configured = match &self.agent {
            Some(to) => to.address.as_ref(),
            None => server.settings.check.address.as_ref().map(|a| &a.address),
        };
        let address = [connect.address.as_ref().map(|a| &a.address), configured]
            .into_iter()
            .flatten()
            .find(|a| usable(a))
            .map_or_else(|| destination(&settings, None).0, Address::clone);
        let port = self.port(connect, settings.port);
        // `timeout connect` bounds this only when `timeout check` is there for
        // the rest.
        let mut limit = Duration::from_millis(inter.into());
        let connect_limit = millis(proxy.timeouts.connect);
        if let (Some(_), Some(connect_limit)) = (millis(proxy.timeouts.check), connect_limit) {
            limit = limit.min(connect_limit);
        }
        self.deadline = Instant::now() + limit;

        let pool = self.shares(connect).then(|| self.pool_key(connect));
        if let Some(key) = &pool
            && let Some(flow) = Box::pin(self.reuse(key)).await
        {
            if matches!(flow, Flow::Next) {
                self.state(
                    event::CONNECT,
                    "src/tcpcheck.c:1756",
                    "check performed with connection reuse",
                );
                self.connected_lines();
            }
            return flow;
        }
        // Nothing connects to a server of reverse HTTP: without an address of
        // its own such a check fails on the spot.
        if address == Address::Rhttp {
            self.stage = Stage::Up;
            // C: `errno` is left at this by what ran before, until what
            // carried a connection of the server has set it anew.
            let fault = Fault {
                code: None,
                errno: (!REVERSED.get()).then_some(libc::EINVAL),
            };
            self.failed(fault, false);
            return Flow::Stop;
        }

        let tls = connect.tls || connect.default && self.check.tls;
        let client = tls::check_alpn(server, connect).and_then(|alpn| {
            shared
                .tls
                .servers
                .of_check(self.ctx.backend, self.ctx.server, alpn)
        });
        // The server has been removed, and what it took TLS with is gone:
        // nothing more is sent to it.
        // A unix socket refuses at once, so no connection is ever awaited: C
        // then has one which is up, or with TLS one in its handshake.
        let local = matches!(
            address,
            Address::Unix(_) | Address::Abns(_) | Address::Abnsz(_)
        );
        if tls && client.is_none() && proxy.servers.is_removed(self.ctx.server) {
            return Flow::Stop;
        }
        let name = client.as_ref().and_then(|_| self.server_name(connect));
        let send_proxy = connect.send_proxy || connect.default && self.check.send_proxy;

        let over_quic = self.agent.is_none()
            && (connect.default || connect.implicit)
            && checks::over_quic(server);
        let next = self.talking(at + 1);
        // `via-socks4`, or `check-via-socks4` for a connection which is the
        // server's own.
        let via_socks4 = connect.via_socks4 || connect.default && server.settings.check.via_socks4;
        // A check takes over no address (`conn->src` is none), but connects
        // as the server's traffic does otherwise.
        let state = &shared.states[self.ctx.backend].servers[self.ctx.server];
        let options = ConnectOptions {
            socks4: server.settings.socks4_proxy().filter(|_| via_socks4),
            // The first acknowledgement waits for data, which a check that
            // only connects never sends.
            delay_ack: next.is_none()
                || match &self.agent {
                    Some(to) => to.has_data,
                    None => connect.has_data,
                },
            ..crate::server::connect::of_server(shared, proxy, server, state)
        };
        if over_quic {
            return Box::pin(self.connect_quic(&address, port, &options, client, name, pool)).await;
        }
        // Every connection of a check counts among those of its server when
        // made (`conn_new`); one which is not to be shared is private at once
        // and counts no longer (`conn_set_private`). HTTP/1 has its counts
        // from the start unless a handshake has to say what it speaks.
        let place = Place {
            backend: self.ctx.backend,
            server: self.ctx.server,
        };
        let mut lease = match pool {
            Some(key) => Some(Lease::new(shared, place, key, false)),
            None => {
                drop(count_use(shared, place));
                None
            }
        };
        let offered = tls && tls::check_alpn(server, connect).is_some_and(|a| !a.is_empty());
        let default = connect.default || connect.implicit;
        let named = if offered {
            self.check.mux
        } else {
            connect.mux.or(self.check.mux.filter(|_| default))
        };
        let h1_back = &shared.states[self.ctx.backend].h1_back;
        let http = self.http();
        let meter =
            (http && !offered && named.is_none_or(|m| m.name == "h1")).then(|| match lease {
                Some(_) => H1Connection::new(h1_back),
                None => H1Connection::with_stream(h1_back),
            });
        self.devel(
            event::CONNECT,
            "src/tcpcheck.c:1840",
            "tcpcheck_eval_connect",
            "set port",
        );
        let connecting = match hap_net::connect(&address, port, &options) {
            Ok(connecting) => connecting,
            Err(error) => {
                let written = hap_net::lines_written();
                crate::server::connect::report(shared, proxy, error);
                let first = hap_net::first_line_left_enotty(written);
                // `conn_err_code_str()` and what `errno` was left at.
                let errno = match error.0 {
                    _ if first => Some(libc::ENOTTY),
                    ConnectErrorKind::Socket(errno)
                    | ConnectErrorKind::Refused(errno)
                    | ConnectErrorKind::Bind { errno, .. } => Some(errno).filter(|&e| e != 0),
                    ConnectErrorKind::TimedOut => Some(libc::ETIMEDOUT),
                    _ => None,
                };
                let fault = Fault {
                    code: Some(error.code())
                        .filter(|&c| c != ErrorCode::None)
                        .map(ErrorCode::text),
                    errno,
                };
                if local {
                    self.stage = if tls { Stage::Handshake } else { Stage::Up };
                }
                self.failed(fault, false);
                return Flow::Stop;
            }
        };
        self.ctx.local_is_of(connecting.local_end());
        self.ctx.peer = inet(&address, port);
        let mut connecting = connecting;
        // Where ALPN chooses the multiplexer it is installed with the
        // handshake's end.
        if !offered {
            self.devel(
                event::CONNECT,
                "src/tcpcheck.c:1943",
                "tcpcheck_eval_connect",
                "try to install mux now",
            );
        }
        self.devel(
            event::CONNECT,
            "src/tcpcheck.c:2007",
            "tcpcheck_eval_connect",
            "not connected yet",
        );
        self.connected_lines();
        self.pause();
        let reached = match timeout_at(self.deadline, connecting.reached()).await {
            Ok(Ok(())) => {
                // Through a SOCKS4 proxy the connection itself is made once
                // the proxy is reached.
                if options.socks4.is_some() {
                    self.stage = if tls { Stage::Handshake } else { Stage::Up };
                }
                match timeout_at(self.deadline, connecting.ready()).await {
                    Ok(Ok(())) => Ok(Ok(connecting.into_transport())),
                    Ok(Err(error)) => {
                        // The multiplexer of an HTTP check has read the end of
                        // a proxy which closed, so it gets a FIN.
                        let closed = ConnectErrorKind::Socks4(ErrorCode::Socks4Recv, None);
                        if error.0 == closed && !tls && self.http() {
                            connecting.into_transport().set_linger_risk(false);
                        }
                        Ok(Err(error))
                    }
                    Err(elapsed) => match connecting.take_error() {
                        // What the time's end finds on the socket counts.
                        Some(errno) => {
                            let fault = Fault {
                                code: None,
                                errno: Some(errno),
                            };
                            self.failed(fault, false);
                            return Flow::Stop;
                        }
                        None => Err(elapsed),
                    },
                }
            }
            Ok(Err(error)) => Ok(Err(error)),
            Err(elapsed) => Err(elapsed),
        };
        let mut connection = match reached {
            Ok(Ok(connection)) => connection,
            Ok(Err(error)) => {
                let fault = match error.0 {
                    ConnectErrorKind::Failed(errno) => Fault {
                        code: Some(code_of(errno)),
                        errno: Some(errno),
                    },
                    ConnectErrorKind::Socks4(code, errno) => Fault {
                        code: Some(code.text()),
                        // The multiplexer of an HTTP check has taken the
                        // socket's error before the message is made.
                        errno: errno.filter(|_| tls || !self.http()),
                    },
                    _ => Fault::default(),
                };
                // TLS is begun with the connection in C, and counts the
                // failure as one of its handshake.
                if tls {
                    self.count_handshake(false);
                }
                self.failed(fault, false);
                return Flow::Stop;
            }
            Err(_) => return self.expired(),
        };
        self.resume();
        connection.read_when_ready();
        self.proto(event::EVAL, "src/tcpcheck.c:2882", "resume rule evaluation");
        self.proto(
            event::EVAL | event::CONNECT,
            "src/tcpcheck.c:2934",
            "eval connect rule",
        );
        self.devel(
            event::CONNECT,
            "src/tcpcheck.c:1673",
            "tcpcheck_eval_connect",
            "entering",
        );
        if connect.linger {
            connection.set_linger_risk(false);
        }
        self.stage = Stage::Handshake;
        if send_proxy {
            let header = self.proxy_header();
            match timeout_at(self.deadline, connection.write_all(&header)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    self.failed(Fault::of(&error), false);
                    return Flow::Stop;
                }
                Err(_) => return self.expired(),
            }
        }
        if tls {
            let Some(client) = client else {
                self.failed(Fault::default(), false);
                return Flow::Stop;
            };
            let Some(permit) = shared.tls.connections.take() else {
                let fault = Fault {
                    code: Some("Too many SSL connections"),
                    errno: None,
                };
                self.failed(fault, false);
                return Flow::Stop;
            };
            let mut with = client.connect(crate::runtime::current_thread().index, name.as_deref());
            let keys = Some(Arc::<Keys>::default());
            let config = match &keys {
                Some(keys) => with.logging(keys.clone()),
                None => with.config.clone(),
            };
            let mut transcript = Transcript::default();
            with.offer();
            // With ALPN the multiplexer which would wake for this is not
            // there yet.
            if !offered {
                self.awaits_handshake(at);
            }
            // Boxed, as the other steps which few checks take: every run would
            // make room for them and move it.
            let name = with.name.clone();
            let handshake = Box::pin(connection.connect_tls(config, name, &mut transcript));
            match timeout_at(self.deadline, handshake).await {
                Ok(Ok(())) => {
                    self.count_handshake(true);
                    connection.set_tls_guard(Box::new(permit));
                    self.secure = true;
                    if !offered {
                        self.handshake_ended();
                    }
                    let awaited = self.tracing() && !self.http() && !with.has_new_ticket();
                    self.ticket = awaited.then(|| Box::new(with.clone()));
                    // For the expressions of the rules which follow.
                    self.ctx.server_tls = Some(Box::new(with.data(Handshake {
                        sent: &transcript.sent,
                        received: &transcript.received,
                        connection: connection.tls().map(|c| &**c),
                        keys: keys.as_deref(),
                        keylog: shared.global.ssl.keylog,
                    })));
                }
                Ok(Err(error)) => {
                    // A server which has closed gets a FIN, not a reset.
                    if matches!(error, HandshakeError::Closed { .. }) {
                        connection.set_linger_risk(false);
                    }
                    with.failed();
                    self.count_handshake(false);
                    let fault = match &error {
                        HandshakeError::Tls { error, .. } => tls_fault(Some(error)),
                        _ => tls_fault(None),
                    };
                    self.failed(fault, false);
                    return Flow::Stop;
                }
                Err(_) => return self.expired(),
            }
        }
        self.stage = Stage::Up;
        self.ctx.connected = true;
        // With ALPN the server's choice is known by now, else the step or,
        // for a default one, `check-proto` says.
        let offered = tls::check_alpn(server, connect).is_some_and(|alpn| !alpn.is_empty());
        let mux = if offered {
            self.check.mux
        } else {
            let default = connect.default || connect.implicit;
            connect.mux.or(self.check.mux.filter(|_| default))
        };
        // HTTP over QMux never gets a check through in C, which reports
        // the connection broken (and in clear does not survive it).
        let qmux = match mux {
            Some(mux) => mux.name == "qmux",
            None => offered && connection.tls().and_then(|tls| tls.alpn_protocol()) == Some(b"h3"),
        };
        if qmux && self.http() {
            self.failed(Fault::default(), false);
            return Flow::Stop;
        }
        let h2 = match mux {
            Some(mux) => mux.name == "h2",
            None => offered && backend::negotiated(&connection),
        };
        let fcgi = mux.is_some_and(|mux| mux.name == "fcgi");
        self.check_over_fcgi = fcgi;
        self.mux =
            (lease.is_none() && self.http()).then(|| load::Mux::new(shared, self.ctx.thread));
        if fcgi && self.http() {
            // A backend without an application cannot have the multiplexer.
            self.describe(&mut lease, &mut connection);
            self.pooled = lease.is_some();
            let Some(server) = crate::fcgi::start_check(shared, connection, place, lease) else {
                self.record(Status::SocketError, b"");
                return Flow::Stop;
            };
            self.h2 = Some((server, None));
        } else if h2 && self.http() {
            self.describe(&mut lease, &mut connection);
            self.pooled = lease.is_some();
            let server = backend::start_check(shared, connection, place, lease);
            self.h2 = Some((server, None));
        } else {
            self.describe(&mut lease, &mut connection);
            if http {
                let meter = meter.or_else(|| {
                    offered.then(|| match lease {
                        Some(_) => H1Connection::new(h1_back),
                        None => H1Connection::with_stream(h1_back),
                    })
                });
                if let Some(meter) = meter {
                    connection.set_meter(Some(meter));
                }
            }
            self.h1_stream = lease.as_ref().map(|_| H1Stream::new(h1_back));
            self.lease = lease.map(Box::new);
            self.connection = Some(connection);
        }
        if let Some(limit) = millis(proxy.timeouts.check) {
            self.deadline = Instant::now() + limit;
        }
        self.connected_lines();
        Flow::Next
    }

    fn connected_lines(&self) {
        self.devel(
            event::CONNECT,
            "src/tcpcheck.c:2023",
            "tcpcheck_eval_connect",
            "leaving",
        );
    }

    /// Writes into the lease of a connection just made what the next to use it
    /// is told of it.
    fn describe(&self, lease: &mut Option<Lease>, connection: &mut Transport) {
        use hap_sample::logformat::LogAddress;
        let Some(lease) = lease else {
            return;
        };
        let ip = |at: Option<SocketAddr>| at.map(LogAddress::Ip);
        lease.log_addresses = (ip(self.ctx.local()), ip(self.ctx.peer));
        lease.tls = self.ctx.server_tls.as_deref().cloned().map(Arc::new);
        lease.probe = Some(connection.probe());
    }

    /// The connection of a `connect` step over QUIC: an HTTP check speaks
    /// HTTP/3 on it, any other has nothing to say after the handshake. With
    /// `pool` it is one of the server's.
    async fn connect_quic(
        &mut self,
        address: &Address,
        port: u16,
        options: &ConnectOptions,
        client: Option<Arc<Client>>,
        name: Option<Vec<u8>>,
        pool: Option<Key>,
    ) -> Flow {
        let shared = self.shared;
        let (Some(client), Some(peer)) = (client, inet(address, port)) else {
            self.failed(Fault::default(), false);
            return Flow::Stop;
        };
        self.stage = Stage::Handshake;
        self.ctx.peer = Some(peer);
        let mut with = client.connect(crate::runtime::current_thread().index, name.as_deref());
        let keys = Some(Arc::<Keys>::default());
        let config = match &keys {
            Some(keys) => with.logging(keys.clone()),
            None => with.config.clone(),
        };
        let server_name = with.name.clone();
        with.offer();
        let dial = quic::Dial {
            shared,
            place: Place {
                backend: self.ctx.backend,
                server: self.ctx.server,
            },
            peer,
            options,
        };
        let handshake = quic::shake(dial, |version, params| {
            rustls::quic::ClientConnection::new(config, version, server_name, params)
        });
        let shaken = match timeout_at(self.deadline, handshake).await {
            Ok(Ok(shaken)) => shaken,
            Ok(Err(broken)) => {
                with.failed();
                let fault = if broken.socket.is_some() {
                    self.stage = Stage::Connecting;
                    Fault {
                        code: Some("General socket error"),
                        errno: None,
                    }
                } else if broken.unreachable {
                    Fault {
                        code: Some("Connection refused"),
                        errno: None,
                    }
                } else if broken.tls.is_some() || broken.alerted {
                    self.count_handshake(false);
                    tls_fault(broken.tls.as_ref())
                } else {
                    // A server which gave the connection up says no more.
                    Fault::default()
                };
                self.failed(fault, false);
                return Flow::Stop;
            }
            Err(_) => return self.expired(),
        };
        let negotiated = shaken.tls().and_then(|t| t.negotiated_cipher_suite());
        if with.unwanted.is_some() && negotiated.map(|s| s.suite()) == with.unwanted {
            with.failed();
            self.count_handshake(false);
            self.failed(tls_fault(None), false);
            return Flow::Stop;
        }
        self.count_handshake(true);
        self.ctx.set_local(shaken.local_address());
        self.ctx.server_tls = Some(Box::new(with.data(Handshake {
            sent: &shaken.transcript.sent,
            received: &shaken.transcript.received,
            connection: shaken.tls(),
            keys: keys.as_deref(),
            keylog: shared.global.ssl.keylog,
        })));
        if self.http() {
            let place = Place {
                backend: self.ctx.backend,
                server: self.ctx.server,
            };
            let private = pool.is_none();
            let key = pool.unwrap_or_else(|| Key::new(address.clone(), port));
            let mut lease = Lease::new(shared, place, key, private);
            lease.log_addresses = (
                self.ctx.local().map(hap_sample::logformat::LogAddress::Ip),
                Some(hap_sample::logformat::LogAddress::Ip(peer)),
            );
            lease.tls = self.ctx.server_tls.as_deref().cloned().map(Arc::new);
            // Its task stays on this thread.
            lease.bound = true;
            let Some((server, hangup)) = shaken.h3_for_check(shared, lease).await else {
                self.failed(Fault::default(), false);
                return Flow::Stop;
            };
            self.h2 = Some((server, None));
            self.pooled = !private;
            self.hangup = Some(hangup);
        } else {
            shaken.close(shared).await;
            self.quic = true;
        }
        (self.stage, self.secure) = (Stage::Up, true);
        self.ctx.connected = true;
        if let Some(limit) = millis(self.backend().timeouts.check) {
            self.deadline = Instant::now() + limit;
        }
        Flow::Next
    }

    fn reset_response(&mut self) {
        self.unparsed.clear();
        self.invalid = false;
        self.parser = None;
        self.ctx.response = None;
    }

    /// What a `send` step writes.
    fn outgoing(&mut self, send: &Send) -> Result<Request, (Status, Vec<u8>)> {
        let at = self.at.unwrap_or_default();
        let number = self.rules.steps[at].index + 1;
        let size = self.ctx.bufsize();
        let bytes = |bytes| Request {
            bytes,
            head: false,
            stream: 0,
            close: false,
            parts: None,
        };
        match send {
            Send::Data(data) if data.len() >= size => Err((
                Status::L7Response,
                format!(
                    "tcp-check send : string too large ({}) for buffer size ({size}) at step \
                     {number}",
                    data.len()
                )
                .into_bytes(),
            )),
            Send::Data(data) => Ok(bytes(data.clone())),
            Send::Format { format, binary } => {
                let text = format.render(&mut self.ctx, size);
                if !binary || text.is_empty() {
                    return Ok(bytes(text));
                }
                expect::parse_hexadecimal(&text)
                    .filter(|b| b.len() <= size)
                    .map(bytes)
                    .ok_or_else(|| {
                        let why = format!(
                            "tcp-check send : failed to build log-format string at step {number}"
                        );
                        (Status::L7Response, why.into_bytes())
                    })
            }
            Send::Http(send) => {
                let state = self
                    .rules
                    .send_state
                    .then(|| state_header(self.shared, self.ctx.backend, self.ctx.server));
                let parts = request::parts(send, state, &mut self.ctx);
                let adjust = self
                    .backend()
                    .options
                    .on
                    .contains(Flags::H1_CASE_ADJUST_BOGUS_SERVER);
                let case = adjust.then(|| &*self.shared.case_map);
                // C: h1_set_srv_conn_mode()
                let mode = self.backend().options.http_mode;
                let closing = matches!(mode, Some(HttpMode::Close | HttpMode::ServerClose));
                let mut request = request::write(&parts, case, closing);
                if request.bytes.len() >= size {
                    let why =
                        format!("tcp-check send : failed to build HTTP request at step {number}");
                    return Err((Status::L7Response, why.into_bytes()));
                }
                request.parts = Some(Box::new(parts));
                Ok(request)
            }
        }
    }

    async fn send(&mut self, send: &Send) -> Flow {
        let events = event::SEND | event::TX_DATA;
        self.proto(
            event::EVAL | event::SEND,
            "src/tcpcheck.c:2944",
            "eval send rule",
        );
        self.devel(
            events,
            "src/tcpcheck.c:2041",
            "tcpcheck_eval_send",
            "entering",
        );
        let flow = self.send_request(send).await;
        self.devel(
            event::SEND,
            "src/tcpcheck.c:2234",
            "tcpcheck_eval_send",
            "leaving",
        );
        flow
    }

    async fn send_request(&mut self, send: &Send) -> Flow {
        let request = match self.outgoing(send) {
            Ok(request) => request,
            Err((status, why)) => {
                self.record(status, &why);
                return Flow::Stop;
            }
        };
        self.ctx.received.clear();
        self.reset_response();
        self.asked = request.stream;
        self.keeps = !request.close;
        self.must_read = true;
        if self.http() {
            let method = if request.head {
                Method::Head
            } else {
                Method::Options
            };
            // What `set http-hardening` says now (`h1s->hdng_chk`).
            let server = &self.backend().servers[self.ctx.server];
            let options = response_options(
                self.shared.server_parser,
                self.backend(),
                server.settings.hardening.as_ref(),
                &self.shared.global,
            );
            self.parser = Some(Parser::response(options, method, None));
            self.ctx.response = Some(Message::new(self.shared.message_capacity()));
        }
        if self.quic {
            self.failed(Fault::default(), false);
            return Flow::Stop;
        }
        if request.parts.is_some() || !request.bytes.is_empty() {
            self.say(
                level::DATA,
                event::SEND | event::TX_DATA,
                "src/tcpcheck.c:2213",
                None,
                "send data",
            );
        }
        if self.h2.is_some() {
            return match request.parts {
                Some(parts) => self.send_h2(*parts).await,
                None => Flow::Stop,
            };
        }
        let deadline = self.deadline;
        let Some(connection) = &mut self.connection else {
            return Flow::Stop;
        };
        match timeout_at(deadline, connection.write_all(&request.bytes)).await {
            Ok(Ok(())) => Flow::Next,
            Ok(Err(error)) => {
                self.failed(Fault::of(&error), false);
                Flow::Stop
            }
            Err(_) => self.expired(),
        }
    }

    /// Waits for more from the server. `Err` ends the run.
    async fn receive(&mut self, again: bool) -> Result<(), Flow> {
        // C reads here what was never made, and dies; this is a failed check.
        if self.quic {
            self.failed(Fault::default(), false);
            return Err(Flow::Stop);
        }
        if self.h2.is_some() {
            return self.receive_h2().await;
        }
        let size = self.ctx.bufsize();
        let have = if self.http() {
            self.unparsed.len()
        } else {
            self.ctx.received.len()
        };
        let Some(connection) = &mut self.connection else {
            return Err(Flow::Stop);
        };
        // Only the time goes on once a rule has asked for more of a server
        // which has said all it will. A rule which follows an end taken
        // earlier is evaluated at once (`SE_FL_EOS` in `tcpcheck_eval_recv`),
        // which the read of that end does here.
        if self.ctx.ended && (again || self.broken.is_some()) || have >= size {
            sleep_until(self.deadline).await;
            return Err(self.expired());
        }
        let block = (size - have).min(16384);
        // Read into as it is: zeroing it was more than the rest of a check.
        let mut got = Vec::with_capacity(block);
        let mut fault = None;
        let ticket = self.ticket.as_deref();
        let woken = {
            let mut reading = pin!(connection.read_buf(&mut got));
            let ticketed = poll_fn(|cx| match reading.as_mut().poll(cx) {
                Poll::Pending if ticket.is_some_and(|with| with.has_new_ticket()) => {
                    Poll::Ready(None)
                }
                read => read.map(Some),
            });
            timeout_at(self.deadline, ticketed).await
        };
        let read = match woken {
            Ok(Some(read)) => Ok(read),
            Err(late) => Err(late),
            // Only the ticket has come.
            Ok(None) => {
                self.ticket = None;
                self.read_lines(false, false, true, true);
                self.pause();
                return Box::pin(self.receive(again)).await;
            }
        };
        match read {
            Err(_) => return Err(self.expired()),
            Ok(Ok(0)) => {
                connection.set_linger_risk(false);
                self.ctx.ended = true;
            }
            Ok(Ok(count)) => {
                // C reads once where a read comes back short, and again where
                // it has filled its room. TLS gives a record at a time.
                let mut short = count < block && !self.secure;
                while !short && have + got.len() < size {
                    let room = (size - have - got.len()).min(block);
                    match connection.try_append(&mut got, room) {
                        Ok(0) => {
                            self.ctx.ended = true;
                            break;
                        }
                        Ok(n) => short = n < room && !self.secure,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(error) => {
                            fault = Some(Fault::of(&error));
                            break;
                        }
                    }
                }
                // The end behind a short read is taken without another one,
                // where it has been heard of.
                if short && connection.take_heard_end() {
                    self.ctx.ended = true;
                }
            }
            Ok(Err(error)) => fault = Some(Fault::of(&error)),
        }
        // An alert of TLS says nothing of the socket, on which the reset of a
        // server which closed behind it may wait: C names that.
        if let Some(fault) = &mut fault
            && fault.errno.is_none()
            && let Some(error) = connection.take_error()
        {
            fault.errno = error.raw_os_error();
        }
        if fault.is_some() {
            self.ctx.ended = true;
            self.broken = fault;
        }
        let nothing = if self.http() {
            self.parse(&got);
            let response = self.ctx.response.as_ref();
            response.is_none_or(|r| r.is_empty()) && !self.invalid
        } else {
            self.ctx.received.extend_from_slice(&got);
            self.ctx.received.is_empty()
        };
        if self.tracing() {
            // HTTP/1 reads for itself and has the error before the rules
            // run; a raw connection finds it when they read.
            let broken = fault.is_some() && nothing;
            let ended = if self.http() { self.ctx.ended } else { broken };
            self.before = nothing.then(hap_net::lines_written);
            self.read_lines(self.http() && broken, ended, nothing, false);
        }
        // Without anything, a failed connection says why. An HTTP response
        // which stops in its head is a failed connection too.
        if nothing && (fault.is_some() || self.http() && self.ctx.ended) {
            self.failed(fault.unwrap_or_default(), false);
            return Err(Flow::Stop);
        }
        Ok(())
    }

    fn parse(&mut self, got: &[u8]) {
        // An empty buffer starts over.
        if self.unparsed.is_empty() {
            self.taken = 0;
        }
        self.unparsed.extend_from_slice(got);
        let limit = self.shared.message_capacity();
        let (Some(parser), Some(message)) = (&mut self.parser, &mut self.ctx.response) else {
            return;
        };
        if self.invalid {
            return;
        }
        let parsed = parser.parse(&mut self.unparsed, message, limit);
        let (at, error, overtaken) = match &parsed {
            Ok(parsed) => (parsed.capture, None, parsed.overtaken),
            Err(error) => (Some(error.at), Some(*error), error.overtaken),
        };
        self.shared
            .error_count
            .fetch_add(overtaken, Ordering::Relaxed);
        if let Some(at) = at {
            use crate::cli::errors::{self, stream_flags as flag};
            let mut stream = self.asked;
            if error.is_some_and(|error| !error.unmarked) {
                stream |= flag::PARSING_ERROR;
            }
            let in_body = error.is_some_and(|error| error.in_body);
            errors::capture(
                self.shared,
                &errors::Report {
                    response: true,
                    proxy: self.ctx.backend,
                    other: errors::Other::Checks,
                    server: Some(self.ctx.server),
                    source: None,
                    data: &self.unparsed,
                    head: crate::h1::BUFFER_HEADER + self.taken,
                    at,
                    mux: errors::Mux::H1 {
                        stream: errors::response_flags(stream, at.flags, in_body),
                    },
                },
            );
        }
        match parsed {
            Ok(parsed) => {
                self.unparsed.drain(..parsed.consumed);
                self.taken += parsed.consumed;
                if self.ctx.ended {
                    parser.end_of_input(message);
                }
            }
            Err(_) => self.invalid = true,
        }
    }

    /// Whether nothing more will come to the expect rules.
    fn last_read(&self) -> bool {
        let size = self.ctx.bufsize();
        if self.h2.is_some() {
            let response = self.ctx.response.as_ref();
            return self.ctx.ended || response.is_some_and(|m| m.free_data() == 0);
        }
        match &self.parser {
            Some(parser) => {
                let full = self
                    .ctx
                    .response
                    .as_ref()
                    .is_some_and(|m| m.free_data() == 0);
                self.ctx.ended || parser.is_done() || full || self.unparsed.len() >= size
            }
            // What is full will not get more either.
            None => self.ctx.ended || self.ctx.received.len() >= size,
        }
    }

    /// Runs an `expect` step.
    async fn expect(&mut self, at: usize) -> Flow {
        let step = &self.rules.steps[at];
        let Action::Expect(rule) = &step.action else {
            return Flow::Next;
        };
        let again = std::mem::take(&mut self.again);
        if !again {
            self.proto(
                event::EVAL | event::EXPECT,
                "src/tcpcheck.c:2950",
                "eval expect rule",
            );
        }
        if self.must_read {
            if let Err(flow) = self.receive_step(again).await {
                return flow;
            }
            self.must_read = false;
        }
        let about = About {
            step,
            expect: rule,
            protocol: self.rules.protocol,
            last_step: self.talking(at + 1).is_none(),
        };
        let last = self.last_read();
        let what = if self.http() {
            ("src/tcpcheck.c:2369", "tcpcheck_eval_expect_http")
        } else {
            ("src/tcpcheck.c:2689", "tcpcheck_eval_expect")
        };
        let custom = self.rules.protocol == Protocol::Agent;
        let empty = self.ctx.response.as_ref().is_none_or(Message::is_empty);
        let invalid = self.invalid;
        // C does not look at the rule before the response has a head.
        let silent = self.http() && empty && !last && !invalid;
        if !silent {
            self.devel(event::EXPECT, what.0, what.1, "entering");
        }
        let eval = if self.http() {
            self.expect_http(about, last)
        } else {
            expect::raw(about, &mut self.ctx, last, &mut self.code)
        };
        if silent {
        } else if !custom {
            self.expect_lines(&eval, invalid, empty, last);
        } else {
            self.agent_line("src/tcpcheck.c:1371", "entering");
        }
        if custom {
            for (at, message) in std::mem::take(&mut self.ctx.agent_steps) {
                self.agent_line(at, message);
            }
        }
        if let Some((status, message)) = &eval.report {
            self.record(*status, message);
        }
        if custom {
            self.agent_line("src/tcpcheck.c:1586", "leaving");
        }
        let leave = if self.http() {
            "src/tcpcheck.c:2659"
        } else {
            "src/tcpcheck.c:2819"
        };
        if !silent {
            self.devel(event::EXPECT, leave, what.1, "leaving");
        }
        if eval.stop && self.agent.is_some() && self.result.is_none() {
            self.unanswered().await
        } else if eval.stop {
            Flow::Stop
        } else if eval.wait {
            self.must_read = true;
            self.again = true;
            Flow::Again(rule.head)
        } else {
            Flow::Next
        }
    }

    /// `receive`, in the lines of the wake C has for it.
    /// A rule which has asked for more (`again`) has left without a look of
    /// its own at the socket.
    async fn receive_step(&mut self, again: bool) -> Result<(), Flow> {
        if !self.tracing() {
            return self.receive(again).await;
        }
        if !again {
            let events = event::RX_DATA;
            // The connect rule before has asked to be woken by what comes.
            let subscribed = self.at.is_some_and(|at| {
                let before = self.rules.steps[..at].iter().rev();
                let mut talking = before.filter(|step| {
                    !matches!(step.action, Action::Variable(_) | Action::Comment(_))
                });
                matches!(talking.next(), Some(step) if matches!(step.action, Action::Connect(_)))
            });
            // With TLS the handshake has been that.
            let subscribed = subscribed && !self.secure;
            let waiting = if subscribed {
                "src/tcpcheck.c:2283"
            } else {
                "src/tcpcheck.c:2331"
            };
            self.devel(
                events,
                "src/tcpcheck.c:2280",
                "tcpcheck_eval_recv",
                "entering",
            );
            self.devel(
                events,
                waiting,
                "tcpcheck_eval_recv",
                "waiting for response",
            );
            self.devel(
                events,
                "src/tcpcheck.c:2340",
                "tcpcheck_eval_recv",
                "leaving",
            );
        }
        self.pause();
        let h2 = self.h2.is_some();
        let received = self.receive(again).await;
        // Its reading says nothing of what has come.
        if h2 && received.is_ok() {
            self.read_lines(false, false, false, false);
        }
        received
    }

    /// The lines of a wake which has read, `failed` where the connection did.
    fn read_lines(&mut self, failed: bool, ended: bool, nothing: bool, ticket: bool) {
        self.resume();
        // C sees an error of the connection before it looks at the rules.
        if failed {
            return;
        }
        self.proto(event::EVAL, "src/tcpcheck.c:2882", "resume rule evaluation");
        self.proto(
            event::EVAL | event::EXPECT,
            "src/tcpcheck.c:2950",
            "eval expect rule",
        );
        let events = event::RX_DATA;
        self.devel(
            events,
            "src/tcpcheck.c:2280",
            "tcpcheck_eval_recv",
            "entering",
        );
        if nothing && ended {
            // An empty buffer after an error, or HTTP's end of the stream.
            self.error(
                event::RX_DATA | event::RX_ERROR,
                "src/tcpcheck.c:2326",
                "connection error during recv",
            );
        } else if nothing && (self.http() || ticket) {
            self.devel(
                events,
                "src/tcpcheck.c:2331",
                "tcpcheck_eval_recv",
                "waiting for response",
            );
        } else {
            self.say(
                level::DATA,
                events,
                "src/tcpcheck.c:2334",
                None,
                "data received",
            );
        }
        self.devel(
            events,
            "src/tcpcheck.c:2340",
            "tcpcheck_eval_recv",
            "leaving",
        );
    }

    /// What C says of an expect rule it has evaluated.
    fn expect_lines(&self, eval: &Eval, invalid: bool, empty: bool, last: bool) {
        let failed = event::EXPECT | event::ERROR;
        if eval.wait {
            let at = if self.http() {
                "src/tcpcheck.c:2383"
            } else {
                "src/tcpcheck.c:2797"
            };
            let function = if self.http() {
                "tcpcheck_eval_expect_http"
            } else {
                "tcpcheck_eval_expect"
            };
            self.devel(event::EXPECT, at, function, "waiting for more data");
        } else if self.http() {
            if !eval.stop && self.disabled_status() {
                self.state(
                    event::EXPECT,
                    "src/tcpcheck.c:2397",
                    "404 response & disable-404",
                );
            } else if !eval.stop {
                self.state(
                    event::EXPECT,
                    "src/tcpcheck.c:2652",
                    "expect rule succeeded",
                );
            } else {
                if invalid {
                    self.error(failed, "src/tcpcheck.c:2374", "invalid response");
                } else if empty && last {
                    self.error(failed, "src/tcpcheck.c:2381", "empty response received");
                } else {
                    self.state(failed, "src/tcpcheck.c:2648", "expect rule failed");
                }
                self.state(failed, "src/tcpcheck.c:2663", "expect rule failed");
            }
        } else if eval.stop {
            self.state(failed, "src/tcpcheck.c:2809", "expect rule failed");
        } else {
            self.state(
                event::EXPECT,
                "src/tcpcheck.c:2803",
                "expect rule succeeded",
            );
        }
    }

    fn agent_line(&self, at: &'static str, message: &str) {
        self.devel(event::EXPECT, at, "tcpcheck_agent_expect_reply", message);
    }

    fn disabled_status(&self) -> bool {
        self.rules.disable_on_404 && self.code == 404 && self.up()
    }

    /// What is left of a run whose agent has said nothing which gives a
    /// status, such as a line without an end where there was none before: it
    /// lasts until its time is up, unless the connection broke.
    async fn unanswered(&mut self) -> Flow {
        if let Some(fault) = self.broken.take() {
            self.failed(fault, false);
            Flow::Stop
        } else {
            sleep_until(self.deadline).await;
            self.expired()
        }
    }

    fn expect_http(&mut self, about: About<'_>, last: bool) -> Eval {
        let empty = self.ctx.response.as_ref().is_none_or(Message::is_empty);
        if self.invalid {
            let message =
                expect::failure_message(about, &mut self.ctx, false, b"", empty, &mut self.code);
            return Eval::fail(Status::L7Response, message);
        }
        if !empty && self.disabled_by_404() {
            return Eval::next();
        }
        expect::http(about, &mut self.ctx, last, &mut self.code)
    }

    /// Takes the status of the response for the code, and says whether it is
    /// the 404 of a server which is to get no new load
    /// (`http-check disable-on-404`).
    fn disabled_by_404(&mut self) -> bool {
        let line = self.ctx.response.as_ref().and_then(Message::status_line);
        let Some(line) = line else {
            return false;
        };
        self.code = i32::from(line.status);
        self.rules.disable_on_404 && self.code == 404 && self.up()
    }

    fn up(&self) -> bool {
        let state = &self.shared.states[self.ctx.backend];
        state.servers[self.ctx.server].settings().operational != Operational::Stopped
    }

    /// The result of a ruleset whose steps have all passed.
    fn passed(&mut self) {
        if self.at.is_some() {
            self.devel(
                event::EVAL,
                "src/tcpcheck.c:2998",
                "tcpcheck_main",
                "eval tcp-check result",
            );
        }
        let said = self.passed_result();
        let (at, message) = if said {
            (
                "src/tcpcheck.c:3009",
                "tcp-check conditionally passed (disable-404)",
            )
        } else {
            ("src/tcpcheck.c:3035", "tcp-check passed")
        };
        self.proto(event::EVAL, at, message);
    }

    /// Records it, and says whether it was the 404 of `disable-on-404`.
    fn passed_result(&mut self) -> bool {
        let Some(at) = self.at else {
            self.record(Status::L7Ok, b"(tcp-check)");
            return false;
        };
        let step: &Step = &self.rules.steps[at];
        match &step.action {
            Action::Expect(rule) => {
                if self.rules.disable_on_404 && self.code == 404 && self.up() {
                    self.record(Status::L7OkConditional, b"");
                    return true;
                }
                let about = About {
                    step,
                    expect: rule,
                    protocol: self.rules.protocol,
                    last_step: true,
                };
                let message = expect::success_message(about, &mut self.ctx, &mut self.code);
                self.record(rule.ok_status.map_or(Status::L7Ok, Status::from), &message);
            }
            Action::Connect(connect) => {
                let status = if self.secure {
                    Status::L6Ok
                } else {
                    Status::L4Ok
                };
                let message: &[u8] = if connect.implicit {
                    b""
                } else {
                    b"(tcp-check)"
                };
                self.record(status, message);
            }
            _ => self.record(Status::L7Ok, b"(tcp-check)"),
        }
        false
    }

    /// What took the results, once the run is over.
    pub fn recorder(&mut self) -> &mut R {
        &mut self.recorder
    }

    /// Runs the steps and closes the connection. By reference: a future which
    /// holds the run itself holds it twice.
    pub async fn run(&mut self) -> Option<Outcome> {
        // Each run has a session of its own, which `CumConns` counts
        // (`session_new`).
        self.shared.totals.lock().connections += 1;
        let rules = self.rules;
        let mut at = 0;
        let mut stopped = false;
        self.starts();
        // The session of the run (`session_new(&checks_fe, ..)`).
        let session = std::ptr::from_ref(self).addr();
        let traced = move || session::Traced {
            session,
            frontend: usize::MAX,
            listener: 0,
        };
        session::opened(self.shared, traced);
        self.proto(event::EVAL, "src/tcpcheck.c:2910", "start rules evaluation");
        while let Some(step) = rules.steps.get(at) {
            self.code = 0;
            let flow = match &step.action {
                Action::Connect(connect) => {
                    self.at = Some(at);
                    self.connect(at, connect).await
                }
                Action::Send(send) => {
                    self.at = Some(at);
                    self.send(send).await
                }
                Action::Expect(_) => {
                    self.at = Some(at);
                    self.expect(at).await
                }
                Action::Variable(_) => {
                    self.ctx.run_variable(step);
                    Flow::Next
                }
                Action::Comment(_) => Flow::Next,
            };
            match flow {
                Flow::Next => at += 1,
                Flow::Again(head) => at = head,
                Flow::Stop => {
                    stopped = true;
                    break;
                }
            }
        }
        if !stopped {
            self.passed();
        }
        self.ends();
        self.close();
        session::closed(self.shared, traced);
        self.result
    }
}

/// What a `tcp-check` expect rule was waiting for, when its connection failed.
fn describe(text: &mut Vec<u8>, matcher: &hap_config::proxy::checks::Matcher) {
    use hap_config::proxy::checks::Matcher as M;
    let mut quoted = |what: &str, data: &[u8]| {
        text.extend_from_slice(format!(" ({what} '").as_bytes());
        text.extend_from_slice(data);
        text.extend_from_slice(b"')");
    };
    match matcher {
        M::String(data) => quoted("expect string", data),
        M::Binary(data) => {
            let digits: String = data.iter().map(|b| format!("{b:02X}")).collect();
            quoted("expect binary", digits.as_bytes());
        }
        M::Body(data) => quoted("expect HTTP body content", data),
        other => {
            let what: &[u8] = match other {
                M::StringRegex(_) => b" (expect regex)",
                M::BinaryRegex(_) => b" (expect binary regex)",
                M::StringFormat(_) => b" (expect log-format string)",
                M::BinaryFormat(_) => b" (expect log-format binary)",
                M::Status(_) => b" (expect HTTP status codes)",
                M::StatusRegex(_) => b" (expect HTTP status regex)",
                M::Header(_) => b" (expect HTTP header pattern)",
                M::BodyRegex(_) => b" (expect HTTP body regex)",
                M::BodyFormat(_) => b" (expect log-format HTTP body)",
                _ => b" (expect custom function)",
            };
            text.extend_from_slice(what);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fault_says_the_code_and_the_error() {
        let refused = Fault {
            code: Some(code_of(libc::ECONNREFUSED)),
            errno: Some(libc::ECONNREFUSED),
        };
        assert_eq!(
            refused.message(b" at step 1"),
            b"ECONNREFUSED returned by OS (Connection refused) at step 1"
        );
        assert_eq!(Fault::default().message(b" at step 1"), b" at step 1");
    }
}
