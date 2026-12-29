//! When and what a stream or a session logs. C: log.c: strm_log, _sess_log,
//! frontend.c: frontend_accept, http_ana.c: http_wait_for_request,
//! http_wait_for_response

use hap_stick::{EntryRef, Table};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_config::proxy::options::Flags;
use hap_config::proxy::{Caps, Mode, Proxy};
use hap_core::ip::format_ip;
use hap_core::term_events::{Place, TermLog, event};
use hap_core::time::log_date_millis;
use hap_http::message::Message;
use hap_net::ErrorCode;
use hap_sample::Measure;
use hap_sample::logformat::{Counts, Endpoint, LogAddress, LogContext, LogFormat, Timing};
use hap_sample::vars::{VarLimits, VarScopes};
use hap_sample::{
    Addresses, ConnInfo, ConnectionError, Context, LocalTime, Mux, Names, ProxyValue,
};
use hap_tls::connection::ConnectionData;

use super::profile::Event;
use super::{Counted, DoLog, ERR, INFO, Line, Needs, Scratch, Target};
use crate::balance::info::{Asking, proxy_value};
use crate::runtime::Shared;
use crate::session::Session;
use crate::stream::Stream;
use crate::stream::context::tcp_figure;

/// The structured data of the messages the proxy writes itself.
const NO_STRUCTURED_DATA: &[u8] = b"- ";

/// The room of a unique id, with the zero C ends it with (`UNIQUEID_LEN`).
pub(crate) const UNIQUE_ID_SIZE: usize = 128;

pub(crate) fn compiled(
    line: &Option<hap_config::proxy::logging::FormatLine>,
) -> Option<&LogFormat> {
    line.as_ref()?.compiled.as_deref().filter(|f| !f.is_empty())
}

/// Says something about a proxy to its `log` lines (`send_log`), unless it is
/// neither TCP nor HTTP.
pub(crate) fn proxy_event(shared: &Shared, proxy: &Proxy, level: u8, message: impl AsRef<[u8]>) {
    if !matches!(proxy.mode, Mode::Tcp | Mode::Http | Mode::Log) {
        return;
    }
    let Some(at) = shared.proxies.iter().position(|p| std::ptr::eq(p, proxy)) else {
        return;
    };
    let line = [message.as_ref(), b"\n"].concat();
    say(shared, at, level, &line);
}

/// `send_log()` of the proxy at `at`, in whatever mode it is.
pub(crate) fn proxy_line(shared: &Shared, at: usize, level: u8, message: &[u8]) {
    say(shared, at, level, &[message, b"\n"].concat());
}

/// `send_log()` of the `log-forward` section at `at`.
pub(crate) fn forward_line(shared: &Shared, at: usize, level: u8, message: &[u8]) {
    let line = [message, b"\n"].concat();
    shared
        .logs
        .send_forward(at, level, &line, shared.local_time);
}

/// A message of the proxy's own, cut to the longest line.
fn say(shared: &Shared, at: usize, level: u8, message: &[u8]) {
    let cut = message.len().min(shared.logs.size.saturating_sub(1));
    shared.logs.send(
        at,
        level,
        shared.proxies[at].logging.tag.as_deref(),
        &message[..cut],
        NO_STRUCTURED_DATA,
        shared.local_time,
    );
}

/// A stream is there for a connection: without a `log-format` only that is
/// said. False if it cannot be made after all: a fetch of HTTP in the line of
/// `log-steps accept` has made the transaction which `frontend_accept` is about
/// to make.
pub(crate) fn accepted(stream: &mut Stream<'_>) -> bool {
    let shared = stream.shared.clone();
    let at = stream.session.frontend;
    let proxy = &shared.proxies[at];
    if !matches!(proxy.mode, Mode::Tcp | Mode::Http) || !shared.logs.has_targets(at) {
        return true;
    }
    if shared.logs.proxies[at].steps.is_some() {
        if stepped(stream, Step::Accept) != Some(true) {
            return true;
        }
        // There is no transaction yet to have a status or a request, and no
        // room for captured headers yet (C: frontend_accept).
        let without = std::mem::replace(&mut stream.no_status, true);
        let captured = std::mem::take(&mut stream.captured);
        let empty = Message::new(shared.message_capacity());
        let request = std::mem::replace(&mut stream.request, empty);
        stream.record.accepting = true;
        step(stream, Step::Accept, "txn_accept");
        stream.record.accepting = false;
        stream.request = request;
        stream.no_status = without;
        stream.captured = captured;
        return !(stream.record.prefetched.get() && shared.logs.proxies[at].transaction);
    }
    if compiled(&proxy.logging.format).is_some() {
        return true;
    }
    let mode = if proxy.mode == Mode::Http {
        "HTTP"
    } else {
        "TCP"
    };
    let name = &proxy.name;
    let message = match (stream.session.source, stream.session.destination) {
        (Some(from), to) => {
            let (to, port) = match to {
                Some(to) => (format_ip(to.ip()), to.port()),
                None => ("undetermined address".to_string(), 0),
            };
            let from_ip = format_ip(from.ip());
            let head = format!("Connect from {from_ip}:{} to {to}:{port} (", from.port());
            [head.as_bytes(), name, b"/", mode.as_bytes(), b")\n"].concat()
        }
        (None, _) => {
            let head = format!("Connect to unix:{} (", stream.session.listener);
            [head.as_bytes(), name, b"/", mode.as_bytes(), b")\n"].concat()
        }
    };
    say(&shared, at, INFO, &message);
    true
}

/// The steps of `log-steps` which a transaction passes, by their place among
/// the names.
#[derive(Clone, Copy)]
enum Step {
    Accept,
    Request,
    Connect,
    Response,
    Close,
}

/// Whether `log-steps` decides when this stream is logged, and if so whether
/// `at` is one of them.
fn stepped(stream: &Stream<'_>, at: Step) -> Option<bool> {
    let steps = stream.shared.logs.proxies[stream.session.frontend].steps?;
    Some(steps == 0 || steps & (1 << at as u32) != 0)
}

/// Logs the step `at` if `log-steps` names it.
fn step(stream: &mut Stream<'_>, at: Step, origin: &'static str) {
    if stepped(stream, at) == Some(true) {
        let counted = uncounted(stream);
        log(stream, origin);
        (stream.record.bytes_in, stream.record.bytes_out) = counted;
    }
}

/// The request head is accepted: the log of a format which needs nothing
/// more.
pub(crate) fn request_read(stream: &mut Stream<'_>) {
    step(stream, Step::Request, "txn_request");
    let needs = stream.shared.logs.proxies[stream.session.frontend].needs;
    if needs.contains(Needs::REQ) && (needs - Needs::REQ - Needs::INIT).is_empty() {
        log(stream, "txn_request");
        // Also when `dontlog-normal` held it back, nothing is left for the end
        // (C: `logwait` is cleared before the line is asked for).
        stream.record.pending = false;
    }
}

/// The request has been through its rules and is about to go to a server: its
/// unique id, which `unique-id-header` puts into it. False if the header does
/// not fit.
pub(crate) fn request_processed(stream: &mut Stream<'_>) -> bool {
    let shared = stream.shared.clone();
    let proxy = &shared.proxies[stream.session.frontend];
    let Some(id) = unique_id(stream) else {
        return true;
    };
    match &proxy.logging.unique_id_header {
        Some(name) => stream.request.add_header(name, &id, true).is_ok(),
        None => true,
    }
}

/// The response has been through its rules: the log of a format which does not
/// wait for the end.
pub(crate) fn response_read(stream: &mut Stream<'_>) {
    let needs = stream.shared.logs.proxies[stream.session.frontend].needs;
    let now = stepped(stream, Step::Response).unwrap_or(!needs.contains(Needs::BYTES));
    if now {
        // C has not counted the request's bytes yet.
        let sent = std::mem::take(&mut stream.record.bytes_in);
        stream.record.close = stream.record.data;
        stream.record.counted = Counted::ResponseHead;
        log(stream, "txn_response");
        stream.record.counted = Counted::Nothing;
        stream.record.bytes_in = sent;
    }
}

/// A `mode tcp` stream has its server: the log of a format which does not wait
/// for the end.
pub(crate) fn server_connected(stream: &mut Stream<'_>) {
    let needs = stream.shared.logs.proxies[stream.session.frontend].needs;
    if !needs.contains(Needs::BYTES) {
        stream.record.close = stream.record.connect;
        log(stream, "txn_connect");
    }
}

/// Whether the request line is kept for the logs and for `capture.req.*`: with
/// `log-steps` only the step `request` does that (C: `txn->uri`).
pub(crate) fn keeps_request_line(stream: &Stream<'_>) -> bool {
    let needs = stream.shared.logs.proxies[stream.session.frontend].needs;
    stepped(stream, Step::Request).unwrap_or(needs.contains(Needs::REQ))
}

/// Whether the headers of a message are captured: with `log-steps` not once a
/// line has been logged (C: `logwait` is cleared).
pub(crate) fn captures_headers(stream: &Stream<'_>) -> bool {
    stream.record.pending || stepped(stream, Step::Close).is_none()
}

/// The stream has its server, or the applet which answers in its place: the
/// step `connect` of `log-steps`.
pub(crate) fn connect_step(stream: &mut Stream<'_>) {
    if stepped(stream, Step::Connect) == Some(true) {
        stream.record.close = stream.record.connect;
        step(stream, Step::Connect, "txn_connect");
    }
}

/// The end of the stream.
pub(crate) fn stream_ended(stream: &mut Stream<'_>) {
    // A TCP client which sent nothing is not worth a line with
    // `option dontlognull`.
    let null = stream.pipe.is_some()
        && stream.record.bytes_in == 0
        && stream.shared.proxies[stream.session.frontend]
            .options
            .on
            .contains(Flags::DONTLOGNULL);
    // With `log-steps` what was logged before does not matter.
    let due = stepped(stream, Step::Close).unwrap_or(stream.record.pending);
    if due && !null {
        stream.record.close = stream.elapsed();
        stream.record.counted = Counted::All;
        log(stream, "txn_close");
    }
}

/// The line of a `do-log` rule, at its own moment (`do_log_ctx`).
pub(crate) fn rule_log(stream: &mut Stream<'_>, rule: &DoLog<'_>) {
    let shared = stream.shared.clone();
    let at = stream.session.frontend;
    let proxy = &shared.proxies[at];
    let level = match stream.record.level {
        Some(Some(level)) => level,
        Some(None) => return,
        None => INFO,
    };
    let targets = Targets::of(&shared, at, rule);
    if targets.lines().is_empty() {
        return;
    }
    let size = shared.logs.size;
    let counted = uncounted(stream);
    if let Some((timing, _)) = stream.kill.timing.get() {
        timing.account();
    }
    let before = std::mem::replace(&mut stream.record.origin, rule.origin);
    let structured = compiled(&proxy.logging.structured)
        .map(|f| f.render(stream, size))
        .unwrap_or_default();
    let line = compiled(&proxy.logging.format)
        .map(|f| f.render(stream, size))
        .unwrap_or_default();
    let line = Line {
        level,
        tag: proxy.logging.tag.as_deref(),
        message: &line,
        structured: &structured,
    };
    let mut event = Event {
        origin: rule.origin,
        profile: rule.profile.and_then(|name| shared.logs.profile(name)),
        render: &mut |format| format.render(stream, size),
    };
    let local_time = shared.local_time;
    shared
        .logs
        .send_to(targets.lines(), line, local_time, Some(&mut event));
    stream.record.origin = before;
    (stream.record.bytes_in, stream.record.bytes_out) = counted;
}

/// Hides the bytes of both sides, which C counts when the stream ends
/// (`stream_process_counters`), and gives them to be put back.
fn uncounted(stream: &mut Stream<'_>) -> (u64, u64) {
    (
        std::mem::take(&mut stream.record.bytes_in),
        std::mem::take(&mut stream.record.bytes_out),
    )
}

/// Where a `do-log` rule writes: what `to` names, or else the `log` lines of
/// the frontend.
enum Targets<'a> {
    Named(Arc<[Target]>),
    Frontend(&'a [Target]),
}

impl<'a> Targets<'a> {
    fn of(shared: &'a Shared, frontend: usize, rule: &DoLog<'_>) -> Targets<'a> {
        match rule.loggers {
            Some(names) => Targets::Named(shared.logs.rule_targets(rule, names)),
            None => Targets::Frontend(&shared.logs.proxies[frontend].targets),
        }
    }

    fn lines(&self) -> &[Target] {
        match self {
            Targets::Named(lines) => lines,
            Targets::Frontend(lines) => lines,
        }
    }
}

/// `strm_log()`
fn log(stream: &mut Stream<'_>, origin: &'static str) {
    let shared = stream.shared.clone();
    let at = stream.session.frontend;
    let proxy = &shared.proxies[at];
    let format = compiled(&proxy.logging.format);
    // Without `log-steps` it takes a format to get here.
    if format.is_none() && shared.logs.proxies[at].steps.is_none() {
        return;
    }
    let cause = stream.termination[0];
    let failed = !matches!(cause, b'-' | b'L')
        || (cause == b'-' && stream.record.retries > 0)
        || stream.status >= 500;
    let options = proxy.options.on;
    if !failed && options.contains(Flags::DONTLOG_NORMAL) {
        return;
    }
    if !shared.logs.has_targets(at) {
        return;
    }
    let level = match stream.record.level {
        Some(Some(level)) => level,
        Some(None) => {
            stream.record.pending = false;
            return;
        }
        None if failed && options.contains(Flags::LOG_SEPARATE_ERRORS) => ERR,
        None => INFO,
    };
    stream.record.origin = origin;
    if stream.record.answered {
        late_unique_id(stream);
    }
    let size = shared.logs.size;
    let structured = compiled(&proxy.logging.structured)
        .map(|f| render(f, stream, size))
        .unwrap_or_default();
    let room = RENDERED.with(Scratch::take);
    let message = match format {
        Some(format) => render_into(format, stream, size, room),
        None => Vec::new(),
    };
    shared.logs.proxies[at]
        .count
        .fetch_add(1, Ordering::Relaxed);
    let line = Line {
        level,
        tag: proxy.logging.tag.as_deref(),
        message: &message,
        structured: &structured,
    };
    let mut event = Event {
        origin,
        profile: None,
        render: &mut |format| render(format, stream, size),
    };
    let targets = &shared.logs.proxies[at].targets;
    shared
        .logs
        .send_to(targets, line, shared.local_time, Some(&mut event));
    RENDERED.with(|room| room.put(message));
    stream.record.pending = false;
}

/// One line of `strm_log`, which looks for the transaction once, as it begins.
fn render(format: &LogFormat, stream: &mut Stream<'_>, size: usize) -> Vec<u8> {
    let room = Vec::with_capacity(size.min(256));
    render_into(format, stream, size, room)
}

/// [`render`] into the room of `room`.
fn render_into(format: &LogFormat, stream: &mut Stream<'_>, size: usize, room: Vec<u8>) -> Vec<u8> {
    if stream.record.accepting {
        stream.no_status = !stream.record.prefetched.get();
    }
    format.render_into(stream, size, room)
}

thread_local! {
    /// The line of a stream as its format makes it.
    static RENDERED: Scratch = const { Scratch::new() };
}

/// Makes the unique id of the stream from `unique-id-format`, if it was not
/// yet. `None` without the format.
pub(crate) fn unique_id(stream: &mut Stream<'_>) -> Option<Vec<u8>> {
    if stream.record.unique_id.is_none() {
        let shared = stream.shared.clone();
        let proxy = &shared.proxies[stream.session.frontend];
        let format = compiled(&proxy.logging.unique_id)?;
        // A format that names itself gets nothing.
        stream.record.unique_id = Some(Vec::new());
        let id = format.render(stream, UNIQUE_ID_SIZE);
        stream.record.unique_id = Some(id);
    }
    stream.record.unique_id.clone()
}

/// The unique id of a request the proxy answered before it got as far as a
/// server, made when it is logged: the reply has wiped the request, and only
/// what the transaction keeps of it is left, the method if it is a known one.
fn late_unique_id(stream: &mut Stream<'_>) {
    if stream.record.unique_id.is_some() {
        return;
    }
    let wiped = Message::new(stream.shared.message_capacity());
    let request = std::mem::replace(&mut stream.request, wiped);
    unique_id(stream);
    stream.request = request;
}

/// A session which fails before it has a stream (`_sess_log`): the request
/// could not be read, ending as `termination` says, with `status` answered.
/// `received` tells whether anything came.
pub(crate) fn session_error(
    shared: &Shared,
    session: &mut Session,
    status: u16,
    termination: [u8; 2],
    received: bool,
) {
    let code = ErrorCode::None;
    failed_session(
        shared,
        session,
        status,
        termination,
        received,
        code,
        "sess_error",
        None,
        0,
    );
}

/// [`session_error`] of a stream which could not be made (`h2s_new`): the
/// multiplexer has let go of it by then, and does not count it.
pub(crate) fn unmade_stream(shared: &Shared, session: &mut Session) {
    failed_session(
        shared,
        session,
        0,
        *b"PR",
        true,
        ErrorCode::None,
        "sess_error",
        None,
        1,
    );
}

/// [`session_error`] of a multiplexed connection, whose events so far are
/// `mux` (`h2_sess_log_conn`).
pub(crate) fn mux_error(shared: &Shared, session: &mut Session, mux: TermLog, received: bool) {
    let code = ErrorCode::None;
    failed_session(
        shared,
        session,
        0,
        *b"PR",
        received,
        code,
        "sess_error",
        Some(mux),
        0,
    );
}

/// The line of a `do-log` rule which runs before there is a stream
/// (`do_log_ctx` without one).
pub(crate) fn session_rule_log(shared: &Shared, session: &mut Session, rule: &DoLog<'_>) {
    let at = session.frontend;
    let proxy = &shared.proxies[at];
    let targets = Targets::of(shared, at, rule);
    if targets.lines().is_empty() {
        return;
    }
    let size = shared.logs.size;
    let close = crate::clock::since(session.accepted_at).as_millis() as i64;
    let mut context = Failed {
        number: shared.logs.requests.fetch_add(1, Ordering::Relaxed),
        shared,
        session,
        status: 0,
        termination: *b"PR",
        close,
        code: ErrorCode::None,
        origin: rule.origin,
        received: false,
        mux: None,
        unmade: 0,
    };
    let structured = compiled(&proxy.logging.structured)
        .map(|f| f.render(&mut context, size))
        .unwrap_or_default();
    let line = compiled(&proxy.logging.format)
        .map(|f| f.render(&mut context, size))
        .unwrap_or_default();
    let line = Line {
        level: INFO,
        tag: proxy.logging.tag.as_deref(),
        message: &line,
        structured: &structured,
    };
    let mut event = Event {
        origin: rule.origin,
        profile: rule.profile.and_then(|name| shared.logs.profile(name)),
        // Each rendering without a stream takes a number of its own (`sess_build_logline_orig`).
        render: &mut |format| {
            context.number = shared.logs.requests.fetch_add(1, Ordering::Relaxed);
            format.render(&mut context, size)
        },
    };
    let local_time = shared.local_time;
    shared
        .logs
        .send_to(targets.lines(), line, local_time, Some(&mut event));
}

/// What `fc_err` and its siblings give for `code`.
pub(crate) fn connection_error(code: ErrorCode) -> ConnectionError {
    ConnectionError {
        number: code.number(),
        name: code.name(),
        text: code.text(),
    }
}

/// [`session_error`] of a connection with the error `code`.
#[allow(clippy::too_many_arguments)]
fn failed_session(
    shared: &Shared,
    session: &mut Session,
    status: u16,
    termination: [u8; 2],
    received: bool,
    code: ErrorCode,
    origin: &'static str,
    mux: Option<TermLog>,
    unmade: u32,
) {
    let at = session.frontend;
    let proxy = &shared.proxies[at];
    if !received && proxy.options.on.contains(Flags::DONTLOGNULL) {
        return;
    }
    if !shared.logs.has_targets(at) || !proxy.caps.contains(Caps::FE) {
        return;
    }
    let level = if proxy.options.on.contains(Flags::LOG_SEPARATE_ERRORS) {
        ERR
    } else {
        INFO
    };
    let format = compiled(&proxy.logging.error).or_else(|| compiled(&proxy.logging.format));
    let size = shared.logs.size;
    let close = crate::clock::since(session.accepted_at).as_millis() as i64;
    let mut context = Failed {
        number: shared.logs.requests.fetch_add(1, Ordering::Relaxed),
        shared,
        session,
        status,
        termination,
        close,
        code,
        origin,
        received,
        mux,
        unmade,
    };
    let structured = compiled(&proxy.logging.structured)
        .map(|f| f.render(&mut context, size))
        .unwrap_or_default();
    let line = format
        .map(|f| f.render(&mut context, size))
        .unwrap_or_default();
    shared.logs.proxies[at]
        .count
        .fetch_add(1, Ordering::Relaxed);
    let line = Line {
        level,
        tag: proxy.logging.tag.as_deref(),
        message: &line,
        structured: &structured,
    };
    let mut event = Event {
        origin,
        profile: None,
        render: &mut |format| format.render(&mut context, size),
    };
    let targets = &shared.logs.proxies[at].targets;
    shared
        .logs
        .send_to(targets, line, shared.local_time, Some(&mut event));
}

/// The event of the handshake which `code` tells of (`connection.c`).
fn note_handshake(session: &Session, code: ErrorCode) {
    let (place, seen) = match code {
        ErrorCode::None => return,
        // The handshake reads the socket itself.
        ErrorCode::SslEmpty | ErrorCode::SslAbort => (Place::Fd, event::SHUTR),
        ErrorCode::ProxyAbort | ErrorCode::CipAbort => (Place::Handshake, event::TRUNCATED_SHUTR),
        _ => (Place::Handshake, event::TRUNCATED_RCV_ERR),
    };
    if let Some(probe) = &session.probe {
        probe.report(place, false, seen);
    }
}

/// A connection which ends before it is a session: on a header it had to start
/// with, or refused by a `tcp-request session` rule after one, which C has no
/// error code for (`sess_log_embryonic`). `listener` is the name of the `bind`
/// line.
pub(crate) fn handshake_error(
    shared: &Shared,
    session: &mut Session,
    code: ErrorCode,
    // The error of OpenSSL which C prints with a failed handshake.
    detail: Option<&str>,
    listener: Option<&[u8]>,
) {
    note_handshake(session, code);
    let at = session.frontend;
    let proxy = &shared.proxies[at];
    // Nothing was sent, or nothing is wrong: that is what `dontlognull` is
    // about.
    let null = matches!(
        code,
        ErrorCode::None
            | ErrorCode::ProxyEmpty
            | ErrorCode::ProxyAbort
            | ErrorCode::CipEmpty
            | ErrorCode::CipAbort
            | ErrorCode::SslEmpty
            | ErrorCode::SslAbort
    );
    // Without a format of its own a proxy only says who connected
    // (`fe->to_log`).
    let logging = &proxy.logging;
    let formatted = [&logging.format, &logging.error, &logging.structured]
        .into_iter()
        .any(|f| compiled(f).is_some());
    // `log-steps`, also one of `defaults`, is something to log too.
    let formatted = formatted || logging.steps.is_some();
    if null && proxy.options.on.contains(Flags::DONTLOGNULL)
        || !formatted
        || !shared.logs.has_targets(at)
    {
        return;
    }
    if compiled(&proxy.logging.error).is_some() {
        failed_session(
            shared,
            session,
            0,
            *b"PR",
            true,
            code,
            "sess_killed",
            None,
            0,
        );
        return;
    }
    let level = if proxy.options.on.contains(Flags::LOG_SEPARATE_ERRORS) {
        ERR
    } else {
        INFO
    };
    let (seconds, micros) = session.accepted;
    let local = (shared.local_time)(seconds);
    let date = log_date_millis(&local.tm, micros).unwrap_or_default();
    let peer = match session.source {
        Some(from) => format!("{}:{}", format_ip(from.ip()), from.port()),
        None => format!("unix:{}", session.listener),
    };
    let listener = match listener {
        Some(name) => name.to_vec(),
        None => session.listener.to_string().into_bytes(),
    };
    let head = format!("{peer} [{date}] ");
    let tail = match detail {
        Some(detail) => format!(": {} ({detail})\n", code.text()),
        None => format!(": {}\n", code.text()),
    };
    let line = [
        head.as_bytes(),
        &proxy.name,
        b"/",
        &listener,
        tail.as_bytes(),
    ]
    .concat();
    shared.logs.proxies[at]
        .count
        .fetch_add(1, Ordering::Relaxed);
    let cut = line.len().min(shared.logs.size.saturating_sub(1));
    let line = Line {
        level,
        tag: proxy.logging.tag.as_deref(),
        message: &line[..cut],
        structured: NO_STRUCTURED_DATA,
    };
    let targets = &shared.logs.proxies[at].targets;
    let size = shared.logs.size;
    let close = crate::clock::since(session.accepted_at).as_millis() as i64;
    let mut context = Failed {
        number: shared.logs.requests.load(Ordering::Relaxed),
        shared,
        session,
        status: 0,
        termination: *b"PR",
        close,
        code,
        origin: "sess_killed",
        received: false,
        mux: None,
        unmade: 0,
    };
    let mut event = Event {
        origin: "sess_killed",
        profile: None,
        render: &mut |format| format.render(&mut context, size),
    };
    shared
        .logs
        .send_to(targets, line, shared.local_time, Some(&mut event));
}

/// A session without a stream, as its line sees it.
struct Failed<'a> {
    shared: &'a Shared,
    session: &'a mut Session,
    number: u32,
    status: u16,
    termination: [u8; 2],
    close: i64,
    code: ErrorCode,
    origin: &'static str,
    /// Something of a request had arrived.
    received: bool,
    /// The multiplexer's own account, where it keeps one.
    mux: Option<TermLog>,
    /// Streams the multiplexer still counts and C's has destroyed.
    unmade: u32,
}

impl Context for Failed<'_> {
    /// A session which fails before its request has no transaction.
    fn transaction_method(&self) -> Option<Option<&[u8]>> {
        None
    }

    fn glitches(&self, server: bool) -> Option<Option<u32>> {
        // A request which HTTP/1 or HTTP/2 refused had its multiplexer.
        (!server && self.origin == "sess_error")
            .then(|| Some(self.session.glitches.load(Ordering::Relaxed)))
    }

    fn table(&self, name: &[u8]) -> Option<Arc<Table>> {
        self.shared.tables.named(name).cloned()
    }

    fn without_stream(&self) -> bool {
        true
    }

    fn is_local(&self, addr: std::net::IpAddr) -> Option<bool> {
        let listener = self.shared.listeners.get(self.session.socket);
        hap_net::is_local(listener.and_then(|l| l.netns.as_deref()), addr)
    }

    fn listener_connections(&self) -> Option<i64> {
        let listener = self.shared.listeners.get(self.session.socket)?;
        Some(listener.connections.load(Ordering::Relaxed).into())
    }

    fn received_proxy(&self) -> Option<bool> {
        Some(self.session.rcvd_proxy)
    }

    fn saved_syn(&self) -> Option<Vec<u8>> {
        self.session.probe.as_ref()?.saved_syn()
    }

    fn connection_info(&self, server: bool, what: ConnInfo) -> Option<i64> {
        if server || self.origin == "quic-init" {
            return None;
        }
        tcp_figure(self.session.probe.clone()?, what)
    }

    fn mux(&self, server: bool) -> Option<Option<Mux>> {
        // A request which was refused had its multiplexer.
        (!server && self.origin == "sess_error").then(|| {
            self.session.mux.facts().map(|facts| Mux {
                http: facts.http,
                streams: facts.streams.saturating_sub(self.unmade),
                limit: facts.limit,
            })
        })
    }

    /// The backend's own figures take a stream.
    fn proxy_value(&self, name: &[u8], what: ProxyValue) -> Option<i64> {
        use ProxyValue as V;
        if matches!(
            what,
            V::ConnectTimeout
                | V::MaxRetries
                | V::QueueTimeout
                | V::ServerTimeout
                | V::BackendTarpitTimeout
                | V::TunnelTimeout
        ) {
            return None;
        }
        let asking = Asking {
            shared: self.shared,
            backend: self.session.frontend,
            frontend: self.session.frontend,
        };
        proxy_value(asking, name, what)
    }

    fn ticks(&self) -> u32 {
        crate::stick::now(self.shared.clock)
    }

    fn tracked(&self, number: u32) -> Option<&EntryRef> {
        self.session.counters.get(number as usize)
    }

    fn client_is_tls(&self) -> bool {
        crate::tls::on_line(self.shared, self.session)
    }

    fn tls(&self) -> Option<&ConnectionData> {
        self.session.tls.as_deref()
    }

    /// The rules of `quic-initial` run for a datagram, with no connection to
    /// ask.
    fn connection_error(&self) -> Option<ConnectionError> {
        (self.origin != "quic-init").then(|| connection_error(self.code))
    }

    fn connection(&self) -> Addresses {
        if self.origin == "quic-init" {
            return Addresses {
                source: None,
                destination: None,
            };
        }
        self.client()
    }

    /// Without a stream there is the connection, and the mux once a request
    /// was waited for.
    fn term_events(&self) -> Option<[Option<TermLog>; 7]> {
        let socket = self.session.probe.as_ref().map(|p| p.events());
        let eos = socket.is_some_and(|log| log.has(event::SHUTR));
        let reset = socket.is_some_and(|log| log.has(event::RCV_ERR));
        let mux = (self.origin == "sess_error").then(|| {
            if let Some(mux) = self.mux {
                return mux;
            }
            let mut log = TermLog::default();
            let seen = match self.termination[0] {
                b'P' => Some(event::PROTO_ERR),
                b'C' if reset && self.received => Some(event::TRUNCATED_RCV_ERR),
                b'C' if reset => Some(event::RCV_ERR),
                b'C' if eos && self.received => Some(event::TRUNCATED_SHUTR),
                b'C' if eos => Some(event::SHUTR),
                _ => None,
            };
            if let Some(seen) = seen {
                log.report(Place::Mux, false, seen);
            }
            log
        });
        Some([socket, mux, None, None, None, None, None])
    }

    fn debug_event(&mut self, sink: &[u8], line: &[u8]) {
        let logs = &self.shared.logs;
        logs.event(sink, line, self.shared.local_time);
    }

    fn jwt(&self) -> Option<&hap_tls::jose::Jwt> {
        Some(&self.shared.jwt)
    }

    fn bufsize(&self) -> usize {
        self.shared.global.tune.bufsize as usize
    }

    fn large_bufsize(&self) -> usize {
        self.shared.global.tune.bufsize_large as usize
    }

    fn local_time(&self, seconds: i64) -> LocalTime {
        (self.shared.local_time)(seconds)
    }

    fn random(&mut self) -> u32 {
        crate::runtime::random()
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        self.shared.env.get(name)
    }

    fn hostname(&self) -> &[u8] {
        &self.shared.hostname
    }

    fn thread(&self) -> (i64, i64) {
        let thread = self.session.thread;
        (thread.index as i64, thread.group as i64 + 1)
    }

    fn uptime(&self) -> i64 {
        self.shared.started.elapsed().as_secs() as i64
    }

    fn stopping(&self) -> bool {
        self.shared.stopping()
    }

    fn client(&self) -> Addresses {
        Addresses {
            source: self.session.source,
            destination: self.session.destination,
        }
    }

    fn measure(&self, what: Measure) -> Option<i64> {
        self.shared.measure(what)
    }

    fn process_uuid(&self, master: bool) -> Option<&[u8]> {
        if master {
            return self.shared.master_id.as_deref();
        }
        Some(&self.shared.worker_id[..])
    }

    fn names(&self) -> Names<'_> {
        let proxy = &self.shared.proxies[self.session.frontend];
        let name = (proxy.name.as_slice(), i64::from(proxy.uuid));
        Names {
            frontend: Some(name),
            backend: Some(name),
            server: None,
            listener: Some((
                crate::stream::options::listener_name(self.shared, self.session),
                self.session.listener,
            )),
        }
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        Some(self)
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: &mut self.shared.proc_vars.lock(),
            sess: Some(&mut self.session.vars.borrow_mut()),
            txn: None,
            reqres: None,
            check: None,
        };
        f(&mut scopes, &self.shared.var_limits);
    }
}

/// An address of the client's connection; one of a UNIX socket has none.
pub(crate) fn address(of: Option<SocketAddr>) -> Option<LogAddress> {
    Some(of.map_or(LogAddress::Unix, LogAddress::Ip))
}

impl LogContext for Failed<'_> {
    fn frontend_is_ssl(&self) -> bool {
        crate::tls::on_line(self.shared, self.session)
    }

    fn ssl_version(&self) -> Option<&[u8]> {
        self.session.tls.as_ref().map(|t| t.version.as_bytes())
    }

    fn ssl_cipher(&self) -> Option<&[u8]> {
        self.session
            .tls
            .as_ref()
            .map(|t| t.cipher_name().as_bytes())
    }

    fn log_address(&self, end: Endpoint) -> Option<LogAddress> {
        match end {
            Endpoint::Client => address(self.session.source),
            Endpoint::Frontend => address(self.session.destination),
            Endpoint::BackendSource | Endpoint::Server => None,
        }
    }

    fn timing(&self) -> Timing {
        Timing {
            accept: self.session.accepted,
            handshake: self.session.handshake,
            idle: self.session.idle.unwrap_or(0),
            close: self.close,
            ..Timing::default()
        }
    }

    fn counts(&self) -> Counts {
        let at = self.session.frontend;
        Counts {
            connections: self.shared.connections.load(Ordering::Relaxed).into(),
            frontend: self.shared.states[at]
                .connections
                .load(Ordering::Relaxed)
                .into(),
            logs: self.shared.logs.proxies[at].count.load(Ordering::Relaxed),
            request: self.number,
            ..Counts::default()
        }
    }

    fn status(&self) -> i64 {
        self.status.into()
    }

    fn logs_early(&self) -> bool {
        !self.shared.logs.proxies[self.session.frontend]
            .needs
            .contains(Needs::BYTES)
    }

    fn http_backend(&self) -> bool {
        self.shared.proxies[self.session.frontend].mode == Mode::Http
    }

    fn termination(&self) -> [u8; 2] {
        self.termination
    }

    fn log_origin(&self) -> &str {
        self.origin
    }
}
