//! The lines of the source `ssl`, of the handshakes of `bind` lines.
//! C: ssl_trace.c: ssl_trace(), ssl_sock.c: ssl_sock_handshake(),
//! ssl_clienthello.c: ssl_sock_switchctx_cbk()

use std::io::Write as _;
use std::sync::Arc;

use hap_net::{ErrorCode, Step, Watch};

pub(crate) use super::level;
use super::{Context, Place, source, write};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::SSL;

/// `SSL_EV_CONN_*`
pub(crate) mod event {
    pub const NEW: u64 = 1;
    pub const CLOSE: u64 = 1 << 1;
    pub const END: u64 = 1 << 2;
    pub const ERR: u64 = 1 << 3;
    pub const SEND: u64 = 1 << 4;
    pub const SEND_EARLY: u64 = 1 << 5;
    pub const RECV: u64 = 1 << 6;
    pub const RECV_EARLY: u64 = 1 << 7;
    pub const IO_CB: u64 = 1 << 8;
    pub const VERIFY: u64 = 1 << 10;
    pub const HANDSHAKE: u64 = 1 << 9;
    pub const STAPLING: u64 = 1 << 11;
    pub const SWITCHCTX: u64 = 1 << 12;
    pub const CHOOSE_SNI: u64 = 1 << 13;
    pub const SIGALG_EXT: u64 = 1 << 14;
    pub const CIPHERS_EXT: u64 = 1 << 15;
    pub const CURVES_EXT: u64 = 1 << 16;
}

/// C's connection flags while a handshake runs, which no other state here
/// stands for; with the connection's end seen; and what a failure adds.
pub(crate) const HANDSHAKING: u32 = 0x0880_0300;
pub(crate) const BROKEN: u32 = 0x0884_0300;
pub(crate) const ERRED: u32 = 0x0010_0000;
/// Early data is looked for, and has arrived.
pub(crate) const EARLY_HANDSHAKE: u32 = 0x0000_4000;
pub(crate) const EARLY_DATA: u32 = 0x0000_8000;

/// The connection's flags once its handshake is over, and what the peer's end
/// and ours add.
pub(crate) const READY: u32 = 0x0000_0300;
const READ_ENDED: u32 = 0x0004_0000;
const WRITE_SHUT: u32 = 0x0008_0000;
/// What the socket's own failure leaves set besides [`ERRED`].
const GONE: u32 = READ_ENDED | WRITE_SHUT;

/// The lines of what follows a handshake, for the connection `id` of the proxy
/// named `frontend`. C: ssl_sock_io_cb(), ssl_sock_to_buf(),
/// ssl_sock_from_buf(), ssl_sock_shutw(), ssl_sock_close()
///
/// With `in_turn` the handshake's turn of the I/O callback is still to be
/// left, which C does once the multiplexer has had its first read.
pub(crate) fn watch(
    shared: Arc<Shared>,
    back: bool,
    frontend: Vec<u8>,
    id: usize,
    mut flags: u32,
    mut in_turn: bool,
) -> Watch {
    // C's I/O callback runs for who has subscribed: after a read which wanted
    // more than there was.
    let mut subscribed = false;
    // The socket has failed, after which there is no `close_notify` to try.
    let mut broken = false;
    Box::new(move |step| {
        if step == Step::Shutdown && broken {
            return;
        }
        if step == Step::Woken {
            if !std::mem::take(&mut subscribed) {
                return;
            }
        } else {
            subscribed |= matches!(step, Step::Empty | Step::Read { more: true, .. });
        }
        if shared.logs.trace.on(SOURCE) {
            let conn = Conn {
                back,
                frontend: &frontend,
                id,
                flags,
                error: None,
                detail: Detail::None,
            };
            let reads = matches!(
                step,
                Step::Read { .. } | Step::EarlyRead(_) | Step::Empty | Step::Woken
            );
            if in_turn && !reads {
                turn(&shared, conn, true);
                in_turn = false;
            }
            said(&shared, conn, step);
            if std::mem::take(&mut in_turn) {
                turn(&shared, conn, true);
            }
        }
        broken |= step == Step::ReadFailed { tls: false };
        flags |= match step {
            Step::Notified | Step::Ended => READ_ENDED,
            Step::Shutdown => WRITE_SHUT,
            Step::ReadFailed { tls: true } | Step::WriteFailed => ERRED,
            Step::ReadFailed { tls: false } => ERRED | GONE,
            _ => 0,
        };
    })
}

fn said(shared: &Shared, conn: Conn<'_>, step: Step) {
    let say = |level, events, at, function, message, detail, flags| {
        let conn = Conn {
            detail,
            flags,
            ..conn
        };
        let at = (level, events, at, function);
        line(shared, at, conn, message);
    };
    // `TRACE_ENTER()`, `TRACE_LEAVE()` and `TRACE_DEVEL()`
    let developer = |events, at, function, message, detail| {
        let function = Some(function);
        say(
            level::DEVELOPER,
            events,
            at,
            function,
            message,
            detail,
            conn.flags,
        );
    };
    let outer = |events, at, function, message| {
        developer(events, at, function, message, Detail::None);
    };
    let ended = conn.flags | READ_ENDED;
    let recv = event::RECV;
    let to_buf = "ssl_sock_to_buf";
    let enter_read = || outer(recv, "src/ssl_sock.c:7716", to_buf, "entering");
    let want_read = || outer(recv, "src/ssl_sock.c:7871", to_buf, "SSL want read");
    let leave_read = |flags| {
        let at = "src/ssl_sock.c:7897";
        let function = Some(to_buf);
        say(
            level::DEVELOPER,
            recv,
            at,
            function,
            "leaving",
            Detail::None,
            flags,
        );
    };
    let send = event::SEND;
    let from_buf = "ssl_sock_from_buf";
    let enter_write = || outer(send, "src/ssl_sock.c:7938", from_buf, "entering");
    let leave_write = || outer(send, "src/ssl_sock.c:8115", from_buf, "leaving");
    let wrote = |bytes| {
        let at = "src/ssl_sock.c:8062";
        let message = "Post SSL_write success";
        developer(send, at, from_buf, message, Detail::Size(bytes));
    };
    match step {
        Step::Woken => {
            let (events, function) = (event::IO_CB, "ssl_sock_io_cb");
            outer(events, "src/ssl_sock.c:7536", function, "entering");
            outer(events, "src/ssl_sock.c:7698", function, "leaving");
        }
        Step::Read { bytes, more } => {
            enter_read();
            let at = "src/ssl_sock.c:7829";
            let message = "Post SSL_read success";
            developer(recv, at, to_buf, message, Detail::Size(bytes));
            if more {
                want_read();
            }
            leave_read(conn.flags);
        }
        Step::EarlyRead(bytes) => {
            enter_read();
            let events = recv | event::RECV_EARLY;
            let at = "src/ssl_sock.c:7737";
            let detail = Detail::Size(bytes);
            let message = "read early data";
            say(level::STATE, events, at, None, message, detail, conn.flags);
        }
        Step::Empty => {
            enter_read();
            want_read();
            leave_read(conn.flags);
        }
        Step::Notified => {
            enter_read();
            let at = "src/ssl_sock.c:7874";
            let message = "SSL read error (zero return)";
            say(
                level::STATE,
                recv,
                at,
                None,
                message,
                Detail::None,
                conn.flags,
            );
            leave_read(ended);
        }
        Step::Ended => {
            enter_read();
            let at = "src/ssl_sock.c:7886";
            let message = "SSL read error (syscall)";
            say(level::PROTO, recv, at, None, message, Detail::None, ended);
            leave_read(ended);
        }
        Step::ReadFailed { tls } => {
            enter_read();
            // C finds what the socket said noted on the connection, and asks
            // OpenSSL nothing.
            let flags = if tls {
                conn.flags
            } else {
                conn.flags | ERRED | GONE
            };
            if tls {
                let events = recv | event::ERR;
                // `SSL_ERROR_SSL`
                let detail = Detail::Code(1);
                let at = "src/ssl_sock.c:7890";
                let message = "rx fatal error";
                say(level::ERROR, events, at, None, message, detail, flags);
            }
            let at = "src/ssl_sock.c:7910";
            let none = Detail::None;
            say(level::ERROR, recv, at, None, "rx error", none, flags);
            leave_read(flags | ERRED);
        }
        Step::Written(bytes) => {
            enter_write();
            wrote(bytes);
            leave_write();
        }
        Step::EarlyWritten(bytes) => {
            enter_write();
            let events = send | event::SEND_EARLY;
            let at = "src/ssl_sock.c:8019";
            let detail = Detail::Size(bytes);
            let message = "Write early data";
            say(level::PROTO, events, at, None, message, detail, conn.flags);
            wrote(bytes);
            leave_write();
        }
        Step::WriteFailed => {
            enter_write();
            let at = "src/ssl_sock.c:8119";
            say(
                level::ERROR,
                send,
                at,
                None,
                "tx error",
                Detail::None,
                conn.flags,
            );
            leave_write();
        }
        Step::Shutdown => {
            let function = "ssl_sock_shutw";
            outer(event::END, "src/ssl_sock.c:8216", function, "entering");
            outer(event::END, "src/ssl_sock.c:8258", function, "leaving");
        }
        Step::Closed => {
            let function = "ssl_sock_close";
            outer(event::CLOSE, "src/ssl_sock.c:8132", function, "entering");
            outer(event::CLOSE, "src/ssl_sock.c:8206", function, "leaving");
        }
    }
}

/// What the verbosities above `simple` say besides the connection.
#[derive(Clone, Copy)]
pub(crate) enum Detail<'a> {
    None,
    /// What `SSL_get_servername()` and its like answer for the handshake.
    Session(&'a Session<'a>),
    /// The name of the extension.
    Name(&'a [u8]),
    /// What a list of the ClientHello names.
    Value(&'a str),
    /// How many bytes were read or written.
    Size(usize),
    /// What `SSL_get_error()` answers, which an error says at `simple` too.
    Code(u32),
    /// The name looked for and the file of the certificate taken.
    Search(&'a [u8], Option<&'a [u8]>),
}

pub(crate) struct Session<'a> {
    pub server_name: Option<&'a [u8]>,
    pub alpn: &'a [u8],
    pub version: &'a str,
    pub cipher: &'a str,
    pub subject: Option<&'a [u8]>,
}

/// The connection a line is about.
#[derive(Clone, Copy)]
pub(crate) struct Conn<'a> {
    /// The connection to a server: `frontend` is then the backend's name.
    pub back: bool,
    pub frontend: &'a [u8],
    pub id: usize,
    pub flags: u32,
    /// `conn->err_code` and what OpenSSL says, which the lines of an error
    /// print.
    pub error: Option<(ErrorCode, Option<(u32, &'a str)>)>,
    pub detail: Detail<'a>,
}

/// `ssl_sock_io_cb()` begins or ends a turn of a handshake.
pub(crate) fn turn(shared: &Shared, conn: Conn<'_>, leaving: bool) {
    let (at, message) = if leaving {
        ("src/ssl_sock.c:7698", "leaving")
    } else {
        ("src/ssl_sock.c:7536", "entering")
    };
    let conn = Conn {
        detail: Detail::None,
        error: None,
        ..conn
    };
    let at = (level::DEVELOPER, event::IO_CB, at, Some("ssl_sock_io_cb"));
    line(shared, at, conn, message);
}

/// Writes one line. Ask [`super::Tracer::on`] first.
pub(crate) fn line(
    shared: &Shared,
    (level, events, at, function): (usize, u64, &'static str, Option<&'static str>),
    conn: Conn<'_>,
    message: &str,
) {
    let place = Place {
        source: SOURCE,
        level,
        events,
        at,
        function,
    };
    let context = Context {
        connection: conn.id,
        ..Context::default()
    };
    write(shared, &place, &context, |shown, line| {
        line.extend_from_slice(message.as_bytes());
        // Nothing but the message in `clean`.
        if shown.verbosity <= 1 {
            return;
        }
        // The handshake of QUIC has no connection to say it of.
        if conn.id != 0 {
            line.extend_from_slice(if conn.back { b" : [B(" } else { b" : [F(" });
            line.extend_from_slice(conn.frontend);
            let _ = write!(line, ")] conn={:#x}(0x{:08x})", conn.id, conn.flags);
        }
        // `simple` says no more but of an error.
        if shown.verbosity == 2 || (shown.verbosity == 3 && events & event::ERR == 0) {
            return;
        }
        if let Detail::Code(code) = conn.detail {
            let _ = write!(
                line,
                " : ssl_err_code={code} ssl_err_str=\"error:{code:08X}:lib(0)::reason({code})\""
            );
        }
        if shown.verbosity > 3 {
            detail(line, conn.detail);
        }
        if let Some((code, openssl)) = conn.error.filter(|_| conn.id != 0) {
            let _ = write!(
                line,
                " err_code={} err_str=\"{}\"",
                code as u32,
                code.text()
            );
            if let Some((number, text)) = openssl {
                let _ = write!(line, " ssl_err_code={number} ssl_err_str=\"{text}\"");
            }
        }
    });
}

/// A line which C passes no connection to.
pub(crate) fn bare(
    shared: &Shared,
    (level, events, at): (usize, u64, &'static str),
    function: Option<&'static str>,
    message: &str,
) {
    let place = Place {
        source: SOURCE,
        level,
        events,
        at,
        function,
    };
    write(shared, &place, &Context::default(), |_, line| {
        line.extend_from_slice(message.as_bytes());
    });
}

/// The developer and state lines of one handshake.
pub(crate) fn step(
    shared: &Shared,
    conn: Conn<'_>,
    (events, at): (u64, &'static str),
    function: Option<&'static str>,
    message: &str,
) {
    let level = match function {
        Some(_) => level::DEVELOPER,
        None if events & event::ERR != 0 && conn.error.is_some() => level::ERROR,
        None => level::STATE,
    };
    line(shared, (level, events, at, function), conn, message);
}

fn detail(line: &mut Vec<u8>, detail: Detail<'_>) {
    let quoted = |line: &mut Vec<u8>, key: &[u8], value: &[u8]| {
        line.extend_from_slice(key);
        line.extend_from_slice(value);
        line.push(b'"');
    };
    match detail {
        Detail::None | Detail::Code(_) => {}
        Detail::Size(bytes) => {
            let _ = write!(line, " : size={bytes}");
        }
        Detail::Session(s) => {
            line.extend_from_slice(b" servername=");
            line.extend_from_slice(s.server_name.unwrap_or(b"(null)"));
            line.extend_from_slice(b" alpn=");
            line.extend_from_slice(s.alpn);
            let _ = write!(line, " tls_vers={} cipher={}", s.version, s.cipher);
            if let Some(subject) = s.subject {
                quoted(line, b" subject=\"", subject);
            }
        }
        Detail::Name(name) => quoted(line, b" : servername=\"", name),
        Detail::Value(value) => {
            let _ = write!(line, " value={value}");
        }
        Detail::Search(name, file) => {
            quoted(line, b" : servername=\"", name);
            if let Some(file) = file {
                quoted(line, b" crt=\"", file);
            }
        }
    }
}
