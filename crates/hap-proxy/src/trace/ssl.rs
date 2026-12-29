//! The lines of the source `ssl`, of the handshakes of `bind` lines.
//! C: ssl_trace.c: ssl_trace(), ssl_sock.c: ssl_sock_handshake(),
//! ssl_clienthello.c: ssl_sock_switchctx_cbk()

use std::io::Write as _;

use hap_net::ErrorCode;

pub(crate) use super::level;
use super::{Context, Place, source, write};
use crate::runtime::Shared;

pub(crate) const SOURCE: usize = source::SSL;

/// `SSL_EV_CONN_*`
pub(crate) mod event {
    pub const NEW: u64 = 1;
    pub const END: u64 = 1 << 2;
    pub const ERR: u64 = 1 << 3;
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
        Detail::None => {}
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
