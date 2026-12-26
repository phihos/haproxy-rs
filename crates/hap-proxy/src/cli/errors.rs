//! `show errors`: the last message of each direction which each proxy could not
//! take, with what was in the buffer then.
//! C: proxy.c: proxy_capture_error(), cli_io_handler_show_errors();
//! mux_h1.c: h1_capture_bad_message(), h1_show_error_snapshot();
//! mux_fcgi.c: fcgi_strm_capture_bad_message()
//!
//! A proxy holds two captures at most, each of one buffer at most, and a new one
//! takes the place of the old.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::proxy::Caps;
use hap_core::number::atol;
use hap_core::time::log_date_millis;
use hap_http::h1::{MsgFlags, Snapshot};
use parking_lot::Mutex;

use super::command::{Answer, Args, Client, Command, Dump, Reply, error};
use crate::runtime::Shared;

pub(super) const COMMANDS: &[Command] = &[Command::new(
    &["show", "errors"],
    "show errors [<px>] [request|response]   : report last request and/or response errors for \
     each proxy",
    show,
)];

/// `H1S_F_*`, the flags of C's stream of HTTP/1 which mean something here.
pub(crate) mod stream_flags {
    pub const WANT_KAL: u32 = 0x0000_0010;
    pub const WANT_TUN: u32 = 0x0000_0020;
    pub const WANT_CLO: u32 = 0x0000_0040;
    pub const NOT_FIRST: u32 = 0x0000_0080;
    pub const EOM_SENT: u32 = 0x0000_0100;
    pub const PARSING_ERROR: u32 = 0x0000_0800;
    pub const HAVE_SRV_NAME: u32 = 0x0000_2000;
    pub const HAVE_O_CONN: u32 = 0x0000_4000;
    pub const HAVE_WS_KEY: u32 = 0x0000_8000;
    pub const HAVE_CLEN: u32 = 0x0001_0000;
    pub const HAVE_CHNK: u32 = 0x0002_0000;
    pub const BODYLESS_RESP: u32 = 0x0008_0000;
    pub const TX_BLK: u32 = 0x0020_0000;
}

/// The flags of a stream whose response is refused or recorded. A body follows
/// its head in one pass, which has set the mode of the connection by then:
/// `head` is what the head says.
pub(crate) fn response_flags(flags: u32, head: MsgFlags, in_body: bool) -> u32 {
    use stream_flags::{TX_BLK, WANT_CLO, WANT_KAL};
    // Nothing more of a `CONNECT` request is sent before its answer's head.
    let flags = if head.has(MsgFlags::METH_CONNECT) && !in_body {
        flags | TX_BLK
    } else {
        flags
    };
    let ends = !head.has(MsgFlags::XFER_LEN)
        || head.has(MsgFlags::CONN_CLO)
        || !head.has(MsgFlags::VER_11 | MsgFlags::CONN_KAL);
    if in_body && ends && flags & WANT_KAL != 0 {
        flags & !WANT_KAL | WANT_CLO
    } else {
        flags
    }
}

/// `H1C_F_IN_FULL` and `H1C_F_IS_BACK`.
const CONN_IN_FULL: u32 = 0x0000_0020;
const CONN_IS_BACK: u32 = 0x8000_0000;

/// What C keeps of a buffer for the header of its messages and two blocks
/// (`HTX_BUF_OVERHEAD`).
pub(crate) const BUFFER_OVERHEAD: usize = 56;

/// Which multiplexer refused the message, and its flags.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Mux {
    H1 {
        stream: u32,
    },
    /// The flags of the connection and of the stream.
    Fcgi {
        connection: u32,
        stream: u32,
    },
}

/// A message which was refused, or accepted in spite of what is wrong with it,
/// as the multiplexer which read it knows it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Report<'a> {
    /// The message is a server's: the proxy which keeps it is the backend.
    pub response: bool,
    /// The proxy which keeps it.
    pub proxy: usize,
    /// The one at the other end.
    pub other: Other,
    /// The server of the connection.
    pub server: Option<usize>,
    /// The client's address.
    pub source: Option<SocketAddr>,
    /// What was in the buffer.
    pub data: &'a [u8],
    /// Where in the buffer of C the data starts, see [`crate::h1::Reader::head`].
    pub head: usize,
    pub at: Snapshot,
    pub mux: Mux,
}

/// What is at the other end of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Other {
    /// A stream in the making has no backend to show.
    None,
    Proxy(usize),
    /// The frontend C makes up for health checks (`checks_fe`), which have no
    /// client.
    Checks,
    /// A health check as C's mux of FastCGI sees it, which finds no stream.
    BareCheck,
}

/// What a proxy at the other end, or a server, is called.
#[derive(Debug)]
struct Named {
    name: Vec<u8>,
    id: i64,
    backend: bool,
}

#[derive(Debug)]
struct Capture {
    event: u32,
    when: (i64, u32),
    other: Option<Named>,
    server: Option<Named>,
    source: Option<SocketAddr>,
    checks: bool,
    data: Box<[u8]>,
    wraps: usize,
    free: usize,
    at: Snapshot,
    mux: Mux,
}

/// The captures of one proxy (`invalid_req`, `invalid_rep`).
#[derive(Debug, Default)]
pub(crate) struct Captures([Mutex<Option<Box<Capture>>>; 2]);

/// Keeps `report` in place of what the proxy had of that direction.
pub(crate) fn capture(shared: &Shared, report: &Report<'_>) {
    let event = shared.error_count.fetch_add(1, Ordering::Relaxed);
    let size = shared.global.tune.bufsize as usize;
    // C never holds more than this in a buffer.
    let room = size.saturating_sub(BUFFER_OVERHEAD);
    let data = &report.data[..report.data.len().min(room)];
    // C realigns a buffer whose content wraps before it reads a head there.
    let wraps = if report.head + data.len() > size {
        size
    } else {
        size - report.head
    };
    let named = |at: usize| {
        let proxy = &shared.proxies[at];
        Named {
            name: proxy.name.to_vec(),
            id: proxy.uuid.into(),
            backend: proxy.caps.contains(Caps::BE),
        }
    };
    let server = report.server.and_then(|at| {
        // A server belongs to the backend: the proxy of a response, the other
        // end of a request.
        let owner = match report.other {
            _ if report.response => Some(report.proxy),
            Other::Proxy(backend) => Some(backend),
            Other::None | Other::Checks | Other::BareCheck => None,
        }?;
        let server = shared.proxies[owner].servers.get(at)?;
        Some(Named {
            name: server.name.to_vec(),
            id: server.id.into(),
            backend: false,
        })
    });
    let capture = Capture {
        event,
        when: crate::session::now(),
        other: match report.other {
            Other::None | Other::BareCheck => None,
            Other::Proxy(at) => Some(named(at)),
            Other::Checks => Some(Named {
                name: b"CHECKS-FE".to_vec(),
                id: -1,
                backend: true,
            }),
        },
        checks: matches!(report.other, Other::Checks | Other::BareCheck),
        server,
        source: report.source,
        data: data.into(),
        wraps,
        free: size - data.len(),
        at: Snapshot {
            position: report.at.position.min(data.len()),
            ..report.at
        },
        mux: report.mux,
    };
    let slot = usize::from(report.response);
    *shared.states[report.proxy].captures.0[slot].lock() = Some(Box::new(capture));
}

impl Capture {
    fn conn_flags(&self, response: bool) -> u32 {
        let back = if response { CONN_IS_BACK } else { 0 };
        let full = self.free <= BUFFER_OVERHEAD;
        back | if full { CONN_IN_FULL } else { 0 }
    }

    /// Everything above the dump of the buffer.
    fn describe(&self, shared: &Shared, proxy: usize, response: bool, out: &mut String) {
        let proxy = &shared.proxies[proxy];
        let local = (shared.local_time)(self.when.0);
        let date = log_date_millis(&local.tm, self.when.1).unwrap_or_default();
        let _ = write!(out, " \n[{date}]");
        let name = String::from_utf8_lossy(&proxy.name);
        let lossy = |n: &Named| String::from_utf8_lossy(&n.name).into_owned();
        if response {
            let (other, id) = self
                .other
                .as_ref()
                .map_or(("<NONE>".into(), -1), |o| (lossy(o), o.id));
            let _ = write!(
                out,
                " backend {name} (#{}): invalid response\n  frontend {other} (#{id})",
                proxy.uuid
            );
        } else {
            let (other, id) = self
                .other
                .as_ref()
                .filter(|o| o.backend)
                .map_or(("<NONE>".into(), -1), |o| (lossy(o), o.id));
            let _ = write!(
                out,
                " frontend {name} (#{}): invalid request\n  backend {other} (#{id})",
                proxy.uuid
            );
        }
        let (server, id) = self
            .server
            .as_ref()
            .map_or(("<NONE>".into(), -1), |s| (lossy(s), s.id));
        // A client on a UNIX socket has no address to print, a check none at
        // all.
        let unix = if self.checks { "" } else { "unix" };
        let (address, port) = self
            .source
            .map_or_else(|| (unix.into(), 0), |s| (s.ip().to_string(), s.port()));
        let _ = writeln!(
            out,
            ", server {server} (#{id}), event #{}, src {address}:{port}\n  buffer starts at 0 \
             (including 0 out), {} free,\n  len {}, wraps at {}, error at position {}",
            self.event,
            self.free,
            self.data.len(),
            self.wraps,
            self.at.position
        );
        let (kind, conn, stream) = match self.mux {
            Mux::H1 { stream } => ("H1", self.conn_flags(response), stream),
            Mux::Fcgi { connection, stream } => ("FCGI", connection, stream),
        };
        let _ = write!(
            out,
            "  {kind} connection flags 0x{conn:08x}, {kind} stream flags 0x{stream:08x}\n  H1 msg \
             state {}({}), H1 msg flags 0x{:08x}\n  H1 chunk len {} bytes, H1 body len {} bytes \
             :\n  \n",
            self.at.state.name(),
            self.at.state as u8,
            self.at.flags.0,
            self.at.curr_len,
            self.at.body_len
        );
    }
}

/// One line of at most 80 bytes of `data` from `at`: its offset, marked with
/// `+` where a line of the data goes on, and the bytes with the others escaped.
/// Returns where the next one starts.
/// C: tools.c: dump_text_line()
fn dump_line(data: &[u8], at: usize, line: &mut usize, out: &mut Vec<u8>) -> usize {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let start = out.len();
    let end = 80;
    let mark = if at == *line { ' ' } else { '+' };
    out.extend_from_slice(format!("  {at:05}{mark} ").as_bytes());
    let mut at = at;
    while let Some(&c) = data.get(at) {
        let used = out.len() - start;
        match c {
            b' '..=b'~' if c != b'\\' => {
                if used > end - 2 {
                    break;
                }
                out.push(c);
            }
            b'\t' | b'\n' | b'\r' | 0x1b | b'\\' => {
                if used > end - 3 {
                    break;
                }
                out.push(b'\\');
                out.push(match c {
                    b'\t' => b't',
                    b'\n' => b'n',
                    b'\r' => b'r',
                    0x1b => b'e',
                    _ => b'\\',
                });
            }
            _ => {
                if used > end - 5 {
                    break;
                }
                out.extend_from_slice(&[
                    b'\\',
                    b'x',
                    HEX[usize::from(c >> 4)],
                    HEX[usize::from(c & 15)],
                ]);
            }
        }
        at += 1;
        if c == b'\n' {
            *line = at;
            break;
        }
    }
    out.push(b'\n');
    at
}

/// How far a dump has come.
struct Listing {
    shared: Arc<Shared>,
    /// Only what concerns the proxy of this number.
    only: Option<i64>,
    /// Which directions are wanted: request, response.
    wanted: [bool; 2],
    proxies: Vec<usize>,
    proxy: usize,
    response: bool,
    /// The capture being dumped, and where in it and in its line.
    under_way: Option<(u32, usize, usize)>,
}

/// About as much as is made before the client has had it.
const PART: usize = 4096;

impl Listing {
    fn part(&mut self, out: &mut Vec<u8>) -> bool {
        let from = out.len();
        while out.len() - from < PART {
            let Some(&proxy) = self.proxies.get(self.proxy) else {
                return false;
            };
            if !self.entry(proxy, out, from) {
                return true;
            }
            self.under_way = None;
            if self.response {
                self.proxy += 1;
            }
            self.response = !self.response;
        }
        true
    }

    /// Dumps of one proxy and direction what is left, or what fits; true once
    /// it is done with.
    fn entry(&mut self, proxy: usize, out: &mut Vec<u8>, from: usize) -> bool {
        if !self.wanted[usize::from(self.response)] {
            return true;
        }
        let slot = self.shared.states[proxy].captures.0[usize::from(self.response)].lock();
        let Some(capture) = slot.as_ref() else {
            // It went with its proxy.
            return true;
        };
        let (event, mut at, mut line) = match self.under_way {
            Some(under_way) => under_way,
            None => {
                let uuid = i64::from(self.shared.proxies[proxy].uuid);
                if let Some(only) = self.only
                    && uuid != only
                    && capture.other.as_ref().is_none_or(|o| o.id != only)
                {
                    return true;
                }
                let mut head = String::new();
                capture.describe(&self.shared, proxy, self.response, &mut head);
                out.extend_from_slice(head.as_bytes());
                (capture.event, 0, 0)
            }
        };
        if capture.event != event {
            out.extend_from_slice(
                b"  WARNING! update detected on this snapshot, dump interrupted. Please \
                  re-check!\n",
            );
            return true;
        }
        while at < capture.data.len() {
            if out.len() - from >= PART {
                self.under_way = Some((event, at, line));
                return false;
            }
            at = dump_line(&capture.data, at, &mut line, out);
        }
        true
    }
}

fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let shared = client.shared.clone();
    let proxies: Vec<usize> = shared
        .proxies
        .live()
        .map(|(at, _)| at)
        .filter(|at| !shared.internal_proxies.contains(at))
        .collect();
    let name = args.get(2);
    let mut only = None;
    if !name.is_empty() {
        let id = shared
            .proxies
            .live()
            .find(|(_, p)| p.name == name)
            .map_or_else(|| i64::from(atol(name) as i32), |(_, p)| i64::from(p.uuid));
        if id == 0 {
            return Ok(error("No such proxy.\n"));
        }
        only = (id >= 0).then_some(id);
    }
    let wanted = match args.get(3) {
        b"request" => [true, false],
        b"response" => [false, true],
        _ => [true, true],
    };
    let (seconds, micros) = crate::session::now();
    let local = (shared.local_time)(seconds);
    let date = log_date_millis(&local.tm, micros).unwrap_or_default();
    let count = shared.error_count.load(Ordering::Relaxed);
    let mut listing = Listing {
        shared,
        only,
        wanted,
        proxies,
        proxy: 0,
        response: false,
        under_way: None,
    };
    let mut header = Some(format!("Total events captured on [{date}] : {count}\n"));
    Ok(Reply::Dump(Dump::new(move |out| {
        if let Some(header) = header.take() {
            out.extend_from_slice(header.as_bytes());
        }
        listing.part(out)
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(data: &[u8]) -> Vec<String> {
        let (mut at, mut line, mut lines) = (0, 0, Vec::new());
        while at < data.len() {
            let mut out = Vec::new();
            at = dump_line(data, at, &mut line, &mut out);
            lines.push(String::from_utf8(out).unwrap());
        }
        lines
    }

    #[test]
    fn lines_end_at_line_feeds_and_eighty_bytes() {
        assert_eq!(
            lines(b"a\t\\\x1b\x00\x80\r\nb"),
            ["  00000  a\\t\\\\\\e\\x00\\x80\\r\\n\n", "  00008  b\n"]
        );
        let long = [b'a'; 100];
        let dumped = lines(&long);
        assert_eq!(dumped[0].len(), 80);
        assert_eq!(dumped[1], format!("  00070+ {}\n", "a".repeat(30)));
        // an escape which does not fit goes to the next line
        let mut escapes = vec![b'a'; 68];
        escapes.push(0);
        assert_eq!(lines(&escapes)[1], "  00068+ \\x00\n");
    }
}
