//! What `-d` writes to standard output about each stream: the connection it
//! came over, the heads of its request and response, and the order in which
//! its two sides closed. The descriptors are those of this process.
//! C: frontend.c, http_ana.c: http_debug_stline(), http_debug_hdr(),
//! stream.c

use std::io::Write as _;
use std::os::fd::AsRawFd as _;

use hap_config::proxy::Caps;
use hap_http::message::{Block, Message};

use super::Stream;

/// A descriptor as C writes it where there may be none.
fn descriptor(fd: Option<i32>) -> u16 {
    fd.map_or(u16::MAX, |fd| fd as u16)
}

fn wanted(stream: &Stream<'_>) -> bool {
    let shared = &stream.shared;
    shared.traces
        && !shared.proxies[stream.session.frontend]
            .caps
            .contains(Caps::INT)
}

/// Lines are written whole, so that those of the threads do not mix. Without a
/// standard output there is nobody to tell.
fn write(line: &[u8]) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(line);
    let _ = out.flush();
}

/// The stream is there for a connection (`frontend_accept`).
pub(crate) fn accepted(stream: &Stream<'_>) {
    if !wanted(stream) {
        return;
    }
    let session = &*stream.session;
    let listening = stream.shared.listeners.get(session.socket).and_then(|l| {
        let socket = l.socket.lock();
        socket.as_ref().map(|s| s.as_raw_fd())
    });
    let from = match session.source {
        Some(address) => format!("{}:{}", address.ip(), address.port()),
        None => format!("unix:{}", session.listener),
    };
    let alpn = session.tls.as_deref().and_then(|t| t.alpn.as_deref());
    let alpn = alpn.map_or(&b"<none>"[..], |name| &name[..name.len().min(15)]);
    let line = [
        format!("{:08x}:", stream.record.number).as_bytes(),
        &stream.shared.proxies[session.frontend].name,
        format!(
            ".accept({:04x})={:04x} from [{from}] ALPN=",
            descriptor(listening),
            descriptor(session.client_fd),
        )
        .as_bytes(),
        alpn,
        b"\n",
    ]
    .concat();
    write(&line);
}

/// `00000001:be.what[0009:000a]`
fn prefix(stream: &Stream<'_>, what: &str) -> Vec<u8> {
    let client = stream.session.client_fd;
    [
        format!("{:08x}:", stream.record.number).as_bytes(),
        &stream.shared.proxies[stream.backend].name,
        format!(".{what}[").as_bytes(),
    ]
    .concat()
    .into_iter()
    .chain(match what {
        // These are `-1` as an int where there is no descriptor.
        "clireq" | "clihdr" | "srvrep" | "srvhdr" => format!(
            "{:04x}:{:04x}]",
            client.map_or(u32::MAX, |fd| u32::from(fd as u16)),
            stream.server_fd.map_or(u32::MAX, |fd| u32::from(fd as u16)),
        )
        .into_bytes(),
        _ => format!(
            "{:04x}:{:04x}]",
            descriptor(client),
            descriptor(stream.server_fd)
        )
        .into_bytes(),
    })
    .collect()
}

/// The start line and the header fields of `message`, as `start` and
/// `fields`.
fn head(stream: &Stream<'_>, message: &Message, start: &str, fields: &str) {
    // C cuts what does not fit into a buffer.
    let room = stream.shared.global.tune.bufsize as usize;
    // The head goes out in one `write`: each one wakes whoever reads them.
    let mut lines = Vec::new();
    let mut fit = |mut line: Vec<u8>| {
        line.truncate(room.saturating_sub(1));
        line.push(b'\n');
        lines.append(&mut line);
    };
    for block in message.blocks() {
        let words = match block {
            Block::Request(line) => [&line.name, &line.uri, &line.version],
            Block::Response(line) => [&line.version, &line.code, &line.reason],
            Block::Header(field) => {
                let mut out = prefix(stream, fields);
                out.extend_from_slice(b": ");
                out.extend_from_slice(&field.name);
                out.extend_from_slice(b": ");
                out.extend_from_slice(&field.value);
                fit(out);
                continue;
            }
            Block::EndOfHeaders => break,
            _ => continue,
        };
        let mut out = prefix(stream, start);
        out.extend_from_slice(b": ");
        out.extend_from_slice(&words.map(|w| w.as_slice()).join(&b' '));
        fit(out);
    }
    write(&lines);
}

/// The request is about to be looked at.
pub(crate) fn request(stream: &Stream<'_>, request: &Message) {
    if wanted(stream) {
        head(stream, request, "clireq", "clihdr");
    }
}

/// The head of the server's response has come.
pub(crate) fn response(stream: &Stream<'_>) {
    if wanted(stream) {
        head(stream, &stream.response, "srvrep", "srvhdr");
    }
}

/// The stream is over. `client_first` says that the client's side was the
/// first to end.
pub(crate) fn ended(stream: &Stream<'_>, client_first: bool) {
    if !wanted(stream) {
        return;
    }
    let close = |what| {
        let mut line = prefix(stream, what);
        line.push(b'\n');
        write(&line);
    };
    let served = stream.server_fd.is_some();
    if client_first {
        close("clicls");
    }
    if served {
        close("srvcls");
    }
    if !client_first {
        close("clicls");
    }
    close("closed");
}
