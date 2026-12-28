//! The case format of HTTP/3 and QPACK, shared by the recorded cases and by the
//! comparison with a harness around the C functions (see `data/record_h3.py`,
//! which describes it). One case per line, and a dump of the outcome.

use hap_http::h1::{Hardening, Options, Violations};
use hap_http::h3::{
    Connection, Counters, Outcome, Settings, Stream, Unsendable, qpack, request_head,
    response_head, trailers,
};
use hap_http::message::{
    BUFFER_HEADER_SIZE, Block, Field, LineFlags, Message, RequestLine, StatusLine,
};
use hap_http::method::Method;
use std::fmt::Write;

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex(data: &[u8]) -> String {
    if data.is_empty() {
        return "-".into();
    }
    data.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn method_number(m: Method) -> u8 {
    match m {
        Method::Options => 0,
        Method::Get => 1,
        Method::Head => 2,
        Method::Post => 3,
        Method::Put => 4,
        Method::Delete => 5,
        Method::Trace => 6,
        Method::Connect => 7,
        Method::Other => 8,
    }
}

fn dump_message(msg: &Message, out: &mut String) {
    let _ = writeln!(out, "eom {}", u8::from(msg.eom()));
    let mut data = Vec::new();
    for block in msg.blocks() {
        if let Block::Data(d) = block {
            data.extend_from_slice(d);
            continue;
        }
        if !data.is_empty() {
            let _ = writeln!(out, "data {}", hex(&std::mem::take(&mut data)));
        }
        let _ = match block {
            Block::Request(l) => writeln!(
                out,
                "sl 0 {:x} {} {} {} {}",
                l.flags.0,
                method_number(l.method),
                hex(&l.name),
                hex(&l.uri),
                hex(&l.version)
            ),
            Block::Response(l) => writeln!(
                out,
                "sl 1 {:x} {} {} {} {}",
                l.flags.0,
                l.status,
                hex(&l.version),
                hex(&l.code),
                hex(&l.reason)
            ),
            Block::Header(f) => writeln!(out, "hdr {} {}", hex(&f.name), hex(&f.value)),
            Block::Trailer(f) => writeln!(out, "tlr {} {}", hex(&f.name), hex(&f.value)),
            Block::EndOfHeaders => writeln!(out, "blk 3"),
            Block::EndOfTrailers => writeln!(out, "blk 6"),
            Block::Data(_) | Block::Tunnel(_) => Ok(()),
        };
    }
    if !data.is_empty() {
        let _ = writeln!(out, "data {}", hex(&data));
    }
}

struct Open {
    id: u64,
    stream: Stream,
    pending: Vec<u8>,
    fin: bool,
    aborted: bool,
    full: bool,
    message: Message,
}

/// The message of `T` cases, from its blocks.
fn message(words: &[&str]) -> Message {
    let mut msg = Message::new(1 << 16);
    for word in words {
        let parts: Vec<&str> = word.split(':').collect();
        let number = |s: &str| u32::from_str_radix(s, 16).expect("flags");
        let block = match parts[0] {
            "Q" => Block::Request(RequestLine {
                flags: LineFlags(number(parts[3])),
                method: Method::from_bytes(&unhex(parts[1])),
                name: unhex(parts[1]).into(),
                uri: unhex(parts[2]).into(),
                version: b"HTTP/1.1".into(),
            }),
            "S" => Block::Response(StatusLine {
                flags: LineFlags(number(parts[2])),
                status: parts[1].parse().expect("status"),
                version: b"HTTP/1.1".into(),
                code: b"200".into(),
                reason: Vec::new().into(),
            }),
            "h" | "t" => {
                let field = Field {
                    name: unhex(parts[1]).to_ascii_lowercase().into(),
                    value: unhex(parts[2]).into(),
                };
                if parts[0] == "h" {
                    Block::Header(field)
                } else {
                    Block::Trailer(field)
                }
            }
            "e" => Block::EndOfHeaders,
            _ => Block::EndOfTrailers,
        };
        // as C, what does not fit is left out
        let _ = msg.push(block);
    }
    msg
}

fn settings(max_headers: usize, buffer_size: usize) -> Settings {
    Settings {
        options: Options {
            max_headers,
            buffer_size,
            ..Options::default()
        },
        max_rewrite: 0,
        relaxed: false,
    }
}

/// `H client hardening accept relaxed max-headers bufsize maxrewrite op...`
fn connection(words: &[&str], out: &mut String) {
    let client = words[0] == "1";
    let number = |i: usize| words[i].parse::<usize>().expect("number");
    let mut settings = settings(number(4), number(5));
    settings.options.hardening = Hardening(u32::from_str_radix(words[1], 16).expect("rules"));
    settings.options.accept = Violations(u32::from_str_radix(words[2], 16).expect("accept"));
    settings.relaxed = words[3] == "1";
    settings.max_rewrite = number(6);
    let capacity = settings.options.buffer_size - BUFFER_HEADER_SIZE;
    let counters = Counters::default();
    let mut h3 = Connection::new(client, settings);
    let mut streams: Vec<Open> = Vec::new();
    for op in &words[7..] {
        let (kind, rest) = op.split_at(1);
        let mut parts = rest.split(':');
        let id: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let at = streams.iter().position(|s| s.id == id);
        match (kind, at) {
            ("o", None) if streams.len() < 16 => {
                let (stream, reset) = h3.open(id);
                let _ = write!(out, "open {id}");
                if let Some(code) = reset {
                    let _ = write!(out, " reset {:x}", code.0);
                }
                out.push('\n');
                streams.push(Open {
                    id,
                    stream,
                    pending: Vec::new(),
                    fin: false,
                    aborted: reset.is_some(),
                    full: false,
                    message: Message::new(capacity),
                });
            }
            ("d", Some(at)) => {
                let s = &mut streams[at];
                s.pending.extend(unhex(parts.next().expect("data")));
                s.fin |= parts.next() == Some("1");
                let _ = writeln!(out, "got {id}");
                let glitches = h3.glitches();
                let mut close = None;
                let mut abort = None;
                let mut first = true;
                while !s.full && (!s.pending.is_empty() || (first && s.fin)) {
                    first = false;
                    if s.aborted {
                        s.pending.clear();
                        break;
                    }
                    let r = h3.receive(&mut s.stream, &s.pending, s.fin, &mut s.message, &counters);
                    if let Outcome::Close(code) = r.outcome {
                        close = Some(code);
                        break;
                    }
                    s.pending.drain(..r.consumed);
                    match r.outcome {
                        Outcome::Head => {
                            if !client {
                                let _ = writeln!(out, "attach {}", u8::from(s.message.eom()));
                                dump_message(&s.message, out);
                                s.message = Message::new(capacity);
                            }
                        }
                        Outcome::More if r.consumed != 0 => {}
                        Outcome::More => break,
                        Outcome::Full => s.full = true,
                        Outcome::Reset(code) => {
                            abort = Some(("reset", code));
                            s.aborted = true;
                        }
                        Outcome::StopReading(code) => {
                            abort = Some(("stop", code));
                            s.aborted = true;
                        }
                        Outcome::Close(_) => break,
                    }
                }
                if s.aborted {
                    s.pending.clear();
                }
                let left = if close.is_some() { 0 } else { s.pending.len() };
                let _ = writeln!(out, "left {left}");
                if let Some(code) = close {
                    let _ = writeln!(out, "close {:x}", code.0);
                }
                if let (None, Some((what, code))) = (close, abort) {
                    let _ = writeln!(out, "{what} {:x}", code.0);
                }
                let _ = writeln!(out, "glitch {}", h3.glitches() - glitches);
                if id.is_multiple_of(4) {
                    let _ = match s.stream.declared_length() {
                        Some(n) => writeln!(out, "clen {n}"),
                        None => writeln!(out, "clen -"),
                    };
                    let (found, fixed) = s.stream.hardening();
                    let _ = writeln!(out, "hdng {:x} {:x}", found.0, fixed.0);
                }
                if close.is_none() && !s.aborted && (!s.message.is_empty() || s.message.eom()) {
                    dump_message(&s.message, out);
                }
                if close.is_some() {
                    break;
                }
            }
            ("h", Some(at)) => {
                let head = message(&["Q:48454144:2f:0", "e"]);
                let _ = request_head(&head, 101, 1000, &mut streams[at].stream);
            }
            ("r", Some(at)) => {
                streams[at].full = false;
                streams[at].message = Message::new(capacity);
            }
            ("s", _) => {
                let _ = match h3.start(10) {
                    Ok(bytes) => writeln!(out, "start {}", hex(&bytes)),
                    Err(code) => writeln!(out, "start {:x}", code.0),
                };
            }
            ("g", _) => {
                let _ = h3.start(10);
                let bytes = h3.goaway().unwrap_or_default();
                let _ = writeln!(out, "goaway {}", hex(&bytes));
            }
            _ => {}
        }
    }
    let _ = write!(out, "counters");
    for value in &counters.values()[..7] {
        let _ = write!(out, " {value}");
    }
    out.push('\n');
}

/// `T kind max-headers room pending drop block...`
fn send(words: &[&str], out: &mut String) {
    let number = |i: usize| words[i].parse::<usize>().expect("number");
    let (max_headers, room) = (number(1), number(2));
    let pending = words[3] == "1";
    let msg = message(&words[5..]);
    if msg.is_empty() {
        return;
    }
    let made = match words[0] {
        "q" => {
            let mut h3 = Connection::new(true, settings(max_headers, 16384));
            request_head(&msg, max_headers, room, &mut h3.open(0).0).map(Some)
        }
        "s" => response_head(&msg, max_headers, room, pending).map(Some),
        _ => trailers(&msg, words[4] == "1", max_headers, room),
    };
    let _ = match made {
        Ok(bytes) => writeln!(out, "out {}", hex(&bytes.unwrap_or_default())),
        // C waits for the buffer to drain; a request is only sent into an
        // empty one
        Err(Unsendable::NoRoom) if pending && words[0] != "q" => writeln!(out, "out -"),
        Err(_) => writeln!(out, "err"),
    };
}

/// `E capacity field...`
fn section(words: &[&str], out: &mut String) {
    let mut section = qpack::Section::new(words[0].parse().expect("capacity"));
    for word in &words[1..] {
        let parts: Vec<&str> = word.split(':').collect();
        let fitted = if parts[0] == "s" {
            section.status(parts[1].parse().expect("status"))
        } else {
            let first = unhex(parts[1]);
            match parts[0] {
                "h" => section.header(&first, &unhex(parts[2])),
                "m" => section.method(Method::from_bytes(&first), &first),
                "c" => section.scheme(&first),
                "a" => section.authority(&first),
                "x" => section.prefix(),
                _ => section.path(&first),
            }
        };
        let _ = writeln!(out, "r {}", u8::from(fitted));
    }
    let _ = writeln!(out, "out {}", hex(section.bytes()));
}

/// `D list scratch section`
fn decode(words: &[&str], out: &mut String) {
    let number = |i: usize| words[i].parse::<usize>().expect("number");
    let data = unhex(words[2]);
    match qpack::decode(&data, number(0), number(1)) {
        Ok(list) => {
            let _ = writeln!(out, "ret {}", list.len());
            for h in list {
                let _ = writeln!(out, "{} {}", hex(h.name.bytes()), hex(&h.value));
            }
        }
        Err(e) => {
            let _ = writeln!(out, "ret -{}", e as i32);
        }
    }
}

pub fn run(line: &str) -> String {
    let words: Vec<&str> = line.split_ascii_whitespace().collect();
    let mut out = String::new();
    match words[0] {
        "H" => connection(&words[1..], &mut out),
        "T" => send(&words[1..], &mut out),
        "E" => section(&words[1..], &mut out),
        _ => decode(&words[1..], &mut out),
    }
    out
}
