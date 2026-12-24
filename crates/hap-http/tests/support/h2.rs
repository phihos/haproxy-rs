//! The case format of HPACK and HTTP/2, shared by the recorded cases and by the
//! comparison with a harness around the C functions (see `data/record_h2.py`).
//! One case per line, and a dump of the outcome.

use hap_http::h1::{Hardening, Options, Violations};
use hap_http::header_list::{Checks, Header, Name, Pseudo, trailers_to_message};
use hap_http::hpack::encode::Block as Encoded;
use hap_http::hpack::{Decoder, huffman};
use hap_http::message::{BUFFER_HEADER_SIZE, Block, Message};
use hap_http::method::Method;
use std::borrow::Cow;
use std::fmt::Write;

pub fn unhex(s: &str) -> Vec<u8> {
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

fn pseudo_number(n: &str) -> Pseudo {
    match n {
        "1" => Pseudo::Authority,
        "2" => Pseudo::Method,
        "3" => Pseudo::Path,
        "4" => Pseudo::Scheme,
        "5" => Pseudo::Status,
        _ => Pseudo::Protocol,
    }
}

/// `name=value` pairs, the name in hex or `#n` for an indexed pseudo-header.
fn header_list(text: &str) -> Vec<Header<'static>> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|pair| {
            let (name, value) = pair.split_once('=').expect("pair");
            let name = match name.strip_prefix('#') {
                Some(n) => Name::Pseudo(pseudo_number(n)),
                None => Name::Literal(Cow::Owned(unhex(name))),
            };
            Header {
                name,
                value: Cow::Owned(unhex(value)),
            }
        })
        .collect()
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

pub fn dump_message(msg: &Message, out: &mut String) {
    let _ = writeln!(out, "eom {}", u8::from(msg.eom()));
    for block in msg.blocks() {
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
            Block::Data(_) | Block::Tunnel(_) => writeln!(out, "blk 4"),
        };
    }
}

/// `D table scratch list block...`
fn decode(words: &mut std::str::SplitAsciiWhitespace<'_>, out: &mut String) {
    let mut number = || words.next().and_then(|w| w.parse().ok()).expect("number");
    let (table, scratch, list): (usize, usize, usize) = (number(), number(), number());
    let mut decoder = Decoder::new(table);
    for block in words {
        let block = unhex(block);
        match decoder.decode(&block, list, scratch) {
            Ok(headers) => {
                let _ = writeln!(out, "ret {}", headers.len() + 1);
                for h in headers {
                    let name = match &h.name {
                        Name::Pseudo(p) => format!("p {}", *p as u8),
                        Name::Literal(n) => format!("n {}", hex(n)),
                    };
                    let _ = writeln!(out, "{name} {}", hex(&h.value));
                }
            }
            Err(e) => {
                let _ = writeln!(out, "ret {}", -(e as i32));
                break;
            }
        }
    }
    let _ = writeln!(out, "used {}", decoder.table().len());
}

/// `Q|S|T rules accept relaxed max-headers bufsize flags length upgrade list`
fn convert(kind: &str, words: &mut std::str::SplitAsciiWhitespace<'_>, out: &mut String) {
    use hap_http::h2;
    let mut word = || words.next().expect("word");
    let rules = u32::from_str_radix(word(), 16).expect("rules");
    let accept = u32::from_str_radix(word(), 16).expect("accept");
    let relaxed = word() == "1";
    let max_headers = word().parse().expect("max");
    let buffer_size: usize = word().parse().expect("size");
    let mut msg_flags = h2::MsgFlags(u32::from_str_radix(word(), 16).expect("flags"));
    let mut body_len = word().parse().expect("length");
    let upgrade = word();
    let upgrade = (upgrade != "~").then(|| unhex(upgrade));
    let list = header_list(word());

    let options = Options {
        accept: Violations(accept),
        hardening: Hardening(rules),
        max_headers,
        buffer_size,
        ..Options::default()
    };
    let mut checks = Checks::new(&options);
    let mut msg = Message::new(buffer_size - BUFFER_HEADER_SIZE);
    let received = match kind {
        "T" => {
            let ret = trailers_to_message(&list, &mut msg, relaxed, &mut checks)
                .map_or_else(|e| e as i32, |()| 0);
            let _ = writeln!(out, "ret {ret}");
            (ret == 0).then_some(None)
        }
        _ => {
            let result = if kind == "Q" {
                h2::request(
                    &list,
                    &mut msg,
                    &mut msg_flags,
                    &mut body_len,
                    relaxed,
                    &mut checks,
                )
            } else {
                h2::response(
                    &list,
                    &mut msg,
                    &mut msg_flags,
                    &mut body_len,
                    upgrade.as_deref(),
                    &mut checks,
                )
            };
            let _ = writeln!(out, "ret {}", if result.is_ok() { 1 } else { -1 });
            result.ok().map(Some)
        }
    };
    match received {
        Some(received) => {
            if let Some(received) = received {
                let _ = writeln!(
                    out,
                    "msgf {:x} len {body_len} perr {}",
                    msg_flags.0,
                    u8::from(received.parsing_error)
                );
            }
            dump_message(&msg, out);
        }
        None => {
            let _ = writeln!(out, "left {}", msg.blocks().count());
        }
    }
    let _ = writeln!(out, "found {:x} fixed {:x}", checks.found.0, checks.fixed.0);
}

/// `E capacity field...`
fn encode(words: &mut std::str::SplitAsciiWhitespace<'_>, out: &mut String) {
    let capacity = words.next().and_then(|w| w.parse().ok()).expect("capacity");
    let mut block = Encoded::new(Vec::new(), capacity);
    for word in words {
        let mut parts = word.split(':');
        let kind = parts.next().expect("kind");
        let first = parts.next().expect("value");
        let fitted = if kind == "s" {
            block.status(first.parse().expect("status"))
        } else {
            let first = unhex(first);
            match kind {
                "h" => block.header(&first, &unhex(parts.next().expect("value"))),
                "m" => block.method(Method::from_bytes(&first), &first),
                "c" => block.scheme(&first),
                _ => block.path(&first),
            }
        };
        let _ = writeln!(out, "r {}", u8::from(fitted));
    }
    let _ = writeln!(out, "out {}", hex(&block.into_bytes()));
}

pub fn run(line: &str) -> String {
    let mut words = line.split_ascii_whitespace();
    let mut out = String::new();
    match words.next().expect("kind") {
        "D" => decode(&mut words, &mut out),
        "H" => {
            let input = unhex(words.next().expect("input"));
            let max = words.next().and_then(|w| w.parse().ok()).expect("max");
            let _ = match huffman::decode(&input, max) {
                Ok(s) => writeln!(out, "ret {} {}", s.len(), hex(&s)),
                Err(_) => writeln!(out, "ret -1 -"),
            };
        }
        "E" => encode(&mut words, &mut out),
        kind => convert(kind, &mut words, &mut out),
    }
    out
}
