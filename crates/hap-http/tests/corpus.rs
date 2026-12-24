//! The corpus of `data/cases.py` against what C does with it, recorded by
//! `data/record.py`: `parser.txt` from the C parser itself, `proxy.txt` from
//! the reference running as a proxy.

mod support;

use hap_http::h1::{Hardening, MsgFlags, Options, Parser, State, Violations, serialize};
use hap_http::message::{BUFFER_HEADER_SIZE, Block, Message};
use hap_http::method::Method;
use std::collections::HashMap;
use std::fmt::Write;
use support::{Case, unpack};

const PROFILES: [(&str, bool, Hardening); 4] = [
    ("trusted", false, Hardening::TRUSTED),
    ("lenient", true, Hardening::TRUSTED),
    ("basic-web", false, Hardening::BASIC_WEB),
    ("all-reject", false, Hardening::ALL_REJECT),
];

struct Entry {
    name: String,
    response: bool,
    method: String,
    input: Vec<u8>,
    /// Per profile, the dump of the C parser.
    dumps: Vec<String>,
}

impl Entry {
    fn case(&self, profile: usize) -> Case {
        let (_, lenient, hardening) = PROFILES[profile];
        let line = format!(
            "{} {} {:x} ffffffff {} 101 16384 1024 - -",
            if self.response { "R" } else { "Q" },
            u8::from(lenient),
            hardening.0,
            self.method
        );
        let mut case = Case::read(&line).expect("case line");
        case.input.clone_from(&self.input);
        case
    }
}

/// Writes the packed hex words of a recorded line in full.
fn expand(line: &str) -> String {
    let words: Vec<String> = line
        .split(' ')
        .map(|w| {
            if w.contains(['*', '+']) {
                let bytes = unpack(w).expect("packed bytes");
                bytes.iter().map(|b| format!("{b:02x}")).collect()
            } else {
                w.to_string()
            }
        })
        .collect();
    words.join(" ")
}

fn entries() -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    for line in include_str!("data/parser.txt").lines() {
        if let Some(head) = line.strip_prefix("== ") {
            let mut words = head.split(' ');
            let mut next = || words.next().expect("word").to_string();
            entries.push(Entry {
                name: next(),
                response: next() == "R",
                method: next(),
                input: unpack(&next()).expect("input"),
                dumps: Vec::new(),
            });
            continue;
        }
        let entry = entries.last_mut().expect("a case");
        if let Some(profile) = line.strip_prefix("-- ") {
            let dump = if profile.ends_with(" same") {
                entry.dumps[0].clone()
            } else {
                String::new()
            };
            entry.dumps.push(dump);
        } else {
            let dump = entry.dumps.last_mut().expect("a profile");
            dump.push_str(&expand(line));
            dump.push('\n');
        }
    }
    entries
}

#[test]
fn matches_the_c_parser() {
    let entries = entries();
    assert!(entries.len() >= 150);
    let mut wrong = Vec::new();
    for entry in &entries {
        for (i, (profile, ..)) in PROFILES.iter().enumerate() {
            let case = entry.case(i);
            let got = support::run(&case, None);
            let got = got.trim_end();
            let expected = entry.dumps[i].trim_end();
            if got != expected {
                wrong.push(format!(
                    "{} {profile}\n  C: {expected:.600}\n  got: {got:.600}",
                    entry.name
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// What must not depend on how the input arrived: everything but the serialized
/// form (chunks are cut differently) and, for body errors, the position, which
/// counts from the start of the data then at hand.
fn invariant(dump: &str) -> String {
    let mut out = String::new();
    let mut hardening = "";
    for line in dump.lines() {
        if line.starts_with("hrd ") {
            hardening = line;
        }
        if let Some(error) = line.strip_prefix("err ") {
            let (position, rest) = error.split_once(' ').expect("position");
            let body = ["MSG_CHUNK", "MSG_DATA", "MSG_TRAILERS"]
                .iter()
                .any(|s| rest.starts_with(s));
            // only the failing call's blocks are left out of the dump
            let position = if body { "" } else { position };
            return format!("{hardening}\nerr {position} {rest}");
        }
        // the flags of an unfinished head are those of the syntax pass, as in C
        if let Some(end) = line.strip_prefix("end ")
            && ["MSG_RQ", "MSG_RP", "MSG_HDR", "MSG_LAST"]
                .iter()
                .any(|s| end.starts_with(s))
        {
            let state = end.split(' ').next().expect("state");
            let _ = writeln!(out, "end {state}");
        } else if !line.starts_with("out ") {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[test]
fn does_not_depend_on_how_the_input_is_split() {
    for entry in entries() {
        for (i, (profile, ..)) in PROFILES.iter().enumerate() {
            let case = entry.case(i);
            let whole = invariant(&support::run(&case, Some(&[])));
            let len = entry.input.len();
            // every position of the short ones, a spread of the long ones
            let step = if len <= 2000 { 1 } else { 977 };
            for cut in (0..len).step_by(step) {
                let split = invariant(&support::run(&case, Some(&[cut])));
                assert_eq!(split, whole, "{} {profile} cut at {cut}", entry.name);
            }
            if len <= 2000 {
                let bytes: Vec<usize> = (1..len).collect();
                let split = invariant(&support::run(&case, Some(&bytes)));
                assert_eq!(split, whole, "{} {profile} byte by byte", entry.name);
            }
        }
    }
}

/// A message as far as the parser and serializer decide it: without the
/// `Connection` headers of the connection mode, chunks joined.
#[derive(Debug, PartialEq, Eq)]
struct Wire {
    head: Vec<String>,
    body: Vec<u8>,
    trailers: Vec<u8>,
}

fn line_end(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

fn wire(mut data: &[u8], response: bool) -> Wire {
    let mut head = Vec::new();
    let mut chunked = false;
    while let Some(end) = line_end(data) {
        let line = String::from_utf8_lossy(&data[..end]).into_owned();
        data = &data[end + 2..];
        if line.is_empty() {
            // an interim head is followed by another one
            if response && head.last().is_some_and(|l: &String| l.is_empty()) {
                continue;
            }
            let interim = head
                .iter()
                .rev()
                .find(|l: &&String| l.starts_with("HTTP/"))
                .and_then(|l| l.split(' ').nth(1))
                .is_some_and(|code| code.starts_with('1') && code != "101");
            if response && interim {
                head.push(String::new());
                continue;
            }
            break;
        }
        // the connection mode and the spelling of the framing are the mux's
        if let Some(coding) = line.strip_prefix("transfer-encoding:") {
            chunked |= coding.to_ascii_lowercase().contains("chunked");
        } else if line != "connection: close" && line != "connection: keep-alive" {
            head.push(line);
        }
    }
    let mut body = Vec::new();
    let mut trailers = Vec::new();
    if chunked {
        while let Some(end) = line_end(data) {
            let size = std::str::from_utf8(&data[..end])
                .ok()
                .and_then(|s| usize::from_str_radix(s, 16).ok())
                .unwrap_or(0);
            data = &data[end + 2..];
            if size == 0 || size + 2 > data.len() {
                trailers = data.strip_suffix(b"\r\n").unwrap_or(data).to_vec();
                break;
            }
            body.extend_from_slice(&data[..size]);
            data = &data[size + 2..];
        }
    } else {
        body = data.to_vec();
    }
    // mux_h1 adds the header itself where a response needs it
    if chunked && !response {
        head.push("(chunked)".to_string());
    }
    Wire {
        head,
        body,
        trailers,
    }
}

/// Cases whose outcome at the proxy is decided after the parser, with why.
const RUNTIME: [(&str, &str); 3] = [
    ("line-3", "http_ana refuses the PRI method"),
    ("frame-connect-cl", "data sent before the tunnel is up"),
    ("res-101-unasked", "http_ana refuses a 101 nobody asked for"),
];

/// Parses the whole input as the proxy would: the status of a refusal, or the
/// bytes to forward once the head is in.
fn forward(entry: &Entry, profile: usize) -> Result<Option<Vec<u8>>, u16> {
    let (_, lenient, hardening) = PROFILES[profile];
    let options = Options {
        accept: if lenient {
            Violations::ALL
        } else {
            Violations::NONE
        },
        hardening,
        ..Options::default()
    };
    let mut parser = match (entry.response, entry.method.as_str()) {
        (false, _) => Parser::request(options),
        (true, "H") => Parser::response(options, Method::Head, None),
        (true, "C") => Parser::response(options, Method::Connect, None),
        (true, _) => Parser::response(options, Method::Get, None),
    };
    let capacity = options.buffer_size - BUFFER_HEADER_SIZE;
    let mut input = entry.input.clone();
    let mut pending = Vec::new();
    let mut sent = Vec::new();
    let mut head_done = false;
    let mut zero_sent = false;
    loop {
        // the connection buffer only takes so much at a time
        let take = input.len().min(options.buffer_size - pending.len());
        pending.extend(input.drain(..take));
        let mut msg = Message::new(capacity);
        let parsed = parser
            .parse(&mut pending, &mut msg, capacity - 1024)
            .map_err(|e| e.status)?;
        head_done |= msg.status_line().is_some() || msg.request_line().is_some();
        if entry.response && parser.state() == State::Data && input.is_empty() {
            parser.end_of_input(&mut msg);
        }
        serialize_part(&msg, &parser, &mut sent, &mut zero_sent);
        // as the connection layer does once CONNECT succeeds
        if entry.method == "C" && parser.is_done() && (200..300).contains(&parser.status()) {
            parser.set_tunnel();
        }
        pending.drain(..parsed.consumed);
        if parser.is_done() || (parsed.consumed == 0 && take == 0) {
            break;
        }
    }
    Ok(head_done.then_some(sent))
}

/// Serializes the blocks of one call, framed as the whole message is.
fn serialize_part(msg: &Message, parser: &Parser, out: &mut Vec<u8>, zero_sent: &mut bool) {
    let chunked = parser.flags().has(MsgFlags::CHNK);
    let zero = |out: &mut Vec<u8>, sent: &mut bool| {
        if !std::mem::replace(sent, true) {
            out.extend_from_slice(serialize::LAST_CHUNK);
        }
    };
    for block in msg.blocks() {
        match block {
            Block::Request(l) => serialize::request_line(l, out),
            Block::Response(l) => serialize::status_line(l, out),
            Block::Header(f) => serialize::header(&f.name, &f.value, None, out),
            Block::EndOfHeaders => out.extend_from_slice(b"\r\n"),
            Block::Data(d) => serialize::data(d, chunked, out),
            Block::Trailer(f) => {
                zero(out, zero_sent);
                serialize::header(&f.name, &f.value, None, out);
            }
            Block::EndOfTrailers => {
                zero(out, zero_sent);
                out.extend_from_slice(b"\r\n");
            }
            Block::Tunnel(d) => out.extend_from_slice(d),
        }
    }
}

#[test]
fn matches_the_reference_proxy() {
    let mut recorded: HashMap<(String, String, String), (String, Vec<u8>)> = HashMap::new();
    // "same" means the same as for the first profile
    let mut first = (String::new(), Vec::new());
    for line in include_str!("data/proxy.txt").lines() {
        let mut words = line.split(' ');
        let mut next = || words.next().unwrap_or_default().to_string();
        let key = (next(), next(), next());
        let status = next();
        let value = if status == "same" {
            first.clone()
        } else {
            (status, unpack(&next()).expect("bytes"))
        };
        if key.2 == PROFILES[0].0 {
            first.clone_from(&value);
        }
        recorded.insert(key, value);
    }
    let mut wrong = Vec::new();
    for entry in entries() {
        for (i, (profile, ..)) in PROFILES.iter().enumerate() {
            let direction = if entry.response { "R" } else { "Q" };
            let key = (
                entry.name.clone(),
                direction.to_string(),
                profile.to_string(),
            );
            let (status, bytes) = &recorded[&key];
            let got = forward(&entry, i);
            // for a CONNECT the request itself may be refused by the profile
            let runtime = RUNTIME.iter().any(|(name, _)| *name == entry.name)
                || (entry.method == "C" && status == "405");
            if runtime {
                continue;
            }
            let ok = match &got {
                Err(refused) => status == &refused.to_string(),
                // nothing is forwarded or answered for an unfinished head
                // a response cut short is noticed when the server closes
                Ok(None) => {
                    status == "-" || bytes.is_empty() || (entry.response && status == "502")
                }
                Ok(Some(sent)) => {
                    let response = entry.response;
                    let sent = wire(sent, response);
                    let mut expected = wire(bytes, response);
                    // the mux makes up a WebSocket key if there is none
                    let key = |l: &String| l.starts_with("sec-websocket-key:");
                    if !sent.head.iter().any(key) {
                        expected.head.retain(|l| !key(l));
                    }
                    (response || status == "200" || status == "-") && sent == expected
                }
            };
            if !ok {
                let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
                wrong.push(format!(
                    "{} {profile}\n  C: {status} {:.300?}\n  got: {:.300?}",
                    entry.name,
                    text(bytes),
                    got.map(|s| s.map(|s| text(&s)))
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
