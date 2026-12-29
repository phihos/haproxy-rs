//! Replays what the reference said about bodies, responses and TCP payloads
//! (see data/exchange.py).

use hap_http::message::{Block, Field, LineFlags, Message, RequestLine, StatusLine};
use hap_http::method::Method;
use hap_sample::acl::AclSet;
use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, LogContext, LogProxy, options};
use hap_sample::place::val;
use hap_sample::vars::{VarLimits, VarScopes, Vars};
use hap_sample::{Buffer, Context, Direction, ParseEnv};
use std::path::PathBuf;

#[derive(Default)]
struct Ctx {
    request: Option<Message>,
    response: Option<Message>,
    raw: Option<Vec<u8>>,
    vars: [Vars; 4],
    request_captures: Vec<Option<Vec<u8>>>,
    response_captures: Vec<Option<Vec<u8>>>,
}

impl Context for Ctx {
    fn message(&self, direction: Direction) -> Option<&Message> {
        match direction {
            Direction::Request => self.request.as_ref(),
            Direction::Response => self.response.as_ref(),
        }
    }

    /// The runtime's transaction has both once it has seen the heads.
    fn response_version(&self) -> Option<&[u8]> {
        let line = self.response.as_ref()?.status_line()?;
        Some(&line.version)
    }

    fn transaction_method(&self) -> Option<Option<&[u8]>> {
        let line = self.request.as_ref().and_then(Message::request_line);
        Some(line.map(|l| l.name.as_slice()))
    }

    fn buffer(&self, _: Direction) -> Option<Buffer<'_>> {
        self.raw.as_deref().map(|data| Buffer::Raw {
            data,
            size: 16384,
            limit: 15360,
            open: true,
        })
    }

    fn set_capture(&mut self, direction: Direction, index: usize, value: &[u8]) -> bool {
        let (slots, lengths) = match direction {
            Direction::Request => (&mut self.request_captures, &[4, 6][..]),
            Direction::Response => (&mut self.response_captures, &[5][..]),
        };
        let (Some(slot), Some(&length)) = (slots.get_mut(index), lengths.get(index)) else {
            return false;
        };
        *slot = Some(value[..value.len().min(length)].to_vec());
        true
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        Some(self)
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let [proc, sess, txn, reqres] = &mut self.vars;
        let mut scopes = VarScopes {
            proc,
            sess: Some(sess),
            txn: Some(txn),
            reqres: Some(reqres),
            check: None,
        };
        f(&mut scopes, &VarLimits::default())
    }
}

impl LogContext for Ctx {
    fn request_line(&self) -> Option<&[u8]> {
        self.request
            .is_some()
            .then_some(&b"POST /p/a?x=1 HTTP/1.1"[..])
    }

    fn request_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        Some(&self.request_captures)
    }

    fn response_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        Some(&self.response_captures)
    }

    fn log_unique_id(&mut self) -> Option<Vec<u8>> {
        Some(b"uid".to_vec())
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The message as the proxy has it: the headers the recorder sent, the length
/// it added and the body. The proxy has removed `Connection: close`.
fn message(start: Block, headers: &str, body: &[u8]) -> Message {
    let mut msg = Message::new(16000);
    msg.push(start).expect("room");
    let length = format!("Content-Length: {}", body.len());
    for header in headers.split('\x1f').chain([length.as_str()]) {
        let (name, value) = header.split_once(':').expect("header");
        let field = Field {
            name: name.to_ascii_lowercase().into_bytes().into(),
            value: value.trim().as_bytes().into(),
        };
        msg.push(Block::Header(field)).expect("room");
    }
    msg.push(Block::EndOfHeaders).expect("room");
    if !body.is_empty() {
        msg.push(Block::Data(body.to_vec())).expect("room");
    }
    msg.set_eom();
    msg
}

fn request(headers: &str, body: &[u8]) -> Message {
    let mut flags = LineFlags::default();
    flags.set(LineFlags::VER_11);
    let line = RequestLine {
        flags,
        method: Method::Post,
        name: b"POST".into(),
        uri: b"/p/a?x=1".into(),
        version: b"HTTP/1.1".into(),
    };
    message(Block::Request(line), headers, body)
}

fn response(headers: &str, body: &[u8]) -> Message {
    let mut flags = LineFlags::default();
    flags.set(LineFlags::VER_11);
    let line = StatusLine {
        flags,
        status: 200,
        version: b"HTTP/1.1".into(),
        code: b"200".into(),
        reason: b"OK".into(),
    };
    message(Block::Response(line), headers, body)
}

/// The text of the value of `case`, or of the condition `acl <words>`.
fn evaluate(case: &str, kind: &str, ctx: &mut Ctx) -> String {
    let resolve = &|_: &[u8]| None;
    let read = &|_: &[u8]| Err(std::io::ErrorKind::NotFound.into());
    let mut env = ParseEnv::new(resolve, &read);
    env.context = ArgContext::Hrq;
    let place = match kind {
        "res" => val::BE_HRS_HDR,
        "tcp" => val::FE_REQ_CNT,
        _ => val::FE_HRQ_HDR,
    };
    if let Some(words) = case.strip_prefix("acl ") {
        let mut all: Vec<&[u8]> = vec![b"x"];
        all.extend(words.split(' ').map(str::as_bytes));
        if let Err(e) = AclSet::parse(&all, &mut env) {
            return String::from_utf8_lossy(&e).into_owned();
        }
    }
    let text = if case.starts_with("acl ") {
        "%[acl(x)]".to_string()
    } else {
        format!("%[{case}]")
    };
    let format = logformat::compile(text.as_bytes(), &mut env, options::HTTP, place);
    let mut format = match format {
        Ok(format) => format,
        Err(e) => return String::from_utf8_lossy(&e).into_owned(),
    };
    let proxy = LogProxy {
        without_transaction: false,
        http: kind != "tcp",
        defaults: false,
        kind: "frontend",
        id: b"fe",
    };
    format.check(proxy, &mut env);
    let out = format.render(ctx, 65535);
    out.iter().map(|&b| char::from(b)).collect()
}

#[test]
fn exchanges() {
    let dir = std::env::var_os("HAP_SAMPLE_RECORDS").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data"),
        PathBuf::from,
    );
    let text = std::fs::read_to_string(dir.join("exchange.tsv")).expect("records");
    let mut ctx = Ctx::default();
    let mut messages = std::collections::HashMap::new();
    let mut failures = Vec::new();
    let mut total = 0;
    let mut batch = 0;
    for row in text.split('\n').filter(|l| !l.is_empty()) {
        let fields: Vec<&str> = row.split('\x1e').collect();
        if fields[0] == "message" {
            let [_, kind, number, headers, body] = fields[..] else {
                panic!("row {row:?}");
            };
            messages.insert(
                (kind.to_string(), number.to_string()),
                (headers.to_string(), unhex(body)),
            );
            ctx = Ctx {
                request_captures: vec![Some(b"h.ex".to_vec()), None],
                response_captures: vec![None],
                ..Ctx::default()
            };
            let (headers, body) = &messages[&(kind.to_string(), number.to_string())];
            match kind {
                "req" => ctx.request = Some(request(headers, body)),
                "res" => {
                    // the request the responses answer
                    let (first, data) = &messages[&("req".to_string(), "0".to_string())];
                    ctx.request = Some(request(first, data));
                    ctx.response = Some(response(headers, body));
                }
                _ => ctx.raw = Some(body.clone()),
            }
            if ctx.request_captures[0].is_some() && headers.contains("Host: h\x1f") {
                ctx.request_captures[0] = Some(b"h".to_vec());
            }
            batch = 0;
            continue;
        }
        let [kind, _, case, expected] = fields[..] else {
            panic!("row {row:?}");
        };
        batch += 1;
        total += 1;
        let said = evaluate(case, kind, &mut ctx);
        // a header value loses the blanks around it
        let said = if kind == "tcp" {
            &said[..]
        } else {
            said.trim_matches([' ', '\t'])
        };
        let said = if said == "-" { "" } else { said };
        if said != expected {
            failures.push(format!(
                "{kind} {batch} {case}\n  C    {expected:?}\n  ours {said:?}"
            ));
        }
    }
    for failure in failures.iter().take(40) {
        eprintln!("{failure}");
    }
    assert!(total > 1000);
    assert!(failures.is_empty(), "{} of {total} differ", failures.len());
}
