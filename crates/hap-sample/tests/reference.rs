//! Replays what the reference said (see data/record.py).

use hap_http::message::{Block, Field, LineFlags, Message, RequestLine};
use hap_http::method::Method;
use hap_sample::acl::{AclSet, Condition, Test};
use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, Counts, LogContext, LogFormat, LogProxy, Timing, options};
use hap_sample::place::val;
use hap_sample::vars::{VarLimits, VarScopes, Vars};
use hap_sample::{Addresses, Context, Direction, Names, ParseEnv, opt};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

const URI: &str = "/dir/p%20;v?a=12&B=x&b=&c=1;d&a=3";
const HEADERS: &[&str] = &[
    "Host: h.example:81",
    "X-List: a, b,\"c,d\" ,e",
    "X-List: f",
    "X-List: ",
    "X-Ip: nope, 1.2.3.4:80, [::1], 5.6.7.8x, 2001:db8::1",
    "X-Num: -42abc",
    "Authorization: Basic dXNlcjpwYXNz",
    "X-Tok: bearer   tk",
];
const FILES: &[(&str, &str)] = &[
    (
        "map.txt",
        "foo FOO-value\nbar  bar value  \n# c\nfoob beg\n",
    ),
    ("mapr.txt", "^(foo)([0-9]+)$ \\2-\\1\n"),
    ("mapi.txt", "1:3 low\n4:8 mid\n"),
    ("mapip.txt", "10.0.0.0/8 ten\n10.1.0.0/16 tenone\n"),
    ("mapv.txt", "foo 42\n"),
    ("mapa.txt", "foo 9.8.7.6\n"),
];

#[derive(Default)]
struct Ctx {
    request: Message,
    proc: Vars,
    sess: Vars,
    txn: Vars,
    reqres: Vars,
    /// What a whole log line shows besides the request.
    log: Logged,
}

#[derive(Default)]
struct Logged {
    frontend: Vec<u8>,
    hostname: Vec<u8>,
    port: u16,
    request: u32,
    bytes: i64,
    line: Vec<u8>,
    captures: Vec<Option<Vec<u8>>>,
    response_captures: Vec<Option<Vec<u8>>>,
}

impl Context for Ctx {
    fn message(&self, direction: Direction) -> Option<&Message> {
        (direction == Direction::Request).then_some(&self.request)
    }

    /// The runtime's transaction has the method once it has seen the head.
    fn transaction_method(&self) -> Option<Option<&[u8]>> {
        Some(self.request.request_line().map(|l| l.name.as_slice()))
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        // what the recorder's `global` sets
        (name == b"FOO").then_some(b"set by setenv")
    }

    fn names(&self) -> Names<'_> {
        let frontend = match &self.log.frontend[..] {
            b"" => b"fe",
            name => name,
        };
        Names {
            frontend: Some((frontend, 2)),
            listener: Some((b"lst", 1)),
            ..Names::default()
        }
    }

    fn hostname(&self) -> &[u8] {
        &self.log.hostname
    }

    fn client(&self) -> Addresses {
        let at = |port| Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        Addresses {
            source: at(40000),
            destination: at(self.log.port),
        }
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: &mut self.proc,
            sess: Some(&mut self.sess),
            txn: Some(&mut self.txn),
            reqres: Some(&mut self.reqres),
            check: None,
        };
        f(&mut scopes, &VarLimits::default())
    }
}

/// The stream of a request answered by `http-request return`, at the time it is
/// logged.
impl LogContext for Ctx {
    fn timing(&self) -> Timing {
        Timing {
            handshake: 0,
            idle: 0,
            request: 0,
            ..Timing::default()
        }
    }

    fn counts(&self) -> Counts {
        Counts {
            connections: 1,
            frontend: 1,
            request: self.log.request,
            bytes_from_client: self.log.bytes,
            ..Counts::default()
        }
    }

    fn status(&self) -> i64 {
        200
    }

    fn termination(&self) -> [u8; 2] {
        *b"LR"
    }

    fn request_line(&self) -> Option<&[u8]> {
        Some(&self.log.line)
    }

    fn request_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        Some(&self.log.captures)
    }

    fn response_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        Some(&self.log.response_captures)
    }

    fn log_origin(&self) -> &str {
        "txn_close"
    }
}

fn request(uri: &str, headers: &[&str]) -> Ctx {
    let mut msg = Message::new(16000);
    let mut flags = LineFlags::default();
    flags.set(LineFlags::VER_11);
    let line = RequestLine {
        flags,
        method: Method::Get,
        name: b"GET".into(),
        uri: uri.as_bytes().into(),
        version: b"HTTP/1.1".into(),
    };
    msg.push(Block::Request(line)).expect("room");
    for header in headers {
        let (name, value) = header.split_once(':').expect("header");
        let field = Field {
            name: name.to_ascii_lowercase().into_bytes().into(),
            value: value.trim().as_bytes().into(),
        };
        msg.push(Block::Header(field)).expect("room");
    }
    msg.push(Block::EndOfHeaders).expect("room");
    Ctx {
        request: msg,
        ..Ctx::default()
    }
}

/// The records of `name`, and the directory the map files are in.
fn records(name: &str) -> (Vec<Vec<String>>, PathBuf) {
    let dir = std::env::var_os("HAP_SAMPLE_RECORDS").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data"),
        PathBuf::from,
    );
    let text = std::fs::read_to_string(dir.join(name)).expect("records");
    let rows = text
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(|l| l.split('\x1e').map(str::to_string).collect())
        .collect();
    let files = std::env::temp_dir().join(format!("hap-sample-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&files).expect("directory");
    for (file, content) in FILES {
        std::fs::write(files.join(file), content).expect("map file");
    }
    (rows, files)
}

fn environment() -> ParseEnv<'static> {
    use std::os::unix::ffi::OsStrExt;
    let resolve = &|name: &[u8]| {
        use std::net::ToSocketAddrs;
        let name = std::str::from_utf8(name).ok()?;
        (name, 0u16).to_socket_addrs().ok()?.find_map(|a| match a {
            std::net::SocketAddr::V4(a) => Some(*a.ip()),
            std::net::SocketAddr::V6(_) => None,
        })
    };
    let mut env = ParseEnv::new(resolve, &|path| {
        std::fs::read(std::ffi::OsStr::from_bytes(path))
    });
    env.context = ArgContext::Hrq;
    env
}

/// Makes the map files of a case absolute.
fn rooted(case: &str, files: &std::path::Path) -> String {
    FILES.iter().fold(case.to_string(), |text, (file, _)| {
        text.replace(
            &format!("({file}"),
            &format!("({}", files.join(file).display()),
        )
    })
}

/// A format as `http-request return hdr` compiles and checks it.
fn compile(text: &str, env: &mut ParseEnv) -> Result<LogFormat, String> {
    let mut format = logformat::compile(text.as_bytes(), env, options::HTTP, val::FE_HRQ_HDR)
        .map_err(|e| String::from_utf8_lossy(&e).into_owned())?;
    let proxy = LogProxy {
        without_transaction: false,
        http: true,
        defaults: false,
        kind: "frontend",
        id: b"fe",
    };
    format.check(proxy, env);
    Ok(format)
}

fn render(format: &LogFormat, ctx: &mut Ctx) -> Vec<u8> {
    format.render(ctx, 16384)
}

/// Without the position in the file, which differs, and what follows the first
/// line of a message.
fn normal(message: &str) -> String {
    let mut text = message.split('\n').next().unwrap_or_default().to_string();
    if let Some(from) = text.find("parsing [")
        && let Some(len) = text[from..].find(']')
    {
        text.replace_range(from..from + len + 1, "parsing");
    }
    // the reference's regex library words its errors differently
    if let Some(from) = text.find("(error=") {
        text.truncate(from);
    }
    text.replace('\0', " ")
        .trim_end_matches(['.', ':'])
        .to_string()
}

fn report(failures: Vec<String>, total: usize) {
    assert!(total > 0);
    for failure in failures.iter().take(20) {
        eprintln!("{failure}");
    }
    assert!(failures.is_empty(), "{} of {total} differ", failures.len());
}

#[test]
fn refusals() {
    let (rows, _) = records("errors.tsv");
    let mut failures = Vec::new();
    for row in &rows {
        let [mode, case, expected] = &row[..] else {
            panic!("row {row:?}");
        };
        let mut env = environment();
        let said = if mode == "lf" {
            match compile(case, &mut env) {
                Ok(_) => env.bad_regexes.first().map_or_else(
                    || "OK".to_string(),
                    |b| String::from_utf8_lossy(&b.message(b"fe")).into_owned(),
                ),
                Err(e) => e,
            }
        } else {
            let mut words: Vec<&[u8]> = vec![b"x"];
            words.extend(case.split('\x1f').map(str::as_bytes));
            match AclSet::parse(&words, &mut env) {
                Ok(_) => "OK".to_string(),
                Err(e) => String::from_utf8_lossy(&e).into_owned(),
            }
        };
        let expected = expected.replace("proxy 'f'", "proxy 'fe'");
        // C prints a NUL there, which ends the line.
        if normal(&said) != normal(&expected) && !normal(&expected).ends_with("near '") {
            failures.push(format!("{mode} {case:?}\n  C    {expected}\n  ours {said}"));
        }
    }
    report(failures, rows.len());
}

#[test]
fn values() {
    let (rows, files) = records("values.tsv");
    let mut ctx = request(URI, HEADERS);
    let mut env = environment();
    for setup in ["%[str(ab),set-var(txn.v)]", "%[int(3),set-var(txn.n)]"] {
        let format = compile(setup, &mut env).expect("setup");
        render(&format, &mut ctx);
    }
    let mut failures = Vec::new();
    for row in &rows {
        let [case, expected] = &row[..] else {
            panic!("row {row:?}");
        };
        let mut env = environment();
        let said = match compile(&rooted(case, &files), &mut env) {
            Ok(format) => String::from_utf8_lossy(&render(&format, &mut ctx)).into_owned(),
            Err(e) => e,
        };
        if said.trim() != expected.trim() {
            failures.push(format!("{case}\n  C    {expected:?}\n  ours {said:?}"));
        }
    }
    let _ = std::fs::remove_dir_all(files);
    report(failures, rows.len());
}

/// The request as the proxy has it after parsing and scheme-based
/// normalization.
fn parsed(target: &str, host: &str) -> Ctx {
    use hap_http::h1::{Options, Parser, Violations};
    let host = if host.is_empty() {
        String::new()
    } else {
        format!("Host: {host}\r\n")
    };
    let mut bytes = format!("GET {target} HTTP/1.1\r\n{host}\r\n").into_bytes();
    let options = Options {
        accept: Violations::ALL,
        ..Options::default()
    };
    let mut msg = Message::new(16000);
    Parser::request(options)
        .parse(&mut bytes, &mut msg, 15000)
        .expect("request");
    msg.normalize_scheme_based().expect("room");
    Ctx {
        request: msg,
        ..Ctx::default()
    }
}

#[test]
fn targets() {
    let (rows, _) = records("targets.tsv");
    let mut failures = Vec::new();
    for row in &rows {
        let [target, host, case, expected] = &row[..] else {
            panic!("row {row:?}");
        };
        let mut ctx = parsed(target, host);
        let format = compile(case, &mut environment()).expect("expression");
        let said = String::from_utf8_lossy(&render(&format, &mut ctx)).into_owned();
        if said != *expected {
            failures.push(format!("{target} {case}: C {expected:?}, ours {said:?}"));
        }
    }
    report(failures, rows.len());
}

#[test]
fn matches() {
    let (rows, _) = records("matches.tsv");
    let mut failures = Vec::new();
    for row in &rows {
        let [value, case, expected] = &row[..] else {
            panic!("row {row:?}");
        };
        let header = format!("X-V: {value}");
        let mut ctx = request("/p", &[&header]);
        let mut env = environment();
        let mut words: Vec<&[u8]> = vec![b"x"];
        words.extend(case.split('\x1f').map(str::as_bytes));
        let said = AclSet::parse(&words, &mut env)
            .and_then(|_| Condition::parse(&[b"x"], &mut env))
            .map(|c| u8::from(c.test(opt::DIR_REQ | opt::FINAL, &mut ctx) == Test::Pass));
        if said.as_ref().map(u8::to_string).as_ref() != Ok(expected) {
            failures.push(format!("{value:?} {case:?}: C {expected}, ours {said:?}"));
        }
    }
    report(failures, rows.len());
}

/// The request of the recorder's `LINE_URI` and `LINE_HEADERS`.
const LINE_URI: &str = "/p/%20;é\"{|}\\?a=1&b=#x";
const LINE_HEADERS: &[&str] = &[
    "Host: h.example:81",
    "X-List: a, b,\"c,d\" ,e",
    "X-Cap: a\"b#c{d|e}f\\g]h",
    "X-U: é€\t\"x",
    "X-Num: -42abc",
];

#[test]
fn lines() {
    let (rows, _) = records("lines.tsv");
    let mut failures = Vec::new();
    for row in &rows {
        let [case, frontend, port, request_id, sent, host, expected] = &row[..] else {
            panic!("row {row:?}");
        };
        let mut ctx = request(LINE_URI, LINE_HEADERS);
        let capture = |text: &str| Some(text.as_bytes().to_vec());
        ctx.log = Logged {
            frontend: frontend.clone().into_bytes(),
            hostname: host.clone().into_bytes(),
            port: port.parse().expect("port"),
            request: request_id.parse().expect("number"),
            bytes: sent.parse().expect("number"),
            line: format!("GET {LINE_URI} HTTP/1.1").into_bytes(),
            // `len 64` and `len 6`, and one that is not there
            captures: vec![capture("a\"b#c{d|e}f\\g]h"), capture("é€\t"), None],
            response_captures: vec![None],
        };
        let mut env = environment();
        // `log-format` adds `+M` and merges spaces
        let forced = options::MANDATORY | options::MERGE_SPACES;
        let logged = logformat::compile(case.as_bytes(), &mut env, forced, val::FE_LOG_END).map(
            |mut format| {
                let proxy = LogProxy {
                    without_transaction: false,
                    http: true,
                    defaults: false,
                    kind: "frontend",
                    id: frontend.as_bytes(),
                };
                format.check(proxy, &mut env);
                let mut line = format.render(&mut ctx, 1024);
                // the sender drops these
                while matches!(line.last(), Some(0 | b'\n')) {
                    line.pop();
                }
                line
            },
        );
        let said = match &logged {
            Ok(line) => line.iter().map(|b| format!("{b:02x}")).collect(),
            Err(e) => String::from_utf8_lossy(e).into_owned(),
        };
        if said != *expected {
            // from where they differ on
            let at = said
                .bytes()
                .zip(expected.bytes())
                .take_while(|(a, b)| a == b)
                .count();
            let from = (at / 2).saturating_sub(40);
            let tail = |hex: &str| {
                let bytes: Vec<u8> = (from..hex.len() / 2)
                    .filter_map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok())
                    .collect();
                format!(
                    "{} bytes, ...{:?}",
                    hex.len() / 2,
                    String::from_utf8_lossy(&bytes)
                )
            };
            failures.push(format!(
                "{case:?}\n  C    {}\n  ours {}",
                tail(expected),
                tail(&said)
            ));
        }
    }
    report(failures, rows.len());
}
