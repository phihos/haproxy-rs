//! Replays what the reference said (see data/record.py).

use hap_http::message::{Block, Field, LineFlags, Message, RequestLine};
use hap_http::method::Method;
use hap_sample::acl::{AclSet, Condition, Test};
use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, LogFormat, Node};
use hap_sample::place::val;
use hap_sample::vars::{VarLimits, VarScopes, Vars};
use hap_sample::{Context, Direction, Names, ParseEnv, SmpType, opt};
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
}

impl Context for Ctx {
    fn message(&self, direction: Direction) -> Option<&Message> {
        (direction == Direction::Request).then_some(&self.request)
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        // what the recorder's `global` sets
        (name == b"FOO").then_some(b"set by setenv")
    }

    fn names(&self) -> Names<'_> {
        Names {
            frontend: Some((b"fe", 2)),
            listener: Some((b"lst", 1)),
            ..Names::default()
        }
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: &mut self.proc,
            sess: Some(&mut self.sess),
            txn: Some(&mut self.txn),
            reqres: Some(&mut self.reqres),
        };
        f(&mut scopes, &VarLimits::default())
    }
}

fn request(uri: &str, headers: &[&str]) -> Ctx {
    let mut msg = Message::new(16000);
    let mut flags = LineFlags::default();
    flags.set(LineFlags::VER_11);
    let line = RequestLine {
        flags,
        method: Method::Get,
        name: b"GET".to_vec(),
        uri: uri.as_bytes().to_vec(),
        version: b"HTTP/1.1".to_vec(),
    };
    msg.push(Block::Request(line)).expect("room");
    for header in headers {
        let (name, value) = header.split_once(':').expect("header");
        let field = Field {
            name: name.to_ascii_lowercase().into_bytes(),
            value: value.trim().as_bytes().to_vec(),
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

fn compile(text: &str, env: &mut ParseEnv) -> Result<LogFormat, String> {
    logformat::compile(text.as_bytes(), env, 0, val::FE_HRQ_HDR)
}

fn render(format: &LogFormat, ctx: &mut Ctx) -> Vec<u8> {
    let mut out = Vec::new();
    for node in &format.nodes {
        match node {
            Node::Text(text) => out.extend_from_slice(text),
            Node::Separator => out.push(b' '),
            Node::Expr(expr, _) => {
                let option = opt::DIR_REQ | opt::FINAL;
                if let Some(smp) = expr.fetch_as(option, SmpType::Str, ctx) {
                    out.extend_from_slice(smp.data.bytes());
                }
            }
            Node::Alias(..) => {}
        }
    }
    out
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
                Ok(_) => env
                    .bad_regexes
                    .first()
                    .map_or_else(|| "OK".to_string(), |b| b.message("fe")),
                Err(e) => e,
            }
        } else {
            let mut words: Vec<&[u8]> = vec![b"x"];
            words.extend(case.split('\x1f').map(str::as_bytes));
            match AclSet::parse(&words, &mut env) {
                Ok(_) => "OK".to_string(),
                Err(e) => e,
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
