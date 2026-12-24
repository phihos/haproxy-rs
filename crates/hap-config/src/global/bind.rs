//! `stats socket` lines: addresses and the `bind` options that apply to the
//! CLI. Other `bind` options are unknown until proxies have `bind` lines.

use hap_core::addr::{AddrOpts, AddrRequest, Address, ParsedAddr, parse_address};
use hap_core::fingerprint::best_match;
use hap_core::number::{atol, strtol};

use super::system::ParserEnv;
use crate::parse::{Context, Statement};
use crate::text::cat;

/// The CLI frontend that `global` declares.
#[derive(Debug, Clone)]
pub struct Stats {
    /// `stats socket` lines, in order.
    pub sockets: Vec<BindLine>,
    /// A `socket`, `timeout` or `maxconn` line declared the frontend.
    pub frontend: bool,
    pub client_timeout_ms: u32,
    pub max_conn: i32,
    pub calculate_max_counters: bool,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            sockets: Vec::new(),
            frontend: false,
            client_timeout_ms: 10_000,
            max_conn: 10,
            calculate_max_counters: true,
        }
    }
}

/// What a client of a socket may do.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AccessLevel {
    User,
    #[default]
    Operator,
    Admin,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SeverityOutput {
    #[default]
    None,
    Number,
    String,
}

/// One address of a `bind` line, with its port range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    /// The text between commas.
    pub text: Vec<u8>,
    pub address: ParsedAddr,
}

/// A parsed `bind` line.
#[derive(Debug, Clone, Default)]
pub struct BindLine {
    pub file: Vec<u8>,
    pub line: u32,
    /// The address word as written.
    pub argument: Vec<u8>,
    pub listen: Vec<Listen>,
    pub level: AccessLevel,
    /// `expose-fd listeners`
    pub expose_listeners: bool,
    pub severity_output: SeverityOutput,
    /// Of a UNIX socket; 0 leaves it alone.
    pub mode: u32,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

type KeywordParser = fn(&mut Context, &mut BindLine, &[u8], &[u8]) -> Result<(), Vec<u8>>;

/// In C's registration order, which decides between equally good suggestions.
const KEYWORDS: &[(&[u8], KeywordParser)] = &[
    (b"level", level),
    (b"expose-fd", expose_fd),
    (b"severity-output", severity_output),
    (b"gid", gid),
    (b"group", group),
    (b"mode", mode),
    (b"uid", uid),
    (b"user", user),
];

/// `str2listener()`: the comma-separated addresses of a bind line.
fn addresses(context: &mut Context, argument: &[u8]) -> Result<Vec<Listen>, Vec<u8>> {
    let mut listen: Vec<Listen> = Vec::new();
    let mut rest = argument;
    // C goes on while something is left, so a trailing comma adds nothing.
    while !rest.is_empty() {
        let (text, next) = match rest.iter().position(|&c| c == b',') {
            Some(comma) => (&rest[..comma], &rest[comma + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        rest = next;
        let request = AddrRequest {
            opts: AddrOpts::RESOLVE
                | AddrOpts::PORT_OK
                | AddrOpts::PORT_MAND
                | AddrOpts::PORT_RANGE
                | AddrOpts::SOCKET_FD
                | AddrOpts::STREAM
                | AddrOpts::XPRT,
            want_protocol: true,
            experimental: context.global.experimental_allowed,
            ..AddrRequest::default()
        };
        let env = ParserEnv {
            env: context.env,
            system: context.system,
            gai: context.global.getaddrinfo,
        };
        let address = parse_address(text, &request, &env)?;
        context.global.experimental_used |= address.used_experimental;
        let reverse = |a: &Address| *a == Address::Rhttp;
        if listen
            .iter()
            .any(|l| reverse(&l.address.address) != reverse(&address.address))
        {
            return Err(b"Cannot mix reverse HTTP bind with others.\n".to_vec());
        }
        listen.push(Listen {
            text: text.to_vec(),
            address,
        });
    }
    Ok(listen)
}

/// `stats socket <address> [keyword ...]`
pub(super) fn parse_socket(
    context: &mut Context,
    statement: &Statement,
) -> Result<BindLine, Vec<u8>> {
    let argument = statement.arg(2);
    let listen = addresses(context, argument).map_err(|error| {
        let line = context.line.to_string();
        cat(&[
            b"parsing [",
            context.file,
            b":",
            line.as_bytes(),
            b"] : 'stats socket' : ",
            &error,
            b"\n",
        ])
    })?;
    let mut bind = BindLine {
        file: context.file.to_vec(),
        line: context.line,
        argument: argument.to_vec(),
        listen,
        ..BindLine::default()
    };
    let mut at = 3;
    while !statement.arg(at).is_empty() {
        let word = statement.arg(at);
        // `name(...)` is looked up by its name.
        let name = word.split(|&c| c == b'(').next().unwrap_or_default();
        let Some((_, parse)) = KEYWORDS.iter().find(|(k, _)| *k == name) else {
            let best = best_match(word, KEYWORDS.iter().map(|(k, _)| *k));
            let mut message = cat(&[b"'stats socket' : unknown keyword '", word, b"'."]);
            if let Some(best) = best {
                message.extend(cat(&[b" Did you mean '", best, b"' maybe ?"]));
            }
            return Err(message);
        };
        // Every keyword takes one value.
        let value = statement.arg(at + 1);
        parse(context, &mut bind, word, value)
            .map_err(|error| cat(&[b"'stats socket' : '", &error, b"'"]))?;
        at += 2;
    }
    Ok(bind)
}

fn missing(word: &[u8], what: &str) -> Vec<u8> {
    cat(&[b"'", word, b"' : missing ", what.as_bytes()])
}

fn level(_: &mut Context, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    bind.level = match value {
        b"" => return Err(missing(word, "level")),
        b"user" => AccessLevel::User,
        b"operator" => AccessLevel::Operator,
        b"admin" => AccessLevel::Admin,
        _ => {
            return Err(cat(&[
                b"'",
                word,
                b"' only supports 'user', 'operator', and 'admin' (got '",
                value,
                b"')",
            ]));
        }
    };
    Ok(())
}

fn expose_fd(
    _: &mut Context,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Vec<u8>> {
    match value {
        b"" => return Err(missing(word, "fd type")),
        b"listeners" => bind.expose_listeners = true,
        _ => {
            return Err(cat(&[
                b"'",
                word,
                b"' only supports 'listeners' (got '",
                value,
                b"')",
            ]));
        }
    }
    Ok(())
}

fn severity_output(
    _: &mut Context,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Vec<u8>> {
    bind.severity_output = match value {
        b"" => return Err(missing(word, "severity format")),
        b"none" => SeverityOutput::None,
        b"number" => SeverityOutput::Number,
        b"string" => SeverityOutput::String,
        _ => {
            return Err(cat(&[
                b"'",
                word,
                b"' only supports 'none', 'number', and 'string' (got '",
                value,
                b"')",
            ]));
        }
    };
    Ok(())
}

fn mode(_: &mut Context, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    let (mode, used) = strtol(value, 8);
    bind.mode = mode as u32;
    if value.is_empty() || used != value.len() {
        return Err(cat(&[
            b"'",
            word,
            b"' : missing or invalid mode '",
            value,
            b"' (octal integer expected)",
        ]));
    }
    Ok(())
}

/// A numeric id, where -1 means none.
fn id(value: &[u8]) -> Option<u32> {
    Some(atol(value) as u32).filter(|&v| v != u32::MAX)
}

fn uid(_: &mut Context, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    if value.is_empty() {
        return Err(missing(word, "value"));
    }
    bind.uid = id(value);
    Ok(())
}

fn gid(_: &mut Context, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    if value.is_empty() {
        return Err(missing(word, "value"));
    }
    bind.gid = id(value);
    Ok(())
}

fn user(
    context: &mut Context,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Vec<u8>> {
    if value.is_empty() {
        return Err(missing(word, "user name"));
    }
    let uid = context
        .system
        .user_id(value)
        .map_err(|_| cat(&[b"'", word, b"' : unknown user name '", value, b"'"]))?;
    bind.uid = Some(uid);
    Ok(())
}

fn group(
    context: &mut Context,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Vec<u8>> {
    if value.is_empty() {
        return Err(missing(word, "group name"));
    }
    let gid = context
        .system
        .group_id(value)
        .map_err(|_| cat(&[b"'", word, b"' : unknown group name '", value, b"'"]))?;
    bind.gid = Some(gid);
    Ok(())
}
