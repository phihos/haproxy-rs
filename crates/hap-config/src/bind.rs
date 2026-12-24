//! `bind` lines and their options, which `stats socket` shares.
//! C: cfgparse.c: str2listener(); listener.c, cfgparse-tcp.c,
//! cfgparse-unix.c, cli.c: bind keywords

use std::cell::Cell;

use hap_core::addr::{AddrOpts, AddrRequest, Address, ParsedAddr, parse_address};
use hap_core::fingerprint::best_match;
use hap_core::number::{atol, strtol};
use hap_core::units::{TimeError, TimeUnit, parse_time};

use crate::global::{ParserEnv, System};
use crate::parse::Context;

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

impl Listen {
    /// How many sockets the address stands for.
    fn count(&self) -> u32 {
        match self.address.address {
            Address::V4(_) | Address::V6(_) => {
                (self.address.port_high - self.address.port_low).unsigned_abs() + 1
            }
            _ => 1,
        }
    }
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
    pub name: Option<Vec<u8>>,
    /// `id` of the only socket.
    pub id: Option<u32>,
    /// 0 is that of the frontend.
    pub max_conn: u32,
    pub backlog: u32,
    pub accept_proxy: bool,
    /// `accept-netscaler-cip`: its magic number.
    pub netscaler_cip: Option<u32>,
    pub defer_accept: bool,
    pub tfo: bool,
    pub transparent: bool,
    pub v4v6: bool,
    pub v6only: bool,
    pub interface: Option<Vec<u8>>,
    pub mss: i32,
    pub tcp_user_timeout: u32,
}

impl BindLine {
    /// How many sockets the line stands for.
    pub fn sockets(&self) -> usize {
        self.listen.iter().map(Listen::count).sum::<u32>() as usize
    }
}

/// What an option may look at besides its line.
pub(crate) struct Options<'a> {
    pub system: &'a dyn System,
    /// The other `bind` lines of the frontend.
    pub others: &'a [BindLine],
    /// What a time value made the parser of times say, for the caller to print.
    pub time_warning: Cell<Option<Vec<u8>>>,
}

type Parser = fn(&Options, &mut BindLine, &[u8], &[u8]) -> Result<(), Vec<u8>>;

/// An option: its name, how many words it takes, and what it does. Those
/// without a parser are not implemented.
struct Keyword(&'static str, usize, Option<Parser>);

/// In C's registration order, which decides between equally good suggestions.
const KEYWORDS: &[Keyword] = &[
    Keyword("allow-0rtt", 0, None),
    Keyword("alpn", 1, None),
    Keyword("ca-file", 1, None),
    Keyword("ca-verify-file", 1, None),
    Keyword("ca-ignore-err", 1, None),
    Keyword("ca-sign-file", 1, None),
    Keyword("ca-sign-pass", 1, None),
    Keyword("ciphers", 1, None),
    Keyword("ciphersuites", 1, None),
    Keyword("client-sigalgs", 1, None),
    Keyword("crl-file", 1, None),
    Keyword("crt", 1, None),
    Keyword("crt-ignore-err", 1, None),
    Keyword("crt-list", 1, None),
    Keyword("curves", 1, None),
    Keyword("default-crt", 1, None),
    Keyword("ecdhe", 1, None),
    Keyword("force-sslv3", 0, None),
    Keyword("force-tlsv10", 0, None),
    Keyword("force-tlsv11", 0, None),
    Keyword("force-tlsv12", 0, None),
    Keyword("force-tlsv13", 0, None),
    Keyword("generate-certificates", 0, None),
    Keyword("level", 1, Some(level)),
    Keyword("expose-fd", 1, Some(expose_fd)),
    Keyword("severity-output", 1, Some(severity_output)),
    Keyword("accept-netscaler-cip", 1, Some(netscaler_cip)),
    Keyword("accept-proxy", 0, Some(switch)),
    Keyword("backlog", 1, Some(count)),
    Keyword("guid-prefix", 1, None),
    Keyword("http-hardening", 1, None),
    Keyword("id", 1, Some(id)),
    Keyword("idle-ping", 1, None),
    Keyword("label", 1, None),
    Keyword("maxconn", 1, Some(count)),
    Keyword("name", 1, Some(name)),
    Keyword("nbconn", 1, None),
    Keyword("nice", 1, None),
    Keyword("process", 1, None),
    Keyword("proto", 1, None),
    Keyword("shards", 1, None),
    Keyword("thread", 1, None),
    Keyword("cc", 1, None),
    Keyword("defer-accept", 0, Some(switch)),
    Keyword("interface", 1, Some(interface)),
    Keyword("mss", 1, Some(mss)),
    Keyword("tcp-md5sig", 1, None),
    Keyword("tcp-ss", 1, None),
    Keyword("tcp-ut", 1, Some(tcp_ut)),
    Keyword("tfo", 0, Some(switch)),
    Keyword("transparent", 0, Some(switch)),
    Keyword("v4v6", 0, Some(switch)),
    Keyword("v6only", 0, Some(switch)),
    Keyword("namespace", 1, None),
    Keyword("gid", 1, Some(gid)),
    Keyword("group", 1, Some(group)),
    Keyword("mode", 1, Some(mode)),
    Keyword("uid", 1, Some(uid)),
    Keyword("user", 1, Some(user)),
];

/// An option that was found.
pub(crate) struct Found {
    parse: Parser,
    /// Words it takes after itself.
    pub values: usize,
}

impl Found {
    pub(crate) fn apply(
        &self,
        options: &Options,
        bind: &mut BindLine,
        word: &[u8],
        value: &[u8],
    ) -> Result<(), Vec<u8>> {
        (self.parse)(options, bind, word, value)
    }
}

/// The option `word`, or what to suggest instead of it.
pub(crate) fn find_option(word: &[u8]) -> Result<Found, Option<&'static [u8]>> {
    // `name(...)` is looked up by its name.
    let name = word.split(|&c| c == b'(').next().unwrap_or_default();
    KEYWORDS
        .iter()
        .find(|k| k.0.as_bytes() == name)
        .and_then(|&Keyword(_, values, parse)| parse.map(|parse| Found { parse, values }))
        .ok_or_else(|| {
            let known = KEYWORDS.iter().map(|k| k.0.as_bytes());
            best_match(word, known.filter(|&k| k != word))
        })
}

/// `str2listener()`: the comma-separated addresses of a bind line. `prefix` is
/// that of `unix-bind` for the sockets of proxies.
pub(crate) fn parse_listeners(
    context: &mut Context,
    argument: &[u8],
    prefix: Option<&[u8]>,
) -> Result<Vec<Listen>, Vec<u8>> {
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
            path_prefix: prefix,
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

fn missing(word: &[u8], what: &str) -> Vec<u8> {
    [b"'", word, b"' : missing ", what.as_bytes()].concat()
}

fn required<'a>(word: &[u8], value: &'a [u8], what: &str) -> Result<&'a [u8], Vec<u8>> {
    if value.is_empty() {
        return Err(missing(word, what));
    }
    Ok(value)
}

fn level(_: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    bind.level = match required(word, value, "level")? {
        b"user" => AccessLevel::User,
        b"operator" => AccessLevel::Operator,
        b"admin" => AccessLevel::Admin,
        _ => {
            return Err([
                b"'",
                word,
                b"' only supports 'user', 'operator', and 'admin' (got '",
                value,
                b"')",
            ]
            .concat());
        }
    };
    Ok(())
}

fn expose_fd(_: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    if required(word, value, "fd type")? != b"listeners" {
        return Err([
            b"'",
            word,
            b"' only supports 'listeners' (got '",
            value,
            b"')",
        ]
        .concat());
    }
    bind.expose_listeners = true;
    Ok(())
}

fn severity_output(
    _: &Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Vec<u8>> {
    bind.severity_output = match required(word, value, "severity format")? {
        b"none" => SeverityOutput::None,
        b"number" => SeverityOutput::Number,
        b"string" => SeverityOutput::String,
        _ => {
            return Err([
                b"'",
                word,
                b"' only supports 'none', 'number', and 'string' (got '",
                value,
                b"')",
            ]
            .concat());
        }
    };
    Ok(())
}

/// The options without value.
fn switch(_: &Options, bind: &mut BindLine, word: &[u8], _: &[u8]) -> Result<(), Vec<u8>> {
    let slot = match word.split(|&c| c == b'(').next().unwrap_or_default() {
        b"accept-proxy" => &mut bind.accept_proxy,
        b"defer-accept" => &mut bind.defer_accept,
        b"tfo" => &mut bind.tfo,
        b"transparent" => &mut bind.transparent,
        b"v4v6" => &mut bind.v4v6,
        _ => &mut bind.v6only,
    };
    *slot = true;
    Ok(())
}

/// `backlog` and `maxconn`
fn count(_: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    let number = atol(required(word, value, "value")?) as i32;
    let is_backlog = word.starts_with(b"backlog");
    let Ok(number) = u32::try_from(number) else {
        let bound = if is_backlog { "> 0" } else { ">= 0" };
        let tail = format!("' : invalid value {number}, must be {bound}");
        return Err([b"'", word, tail.as_bytes()].concat());
    };
    if is_backlog {
        bind.backlog = number;
    } else {
        bind.max_conn = number;
    }
    Ok(())
}

fn netscaler_cip(
    _: &Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Vec<u8>> {
    let number = atol(required(word, value, "value")?) as u32;
    if number == 0 {
        return Err([b"'", word, b"' : invalid value 0, must be >= 0"].concat());
    }
    bind.netscaler_cip = Some(number);
    Ok(())
}

fn id(options: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    if bind.sockets() != 1 {
        return Err([b"'", word, b"' can only be used with a single socket"].concat());
    }
    if value.is_empty() {
        return Err([b"'", word, b"' : expects an integer argument"].concat());
    }
    let (number, used) = strtol(value, 10);
    if used != value.len() {
        return Err([
            b"'",
            word,
            b"' : expects an integer argument, found '",
            value,
            b"'",
        ]
        .concat());
    }
    let Some(number) = u32::try_from(number as i32).ok().filter(|&n| n > 0) else {
        return Err([b"'", word, b"' : custom id has to be > 0"].concat());
    };
    if let Some(other) = options.others.iter().find(|b| b.id == Some(number)) {
        let head = format!("' : custom id {number} already used at ");
        let at = format!(":{} ('bind ", other.line);
        return Err([
            b"'",
            word,
            head.as_bytes(),
            &other.file,
            at.as_bytes(),
            &other.argument,
            b"')",
        ]
        .concat());
    }
    bind.id = Some(number);
    Ok(())
}

fn name(_: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    bind.name = Some(required(word, value, "name")?.to_vec());
    Ok(())
}

fn interface(_: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    bind.interface = Some(required(word, value, "interface name")?.to_vec());
    Ok(())
}

fn mss(_: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    let mss = atol(required(word, value, "MSS value")?) as i32;
    if mss == 0 || mss.unsigned_abs() > 65535 {
        return Err([
            b"'",
            word,
            b"' : expects an MSS with and absolute value between 1 and 65535",
        ]
        .concat());
    }
    bind.mss = mss;
    Ok(())
}

fn tcp_ut(
    options: &Options,
    bind: &mut BindLine,
    word: &[u8],
    value: &[u8],
) -> Result<(), Vec<u8>> {
    let value = required(word, value, "TCP User Timeout value")?;
    let parsed = parse_time(value, TimeUnit::Millis);
    options.time_warning.set(parsed.warning);
    bind.tcp_user_timeout = parsed.value.map_err(|error| {
        let limit = match error {
            TimeError::Overflow => "' (maximum value is 2147483647 ms or ~24.8 days)".to_string(),
            TimeError::Underflow => "' (minimum non-null value is 1 ms)".to_string(),
            TimeError::Invalid(_) => {
                return [b"'", word, b"' : expects a positive delay in milliseconds"].concat();
            }
        };
        let kind: &[u8] = if error == TimeError::Overflow {
            b"overflow"
        } else {
            b"underflow"
        };
        [
            b"timer ",
            kind,
            b" in argument '",
            value,
            b"' to '",
            word,
            limit.as_bytes(),
        ]
        .concat()
    })?;
    Ok(())
}

fn mode(_: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    let (mode, used) = strtol(value, 8);
    bind.mode = mode as u32;
    if value.is_empty() || used != value.len() {
        return Err([
            b"'",
            word,
            b"' : missing or invalid mode '",
            value,
            b"' (octal integer expected)",
        ]
        .concat());
    }
    Ok(())
}

/// A numeric id, where -1 means none.
fn owner(value: &[u8]) -> Option<u32> {
    Some(atol(value) as u32).filter(|&v| v != u32::MAX)
}

fn uid(_: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    bind.uid = owner(required(word, value, "value")?);
    Ok(())
}

fn gid(_: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    bind.gid = owner(required(word, value, "value")?);
    Ok(())
}

fn user(options: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    let value = required(word, value, "user name")?;
    let uid = options
        .system
        .user_id(value)
        .map_err(|_| [b"'", word, b"' : unknown user name '", value, b"'"].concat())?;
    bind.uid = Some(uid);
    Ok(())
}

fn group(options: &Options, bind: &mut BindLine, word: &[u8], value: &[u8]) -> Result<(), Vec<u8>> {
    let value = required(word, value, "group name")?;
    let gid = options
        .system
        .group_id(value)
        .map_err(|_| [b"'", word, b"' : unknown group name '", value, b"'"].concat())?;
    bind.gid = Some(gid);
    Ok(())
}
