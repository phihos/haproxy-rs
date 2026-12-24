//! Log-format strings, compiled to a list of nodes.
//! C: log.c: lf_expr_compile, parse_logformat_node_args, lf_expr_postcheck

use crate::expr::{Expr, ParseEnv};
use crate::place::{source_names, use_, val};
use crate::sample::SmpType;

/// Options of a node (`LOG_OPT_*`).
pub mod options {
    pub const HEXA: u32 = 0x0001;
    pub const MANDATORY: u32 = 0x0002;
    pub const QUOTE: u32 = 0x0004;
    pub const REQ_CAP: u32 = 0x0008;
    pub const RES_CAP: u32 = 0x0010;
    /// The value is encoded for use in HTTP.
    pub const HTTP: u32 = 0x0020;
    pub const ESC: u32 = 0x0040;
    /// Runs of spaces become one separator.
    pub const MERGE_SPACES: u32 = 0x0080;
    pub const BIN: u32 = 0x0100;
    pub const UTF8: u32 = 0x0200;
    pub const JSON: u32 = 0x1000;
    pub const CBOR: u32 = 0x2000;
    pub const ENCODE: u32 = JSON | CBOR;
}

const ARGUMENT_FLAGS: [(&[u8], u32); 8] = [
    (b"M", options::MANDATORY),
    (b"Q", options::QUOTE),
    (b"X", options::HEXA),
    (b"E", options::ESC),
    (b"bin", options::BIN),
    (b"utf8", options::UTF8),
    (b"json", options::JSON),
    (b"cbor", options::CBOR),
];

/// What an alias needs from the proxy that logs it (`LW_*` and its mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// Nothing particular.
    Nothing,
    /// The request or the response, which needs HTTP.
    Message,
    /// The source address of the server connection.
    SourceAddress,
}

/// A `%name` of the log-format language.
#[derive(Debug)]
pub struct Alias {
    pub name: &'static str,
    /// Only available in HTTP mode.
    pub http: bool,
    pub needs: Needs,
}

const fn tcp(name: &'static str) -> Alias {
    Alias {
        name,
        http: false,
        needs: Needs::Nothing,
    }
}

const fn http(name: &'static str) -> Alias {
    Alias {
        name,
        http: true,
        needs: Needs::Nothing,
    }
}

const fn message(name: &'static str, http: bool) -> Alias {
    Alias {
        name,
        http,
        needs: Needs::Message,
    }
}

const fn source(name: &'static str) -> Alias {
    Alias {
        name,
        http: false,
        needs: Needs::SourceAddress,
    }
}

pub const ALIASES: &[Alias] = &[
    tcp("o"),
    tcp("OG"),
    tcp("B"),
    http("CC"),
    http("CS"),
    tcp("H"),
    tcp("ID"),
    message("ST", false),
    tcp("T"),
    http("Ta"),
    tcp("Tc"),
    tcp("Th"),
    http("Ti"),
    tcp("Tl"),
    http("Tq"),
    http("Tr"),
    http("TR"),
    tcp("Td"),
    tcp("Ts"),
    tcp("Tt"),
    tcp("Tu"),
    tcp("Tw"),
    tcp("U"),
    tcp("ac"),
    tcp("b"),
    tcp("bc"),
    source("bi"),
    source("bp"),
    tcp("bq"),
    tcp("ci"),
    tcp("cp"),
    tcp("f"),
    tcp("fc"),
    tcp("fi"),
    tcp("fp"),
    tcp("ft"),
    tcp("hr"),
    tcp("hrl"),
    tcp("hs"),
    tcp("hsl"),
    message("HM", true),
    message("HP", true),
    message("HPO", true),
    message("HQ", true),
    message("HU", true),
    message("HV", true),
    tcp("lc"),
    tcp("ms"),
    tcp("pid"),
    message("r", true),
    tcp("rc"),
    message("rt", false),
    tcp("s"),
    tcp("sc"),
    tcp("si"),
    tcp("sp"),
    tcp("sq"),
    tcp("sslc"),
    tcp("sslv"),
    tcp("t"),
    http("tr"),
    http("trg"),
    http("trl"),
    tcp("ts"),
    tcp("tsc"),
];

/// The output type asked for in `%(name:type)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Typecast {
    /// The type of the value.
    Same,
    Raw,
    To(SmpType),
}

/// How a variable part is written out.
#[derive(Debug, Clone)]
pub struct Format {
    /// The name between `%(` and `)`, used by the encoders.
    pub name: Option<Vec<u8>>,
    pub typecast: Typecast,
    pub options: u32,
}

#[derive(Debug, Clone)]
pub enum Node {
    Text(Vec<u8>),
    Separator,
    Alias(&'static Alias, Format),
    Expr(Box<Expr>, Format),
}

/// A compiled log-format string.
#[derive(Debug, Clone, Default)]
pub struct LogFormat {
    pub nodes: Vec<Node>,
    /// The options `%o` sets for all of it.
    pub options: u32,
    pub file: String,
    pub line: u32,
}

/// The proxy a log-format belongs to, as far as checking it needs.
#[derive(Debug, Clone, Copy)]
pub struct LogProxy<'a> {
    /// HTTP mode, or able to upgrade to it.
    pub http: bool,
    /// A `defaults` section, about which nothing can be told.
    pub defaults: bool,
    /// `frontend`, `backend` or `proxy`.
    pub kind: &'a str,
    pub id: &'a str,
}

/// What the proxy has to provide for a log-format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Requirements {
    pub http: bool,
    /// The values exist only once the response is there.
    pub response: bool,
    /// The values exist only at the end.
    pub complete: bool,
    pub source_address: bool,
}

/// Applies `+flag,-flag,...` (`parse_logformat_node_args`).
fn apply_flags(mut node: u32, args: &[u8]) -> u32 {
    for word in args.split(|&c| c == b',') {
        let Some(at) = word.iter().rposition(|&c| c == b'+' || c == b'-') else {
            continue;
        };
        let add = word[at] == b'+';
        let name = &word[at + 1..];
        let Some(&(_, mask)) = ARGUMENT_FLAGS.iter().find(|(n, _)| *n == name) else {
            continue;
        };
        if !add {
            node &= !mask;
        } else if node & options::ENCODE != 0 {
            // the first encoding wins
            node |= mask & !options::ENCODE;
        } else {
            node |= mask;
        }
    }
    node
}

/// The states of the scanner (`LF_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Init,
    Text,
    Separator,
    Alias,
    Percent,
    Name,
    Type,
    AfterName,
    Arg,
    AfterArg,
    Expr,
    AfterExpr,
    End,
}

/// The parts of the `%...` being scanned, as offsets.
#[derive(Default)]
struct Pending {
    arg: Option<(usize, usize)>,
    alias: Option<usize>,
    name: Option<(usize, usize)>,
    typecast_at: usize,
    typecast: Option<SmpType>,
    raw: bool,
}

fn lossy(text: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(text)
}

impl Pending {
    fn format(&self, fmt: &[u8], options: u32) -> Format {
        let typecast = match self.typecast {
            _ if self.raw => Typecast::Raw,
            Some(t) => Typecast::To(t),
            None => Typecast::Same,
        };
        let name = self
            .name
            .filter(|&(from, to)| to > from)
            .map(|(from, to)| fmt[from..to].to_vec());
        Format {
            name,
            typecast,
            options,
        }
    }

    fn argument<'f>(&self, fmt: &'f [u8]) -> Option<&'f [u8]> {
        self.arg
            .filter(|&(from, to)| to > from)
            .map(|(from, to)| &fmt[from..to])
    }
}

/// Compiles `fmt` (`lf_expr_compile`). `forced` options apply to every node, and
/// `places` are the points of processing where the result is used.
pub fn compile(
    fmt: &[u8],
    env: &mut ParseEnv,
    forced: u32,
    places: u32,
) -> Result<LogFormat, String> {
    let fmt = fmt.split(|&c| c == 0).next().unwrap_or_default();
    let mut out = LogFormat {
        file: env.file.clone(),
        line: env.line,
        ..LogFormat::default()
    };
    let mut defaults = forced;
    let at = |i: usize| fmt.get(i).copied().unwrap_or(0);
    let shown = lossy(fmt);
    let mut pending = Pending::default();
    let mut state = State::Init;
    let mut start = 0;
    let mut i = 0;
    let mut previous;
    loop {
        previous = state;
        let c = at(i);
        if c == 0 {
            state = State::End;
        }
        // Set when the character opens what follows `%`, `%(name)`.
        let mut opening = false;
        match previous {
            State::Percent => {
                pending = Pending::default();
                if c == b'(' {
                    state = State::Name;
                    pending.name = Some((i + 1, i + 1));
                } else {
                    opening = true;
                }
            }
            State::Name | State::Type => {
                if state != State::Type && previous == State::Name && c == b':' {
                    state = State::Type;
                    if let Some(name) = &mut pending.name {
                        name.1 = i;
                    }
                    pending.typecast_at = i + 1;
                } else if c == b')' {
                    if previous == State::Name {
                        if let Some(name) = &mut pending.name {
                            name.1 = i;
                        }
                    } else {
                        let word = &fmt[pending.typecast_at..i];
                        match word {
                            b"raw" => pending.raw = true,
                            b"str" => pending.typecast = Some(SmpType::Str),
                            b"sint" => pending.typecast = Some(SmpType::Sint),
                            b"bool" => pending.typecast = Some(SmpType::Bool),
                            _ => {
                                return Err(format!(
                                    "unexpected output type '{}' at position {} line : '{shown}'. Supported types are: str, sint, bool, raw",
                                    lossy(word),
                                    pending.typecast_at
                                ));
                            }
                        }
                    }
                    state = State::AfterName;
                } else if !(c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
                    return Err(format!(
                        "invalid character in custom name near '{}' at position {i} line : '{shown}'",
                        char::from(c)
                    ));
                }
            }
            State::AfterName => opening = true,
            State::Arg => {
                if c == b'}' {
                    state = State::AfterArg;
                    if let Some(arg) = &mut pending.arg {
                        arg.1 = i;
                    }
                }
            }
            State::AfterArg => {
                if c == b'[' {
                    state = State::Expr;
                } else if c.is_ascii_alphanumeric() {
                    state = State::Alias;
                    pending.alias = Some(i);
                } else {
                    let arg = pending.argument(fmt).unwrap_or_default();
                    return Err(format!(
                        "parse argument modifier without alias name near '%{{{}}}'",
                        lossy(arg)
                    ));
                }
            }
            State::Expr => {
                let text = fmt.get(i..).unwrap_or_default();
                let (node, used) = expression(text, env, &pending, fmt, defaults, places)?;
                out.nodes.push(node);
                i += used;
                if at(i) == b']' {
                    state = State::AfterExpr;
                    previous = state;
                    start = i;
                } else if at(i).is_ascii_graphic() || at(i) == b' ' {
                    return Err(format!(
                        "expected ']' after '{}', but found '{}'",
                        lossy(&text[..used]),
                        char::from(at(i))
                    ));
                } else {
                    return Err(format!("missing ']' after '{}'", lossy(&text[..used])));
                }
            }
            State::Alias => {
                if !c.is_ascii_alphanumeric() {
                    state = State::Init;
                }
            }
            _ => state = State::Init,
        }
        if opening {
            if c == b'{' {
                state = State::Arg;
                pending.arg = Some((i + 1, fmt.len()));
            } else if c == b'[' {
                state = State::Expr;
            } else if c.is_ascii_alphabetic() {
                state = State::Alias;
                pending.alias = Some(i);
            } else if c == b'%' {
                state = State::Text;
            } else if c.is_ascii_digit() || c == b' ' || c == b'\t' {
                return Err(format!(
                    "unexpected alias name near '{}' at position {i} line : '{shown}'. Maybe you want to write a single '%', use the syntax '%%'",
                    char::from(c)
                ));
            } else {
                state = State::Init;
            }
        }
        if state == State::Init {
            state = match c {
                b'%' => State::Percent,
                0 => State::End,
                b' ' if forced & options::MERGE_SPACES != 0 => State::Separator,
                _ => State::Text,
            };
        }
        if state != previous || previous == State::Separator {
            match previous {
                State::Alias => {
                    let from = pending.alias.unwrap_or(i);
                    let name = &fmt[from.min(i)..i.min(fmt.len())];
                    let Some(alias) = ALIASES.iter().find(|a| a.name.as_bytes() == name) else {
                        return Err(format!(
                            "no such format alias '{}'. If you wanted to emit the '%' character verbatim, you need to use '%%'",
                            lossy(name)
                        ));
                    };
                    let mut opts = defaults;
                    if let Some(arg) = pending.argument(fmt) {
                        opts = apply_flags(opts, arg);
                    }
                    if alias.name == "o" {
                        // the options of all the following nodes
                        defaults = opts;
                        if out.options == 0 {
                            out.options = opts;
                        } else {
                            out.options &= opts;
                        }
                    } else {
                        out.nodes
                            .push(Node::Alias(alias, pending.format(fmt, opts)));
                    }
                }
                State::Text => out.nodes.push(Node::Text(fmt[start..i].to_vec())),
                State::Separator => out.nodes.push(Node::Separator),
                _ => {}
            }
            start = i;
        }
        if state == State::End {
            break;
        }
        i += 1;
    }
    if matches!(
        previous,
        State::Percent | State::Arg | State::Expr | State::Name | State::Type | State::AfterName
    ) {
        let rest = match pending.arg {
            Some((from, _)) if previous == State::Arg => lossy(&fmt[from..]).into_owned(),
            _ => "%".to_string(),
        };
        return Err(format!("truncated line after '{rest}'"));
    }
    Ok(out)
}

/// Parses the expression after `%[` (`add_sample_to_logformat_list`) and
/// returns how much of `text` it used.
fn expression(
    text: &[u8],
    env: &mut ParseEnv,
    pending: &Pending,
    fmt: &[u8],
    options: u32,
    places: u32,
) -> Result<(Node, usize), String> {
    let (expr, used) = Expr::parse_prefix(text, env)
        .map_err(|e| format!("failed to parse sample expression <{}> : {e}", lossy(text)))?;
    let mut opts = options;
    if let Some(arg) = pending.argument(fmt) {
        opts = apply_flags(opts, arg);
    }
    let fetch = expr.fetch;
    let usable = fetch.places() & places;
    if usable & val::REQUEST != 0 {
        opts |= options::REQ_CAP;
    }
    if usable & val::RESPONSE != 0 {
        opts |= options::RES_CAP;
    }
    if usable == 0 {
        return Err(format!(
            "sample fetch <{}> may not be reliably used here because it needs '{}' which is not available here",
            fetch.name,
            source_names(fetch.use_bits)
        ));
    }
    if opts & options::HTTP != 0 && fetch.use_bits & (use_::L6REQ | use_::L6RES) != 0 {
        env.warn(format!(
            "parsing [{}:{}] : L6 sample fetch <{}> ignored in HTTP log-format string.\n",
            env.file, env.line, fetch.name
        ));
    }
    let format = pending.format(fmt, opts);
    Ok((Node::Expr(Box::new(expr), format), used))
}

/// Resolves options that exclude each other (`_lf_expr_postcheck_node_opt`).
fn resolve(mut node: u32, global: u32) -> u32 {
    if node & options::HTTP != 0 {
        if global & (options::HTTP | options::ENCODE) == global & options::ENCODE
            && global & options::ENCODE != 0
        {
            node &= !options::HTTP;
        } else {
            node &= !options::ENCODE;
        }
    }
    if node & options::ENCODE != 0 {
        node &= !options::ESC;
    }
    node
}

impl LogFormat {
    /// Finishes the options once the proxy is known and says what it has to
    /// provide (`lf_expr_postcheck`).
    pub fn check(&mut self, proxy: LogProxy<'_>, env: &mut ParseEnv) -> Requirements {
        let mut needs = Requirements::default();
        self.options = resolve(self.options, 0);
        let global = self.options;
        let (file, line) = (self.file.clone(), self.line);
        for node in &mut self.nodes {
            let format = match node {
                Node::Text(_) | Node::Separator => continue,
                Node::Expr(expr, format) => {
                    let used = expr.fetch.use_bits;
                    let http = used & use_::HTTP_ANY != 0;
                    if !proxy.defaults && !proxy.http && http {
                        env.diag(format!(
                            "parsing [{file}:{line}]: sample fetch '{}' used from {} '{}' may not work as expected (item depends on HTTP proxy mode).\n",
                            expr.fetch.name, proxy.kind, proxy.id
                        ));
                    }
                    needs.http |= http;
                    needs.response |= used & (use_::HRSHP | use_::HRSHV | use_::HRSBO) != 0;
                    needs.complete |= used
                        & (use_::HRSBO | use_::RQFIN | use_::RSFIN | use_::TXFIN | use_::SSFIN)
                        != 0;
                    format
                }
                Node::Alias(alias, format) => {
                    if !proxy.defaults
                        && !proxy.http
                        && (alias.http || alias.needs == Needs::Message)
                    {
                        env.diag(format!(
                            "parsing [{file}:{line}]: format alias '{}' used from {} '{}' may not work as expected (item depends on HTTP proxy mode).\n",
                            alias.name, proxy.kind, proxy.id
                        ));
                    }
                    needs.source_address |= alias.needs == Needs::SourceAddress;
                    format
                }
            };
            if global & options::ENCODE != 0 {
                format.options &= !(options::BIN | options::ENCODE);
                format.options |= global & (options::BIN | options::ENCODE);
            } else {
                format.options &= !options::BIN;
                format.options |= global & options::BIN;
            }
            format.options = resolve(format.options, global);
        }
        needs
    }
}
