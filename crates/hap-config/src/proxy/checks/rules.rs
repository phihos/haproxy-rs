//! The words of one rule of a ruleset.
//! C: tcpcheck.c: parse_tcpcheck_connect(), parse_tcpcheck_send(),
//! parse_tcpcheck_send_http(), parse_tcpcheck_comment(),
//! parse_tcpcheck_expect(), parse_tcpcheck_action(), vars.c: parse_store()

use hap_core::msg;
use std::sync::Arc;

use hap_core::addr::{AddrOpts, AddrRequest, parse_address};
use hap_core::number::atol;
use hap_core::text::parse_binary;
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::logformat::{self, LogFormat};
use hap_sample::place::{source_names, val};
use hap_sample::regex::Regex;

use super::steps::{
    Action, CheckStatus, Connect, Custom, Expect, HeaderMatch, HeaderName, HeaderValue, HttpSend,
    Matcher, NameMethod, Send, Step, Text,
};
use crate::global::ParserEnv;
use crate::parse::{Context, Statement};
use crate::proxy::Proxy;
use crate::proxy::http_rules::{Action as Rule, VarValue, state};
use crate::proxy::sample::with_env;
use crate::proxy::server::MUXES;
use crate::proxy::server::MuxMode;

/// What a rule or its message is made of.
pub(super) type Parsed = Result<Step, Vec<u8>>;

/// The line a rule comes from and the proxy it belongs to.
pub(super) struct Source<'a, 'c, 's> {
    pub context: &'a mut Context<'c>,
    pub proxy: &'a mut Proxy,
    pub statement: &'s Statement,
}

fn step(action: Action, comment: Option<Arc<[u8]>>) -> Step {
    Step {
        index: 0,
        comment,
        action,
    }
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn fail<T>(parts: &[&[u8]]) -> Result<T, Vec<u8>> {
    Err(cat(parts))
}

impl<'s> Source<'_, '_, 's> {
    fn regex(&mut self, source: &[u8], ignore_case: bool) -> Result<Arc<Regex>, Vec<u8>> {
        let regex = Regex::without_captures(source, ignore_case)?;
        let context = &mut *self.context;
        if regex.unrunnable() {
            context
                .unserved
                .add_regex(source, context.file, context.line);
        }
        Ok(Arc::new(regex))
    }

    /// Word `i` of the line, empty past the last one.
    pub fn arg(&self, i: usize) -> &'s [u8] {
        self.statement.arg(i)
    }

    /// The word after the one at `i`, which must be there.
    fn value(&self, i: usize, expects: &str) -> Result<&'s [u8], Vec<u8>> {
        match self.arg(i + 1) {
            [] => fail(&[b"'", self.arg(i), b"' expects ", expects.as_bytes()]),
            value => Ok(value),
        }
    }

    pub fn log_format(&mut self, text: &[u8]) -> Result<Arc<LogFormat>, Vec<u8>> {
        with_env(self.context, self.proxy, ArgContext::Tck, |env| {
            logformat::compile(text, env, 0, val::BE_CHK_RUL)
        })
        .map(Arc::new)
    }

    /// A log-format string whose mistakes are named with it.
    fn quoted_format(&mut self, text: &[u8]) -> Result<Arc<LogFormat>, Vec<u8>> {
        self.log_format(text)
            .map_err(|why| cat(&[b"'", text, b"' invalid log-format string (", &why, b").\n"]))
    }

    /// An expression of one word, available where checks run.
    pub fn expression(&mut self, text: &[u8], what: &str) -> Result<Arc<Expr>, Vec<u8>> {
        let parsed = with_env(self.context, self.proxy, ArgContext::Tck, |env| {
            Expr::parse(&[text], &mut 0, env)
        });
        let head = msg!("error detected while parsing {} expression : ", what);
        let expr = parsed.map_err(|why| cat(&[head.as_slice(), why.as_slice()]))?;
        if expr.fetch.places() & val::BE_CHK_RUL == 0 {
            let from = source_names(expr.fetch.use_bits);
            return fail(&[
                head.as_slice(),
                b" fetch method '",
                text,
                b"' extracts information from '",
                from.as_bytes(),
                b"', none of which is available here.\n",
            ]);
        }
        Ok(Arc::new(expr))
    }

    /// `[tcp-check|http-check] connect`; `rules` are those before it.
    pub fn connect(&mut self, rules: &[Step]) -> Parsed {
        for rule in rules {
            match &rule.action {
                Action::Connect(_) => break,
                Action::Comment(_) | Action::Variable(_) => {}
                Action::Send(Send::Http(send)) if send.from_option => {}
                _ => {
                    return Err(
                        b"first step MUST also be a 'connect', optionally preceded by a \
                                 'set-var', an 'unset-var' or a 'comment', when there is a \
                                 'connect' step in the tcp-check ruleset"
                            .to_vec(),
                    );
                }
            }
        }

        let mut connect = Connect::default();
        let mut comment = None;
        let mut i = 2;
        while !self.arg(i).is_empty() {
            let word = self.arg(i);
            match word {
                b"default" => connect.default = true,
                b"addr" => {
                    let value = self.value(i, "<ipv4|ipv6> as argument.")?;
                    connect.address = Some(self.address(value)?);
                    i += 1;
                }
                b"port" => {
                    let value =
                        self.value(i, "a port number or a sample expression as argument.")?;
                    i += 1;
                    self.port(value, &mut connect)?;
                }
                b"proto" => {
                    let value = self.value(i, "a MUX protocol as argument.")?;
                    let Some(mux) = MUXES.iter().find(|m| m.name.as_bytes() == value) else {
                        return fail(&[b"'", word, b"' : unknown MUX protocol '", value, b"'."]);
                    };
                    let wrong = |kind: &str| {
                        fail(&[
                            b"'",
                            word,
                            b"' : invalid MUX protocol '",
                            value,
                            b"' for ",
                            kind.as_bytes(),
                        ])
                    };
                    if self.arg(0) == b"tcp-check" && mux.mode != MuxMode::Tcp {
                        return wrong("tcp-check");
                    }
                    if self.arg(0) == b"http-check" && mux.mode != MuxMode::Http {
                        return wrong("http-check");
                    }
                    connect.mux = Some(mux);
                    i += 1;
                }
                b"comment" => {
                    let value = self.value(i, "a string as argument.")?;
                    comment = Some(value.into());
                    i += 1;
                }
                b"send-proxy" => connect.send_proxy = true,
                b"via-socks4" => connect.via_socks4 = true,
                b"linger" => connect.linger = true,
                b"ssl" => {
                    self.proxy.checks.uses_tls = true;
                    connect.tls = true;
                }
                b"sni" => {
                    let value = self.value(i, "a string as argument.")?;
                    connect.sni = Some(value.to_vec());
                    i += 1;
                }
                b"alpn" => {
                    let value = self.arg(i + 1);
                    let head: &[u8] = b"'alpn' : ";
                    if value.is_empty() {
                        return fail(&[head, b"missing the comma-delimited ALPN protocol suite"]);
                    }
                    let wire = crate::tls::protocols(value).map_err(|name| {
                        cat(&[head, b"ALPN protocol name too long : '", &name, b"'"])
                    })?;
                    connect.alpn = Some(wire);
                    i += 1;
                }
                _ => {
                    return fail(&[
                        b"expects 'comment', 'port', 'addr', 'send-proxy', 'ssl', 'sni', 'alpn' \
                          or 'via-socks4', 'linger', 'default' but got '",
                        word,
                        b"' as argument.",
                    ]);
                }
            }
            i += 1;
        }
        Ok(step(Action::Connect(Box::new(connect)), comment))
    }

    fn address(&mut self, value: &[u8]) -> Result<hap_core::addr::ParsedAddr, Vec<u8>> {
        let request = AddrRequest {
            opts: AddrOpts::RESOLVE | AddrOpts::PORT_OK | AddrOpts::STREAM | AddrOpts::CONNECT,
            experimental: self.context.global.experimental_allowed,
            ..AddrRequest::default()
        };
        let env = ParserEnv {
            env: self.context.env,
            system: self.context.system,
            gai: self.context.global.getaddrinfo,
        };
        let parsed =
            parse_address(value, &request, &env).map_err(|why| cat(&[b"'addr' : ", &why, b"."]))?;
        self.context.global.experimental_used |= parsed.used_experimental;
        Ok(parsed)
    }

    /// The `port` of a `connect`: a number, else an expression.
    fn port(&mut self, value: &[u8], connect: &mut Connect) -> Result<(), Vec<u8>> {
        connect.port_expr = None;
        connect.port = 0;
        let (number, used) = read_uint(value);
        if used != value.len() {
            connect.port_expr = Some(self.expression(value, "port")?);
        } else if !(1..=65535).contains(&number) {
            return fail(&[
                b"expects a valid TCP port (from range 1 to 65535) or a sample expression, got ",
                value,
                b".",
            ]);
        } else {
            connect.port = number as u16;
        }
        Ok(())
    }

    /// `tcp-check send`, `send-lf`, `send-binary` and `send-binary-lf`.
    pub fn send(&mut self) -> Parsed {
        let kind = self.arg(1);
        let data = self.arg(2);
        if data.is_empty() {
            // C gives the words to the message in the wrong order.
            let what: &[u8] = if kind == b"send-binary" {
                b"binary string"
            } else {
                b"string"
            };
            return fail(&[b"'", what, b"' expects a ", kind, b" as argument"]);
        }
        let mut comment = None;
        let mut i = 3;
        while !self.arg(i).is_empty() {
            if self.arg(i) != b"comment" {
                return fail(&[
                    b"expects 'comment' but got '",
                    self.arg(i),
                    b"' as argument.",
                ]);
            }
            comment = Some(self.value(i, "a string as argument.")?.into());
            i += 2;
        }
        let send =
            match kind {
                b"send" => Send::Data(data.to_vec()),
                b"send-binary" => Send::Data(parse_binary(data).map_err(|why| {
                    cat(&[b"'", data, b"' invalid binary string (", &why, b").\n"])
                })?),
                _ => Send::Format {
                    format: self.quoted_format(data)?,
                    binary: kind == b"send-binary-lf",
                },
            };
        Ok(step(Action::Send(send), comment))
    }

    /// `http-check send`
    pub fn send_http(&mut self) -> Parsed {
        let mut send = HttpSend::default();
        let (mut uri, mut body) = (None, None);
        let mut headers: Vec<(&[u8], &[u8])> = Vec::new();
        let mut host = None;
        let mut comment = None;
        let limit = usize::from(self.context.global.tune.max_http_headers);
        let mut i = 2;
        while !self.arg(i).is_empty() {
            let word = self.arg(i);
            match word {
                b"meth" => {
                    send.method = Some(self.value(i, "a string as argument.")?.to_vec());
                    i += 1;
                }
                b"uri" | b"uri-lf" => {
                    let value = self.value(i, "a string as argument.")?;
                    uri = Some((value, word == b"uri-lf"));
                    i += 1;
                }
                b"ver" => {
                    send.version = Some(self.value(i, "a string as argument.")?.to_vec());
                    i += 1;
                }
                b"hdr" => {
                    let (name, value) = (self.arg(i + 1), self.arg(i + 2));
                    if name.is_empty() || value.is_empty() {
                        return fail(&[b"'", word, b"' expects <name> and <value> as arguments"]);
                    }
                    i += 2;
                    if name.eq_ignore_ascii_case(b"host") {
                        if let Some(at) = host {
                            let previous: (&[u8], &[u8]) = headers[at];
                            return fail(&[
                                b"'",
                                name,
                                b"' header already defined (previous value is '",
                                previous.1,
                                b"')",
                            ]);
                        }
                        host = Some(headers.len());
                    } else if name.eq_ignore_ascii_case(b"content-length")
                        || name.eq_ignore_ascii_case(b"transfer-encoding")
                    {
                        i += 1;
                        continue;
                    }
                    if headers.len() + 1 >= limit {
                        let text = msg!("too many headers (tune.http.maxhdr is {})", limit);
                        return Err(text);
                    }
                    headers.push((name, value));
                }
                b"body" | b"body-lf" => {
                    let value = self.value(i, "a string as argument.")?;
                    body = Some((value, word == b"body-lf"));
                    i += 1;
                }
                b"comment" => {
                    comment = Some(self.value(i, "a string as argument.")?.into());
                    i += 1;
                }
                _ => {
                    return fail(&[
                        b"expects 'comment', 'meth', 'uri', 'uri-lf', 'ver', 'hdr', 'body' or \
                          'body-lf' but got '",
                        word,
                        b"' as argument.",
                    ]);
                }
            }
            i += 1;
        }

        send.uri = match uri {
            Some((text, true)) => Some(Text::Format(self.quoted_format(text)?)),
            Some((text, false)) => Some(Text::Plain(text.to_vec())),
            None => None,
        };
        for (name, value) in headers {
            let value = self.log_format(value)?;
            send.headers.push((name.to_vec(), value));
        }
        send.body = match body {
            Some((text, true)) => Some(Text::Format(self.quoted_format(text)?)),
            Some((text, false)) => Some(Text::Plain(text.to_vec())),
            None => None,
        };
        Ok(step(Action::Send(Send::Http(Box::new(send))), comment))
    }

    /// `comment <text>`
    pub fn comment(&mut self) -> Parsed {
        let text = self.arg(2);
        if text.is_empty() {
            return Err(b"expects a string as argument".to_vec());
        }
        Ok(step(Action::Comment(text.into()), None))
    }

    /// `expect`, for the pattern kinds of HTTP checks if `http`.
    pub fn expect(&mut self, http: bool) -> Parsed {
        let words = ExpectWords::read(self, http)?;
        // The messages are compiled before the pattern is looked at.
        let on_success = words
            .on_success
            .map(|t| self.quoted_format(t))
            .transpose()?;
        let on_error = words.on_error.map(|t| self.quoted_format(t)).transpose()?;
        let matcher = match (words.pattern, &words.header) {
            (Some((kind, pattern)), _) => self.matcher(kind, pattern)?,
            (None, Some(header)) => Matcher::Header(Box::new(self.header(header)?)),
            (None, None) => return Err(b"pattern not found".to_vec()),
        };
        let mut expect = Expect::new(matcher);
        expect.inverted = words.inverted;
        expect.min_recv = words.min_recv;
        expect.ok_status = words.ok_status;
        expect.error_status = words.error_status;
        expect.timeout_status = words.timeout_status;
        expect.status_code = words.status_code;
        expect.on_success = on_success;
        expect.on_error = on_error;
        Ok(step(Action::Expect(Box::new(expect)), words.comment))
    }

    fn matcher(&mut self, kind: Kind, pattern: &[u8]) -> Result<Matcher, Vec<u8>> {
        let mut regex = |source: &[u8]| self.regex(source, false);
        Ok(match kind {
            Kind::Custom => Matcher::Custom(Custom::Unset),
            Kind::Status => Matcher::Status(status_ranges(pattern)?),
            Kind::String => Matcher::String(pattern.to_vec()),
            Kind::Body => Matcher::Body(pattern.to_vec()),
            Kind::Binary => Matcher::Binary(
                parse_binary(pattern)
                    .map_err(|why| cat(&[b"invalid binary string (", &why, b")"]))?,
            ),
            Kind::StringRegex => Matcher::StringRegex(regex(pattern)?),
            Kind::BinaryRegex => Matcher::BinaryRegex(regex(pattern)?),
            Kind::StatusRegex => Matcher::StatusRegex(regex(pattern)?),
            Kind::BodyRegex => Matcher::BodyRegex(regex(pattern)?),
            Kind::StringFormat => Matcher::StringFormat(self.quoted_format(pattern)?),
            Kind::BinaryFormat => Matcher::BinaryFormat(self.quoted_format(pattern)?),
            Kind::BodyFormat => Matcher::BodyFormat(self.quoted_format(pattern)?),
        })
    }

    fn header(&mut self, words: &HeaderWords<'s>) -> Result<HeaderMatch, Vec<u8>> {
        let name = match words.name_method {
            None => HeaderName::Regex(self.regex(words.name, true)?),
            Some(method) if words.name_format => {
                HeaderName::Compare(method, Text::Format(self.quoted_format(words.name)?))
            }
            Some(method) => HeaderName::Compare(method, Text::Plain(words.name.to_vec())),
        };
        let value = match words.value {
            None => None,
            Some((None, _, text)) => Some(HeaderValue::Regex(self.regex(text, false)?)),
            Some((Some(method), true, text)) => Some(HeaderValue::Compare(
                method,
                Text::Format(self.quoted_format(text)?),
            )),
            Some((Some(method), false, text)) => {
                Some(HeaderValue::Compare(method, Text::Plain(text.to_vec())))
            }
        };
        Ok(HeaderMatch {
            name,
            value,
            full: words.full,
        })
    }

    /// `set-var(...)` and its relatives (`parse_tcpcheck_action()`), whose
    /// name `keyword` has been found.
    pub fn variable(&mut self, keyword: &str) -> Parsed {
        let rule = self
            .variable_rule(keyword)
            .map_err(|why| cat(&[b"'", keyword.as_bytes(), b"' : ", &why]))?;
        Ok(step(Action::Variable(Box::new(rule)), None))
    }

    fn variable_rule(&mut self, keyword: &str) -> Result<Rule, Vec<u8>> {
        let action = self.arg(1);
        if keyword == "set-vars-from-map" {
            return state::from_map(self.context, self.proxy, ArgContext::Tck, action);
        }
        let name = state::variable_name(self.context, action)?;
        if !name.store {
            return Ok(Rule::UnsetVar(name.var));
        }
        let value = if name.formatted {
            VarValue::Format(Box::new(Arc::unwrap_or_clone(
                self.log_format(self.arg(2))?,
            )))
        } else {
            let count = (2..).take_while(|&i| !self.arg(i).is_empty()).count();
            let words: Vec<&[u8]> = (2..2 + count.max(1)).map(|i| self.arg(i)).collect();
            let expr = with_env(self.context, self.proxy, ArgContext::Tck, |env| {
                Expr::parse(&words, &mut 0, env)
            })?;
            if expr.fetch.places() & val::BE_CHK_RUL == 0 {
                let from = source_names(expr.fetch.use_bits);
                return fail(&[
                    b"fetch method '",
                    action,
                    b"' extracts information from '",
                    from.as_bytes(),
                    b"', none of which is available here",
                ]);
            }
            VarValue::Expression(Box::new(expr))
        };
        Ok(Rule::SetVar {
            var: name.var,
            conditions: name.conditions,
            value,
        })
    }
}

/// `read_uint()`: the digits at the start, which wrap as in C.
fn read_uint(text: &[u8]) -> (u32, usize) {
    let mut number = 0u32;
    let mut used = 0;
    for &c in text.iter().take_while(|c| c.is_ascii_digit()) {
        number = number.wrapping_mul(10).wrapping_add(u32::from(c - b'0'));
        used += 1;
    }
    (number, used)
}

/// `200-399,404`
fn status_ranges(pattern: &[u8]) -> Result<Vec<(u32, u32)>, Vec<u8>> {
    let mut ranges = Vec::new();
    let mut rest = pattern;
    loop {
        let (low, used) = read_uint(rest);
        rest = &rest[used..];
        let mut high = low;
        if let Some(after) = rest.strip_prefix(b"-") {
            let (number, used) = read_uint(after);
            high = number;
            rest = &after[used..];
        }
        if low > high {
            return fail(&[b"invalid range of status codes '", pattern, b"'"]);
        }
        ranges.push((low, high));
        match rest.split_first() {
            None => return Ok(ranges),
            Some((b',', after)) => rest = after,
            Some((&c, _)) => {
                return fail(&[
                    b"invalid character '",
                    &[c],
                    b"' in the list of status codes",
                ]);
            }
        }
    }
}

/// The kind of pattern of an `expect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    String,
    StringRegex,
    StringFormat,
    Binary,
    BinaryRegex,
    BinaryFormat,
    Status,
    StatusRegex,
    Body,
    BodyRegex,
    BodyFormat,
    Custom,
}

/// The words of `hdr` and `fhdr`.
#[derive(Debug, Default, Clone)]
struct HeaderWords<'a> {
    full: bool,
    name: &'a [u8],
    /// `None` is a regular expression.
    name_method: Option<NameMethod>,
    name_format: bool,
    /// Method, whether a log-format string, and text.
    value: Option<(Option<NameMethod>, bool, &'a [u8])>,
}

/// What the words of an `expect` say, before anything is compiled.
struct ExpectWords<'a> {
    pattern: Option<(Kind, &'a [u8])>,
    header: Option<HeaderWords<'a>>,
    inverted: bool,
    min_recv: i32,
    comment: Option<Arc<[u8]>>,
    on_success: Option<&'a [u8]>,
    on_error: Option<&'a [u8]>,
    ok_status: Option<CheckStatus>,
    error_status: Option<CheckStatus>,
    timeout_status: Option<CheckStatus>,
    status_code: Option<Arc<Expr>>,
}

/// `str`, `beg`, `end`, `sub` or `reg` after `-m`; `None` is `reg`.
fn method_of(
    header: &[u8],
    option: &[u8],
    method: &[u8],
    format: bool,
) -> Result<Option<NameMethod>, Vec<u8>> {
    Ok(Some(match method {
        b"" => {
            return fail(&[
                b"'",
                header,
                b"' : '",
                option,
                b"' expects at a matching pattern ('str', 'beg', 'end', 'sub' or 'reg')",
            ]);
        }
        b"str" => NameMethod::Exact,
        b"beg" => NameMethod::Prefix,
        b"end" => NameMethod::Suffix,
        b"sub" => NameMethod::Substring,
        b"reg" if format => {
            return fail(&[
                b"'",
                header,
                b"': log-format string is not supported with a regex matching method",
            ]);
        }
        b"reg" => return Ok(None),
        _ => {
            return fail(&[
                b"'",
                header,
                b"' : '",
                option,
                b"' only supports 'str', 'beg', 'end', 'sub' or 'reg' (got '",
                method,
                b"')",
            ]);
        }
    }))
}

impl<'s> ExpectWords<'s> {
    fn read(source: &mut Source<'_, '_, 's>, http: bool) -> Result<ExpectWords<'s>, Vec<u8>> {
        if source.arg(2).is_empty() {
            return Err(b"expects at least a matching pattern as arguments".to_vec());
        }
        let mut out = ExpectWords {
            pattern: None,
            header: None,
            inverted: false,
            min_recv: -1,
            comment: None,
            on_success: None,
            on_error: None,
            ok_status: None,
            error_status: None,
            timeout_status: None,
            status_code: None,
        };
        let mut i = 2;
        while !source.arg(i).is_empty() {
            let mut word = source.arg(i);
            let mut in_pattern = false;
            while word.first() == Some(&b'!') {
                in_pattern = true;
                while let Some(rest) = word.strip_prefix(b"!") {
                    out.inverted = !out.inverted;
                    word = rest;
                }
                if word.is_empty() {
                    i += 1;
                    word = source.arg(i);
                }
            }
            out.word(source, http, &mut i, word, in_pattern)?;
            i += 1;
        }
        Ok(out)
    }

    /// The word at `i`, which is `word` without its `!`s.
    fn word(
        &mut self,
        source: &mut Source<'_, '_, 's>,
        http: bool,
        i: &mut usize,
        word: &'s [u8],
        negated: bool,
    ) -> Result<(), Vec<u8>> {
        let unsupported = || fail(&[b"[!] not supported with '", word, b"'"]);
        let bad_word = |http: bool| {
            let head: &[u8] = if http {
                b"'only supports min-recv, [!]string', '[!]rstring', '[!]string-lf', \
                  '[!]status', '[!]rstatus', [!]hdr, [!]fhdr or comment but got '"
            } else {
                b"'only supports min-recv, '[!]binary', '[!]string', '[!]rstring', \
                  '[!]string-lf''[!]rbinary', '[!]binary-lf' or comment but got '"
            };
            fail(&[head, word, b"' as argument."])
        };
        let has_pattern = self.pattern.is_some() || self.header.is_some();
        let one_pattern = || fail(&[b"only one pattern expected"]);
        // The word after this one.
        let value = |source: &Source<'_, '_, 's>, at: usize, what: &str| match source.arg(at + 1) {
            [] => fail(&[b"'", word, b"' expects ", what.as_bytes()]),
            value => Ok(value),
        };
        match word {
            b"min-recv" => {
                if negated {
                    return unsupported();
                }
                let text = value(source, *i, "a integer as argument")?;
                *i += 1;
                let number = atol(text);
                let Some(number) = i32::try_from(number).ok().filter(|&n| n >= -1) else {
                    return fail(&[b"'", word, b"' expects -1 or an integer from 0 to INT_MAX"]);
                };
                self.min_recv = number;
            }
            b"string" | b"rstring" | b"binary" | b"rbinary" | b"string-lf" | b"binary-lf" => {
                if http && matches!(word, b"binary" | b"rbinary") {
                    return bad_word(true);
                }
                if has_pattern {
                    return one_pattern();
                }
                let kind = match word {
                    b"string" if http => Kind::Body,
                    b"rstring" if http => Kind::BodyRegex,
                    b"string" => Kind::String,
                    b"rstring" => Kind::StringRegex,
                    b"binary" => Kind::Binary,
                    b"rbinary" => Kind::BinaryRegex,
                    b"string-lf" if http => Kind::BodyFormat,
                    b"string-lf" => Kind::StringFormat,
                    _ if http => return bad_word(true),
                    _ => Kind::BinaryFormat,
                };
                let pattern = value(source, *i, "a <pattern> as argument")?;
                *i += 1;
                self.pattern = Some((kind, pattern));
            }
            b"status" | b"rstatus" => {
                if !http {
                    return bad_word(false);
                }
                if has_pattern {
                    return one_pattern();
                }
                let kind = if word == b"status" {
                    Kind::Status
                } else {
                    Kind::StatusRegex
                };
                let pattern = value(source, *i, "a <pattern> as argument")?;
                *i += 1;
                self.pattern = Some((kind, pattern));
            }
            b"custom" => {
                if negated {
                    return unsupported();
                }
                if has_pattern {
                    return one_pattern();
                }
                // Accepted, though only the presets give such a rule its
                // function; C crashes when a check runs one of these.
                self.pattern = Some((Kind::Custom, b""));
            }
            b"hdr" | b"fhdr" => {
                if !http {
                    return bad_word(false);
                }
                if has_pattern {
                    return one_pattern();
                }
                self.header = Some(header_words(source, i, word)?);
            }
            b"comment" => {
                if negated {
                    return unsupported();
                }
                self.comment = Some(value(source, *i, "a string as argument")?.into());
                *i += 1;
            }
            b"on-success" | b"on-error" => {
                if negated {
                    return unsupported();
                }
                let text = value(source, *i, "a string as argument")?;
                *i += 1;
                if word == b"on-success" {
                    self.on_success = Some(text);
                } else {
                    self.on_error = Some(text);
                }
            }
            b"ok-status" | b"error-status" | b"tout-status" => {
                if negated {
                    return unsupported();
                }
                let text = value(source, *i, "a string as argument")?;
                *i += 1;
                self.status(word, text)?;
            }
            b"status-code" => {
                if negated {
                    return unsupported();
                }
                let text = value(source, *i, "an expression as argument")?;
                *i += 1;
                self.status_code = Some(source.expression(text, "status-code")?);
            }
            _ => return bad_word(http),
        }
        Ok(())
    }

    fn status(&mut self, word: &[u8], text: &[u8]) -> Result<(), Vec<u8>> {
        use CheckStatus as S;
        let (slot, known, expected): (_, &[(&str, S)], &str) = match word {
            b"ok-status" => (
                &mut self.ok_status,
                &[
                    ("L7OK", S::L7Ok),
                    ("L7OKC", S::L7OkConditional),
                    ("L6OK", S::L6Ok),
                    ("L4OK", S::L4Ok),
                ],
                "'L4OK', 'L6OK', 'L7OK' or 'L7OKC'",
            ),
            b"error-status" => (
                &mut self.error_status,
                &[
                    ("L7RSP", S::L7Response),
                    ("L7STS", S::L7Status),
                    ("L7OKC", S::L7OkConditional),
                    ("L6RSP", S::L6Response),
                    ("L4CON", S::L4Connection),
                ],
                "'L4CON', 'L6RSP', 'L7RSP' or 'L7STS'",
            ),
            _ => (
                &mut self.timeout_status,
                &[
                    ("L7TOUT", S::L7Timeout),
                    ("L6TOUT", S::L6Timeout),
                    ("L4TOUT", S::L4Timeout),
                ],
                "'L4TOUT', 'L6TOUT' or 'L7TOUT'",
            ),
        };
        let found = known
            .iter()
            .find(|(name, _)| name.as_bytes().eq_ignore_ascii_case(text));
        let Some(&(_, status)) = found else {
            return fail(&[
                b"'",
                word,
                b"' only supports ",
                expected.as_bytes(),
                b" status (got '",
                text,
                b"').",
            ]);
        };
        *slot = Some(status);
        Ok(())
    }
}

/// `hdr name[-lf] [-m <method>] <name> [value[-lf] [-m <method>] <value>]`.
/// `i` is left at the last word taken.
fn header_words<'s>(
    source: &Source<'_, '_, 's>,
    i: &mut usize,
    header: &'s [u8],
) -> Result<HeaderWords<'s>, Vec<u8>> {
    let mut out = HeaderWords {
        full: header == b"fhdr",
        ..HeaderWords::default()
    };
    let (first, second) = (source.arg(*i + 1), source.arg(*i + 2));
    if first.is_empty() || second.is_empty() || !matches!(first, b"name" | b"name-lf") {
        return fail(&[
            b"'",
            header,
            b"' expects at the name keyword as first argument followed by a pattern",
        ]);
    }
    out.name_format = first == b"name-lf";
    *i += 2;
    out.name_method = if source.arg(*i) == b"-m" {
        let method = method_of(header, b"-m", source.arg(*i + 1), out.name_format)?;
        *i += 2;
        method
    } else {
        Some(NameMethod::Exact)
    };
    out.name = source.arg(*i);
    let word = source.arg(*i + 1);
    if !matches!(word, b"value" | b"value-lf") {
        return Ok(out);
    }
    let format = word == b"value-lf";
    let method = if source.arg(*i + 2) == b"-m" {
        *i += 2;
        method_of(header, b"-m", source.arg(*i + 1), format)?
    } else {
        Some(NameMethod::Exact)
    };
    let value = source.arg(*i + 2);
    if value.is_empty() {
        return fail(&[b"'", header, b"' expect a pattern with the value keyword"]);
    }
    *i += 2;
    out.value = Some((method, format, value));
    Ok(out)
}
