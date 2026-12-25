//! `log-forward` sections: frontends which take syslog messages on stream
//! and datagram sockets and send them on as their `log` lines say.
//! C: log.c: cfg_parse_log_forward()

use hap_core::number::atol;
use hap_core::text::invalid_name_char;
use hap_core::units::{TimeError, TimeUnit, parse_time};

use crate::bind::{BindLine, Error, Options, find_option, finish_line};
use crate::bind::{parse_listeners, parse_receivers};
use crate::diag::ErrorCode;
use crate::parse::{Context, Modifier, Section, Statement};
use crate::proxy::bind::{apply_options, indented};
use crate::proxy::logging::{Logger, parse_logger};
use crate::proxy::options::Flags;
use crate::proxy::{Caps, Mode, Proxy};

pub const SECTION: Section = Section {
    name: "log-forward",
    parse,
    post: None,
};

/// What C writes for the argument of the `bind` lines of these sections,
/// which it does not keep.
const NO_ARGUMENT: &[u8] = b"(null)";

/// `maxconn` of a section without the line.
const DEFAULT_MAXCONN: u32 = 10;

/// `option host`: what becomes of the host name of a forwarded message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOption {
    Replace,
    Fill,
    Keep,
    Append,
}

/// One `log-forward` section.
#[derive(Debug)]
pub struct LogForward {
    /// The frontend C makes of it: `binds` (those whose sockets are datagram
    /// ones come from `dgram-bind`), `logging.loggers`, `max_conn`, `backlog`,
    /// `timeouts.client` and the options `ASSUME_RFC6587_NTF` and
    /// `DONT_PARSE_LOG`.
    pub proxy: Box<Proxy>,
    /// `option host`; `None` after `no option host` or `default option host`.
    pub host: Option<HostOption>,
}

/// The `log-forward` sections.
#[derive(Debug, Default)]
pub struct LogForwards {
    /// In order of declaration.
    pub list: Vec<LogForward>,
    /// What the lines of the section being read configure.
    current: Option<Current>,
}

#[derive(Debug)]
enum Current {
    Section(usize),
    /// A proxy which has the name of the section: C then applies the lines to
    /// that one, which shows in the messages about them only.
    Other(Box<LogForward>),
}

impl LogForwards {
    pub fn find(&self, name: &[u8]) -> Option<&LogForward> {
        self.list.iter().find(|l| l.proxy.name == name)
    }

    /// The sockets of all sections.
    pub fn sockets(&self) -> usize {
        let binds = self.list.iter().flat_map(|l| &l.proxy.binds);
        binds.map(BindLine::sockets).sum()
    }
}

fn section(name: &[u8], caps: Caps, context: &Context) -> Box<LogForward> {
    let mut proxy = Proxy::internal(name, caps, DEFAULT_MAXCONN);
    proxy.mode = Mode::Log;
    proxy.file = context.file.to_vec();
    proxy.line = context.line;
    Box::new(LogForward {
        proxy: Box::new(proxy),
        host: Some(HostOption::Fill),
    })
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    if statement.arg(0) == b"log-forward" {
        return header(context, statement);
    }
    let current = context.sections.log_forwards.current.take();
    // Without a section, after a header that was refused.
    let mut current = current.unwrap_or_else(|| Current::Other(section(b"", Caps::FE, context)));
    let status = match &mut current {
        Current::Other(forward) => line(context, forward, statement),
        Current::Section(at) => {
            let mut forward = context.sections.log_forwards.list.remove(*at);
            let status = line(context, &mut forward, statement);
            context.sections.log_forwards.list.insert(*at, forward);
            status
        }
    };
    context.sections.log_forwards.current = Some(current);
    status
}

fn fail(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT_FATAL
}

/// A mistake after which nothing more of the configuration is read.
fn abort(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT | ErrorCode::ABORT
}

/// The messages about names taken, which C writes with a capital.
fn named_like(
    context: &mut Context,
    what: &str,
    name: &[u8],
    other: &[u8],
    file: &[u8],
    line: u32,
) {
    let message = [
        format!(
            "Parsing [{}:{}]: {what} '",
            lossy(context.file),
            context.line
        )
        .as_bytes(),
        name,
        b"' has the same name as ",
        other,
        format!(" declared at {}:{line}.", lossy(file)).as_bytes(),
    ]
    .concat();
    context.diag.alert(message);
}

fn lossy(text: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(text)
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    context.sections.log_forwards.current = None;
    if name.is_empty() {
        return abort(context, &[b"missing name for log-forward section."]);
    }
    if let Some(status) = super::too_many_args(context, statement, 1, 0) {
        return status;
    }
    if let Some(bad) = invalid_name_char(name) {
        return abort(
            context,
            &[
                b"character '",
                name.get(bad..=bad).unwrap_or_default(),
                b"' is not permitted in 'log-forward' name '",
                name,
                b"'.",
            ],
        );
    }
    let forwards = &mut context.sections.log_forwards;
    if let Some(at) = forwards.list.iter().position(|l| l.proxy.name == name) {
        let other = &forwards.list[at].proxy;
        let (file, line) = (other.file.clone(), other.line);
        forwards.current = Some(Current::Section(at));
        let message = [
            format!(
                "Parsing [{}:{}]: log-forward section '",
                lossy(context.file),
                context.line
            )
            .as_bytes(),
            name,
            format!(
                "' has the same name as another log-forward section declared at {}:{line}.",
                lossy(&file)
            )
            .as_bytes(),
        ]
        .concat();
        context.diag.alert(message);
        return ErrorCode::ALERT_FATAL;
    }
    let proxies = &context.proxies;
    if let Some(at) = proxies.find(name, Caps::empty()) {
        let other = &proxies.list[at];
        let (caps, kind) = (other.caps, other.type_name());
        let (file, line) = (other.file.clone(), other.line);
        let described = [kind.as_bytes(), b" '", name, b"'"].concat();
        let mut dummy = section(name, caps, context);
        dummy.host = None;
        context.sections.log_forwards.current = Some(Current::Other(dummy));
        named_like(
            context,
            "log forward section",
            name,
            &described,
            &file,
            line,
        );
        return ErrorCode::ALERT_FATAL;
    }
    let mut status = ErrorCode::empty();
    if let Some(other) = context.proxies.find_defaults(name) {
        let message = [
            format!(
                "Parsing [{}:{}]: log-forward section '",
                lossy(context.file),
                context.line
            )
            .as_bytes(),
            name,
            b"' has the same name as defaults '",
            name,
            format!(
                "' declared at {}:{}. This is dangerous and will not be supported anymore in \
                 version 3.3.",
                lossy(&other.file),
                other.line
            )
            .as_bytes(),
        ]
        .concat();
        context.diag.warning(message);
        status = ErrorCode::WARN;
    }
    let forward = section(name, Caps::FE, context);
    let forwards = &mut context.sections.log_forwards;
    forwards.current = Some(Current::Section(forwards.list.len()));
    forwards.list.push(*forward);
    context.not_served(b"log-forward");
    status
}

fn line(context: &mut Context, forward: &mut LogForward, statement: &Statement) -> ErrorCode {
    match statement.arg(0) {
        b"maxconn" => limit(context, &mut forward.proxy, statement, true),
        b"backlog" => limit(context, &mut forward.proxy, statement, false),
        b"bind" => bind(context, &mut forward.proxy, statement),
        b"dgram-bind" => dgram_bind(context, &mut forward.proxy, statement),
        b"log" => log(context, &mut forward.proxy, statement),
        b"timeout" => timeout(context, &mut forward.proxy, statement),
        b"option" => option(context, forward, statement),
        keyword => abort(
            context,
            &[b"unknown keyword '", keyword, b"' in log-forward section."],
        ),
    }
}

/// `maxconn` and `backlog`
fn limit(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
    connections: bool,
) -> ErrorCode {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let mut status = ErrorCode::empty();
    if !proxy.caps.contains(Caps::FE) {
        let hint: &[u8] = if connections {
            b" Maybe you want 'fullconn' instead ?"
        } else {
            b""
        };
        context.warning(&[
            b" : '",
            keyword,
            b"' ignored because ",
            proxy.type_name().as_bytes(),
            b" '",
            &proxy.name,
            b"' has no frontend capability.",
            hint,
        ]);
        status = ErrorCode::WARN;
    }
    if value.is_empty() {
        return status | fail(context, &[b"'", keyword, b"' expects an integer argument."]);
    }
    let number = atol(value) as u32;
    if connections {
        proxy.max_conn = number;
    } else {
        proxy.backlog = number;
    }
    status | super::too_many_args(context, statement, 1, 0).unwrap_or(ErrorCode::empty())
}

/// What the listeners of both kinds of lines start from.
fn listener(context: &Context, listen: Vec<crate::bind::Listen>) -> BindLine {
    let unix = &context.global.unix_bind;
    BindLine {
        file: context.file.to_vec(),
        line: context.line,
        argument: NO_ARGUMENT.to_vec(),
        listen,
        mode: unix.mode,
        uid: unix.uid,
        gid: unix.gid,
        shards: context.global.tune.default_shards.into(),
        ..BindLine::default()
    }
}

/// `'<keyword> <address>' : <why>`
fn address_error(context: &mut Context, statement: &Statement, why: &[u8]) -> ErrorCode {
    let (keyword, address) = (statement.arg(0), statement.arg(1));
    let why = indented(why);
    fail(context, &[b"'", keyword, b" ", address, b"' : ", &why])
}

fn bind(context: &mut Context, proxy: &mut Proxy, statement: &Statement) -> ErrorCode {
    let prefix = context.global.unix_bind.prefix.clone();
    let listen = match parse_listeners(context, statement.arg(1), prefix.as_deref()) {
        Ok(listen) => listen,
        Err(why) => return address_error(context, statement, &why),
    };
    let mut bind = listener(context, listen);
    let about = [
        b"'",
        statement.arg(0),
        b" ",
        statement.arg(1),
        b"' in section 'log-forward'",
    ]
    .concat();
    let mut failed = apply_options(context, statement, 2, &about, &mut bind, &proxy.binds);
    failed = failed || !finish_line(&mut bind, context, &about);
    proxy.binds.push(bind);
    if failed {
        ErrorCode::ALERT_FATAL
    } else {
        ErrorCode::empty()
    }
}

/// The options of a `dgram-bind` line, which are read unlike those of `bind`.
fn dgram_bind(context: &mut Context, proxy: &mut Proxy, statement: &Statement) -> ErrorCode {
    let prefix = context.global.unix_bind.prefix.clone();
    let listen = match parse_receivers(context, statement.arg(1), prefix.as_deref()) {
        Ok(listen) => listen,
        Err(why) => return address_error(context, statement, &why),
    };
    let mut bind = listener(context, listen);
    let mut status = ErrorCode::empty();
    let mut at = 2;
    let mut stopped = false;
    while !statement.arg(at).is_empty() {
        let word = statement.arg(at);
        let Ok(option) = find_option(word) else {
            break;
        };
        let certificates = std::mem::take(&mut context.global.tls);
        let mut options = Options::new(context, &proxy.binds, certificates);
        let applied = option.apply(&mut options, &mut bind, word, statement.arg(at + 1));
        options.effects().apply(context);
        // C alerts whatever the option returns, warnings too.
        let (message, fatal, code) = match applied {
            Ok(()) => {
                at += 1 + option.values;
                continue;
            }
            Err(Error::Fatal(message)) => (Some(message), true, ErrorCode::ALERT_FATAL),
            Err(Error::Alert(message)) => (Some(message), false, ErrorCode::ALERT),
            Err(Error::Warning(message)) => (Some(message), false, ErrorCode::WARN),
            Err(Error::Unexplained) => (None, true, ErrorCode::ALERT_FATAL),
        };
        match message {
            Some(message) => context.alert(&[b" : ", &indented(&message)]),
            None => context.alert(&[b": error encountered while processing '", word, b"'"]),
        }
        status |= code;
        if fatal {
            stopped = true;
            break;
        }
        at += 1 + option.values;
    }
    if !stopped && !statement.arg(at).is_empty() {
        let word = statement.arg(at);
        let mut message = [b"unknown keyword '", word, b"' in 'log-forward' section"].concat();
        match find_option(word) {
            Err(Some(best)) => message.extend([b"; did you mean '", best, b"' maybe ?"].concat()),
            _ => message.push(b'.'),
        }
        status |= fail(context, &[&message]);
    }
    // `ssl` changes the transport at the end of the options of `bind` lines
    // only.
    bind.tls.enabled = false;
    proxy.binds.push(bind);
    status
}

fn log(context: &mut Context, proxy: &mut Proxy, statement: &Statement) -> ErrorCode {
    let words: Vec<&[u8]> = statement.args_from(0).collect();
    let delete = statement.modifier == Modifier::No;
    let global: Vec<Logger> = context.global.loggers.clone();
    let loggers = &mut proxy.logging.loggers;
    match parse_logger(context, &words, loggers, delete, Some(&global)) {
        Ok(()) => ErrorCode::empty(),
        Err(why) => fail(context, &[statement.arg(0), b" : ", &why]),
    }
}

/// `timeout client <time>`
fn timeout(context: &mut Context, proxy: &mut Proxy, statement: &Statement) -> ErrorCode {
    let (keyword, what, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    if what != b"client" {
        return fail(
            context,
            &[
                b"unknown keyword '",
                keyword,
                b" ",
                what,
                b"' in log-forward section.",
            ],
        );
    }
    if value.is_empty() {
        return fail(context, &[b"missing timeout client value."]);
    }
    let parsed = parse_time(value, TimeUnit::Millis);
    if let Some(warning) = parsed.warning {
        context.diag.warning(warning);
    }
    let why = match parsed.value {
        Ok(time) => {
            proxy.timeouts.client = time;
            return ErrorCode::empty();
        }
        Err(TimeError::Overflow) => [
            b"timer overflow in argument '",
            value,
            b"' to 'timeout client' (maximum value is 2147483647 ms or ~24.8 days)",
        ]
        .concat(),
        Err(TimeError::Underflow) => [
            b"timer underflow in argument '",
            value,
            b"' to 'timeout client' (minimum non-null value is 1 ms)",
        ]
        .concat(),
        Err(TimeError::Invalid(at)) => [
            b"unexpected character '",
            value.get(at..=at).unwrap_or_default(),
            b"' in 'timeout client'",
        ]
        .concat(),
    };
    fail(context, &[keyword, b" : ", &why])
}

/// `option`: those of `cfg_opts3`, and `host`.
fn option(context: &mut Context, forward: &mut LogForward, statement: &Statement) -> ErrorCode {
    let (name, modifier) = (statement.arg(1), statement.modifier);
    if name.is_empty() {
        context.alert(&[b": '", statement.arg(0), b"' expects an option name."]);
        return ErrorCode::ALERT_FATAL;
    }
    let flag = match name {
        b"assume-rfc6587-ntf" => Some(Flags::ASSUME_RFC6587_NTF),
        b"dont-parse-log" => Some(Flags::DONT_PARSE_LOG),
        _ => None,
    };
    if let Some(flag) = flag {
        if !statement.arg(2).is_empty() {
            return fail(
                context,
                &[
                    b"'option ",
                    name,
                    b"' cannot handle unexpected argument '",
                    statement.arg(2),
                    b"'.",
                ],
            );
        }
        forward.proxy.options.assign(flag, modifier);
        return ErrorCode::empty();
    }
    if name != b"host" {
        return abort(
            context,
            &[b"unknown option '", name, b"' in log-forward section."],
        );
    }
    let value = match statement.arg(2) {
        b"replace" => HostOption::Replace,
        b"fill" => HostOption::Fill,
        b"keep" => HostOption::Keep,
        b"append" => HostOption::Append,
        _ => {
            return abort(
                context,
                &[b"option 'host' expects {replace|fill|keep|append}."],
            );
        }
    };
    forward.host = (modifier == Modifier::Plain).then_some(value);
    ErrorCode::empty()
}
