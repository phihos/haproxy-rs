//! What a proxy logs: `log`, the log-format keywords and their companions.
//! C: log.c: parse_logger(), cfgparse-listen.c: proxy_parse_logformat(),
//! proxy_parse_log_opts()

use hap_core::msg;
use std::sync::Arc;

use hap_core::addr::{AddrOpts, AddrRequest, Address, ParsedAddr, SockType, parse_address};
use hap_core::number::{atol, read_uint};
use hap_sample::expr::{ArgContext, JwtCertificates};
use hap_sample::logformat::{self, LogFormat, LogProxy, Node, options};
use hap_sample::place::val;

use super::keywords::{Failure, Line, Outcome, Table, alert, warning};
use super::sample::{Surroundings, print};
use super::{Caps, Mode, Proxy, SampleState};
use crate::certificates;
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::{Global, ParserEnv, System};
use crate::parse::{Context, Modifier};

pub(super) const KEYWORDS: Table = &[
    ("log-steps", log_steps),
    ("error-log-format", log_format),
    ("log", log),
    ("log-format", log_format),
    ("log-format-sd", log_format),
    ("log-tag", log_tag),
    ("unique-id-format", log_format),
    ("unique-id-header", unique_id_header),
];

/// The names of the facilities, in the order of their numbers.
const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "auth2",
    "ftp", "ntp", "audit", "alert", "cron2", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

pub(crate) const LEVELS: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

/// The steps `log-steps` knows, those of the transaction first.
const STEPS: &[&str] = &[
    "accept",
    "request",
    "connect",
    "response",
    "close",
    "quic-init",
    "http-req",
    "http-res",
    "http-after-res",
    "tcp-req-conn",
    "tcp-req-sess",
    "tcp-req-cont",
    "tcp-res-cont",
];

/// How a `log` line wants its messages written.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum WireFormat {
    #[default]
    Unset,
    Local,
    Rfc3164,
    Rfc5424,
    Priority,
    Short,
    Timed,
    Iso,
    Raw,
}

impl WireFormat {
    /// The format of that name (`get_log_format()`).
    pub fn named(name: &[u8]) -> Option<WireFormat> {
        Some(match name {
            b"local" => WireFormat::Local,
            b"rfc3164" => WireFormat::Rfc3164,
            b"rfc5424" => WireFormat::Rfc5424,
            b"priority" => WireFormat::Priority,
            b"short" => WireFormat::Short,
            b"timed" => WireFormat::Timed,
            b"iso" => WireFormat::Iso,
            b"raw" => WireFormat::Raw,
            _ => return None,
        })
    }
}

/// Where a `log` line sends to.
#[derive(Debug, Clone)]
pub enum LogTarget {
    /// `ring@<name>`
    Ring(Vec<u8>),
    /// `backend@<name>`
    Backend(Vec<u8>),
    /// Datagrams, or a file descriptor.
    Address(Box<ParsedAddr>),
    /// A stream, which gets a ring of its own.
    Stream(Box<ParsedAddr>),
}

/// `sample <ranges>:<size>`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sampling {
    /// First and last of each range, in order.
    pub ranges: Vec<(u32, u32)>,
    pub size: u32,
}

/// What tells the `log` lines apart, so that `log global` and `log to` add
/// each only once (`logger->ref`).
#[derive(Debug, Default, Clone)]
pub struct Origin {
    own: Arc<()>,
    copy_of: Option<Arc<()>>,
}

/// One `log` line (`struct logger`).
#[derive(Debug, Clone)]
pub struct Logger {
    pub target: LogTarget,
    pub max_len: u32,
    pub format: WireFormat,
    pub sampling: Option<Sampling>,
    pub profile: Option<Vec<u8>>,
    pub facility: u8,
    pub level: u8,
    pub min_level: u8,
    pub file: Vec<u8>,
    pub line: u32,
    /// Which line this is, or is a copy of.
    pub origin: Origin,
    /// Of a target that is a stream server: the number in the name of the ring
    /// made for it, `ring#<n>`.
    pub ring_number: Option<u32>,
}

/// The formats `option httplog` and `option tcplog` stand for, and the others
/// which are built in.
pub(super) const HTTP_LOG_FORMAT: &str = "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r";
pub(super) const HTTPS_LOG_FORMAT: &str = "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r %[fc_err]/%[ssl_fc_err,hex]/%[ssl_c_err]/%[ssl_c_ca_err]/%[ssl_fc_is_resumed] %[ssl_fc_sni]/%sslv/%sslc";
pub(super) const CLF_HTTP_LOG_FORMAT: &str = "%{+Q}o %{-Q}ci - - [%trg] %r %ST %B \"\" \"\" %cp %ms %ft %b %s %TR %Tw %Tc %Tr %Ta %tsc %ac %fc %bc %sc %rc %sq %bq %CC %CS %hrl %hsl";
pub(super) const TCP_LOG_FORMAT: &str =
    "%ci:%cp [%t] %ft %b/%s %Tw/%Tc/%Tt %B %ts %ac/%fc/%bc/%sc/%rc %sq/%bq";
pub(super) const CLF_TCP_LOG_FORMAT: &str = "%{+Q}o %{-Q}ci - - [%T] \"TCP \" 000 %B \"\" \"\" %cp %ms %ft %b %s %Th %Tw %Tc %Tt %U %ts-- %ac %fc %bc %sc %rc %sq %bq \"\" \"\" ";

/// Where a log format string came from, which messages tell apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Format {
    /// `log-format` and its siblings.
    Text(Vec<u8>),
    HttpLog,
    HttpLogClf,
    HttpsLog,
    TcpLog,
    TcpLogClf,
}

impl Format {
    /// What set a proxy's `log-format` (`proxy_logformat_origin()`).
    pub fn origin(&self) -> &'static str {
        match self {
            Format::Text(_) => "log-format",
            Format::HttpLog => "option httplog",
            Format::HttpLogClf => "option httplog clf",
            Format::HttpsLog => "option httpslog",
            Format::TcpLog => "option tcplog",
            Format::TcpLogClf => "option tcplog clf",
        }
    }

    pub fn text(&self) -> &[u8] {
        match self {
            Format::Text(text) => text,
            Format::HttpLog => HTTP_LOG_FORMAT.as_bytes(),
            Format::HttpLogClf => CLF_HTTP_LOG_FORMAT.as_bytes(),
            Format::HttpsLog => HTTPS_LOG_FORMAT.as_bytes(),
            Format::TcpLog => TCP_LOG_FORMAT.as_bytes(),
            Format::TcpLogClf => CLF_TCP_LOG_FORMAT.as_bytes(),
        }
    }
}

/// A format and the line that set it.
#[derive(Debug, Clone)]
pub struct FormatLine {
    pub format: Format,
    pub file: Vec<u8>,
    pub line: u32,
    /// Made of the text once everything has been read.
    pub compiled: Option<Box<LogFormat>>,
}

/// The format of the structured data of RFC 5424 messages.
const RFC5424_SD_FORMAT: &str = "- ";

/// What the `log-steps` lines of a section and of its `defaults` have said.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Steps {
    /// A bit per entry of the step names; none for all of them.
    pub named: u64,
    /// The section has a line of its own: one of `defaults` alone does not
    /// make the steps count (C: `to_log` is copied without some of its bits).
    pub own: bool,
}

/// The logging settings of a section.
#[derive(Debug, Default, Clone)]
pub struct LogSettings {
    pub loggers: Vec<Logger>,
    /// `log-format`, or an `option` that stands for one.
    pub format: Option<FormatLine>,
    /// `log-format-sd`
    pub structured: Option<FormatLine>,
    /// `error-log-format`
    pub error: Option<FormatLine>,
    /// `unique-id-format`
    pub unique_id: Option<FormatLine>,
    /// `unique-id-header`
    pub unique_id_header: Option<Vec<u8>>,
    /// `log-tag`
    pub tag: Option<Vec<u8>>,
    /// `log-steps`
    pub steps: Option<Steps>,
    /// `option httplog clf` was given.
    pub clf: bool,
}

impl LogSettings {
    pub(super) fn inherit(&mut self, from: &LogSettings, caps: Caps) {
        self.clf = from.clf;
        self.loggers.extend_from_slice(&from.loggers);
        self.unique_id.clone_from(&from.unique_id);
        self.unique_id_header.clone_from(&from.unique_id_header);
        self.tag.clone_from(&from.tag);
        if caps.contains(Caps::FE) {
            self.steps = from.steps.map(|steps| Steps {
                own: false,
                ..steps
            });
            self.format.clone_from(&from.format);
            self.structured.clone_from(&from.structured);
            self.error.clone_from(&from.error);
        }
    }
}

/// The sample ranges of `sample`, without the size.
fn ranges(mut text: &[u8]) -> Result<Vec<(u32, u32)>, Vec<u8>> {
    let mut all: Vec<(u32, u32)> = Vec::new();
    while !text.is_empty() {
        let end = text.iter().position(|&c| c == b',').unwrap_or(text.len());
        let wrong = || [b"wrong sample range '", text, b"'"].concat();
        let part = &text[..end];
        let (low, used) = read_uint(part);
        if low == 0 || (used < part.len() && part[used] != b'-') {
            return Err(wrong());
        }
        let mut high = low;
        if used < part.len() {
            let rest = &part[used + 1..];
            let (last, used) = read_uint(rest);
            if last == 0 || last <= low || used != rest.len() {
                return Err(wrong());
            }
            high = last;
        }
        // A range around another one passes.
        let inside = |at: u32| all.iter().any(|&(l, h)| at >= l && at <= h);
        if inside(low) || inside(high) {
            return Err(b"ranges are overlapping".to_vec());
        }
        all.push((low, high));
        text = text.get(end + 1..).unwrap_or_default();
    }
    if all.is_empty() {
        return Err(b"no sampling ranges given".to_vec());
    }
    all.sort_unstable();
    Ok(all)
}

fn sampling(word: &[u8]) -> Result<Sampling, Vec<u8>> {
    let Some(colon) = word.iter().position(|&c| c == b':') else {
        return Err(b"Missing sample size".to_vec());
    };
    let (range_text, size_text) = (&word[..colon], &word[colon + 1..]);
    let ranges = ranges(range_text)?;
    let highest = ranges.iter().map(|r| r.1).max().unwrap_or_default();
    let (size, used) = read_uint(size_text);
    if size == 0 || used != size_text.len() {
        return Err([
            b"wrong sample size '",
            size_text,
            b"' for sample range '",
            range_text,
            b"'",
        ]
        .concat());
    }
    if size < highest {
        return Err(msg!(
            "sample size {} should be greater or equal to {} the maximum of the high \
             ranges limits",
            size,
            highest
        ));
    }
    Ok(Sampling { ranges, size })
}

/// `parse_log_target()`
fn target(context: &mut Context, text: &[u8]) -> Result<LogTarget, Vec<u8>> {
    if let Some(name) = text.strip_prefix(b"ring@") {
        return Ok(LogTarget::Ring(name.to_vec()));
    }
    if let Some(name) = text.strip_prefix(b"backend@") {
        return Ok(LogTarget::Backend(name.to_vec()));
    }
    let request = AddrRequest {
        opts: AddrOpts::RESOLVE
            | AddrOpts::PORT_OK
            | AddrOpts::RAW_FD
            | AddrOpts::DGRAM
            | AddrOpts::STREAM
            | AddrOpts::DEFAULT_DGRAM,
        want_protocol: true,
        experimental: context.global.experimental_allowed,
        ..AddrRequest::default()
    };
    let env = ParserEnv {
        env: context.env,
        system: context.system,
        gai: context.global.getaddrinfo,
    };
    let mut parsed = parse_address(text, &request, &env)?;
    context.global.experimental_used |= parsed.used_experimental;
    if parsed.port == 0 && matches!(parsed.address, Address::V4(_) | Address::V6(_)) {
        (parsed.port, parsed.port_low, parsed.port_high) = (514, 514, 514);
    }
    let stream = parsed.protocol.is_some() && parsed.transport == SockType::Stream;
    Ok(if stream {
        LogTarget::Stream(Box::new(parsed))
    } else {
        LogTarget::Address(Box::new(parsed))
    })
}

/// The words of a `log` line that names an address.
fn logger(context: &mut Context, words: &[&[u8]]) -> Result<Logger, Vec<u8>> {
    let word = |i: usize| words.get(i).copied().unwrap_or_default();
    let address: &[u8] = match word(1) {
        b"stdout" => b"fd@1",
        b"stderr" => b"fd@2",
        other => other,
    };
    let mut at = 2;
    let mut max_len = 1024;
    if word(at) == b"len" {
        let len = atol(word(at + 1)) as i32;
        if !(80..=65535).contains(&len) {
            return Err([
                b"invalid log length '",
                word(at + 1),
                b"', must be between 80 and 65535",
            ]
            .concat());
        }
        max_len = len as u32;
        at += 2;
    }
    let mut format = WireFormat::Unset;
    if word(at) == b"format" {
        format = WireFormat::named(word(at + 1))
            .ok_or_else(|| [b"unknown log format '", word(at + 1), b"'"].concat())?;
        at += 2;
    }
    let mut sample = None;
    if word(at) == b"sample" {
        sample = Some(sampling(word(at + 1))?);
        at += 2;
    }
    let mut profile = None;
    if word(at) == b"profile" {
        profile = Some(word(at + 1).to_vec());
        at += 2;
    }
    let number = |names: &[&str], word: &[u8]| {
        let found = names.iter().position(|n| n.as_bytes() == word);
        found.map(|n| n as u8)
    };
    let facility = number(&FACILITIES, word(at))
        .ok_or_else(|| [b"unknown log facility '", word(at), b"'"].concat())?;
    at += 1;
    let mut level = 7;
    let mut min_level = 0;
    for (value, what) in [
        (&mut level, "optional log level"),
        (&mut min_level, "optional minimum log level"),
    ] {
        if !word(at).is_empty() {
            *value = number(&LEVELS, word(at)).ok_or_else(|| {
                let head = msg!("unknown {} '", what);
                [head.as_slice(), word(at), b"'"].concat()
            })?;
            at += 1;
        }
    }
    if !word(at).is_empty() {
        return Err([b"cannot handle unexpected argument '", word(at), b"'"].concat());
    }
    let target = target(context, address)?;
    let ring_number = matches!(target, LogTarget::Stream(_)).then(|| {
        context.global.implicit_rings += 1;
        context.global.implicit_rings
    });
    Ok(Logger {
        target,
        max_len,
        format,
        sampling: sample,
        profile,
        facility,
        level,
        min_level,
        file: context.file.to_vec(),
        line: context.line,
        origin: Origin::default(),
        ring_number,
    })
}

/// Adds a copy of each of `source` that `loggers` has none of yet, as written
/// on this line (`dup_logger()`).
pub fn copy_loggers(loggers: &mut Vec<Logger>, source: &[Logger], file: &[u8], line: u32) {
    for logger in source {
        let copied = |l: &Logger| {
            let of = l.origin.copy_of.as_ref();
            of.is_some_and(|o| Arc::ptr_eq(o, &logger.origin.own))
        };
        if loggers.iter().any(copied) {
            continue;
        }
        let mut copy = logger.clone();
        let of = logger.origin.copy_of.as_ref();
        copy.origin = Origin {
            own: Arc::default(),
            copy_of: Some(of.unwrap_or(&logger.origin.own).clone()),
        };
        copy.file = file.to_vec();
        copy.line = line;
        loggers.push(copy);
    }
}

/// `parse_logger()`: a `log` line, `delete` for `no log`. `global` is what
/// `log global` copies, `None` in the `global` section itself. The line is
/// words from `log` on.
pub(crate) fn parse_logger(
    context: &mut Context,
    words: &[&[u8]],
    loggers: &mut Vec<Logger>,
    delete: bool,
    global: Option<&[Logger]>,
) -> Result<(), Vec<u8>> {
    let word = |i: usize| words.get(i).copied().unwrap_or_default();
    if delete {
        if !word(1).is_empty() {
            return Err(b"'no log' does not expect arguments".to_vec());
        }
        loggers.clear();
        return Ok(());
    }
    if word(1) == b"to" && !word(2).is_empty() {
        if !word(3).is_empty() {
            return Err(
                b"invalid arguments, a list of loggers names separated by commas.".to_vec(),
            );
        }
        let mut names = word(2);
        while !names.is_empty() {
            let end = names.iter().position(|&c| c == b',').unwrap_or(names.len());
            let Some(found) = context.sections.loggers.find(&names[..end]) else {
                return Err([
                    b"no valid loggers section with '",
                    &names[..end],
                    b"' name found.\n",
                ]
                .concat());
            };
            // A section may name itself: its lines are not all there yet.
            let source = found.loggers.clone();
            copy_loggers(loggers, &source, context.file, context.line);
            names = names.get(end + 1..).unwrap_or_default();
        }
        return Ok(());
    }
    if word(1) == b"global" && word(2).is_empty() {
        let Some(global) = global else {
            return Err(b"'global' is not supported for a global syslog server".to_vec());
        };
        copy_loggers(loggers, global, context.file, context.line);
        return Ok(());
    }
    if word(1).is_empty() || word(2).is_empty() {
        let or = if global.is_some() { "or global" } else { "" };
        return Err(msg!("expects <address> and <facility> {} as arguments", or));
    }
    let logger = logger(context, words)?;
    if let LogTarget::Address(a) = &logger.target
        && matches!(a.address, Address::Sockpair(_) | Address::Rhttp)
    {
        context.not_served(b"log sockpair@");
    }
    loggers.push(logger);
    Ok(())
}

/// `log`
fn log(line: &mut Line) -> Outcome {
    let words: Vec<&[u8]> = line.statement.args_from(0).collect();
    let delete = line.statement.modifier == Modifier::No;
    let loggers = &mut line.proxy.logging.loggers;
    let global = line.context.global.loggers.clone();
    parse_logger(line.context, &words, loggers, delete, Some(&global))
        .map_err(|error| alert(&[words[0], b" : ", &error]))?;
    Ok(())
}

fn log_tag(line: &mut Line) -> Outcome {
    let value = line.statement.arg(1);
    if value.is_empty() {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' expects a tag for use in syslog.",
        ]));
    }
    line.proxy.logging.tag = Some(value.to_vec());
    Ok(())
}

fn unique_id_header(line: &mut Line) -> Outcome {
    let value = line.statement.arg(1);
    if value.is_empty() {
        return Err(alert(&[line.arg(0), b" expects an argument."]));
    }
    line.proxy.logging.unique_id_header = Some(value.to_vec());
    Ok(())
}

/// `log-format`, `log-format-sd`, `error-log-format` and `unique-id-format`
fn log_format(line: &mut Line) -> Outcome {
    let keyword = line.statement.arg(0);
    let value = line.statement.arg(1);
    if value.is_empty() {
        return Err(alert(&[keyword, b" expects an argument."]));
    }
    if !line.arg(2).is_empty() {
        return Err(alert(&[
            keyword,
            b" expects only one argument, don't forget to escape spaces!",
        ]));
    }
    let new = FormatLine {
        format: Format::Text(value.to_vec()),
        file: line.context.file.to_vec(),
        line: line.context.line,
        compiled: None,
    };
    let caps = line.proxy.caps;
    let logging = &mut line.proxy.logging;
    let slot = match keyword {
        b"log-format" => &mut logging.format,
        b"log-format-sd" => &mut logging.structured,
        b"error-log-format" => &mut logging.error,
        _ => &mut logging.unique_id,
    };
    let previous = slot.replace(new);
    if let Some(previous) = previous.filter(|_| caps.contains(Caps::DEF)) {
        let origin = match keyword {
            b"log-format" => Some(previous.format.origin()),
            b"error-log-format" => Some("error-log-format"),
            _ => None,
        };
        if let Some(origin) = origin {
            let tail = msg!("' overrides previous '{}' in 'defaults' section.", origin);
            line.context.warning(&[b": '", keyword, tail.as_slice()]);
        }
    }
    if keyword != b"unique-id-format" && !caps.intersects(Caps::DEF | Caps::FE) {
        let tail = b"' directive is ignored in backends.";
        line.context
            .warning(&[b" : backend '", &line.proxy.name, b"' : '", keyword, tail]);
    }
    Ok(())
}

/// `log-steps <all|step[,step]...>`
fn log_steps(line: &mut Line) -> Outcome {
    if !line.proxy.caps.contains(Caps::FE) {
        let tail = msg!(
            " will be ignored because {} '{}' has no frontend capability",
            line.proxy.type_name(),
            &line.proxy.name
        );
        return Err(warning(&[line.arg(0), tail.as_slice()]));
    }
    let value = line.statement.arg(1);
    // Each line adds to what is named; `all` names nothing.
    let mut named = 0;
    if value != b"all" {
        let mut rest = value;
        while !rest.is_empty() {
            let end = rest.iter().position(|&c| c == b',').unwrap_or(rest.len());
            let step = &rest[..end];
            let Some(at) = STEPS.iter().position(|s| s.as_bytes() == step) else {
                let expected = msg!("). Expected values are: {}", STEPS.join(", "));
                return Err(Failure::Alert(
                    [b"invalid log step name (", step, expected.as_slice()].concat(),
                ));
            };
            named |= 1 << at;
            rest = rest.get(end + 1..).unwrap_or_default();
        }
    }
    let steps = line.proxy.logging.steps.get_or_insert_default();
    steps.named |= named;
    steps.own = true;
    Ok(())
}

/// Replaces the formats that need HTTP in a proxy of another mode.
/// C: proxy.c: proxy_cfg_ensure_no_http()
pub(super) fn fall_back_to_tcp(diag: &mut Diagnostics, proxy: &mut Proxy) {
    if proxy.mode == Mode::Http {
        return;
    }
    let kind = proxy.type_name();
    let name = &proxy.name;
    let Some(line) = &mut proxy.logging.format else {
        return;
    };
    let replacement = match line.format {
        Format::HttpLog | Format::HttpsLog => Format::TcpLog,
        Format::HttpLogClf => Format::TcpLogClf,
        _ => return,
    };
    diag.warning(msg!(
        "parsing [{}:{}] : '{}' not usable with {} '{}' (needs 'mode http'). Falling back \
         to '{}'.",
        &line.file,
        line.line,
        line.format.origin(),
        kind,
        name,
        replacement.origin()
    ));
    line.format = replacement;
}

/// Compiles the formats of a proxy and returns how many are wrong.
/// C: proxy.c: proxy_finalize()
pub(super) fn compile(
    global: &Global,
    system: &dyn System,
    state: &mut SampleState,
    diag: &mut Diagnostics,
    proxy: &mut Proxy,
    known: &mut certificates::Known,
) -> usize {
    let logging = &mut proxy.logging;
    let wants_sd = logging
        .loggers
        .iter()
        .any(|l| l.format == WireFormat::Rfc5424);
    if wants_sd && logging.structured.is_none() {
        logging.structured = Some(FormatLine {
            format: Format::Text(RFC5424_SD_FORMAT.into()),
            file: Vec::new(),
            line: 0,
            compiled: None,
        });
    }
    if !proxy.caps.contains(Caps::FE) {
        logging.format = None;
        logging.structured = None;
    }
    let both = options::MANDATORY | options::MERGE_SPACES;
    let mut header_places = 0;
    if proxy.caps.contains(Caps::FE) {
        header_places |= val::FE_HRQ_HDR;
    }
    if proxy.caps.contains(Caps::BE) {
        header_places |= val::BE_HRQ_HDR;
    }
    let log = (ArgContext::Log, both, val::FE_LOG_END);
    let formats = [
        ("log-format", log),
        ("log-format-sd", (ArgContext::LogSd, both, val::FE_LOG_END)),
        (
            "unique-id",
            (
                ArgContext::Uif,
                options::HTTP | options::MERGE_SPACES,
                header_places,
            ),
        ),
        ("error-log-format", log),
    ];
    let mut errors = 0;
    for (what, (context, forced, places)) in formats {
        let logging = &mut proxy.logging;
        let slot = match what {
            "log-format" => &mut logging.format,
            "log-format-sd" => &mut logging.structured,
            "unique-id" => &mut logging.unique_id,
            _ => &mut logging.error,
        };
        let Some(mut line) = slot.take() else {
            continue;
        };
        let surroundings = Surroundings {
            system,
            bufsize: global.tune.bufsize as usize,
            deprecated_allowed: global.deprecated_allowed,
            file: &line.file,
            line: line.line,
        };
        let name = proxy.name.to_vec();
        let described = LogProxy {
            without_transaction: false,
            http: proxy.mode == Mode::Http || proxy.http_upgrade,
            defaults: false,
            kind: proxy.type_name(),
            id: &name,
        };
        let text = line.format.text().to_vec();
        let mut format = LogFormat::default();
        let certificates = Some(&mut *known as &mut dyn JwtCertificates);
        let compiled = surroundings.run_with(certificates, state, diag, proxy, context, |env| {
            logformat::compile_into(&mut format, &text, env, forced, places)?;
            if what == "log-format-sd" {
                format.nodes.push(Node::Separator);
            }
            format.check(described, env);
            Ok::<_, Vec<u8>>(std::mem::take(&mut env.warnings))
        });
        match compiled {
            Ok(warnings) => {
                print(diag, warnings);
                line.compiled = Some(Box::new(format));
            }
            // A built-in format cannot be wrong: `httpslog` names TLS
            // samples which are not there yet.
            Err(_) if !matches!(line.format, Format::Text(_)) => {}
            Err(error) => {
                diag.alert(msg!(
                    "Parsing [{}:{}]: failed to parse {} : {}.",
                    &line.file,
                    line.line,
                    what,
                    error
                ));
                errors += 1;
                // C keeps what it had compiled, which is all that the warning
                // about an unused format looks at.
                line.compiled = Some(Box::new(format));
            }
        }
        let logging = &mut proxy.logging;
        match what {
            "log-format" => logging.format = Some(line),
            "log-format-sd" => logging.structured = Some(line),
            "unique-id" => logging.unique_id = Some(line),
            _ => logging.error = Some(line),
        }
    }
    errors
}

/// A format is of no use without a `log` line.
pub(super) fn report_unused(diag: &mut Diagnostics, proxy: &Proxy) -> ErrorCode {
    let logging = &proxy.logging;
    let applies = matches!(proxy.mode, Mode::Tcp | Mode::Http)
        && proxy.caps.contains(Caps::FE)
        && !proxy.caps.contains(Caps::INT);
    let used = [&logging.format, &logging.structured]
        .into_iter()
        .flatten()
        .any(|l| l.compiled.as_ref().is_none_or(|f| !f.is_empty()));
    if applies && logging.loggers.is_empty() && used {
        diag.warning(msg!(
            "log format ignored for {} '{}' since it has no log address.",
            proxy.type_name(),
            &proxy.name
        ));
        return ErrorCode::WARN;
    }
    ErrorCode::empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::tests::{accepted, messages};

    #[test]
    fn loggers_and_formats_are_inherited() {
        let proxies = accepted(
            "defaults\n mode http\n timeout client 1s\n log stdout format raw local1 info\n \
             option httplog\n log-tag t\n\
             frontend f\n bind :1\n log 127.0.0.1 sample 3,1:9 local0\n\
             frontend g\n bind :2\n no log\n log 10.0.0.1:99 daemon\n",
        );
        let [f, g] = proxies.list.as_slice() else {
            panic!("two proxies");
        };
        assert_eq!(f.logging.loggers.len(), 2);
        let first = &f.logging.loggers[0];
        assert_eq!(
            (first.facility, first.level, first.format),
            (17, 6, WireFormat::Raw)
        );
        let sampling = f.logging.loggers[1].sampling.as_ref().unwrap();
        assert_eq!(
            (sampling.ranges.clone(), sampling.size),
            (vec![(1, 1), (3, 3)], 9)
        );
        assert!(matches!(&f.logging.loggers[1].target, LogTarget::Address(a) if a.port == 514));
        assert_eq!(g.logging.loggers.len(), 1);
        assert_eq!(g.logging.tag.as_deref(), Some(&b"t"[..]));
        let format = g.logging.format.as_ref().unwrap();
        assert_eq!(format.format, Format::HttpLog);
        assert!(format.compiled.is_some());
    }

    #[test]
    fn global_lines_are_copied_once() {
        let proxies = accepted(
            "global\n log 127.0.0.1 local0\n log stderr local1\n\
             defaults\n mode http\n timeout client 1s\n log global\n\
             frontend f\n bind :1\n log global\n log 10.0.0.1 local2\n",
        );
        let loggers = &proxies.list[0].logging.loggers;
        let copied: Vec<_> = loggers
            .iter()
            .map(|l| (l.origin.copy_of.is_some(), l.facility))
            .collect();
        assert_eq!(copied, [(true, 16), (true, 17), (false, 18)]);
    }

    #[test]
    fn formats_that_need_http_fall_back() {
        let text = messages("listen l\n bind :1\n timeout client 1s\n option httplog clf\n");
        assert_eq!(
            text,
            [
                "parsing [t.cfg:4] : 'option httplog clf' not usable with proxy 'l' (needs 'mode \
                 http'). Falling back to 'option tcplog clf'.",
                "log format ignored for proxy 'l' since it has no log address.",
            ]
        );
    }

    #[test]
    fn sample_ranges() {
        assert_eq!(ranges(b"4-5,1-2,"), Ok(vec![(1, 2), (4, 5)]));
        assert_eq!(ranges(b"2-3,1-9"), Ok(vec![(1, 9), (2, 3)]));
        assert_eq!(ranges(b"1-9,2"), Err(b"ranges are overlapping".to_vec()));
        assert_eq!(ranges(b""), Err(b"no sampling ranges given".to_vec()));
    }
}
