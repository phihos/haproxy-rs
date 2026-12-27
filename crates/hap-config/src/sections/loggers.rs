//! `loggers` sections, and what is resolved of all `log` lines once the
//! configuration has been read.
//! C: log.c: cfg_parse_log_loggers(), postresolve_loggers()

use hap_core::msg;
use hap_core::text::invalid_name_char;
use hap_sample::expr::Expr;
use hap_sample::logformat::{LogProxy, Node};
use hap_sample::place::use_;

use super::Sections;
use super::log_profile::LogProfiles;
use super::ring::{self, Rings, SinkKind, Sinks};
use crate::diag::{Diagnostics, ErrorCode};
use crate::filters::spoe;
use crate::global::Global;
use crate::parse::{Context, Modifier, Section, Statement};
use crate::proxy::http_rules::Action;
use crate::proxy::logging::{LogTarget, Logger, parse_logger};
use crate::proxy::{Mode, Proxies, Proxy, find_backend};

pub const SECTION: Section = Section {
    name: "loggers",
    parse,
    post: None,
};

/// One `loggers` section: `log` lines which `log to` copies.
#[derive(Debug, Clone)]
pub struct LoggerSection {
    pub name: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    pub loggers: Vec<Logger>,
}

/// The `loggers` sections.
#[derive(Debug, Default)]
pub struct LoggerSections {
    /// In order of declaration.
    pub list: Vec<LoggerSection>,
    /// The one being read.
    current: usize,
}

impl LoggerSections {
    pub fn find(&self, name: &[u8]) -> Option<&LoggerSection> {
        self.list.iter().find(|l| l.name == name)
    }
}

fn abort(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT | ErrorCode::ABORT
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    match statement.arg(0) {
        b"loggers" => header(context, statement),
        b"log" => log(context, statement),
        keyword => abort(
            context,
            &[b"unknown keyword '", keyword, b"' in loggers section."],
        ),
    }
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    context.sections.loggers.current = usize::MAX;
    if name.is_empty() {
        return abort(context, &[b"missing name for loggers section."]);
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
                b"' is not permitted in 'loggers' name '",
                name,
                b"'.",
            ],
        );
    }
    let sections = &mut context.sections.loggers;
    if let Some(at) = sections.list.iter().position(|l| l.name == name) {
        sections.current = at;
        let other = &sections.list[at];
        let message = [
            &msg!(
                "Parsing [{}:{}]: loggers section '",
                context.file,
                context.line
            ),
            name,
            &msg!(
                "' has the same name as another loggers section declared at {}:{}.",
                &other.file,
                other.line
            ),
        ]
        .concat();
        context.diag.alert(message);
        return ErrorCode::ALERT_FATAL;
    }
    sections.current = sections.list.len();
    sections.list.push(LoggerSection {
        name: name.to_vec(),
        file: context.file.to_vec(),
        line: context.line,
        loggers: Vec::new(),
    });
    ErrorCode::empty()
}

fn log(context: &mut Context, statement: &Statement) -> ErrorCode {
    let at = context.sections.loggers.current;
    let section = context.sections.loggers.list.get_mut(at);
    let mut loggers = section.map_or_else(Vec::new, |s| std::mem::take(&mut s.loggers));
    let words: Vec<&[u8]> = statement.args_from(0).collect();
    let delete = statement.modifier == Modifier::No;
    let global = context.global.loggers.clone();
    let parsed = parse_logger(context, &words, &mut loggers, delete, Some(&global));
    if let Some(section) = context.sections.loggers.list.get_mut(at) {
        section.loggers = loggers;
    }
    match parsed {
        Ok(()) => ErrorCode::empty(),
        Err(why) => {
            context.alert(&[b" : ", statement.arg(0), b" : ", &why]);
            ErrorCode::ALERT_FATAL
        }
    }
}

/// The internal proxies which copy the `log` lines of the `global` section,
/// and are checked after the proxies of the configuration.
const INTERNAL: [&str; 3] = ["<CLT-OCSP-CHK>", "<OCSP-UPDATE>", "<HTTPCLIENT>"];

/// Where a `log` line stands, as its messages say.
#[derive(Clone, Copy)]
enum Place<'a> {
    Global,
    In(&'static str, &'a [u8]),
}

/// The proxy a `log` line belongs to, for the formats of its profile.
#[derive(Clone, Copy)]
struct Owner<'a> {
    http: bool,
    /// Something of the proxy reads HTTP (`px->http_needed`).
    http_needed: bool,
    kind: &'static str,
    id: &'a [u8],
}

struct Resolver<'a> {
    list: &'a [Proxy],
    rings: &'a Rings,
    profiles: &'a LogProfiles,
    sinks: &'a Sinks,
}

/// What is to be said of a `log` line: a message which ends the start, or one
/// for diagnostic mode.
enum Found {
    Nothing,
    Error(Vec<u8>),
    Remark(Vec<u8>),
}

fn named(head: &str, name: &[u8], tail: impl AsRef<[u8]>) -> Vec<u8> {
    [head.as_bytes(), name, tail.as_ref()].concat()
}

impl Resolver<'_> {
    fn target(&self, logger: &Logger) -> Found {
        let ring = |name: &[u8], size: u64, max_len: u32| {
            let most = ring::max_payload(size);
            if u64::from(logger.max_len) > most {
                let tail = msg!("' supports {} bytes at most)", most);
                Found::Remark(named(
                    "uses a max length which exceeds ring capacity ('",
                    name,
                    &tail,
                ))
            } else if logger.max_len > max_len {
                let tail = msg!(
                    "' has maxlen = {}), logs will be truncated according to the lowest \
                     maxlen between the two",
                    max_len
                );
                Found::Remark(named(
                    "uses a ring with a smaller maxlen than the one specified on the log \
                     directive ('",
                    name,
                    &tail,
                ))
            } else {
                Found::Nothing
            }
        };
        match &logger.target {
            LogTarget::Ring(name) => match self.sinks.find(name).map(|s| s.kind) {
                None => Found::Error(named("uses unknown ring named '", name, "'")),
                Some(SinkKind::Ring(at)) => {
                    let section = &self.rings.list[at];
                    ring(name, section.size, section.max_len)
                }
                Some(SinkKind::Buffer) => {
                    let (size, max_len) = ring::built_in_limits();
                    ring(name, size, max_len)
                }
                Some(_) => Found::Error(named("uses incompatible ring '", name, "'")),
            },
            LogTarget::Backend(name) => match find_backend(self.list, name) {
                None => Found::Error(named("uses unknown log backend '", name, "'")),
                Some(at) if self.list[at].mode != Mode::Log => {
                    Found::Error(named("uses incompatible log backend '", name, "'"))
                }
                Some(_) => Found::Nothing,
            },
            LogTarget::Stream(_) => {
                let number = logger.ring_number.unwrap_or_default();
                let name = msg!("ring#{}", number);
                ring(name.as_slice(), ring::implicit_size(), u32::MAX)
            }
            LogTarget::Address(_) => Found::Nothing,
        }
    }

    /// `resolve_logger()`
    fn logger(&self, logger: &Logger, owner: Option<Owner>, diag: &mut Diagnostics) -> Found {
        let found = self.target(logger);
        if matches!(found, Found::Error(_)) {
            return found;
        }
        let Some(name) = &logger.profile else {
            return found;
        };
        let Some(profile) = self.profiles.find(name) else {
            return Found::Error(named("unknown log-profile '", name, "'"));
        };
        let Some(owner) = owner else {
            return found;
        };
        let proxy = LogProxy {
            without_transaction: !owner.http_needed,
            http: owner.http,
            defaults: false,
            kind: owner.kind,
            id: owner.id,
        };
        match profile.check(proxy, true, diag) {
            Ok(()) => found,
            Err(why) => {
                let head = named("uses incompatible log-profile '", name, "': ");
                Found::Error([head, why].concat())
            }
        }
    }

    /// `postresolve_logger_list()`
    fn list(
        &self,
        loggers: &[Logger],
        place: Place,
        owner: Option<Owner>,
        diag: &mut Diagnostics,
    ) -> ErrorCode {
        let mut status = ErrorCode::empty();
        for logger in loggers {
            let (message, error) = match self.logger(logger, owner, diag) {
                Found::Nothing => continue,
                Found::Error(message) => (message, true),
                Found::Remark(message) => (message, false),
            };
            let file = &logger.file;
            let line = logger.line;
            let head = match place {
                Place::Global => {
                    msg!(
                        "global log directive declared in file {} at line '{}' ",
                        file,
                        line
                    )
                }
                Place::In(section, name) => {
                    let tail = msg!("' in file '{}' at line {} ", file, line);
                    [
                        &msg!("log directive declared in {} section '", section),
                        name,
                        tail.as_slice(),
                    ]
                    .concat()
                }
            };
            let message = [&head[..], &message, b"."].concat();
            if error {
                diag.alert(message);
                status |= ErrorCode::ALERT_FATAL;
            } else {
                diag.diag_warning(&message);
            }
        }
        status
    }
}

/// Whether C makes an HTTP transaction for the streams of `proxy`
/// (`px->http_needed`): HTTP mode, or a sample expression of its own, outside
/// the formats of a profile, which reads HTTP.
fn http_needed(proxy: &Proxy) -> bool {
    let reads = |bits: u32| bits & use_::HTTP_ANY != 0;
    let of = |expr: &Expr| reads(expr.fetch.use_bits);
    let tcp = &proxy.tcp;
    let rules = [
        &tcp.connection,
        &tcp.session,
        &tcp.content,
        &tcp.response,
    ];
    let logging = &proxy.logging;
    let formats = [
        &logging.format,
        &logging.structured,
        &logging.unique_id,
        &logging.error,
    ];
    proxy.mode == Mode::Http
        || formats
            .into_iter()
            .filter_map(|line| line.as_ref()?.compiled.as_deref())
            .flat_map(|format| &format.nodes)
            .any(|node| matches!(node, Node::Expr(expr, _) if of(expr)))
        || rules.into_iter().flatten().any(|rule| {
            rule.condition.as_ref().is_some_and(|c| reads(c.use_bits))
                || matches!(&rule.action, Action::Capture { expr, .. } if of(expr))
                || matches!(&rule.action, Action::TrackSc { key, .. } if of(key))
        })
        || proxy
            .switching_rules
            .iter()
            .filter_map(|r| r.condition.as_ref())
            .chain(proxy.server_rules.iter().map(|r| &r.condition))
            .any(|c| reads(c.use_bits))
        || proxy
            .stick_rules
            .iter()
            .any(|r| of(&r.key) || r.condition.as_ref().is_some_and(|c| reads(c.use_bits)))
        || proxy.balance_expr.as_ref().is_some_and(of)
}

fn owner(proxy: &Proxy) -> (bool, &'static str, Vec<u8>) {
    (
        proxy.mode == Mode::Http || proxy.http_upgrade,
        proxy.type_name(),
        proxy.name.to_vec(),
    )
}

/// What `spoe_check()` resolves of the `log` lines of an agent, which `-c`
/// does too. False if one of them cannot work.
pub(crate) fn check_agent(
    list: &[Proxy],
    checks: &spoe::Checks,
    agent: &[u8],
    loggers: &[Logger],
    diag: &mut Diagnostics,
) -> bool {
    let resolver = Resolver {
        list,
        rings: checks.rings,
        profiles: checks.profiles,
        sinks: checks.sinks,
    };
    let place = Place::In("SPOE agent", agent);
    !resolver
        .list(loggers, place, None, diag)
        .contains(ErrorCode::FATAL)
}

/// What `post_check_fcgi_app()` resolves of the `log-stderr` lines of an
/// application. False if one of them cannot work.
pub(crate) fn check_application(
    proxies: &Proxies,
    sections: &Sections,
    app: &[u8],
    loggers: &[Logger],
    diag: &mut Diagnostics,
) -> bool {
    let resolver = Resolver {
        list: &proxies.list,
        rings: &sections.rings,
        profiles: &sections.log_profiles,
        sinks: &proxies.sample.sinks,
    };
    let place = Place::In("fcgi-app", app);
    !resolver
        .list(loggers, place, None, diag)
        .contains(ErrorCode::FATAL)
}

/// What C resolves only on the way to a start: the targets and profiles of all
/// `log` lines. False ends the start.
pub(crate) fn resolve(
    proxies: &Proxies,
    sections: &Sections,
    global: &Global,
    diag: &mut Diagnostics,
) -> bool {
    let resolver = Resolver {
        list: &proxies.list,
        rings: &sections.rings,
        profiles: &sections.log_profiles,
        sinks: &proxies.sample.sinks,
    };
    let mut status = resolver.list(&global.loggers, Place::Global, None, diag);
    for proxy in &proxies.list {
        let (http, kind, id) = owner(proxy);
        let owned = Owner {
            http,
            http_needed: http_needed(proxy),
            kind,
            id: &id,
        };
        let place = Place::In("proxy", &proxy.name);
        status |= resolver.list(&proxy.logging.loggers, place, Some(owned), diag);
    }
    for name in INTERNAL {
        let owned = Owner {
            http: true,
            http_needed: true,
            kind: "proxy",
            id: name.as_bytes(),
        };
        let place = Place::In("proxy", name.as_bytes());
        status |= resolver.list(&global.loggers, place, Some(owned), diag);
    }
    // C keeps these the last declared first.
    for forward in sections.log_forwards.list.iter().rev() {
        let place = Place::In("log-forward", &forward.proxy.name);
        status |= resolver.list(&forward.proxy.logging.loggers, place, None, diag);
    }
    for section in &sections.loggers.list {
        let place = Place::In("loggers", &section.name);
        status |= resolver.list(&section.loggers, place, None, diag);
    }
    !status.contains(ErrorCode::FATAL)
}
