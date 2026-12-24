//! The keywords of proxy sections.

use hap_core::fingerprint::best_match;

use super::{Proxy, Timeouts, bind, http_rules, server, settings, switching};
use crate::diag::ErrorCode;
use crate::parse::{Context, Statement};

/// Why a keyword did not simply succeed.
pub(super) enum Failure {
    Alert(Vec<u8>),
    /// The keyword was applied all the same.
    Warning(Vec<u8>),
    /// The messages are out already.
    Reported,
}

pub(super) type Outcome = Result<(), Failure>;

/// What a keyword works on.
pub(super) struct Line<'a, 'c> {
    pub context: &'a mut Context<'c>,
    pub proxy: &'a mut Proxy,
    pub statement: &'a Statement,
    /// The keyword that opened the section.
    pub section: &'static str,
    /// What the defaults section set; `None` inside a defaults section.
    pub inherited: Option<Timeouts>,
}

impl Line<'_, '_> {
    pub fn arg(&self, i: usize) -> &[u8] {
        self.statement.arg(i)
    }

    /// `warnifnotcap()`: says that the keyword is of no use here.
    pub fn warn_without(&mut self, caps: super::Caps, hint: &str) -> bool {
        if self.proxy.caps.intersects(caps) {
            return false;
        }
        let what = if caps == super::Caps::BE {
            "backend"
        } else {
            "frontend"
        };
        let tail = format!("' has no {what} capability.{hint}");
        let (kind, keyword) = (self.proxy.type_name(), self.statement.arg(0));
        let name = self.proxy.name.clone();
        self.context.warning(&[
            b" : '",
            keyword,
            b"' ignored because ",
            kind.as_bytes(),
            b" '",
            &name,
            tail.as_bytes(),
        ]);
        true
    }

    /// `too_many_args()`
    pub fn at_most(&self, max: usize) -> Outcome {
        match self.arg(max + 1) {
            [] => Ok(()),
            extra => Err(alert(&[
                b"'",
                self.arg(0),
                b"' cannot handle unexpected argument '",
                extra,
                b"'.",
            ])),
        }
    }
}

pub(super) fn alert(parts: &[&[u8]]) -> Failure {
    Failure::Alert(parts.concat())
}

pub(super) fn warning(parts: &[&[u8]]) -> Failure {
    Failure::Warning(parts.concat())
}

type Handler = fn(&mut Line) -> Outcome;

/// Every keyword of the reference in its registration order, which decides
/// between equally good suggestions. Those without a handler are not
/// implemented and are unknown.
const KEYWORDS: &[(&str, Option<Handler>)] = &[
    ("ssl-f-use", None),
    ("quic-initial", None),
    ("use-fcgi-app", None),
    ("log-steps", None),
    ("http-check", None),
    ("tcp-check", None),
    ("timeout", Some(settings::timeout)),
    ("clitimeout", Some(settings::timeout)),
    ("contimeout", Some(settings::timeout)),
    ("srvtimeout", Some(settings::timeout)),
    ("rate-limit", None),
    ("max-keep-alive-queue", None),
    ("declare", None),
    ("retry-on", None),
    ("hash-preserve-affinity", None),
    ("clitcpka-cnt", None),
    ("srvtcpka-cnt", None),
    ("clitcpka-idle", None),
    ("srvtcpka-idle", None),
    ("clitcpka-intvl", None),
    ("srvtcpka-intvl", None),
    ("be-unpublished", None),
    ("force-be-switch", None),
    ("guid", None),
    ("errorloc", None),
    ("errorloc302", None),
    ("errorloc303", None),
    ("errorfile", None),
    ("errorfiles", None),
    ("http-error", None),
    ("acl", Some(switching::acl)),
    ("appsession", Some(settings::removed)),
    ("backlog", Some(settings::limit)),
    ("balance", Some(settings::balance)),
    ("bind", Some(bind::keyword)),
    ("bind-process", Some(settings::removed)),
    ("block", Some(settings::removed)),
    ("capture", None),
    ("cliexp", Some(settings::removed)),
    ("cookie", None),
    ("default-server", Some(server::default_server)),
    ("default_backend", Some(switching::default_backend)),
    ("description", Some(settings::description)),
    ("disabled", Some(settings::enabled)),
    ("dispatch", Some(settings::removed)),
    ("dynamic-cookie-key", None),
    ("email-alert", None),
    ("enabled", Some(settings::enabled)),
    ("error-log-format", None),
    ("force-persist", None),
    ("fullconn", None),
    ("grace", Some(settings::removed)),
    ("hash-balance-factor", None),
    ("hash-type", None),
    ("http-after-response", None),
    ("http-request", Some(http_rules::request)),
    ("http-response", Some(http_rules::response)),
    ("http-reuse", None),
    ("http-send-name-header", None),
    ("id", Some(settings::id)),
    ("ignore-persist", None),
    ("load-server-state-from-file", None),
    ("log", None),
    ("log-format", None),
    ("log-format-sd", None),
    ("log-tag", None),
    ("max-session-srv-conns", None),
    ("maxconn", Some(settings::limit)),
    ("mode", Some(settings::mode)),
    ("monitor", None),
    ("monitor-net", Some(settings::removed)),
    ("monitor-uri", None),
    ("option", None),
    ("persist", None),
    ("redirect", None),
    ("redisp", Some(settings::removed)),
    ("redispatch", Some(settings::removed)),
    ("reqadd", Some(settings::removed)),
    ("reqallow", Some(settings::removed)),
    ("reqdel", Some(settings::removed)),
    ("reqdeny", Some(settings::removed)),
    ("reqiallow", Some(settings::removed)),
    ("reqidel", Some(settings::removed)),
    ("reqideny", Some(settings::removed)),
    ("reqipass", Some(settings::removed)),
    ("reqirep", Some(settings::removed)),
    ("reqitarpit", Some(settings::removed)),
    ("reqpass", Some(settings::removed)),
    ("reqrep", Some(settings::removed)),
    ("reqtarpit", Some(settings::removed)),
    ("retries", Some(settings::retries)),
    ("rspadd", Some(settings::removed)),
    ("rspdel", Some(settings::removed)),
    ("rspdeny", Some(settings::removed)),
    ("rspidel", Some(settings::removed)),
    ("rspideny", Some(settings::removed)),
    ("rspirep", Some(settings::removed)),
    ("rsprep", Some(settings::removed)),
    ("server", Some(server::server)),
    ("server-state-file-name", None),
    ("server-template", None),
    ("source", None),
    ("srvexp", Some(settings::removed)),
    ("stats", None),
    ("stick", None),
    ("stick-table", None),
    ("transparent", Some(settings::removed)),
    ("unique-id-format", None),
    ("unique-id-header", None),
    ("use-server", None),
    ("use_backend", Some(switching::use_backend)),
    ("usesrc", None),
    ("tcp-request", None),
    ("tcp-response", None),
    ("filter", None),
    ("filter-config", None),
    ("filter-disable", None),
    ("filter-enable", None),
    ("filter-sequence", None),
    ("compression", None),
    ("decompression", None),
    ("external-check", None),
];

/// The names of all sections of the reference, which it also suggests.
const SECTIONS: &[&str] = &[
    "listen",
    "frontend",
    "backend",
    "defaults",
    "global",
    "userlist",
    "mailers",
    "namespace_list",
    "traces",
    "cache",
    "fcgi-app",
    "spoe-agent",
    "spoe-group",
    "spoe-message",
    "log-forward",
    "log-profile",
    "loggers",
    "resolvers",
    "http-hardening",
    "http-errors",
    "ring",
    "healthcheck",
    "crt-store",
    "acme",
    "peers",
];

pub(super) fn implemented() -> impl Iterator<Item = &'static str> {
    KEYWORDS
        .iter()
        .filter(|(_, handler)| handler.is_some())
        .map(|&(name, _)| name)
}

/// A line inside a section.
pub(super) fn dispatch(context: &mut Context, statement: &Statement) -> ErrorCode {
    let Some(mut current) = context.proxies.current.take() else {
        context.alert(&[b" : 'listen' or 'defaults' expected."]);
        return ErrorCode::ALERT_FATAL;
    };
    let name = statement.arg(0);
    let handler = KEYWORDS
        .iter()
        .find(|(keyword, _)| keyword.as_bytes() == name)
        .and_then(|&(_, handler)| handler);
    let outcome = match handler {
        Some(handler) => handler(&mut Line {
            context,
            proxy: &mut current.proxy,
            statement,
            section: current.section,
            inherited: current.inherited,
        }),
        None => {
            unknown(context, name, current.section);
            Err(Failure::Reported)
        }
    };
    context.proxies.current = Some(current);
    match outcome {
        Ok(()) => ErrorCode::empty(),
        Err(Failure::Alert(message)) => {
            context.alert(&[b" : ", &message]);
            ErrorCode::ALERT_FATAL
        }
        Err(Failure::Warning(message)) => {
            context.warning(&[b" : ", &message]);
            ErrorCode::WARN
        }
        Err(Failure::Reported) => ErrorCode::ALERT_FATAL,
    }
}

fn unknown(context: &mut Context, name: &[u8], section: &str) {
    // A keyword we do not have yet is not suggested for itself.
    let known = KEYWORDS.iter().map(|k| k.0).chain(SECTIONS.iter().copied());
    let known = known.map(str::as_bytes).filter(|&k| k != name);
    let mut message = [
        b" : unknown keyword '",
        name,
        b"' in '",
        section.as_bytes(),
        b"' section",
    ]
    .concat();
    if let Some(best) = best_match(name, known) {
        message.extend([b"; did you mean '", best, b"' maybe ?"].concat());
    }
    context.alert(&[&message]);
}
