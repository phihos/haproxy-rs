//! The keywords of proxy sections.

use hap_core::fingerprint::best_match;
use hap_core::msg;

use super::server::PeerServer;
use super::{
    Proxy, Timeouts, balance, bind, checks, connections, errors, http_rules, logging, misc,
    options, persistence, server, settings, ssl_f_use, stats, stick, switching, tcp_rules,
};
use crate::diag::ErrorCode;
use crate::filters;
use crate::parse::{Context, Statement};

/// Why a keyword did not simply succeed.
pub(crate) enum Failure {
    Alert(Vec<u8>),
    /// The keyword was applied all the same.
    Warning(Vec<u8>),
    /// The messages are out already.
    Reported,
    /// A warning is out and the line did nothing wrong otherwise.
    Warned,
}

pub(crate) type Outcome = Result<(), Failure>;

/// What a keyword works on.
pub(crate) struct Line<'a, 'c> {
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
        let keyword = self.statement.arg(0);
        self.warn_named(keyword, caps, hint)
    }

    /// The same, about something else than the keyword.
    pub fn warn_named(&mut self, keyword: &[u8], caps: super::Caps, hint: &str) -> bool {
        if self.proxy.caps.intersects(caps) {
            return false;
        }
        let what = match caps {
            super::Caps::BE => "no backend",
            super::Caps::FE => "no frontend",
            _ => "neither frontend nor backend",
        };
        let tail = msg!("' has {} capability.{}", what, hint);
        let kind = self.proxy.type_name();
        let name = self.proxy.name.clone();
        self.context.warning(&[
            b" : '",
            keyword,
            b"' ignored because ",
            kind.as_bytes(),
            b" '",
            &name,
            tail.as_slice(),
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

pub(crate) fn alert(parts: &[&[u8]]) -> Failure {
    Failure::Alert(parts.concat())
}

pub(super) fn warning(parts: &[&[u8]]) -> Failure {
    Failure::Warning(parts.concat())
}

pub(crate) type Handler = fn(&mut Line) -> Outcome;

/// The keywords one module implements.
pub(crate) type Table = &'static [(&'static str, Handler)];

/// The tables of the keyword families: a new family adds its own.
const FAMILIES: &[Table] = &[
    balance::KEYWORDS,
    bind::KEYWORDS,
    checks::KEYWORDS,
    connections::KEYWORDS,
    errors::KEYWORDS,
    filters::KEYWORDS,
    filters::decompression::KEYWORDS,
    crate::sections::fcgi_app::KEYWORDS,
    http_rules::KEYWORDS,
    logging::KEYWORDS,
    misc::KEYWORDS,
    options::KEYWORDS,
    persistence::KEYWORDS,
    server::KEYWORDS,
    settings::KEYWORDS,
    stats::KEYWORDS,
    stick::KEYWORDS,
    ssl_f_use::KEYWORDS,
    switching::KEYWORDS,
    tcp_rules::KEYWORDS,
];

fn handler(name: &[u8]) -> Option<Handler> {
    FAMILIES
        .iter()
        .flat_map(|table| table.iter())
        .find(|(keyword, _)| keyword.as_bytes() == name)
        .map(|&(_, handler)| handler)
}

/// Keywords which are read as C reads them, but with which nothing starts: each use is noted as not served,
/// so `-dK` does not list them.
const UNSERVED: &[&str] = &["quic-initial", "source", "use-fcgi-app"];

/// Every keyword of the reference in its registration order, which decides
/// between equally good suggestions. Those no family handles are unknown.
const ORDER: &[&str] = &[
    "ssl-f-use",
    "quic-initial",
    "use-fcgi-app",
    "log-steps",
    "http-check",
    "tcp-check",
    "timeout",
    "clitimeout",
    "contimeout",
    "srvtimeout",
    "rate-limit",
    "max-keep-alive-queue",
    "declare",
    "retry-on",
    "hash-preserve-affinity",
    "clitcpka-cnt",
    "srvtcpka-cnt",
    "clitcpka-idle",
    "srvtcpka-idle",
    "clitcpka-intvl",
    "srvtcpka-intvl",
    "be-unpublished",
    "force-be-switch",
    "guid",
    "errorloc",
    "errorloc302",
    "errorloc303",
    "errorfile",
    "errorfiles",
    "http-error",
    "acl",
    "appsession",
    "backlog",
    "balance",
    "bind",
    "bind-process",
    "block",
    "capture",
    "cliexp",
    "cookie",
    "default-server",
    "default_backend",
    "description",
    "disabled",
    "dispatch",
    "dynamic-cookie-key",
    "email-alert",
    "enabled",
    "error-log-format",
    "force-persist",
    "fullconn",
    "grace",
    "hash-balance-factor",
    "hash-type",
    "http-after-response",
    "http-request",
    "http-response",
    "http-reuse",
    "http-send-name-header",
    "id",
    "ignore-persist",
    "load-server-state-from-file",
    "log",
    "log-format",
    "log-format-sd",
    "log-tag",
    "max-session-srv-conns",
    "maxconn",
    "mode",
    "monitor",
    "monitor-net",
    "monitor-uri",
    "option",
    "persist",
    "redirect",
    "redisp",
    "redispatch",
    "reqadd",
    "reqallow",
    "reqdel",
    "reqdeny",
    "reqiallow",
    "reqidel",
    "reqideny",
    "reqipass",
    "reqirep",
    "reqitarpit",
    "reqpass",
    "reqrep",
    "reqtarpit",
    "retries",
    "rspadd",
    "rspdel",
    "rspdeny",
    "rspidel",
    "rspideny",
    "rspirep",
    "rsprep",
    "server",
    "server-state-file-name",
    "server-template",
    "source",
    "srvexp",
    "stats",
    "stick",
    "stick-table",
    "transparent",
    "unique-id-format",
    "unique-id-header",
    "use-server",
    "use_backend",
    "usesrc",
    "tcp-request",
    "tcp-response",
    "filter",
    "filter-config",
    "filter-disable",
    "filter-enable",
    "filter-sequence",
    "compression",
    "decompression",
    "external-check",
];

/// The names of all sections of the reference, which it also suggests. The
/// `spoe-*` ones only exist while an SPOE file is read.
pub(crate) const SECTIONS: &[&str] = &[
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
    ORDER
        .iter()
        .copied()
        .filter(|name| handler(name.as_bytes()).is_some())
        .filter(|name| !UNSERVED.contains(name))
}

/// A line inside a section.
pub(super) fn dispatch(context: &mut Context, statement: &Statement) -> ErrorCode {
    let Some(mut current) = context.proxies.current.take() else {
        context.alert(&[b" : 'listen' or 'defaults' expected."]);
        return ErrorCode::ALERT_FATAL;
    };
    let name = statement.arg(0);
    current.proxy.last_line = context.line;
    let handler = handler(name);
    // C prints a null pointer once a filter has had a file read, and keeps the name when that file
    // could not be opened.
    let section = if context.state.section_lost {
        "(null)"
    } else {
        let kept = context.state.sections_lost.flatten();
        kept.unwrap_or(current.section)
    };
    let outcome = match handler {
        Some(handler) => handler(&mut Line {
            context,
            proxy: &mut current.proxy,
            statement,
            section,
            inherited: current.inherited,
        }),
        None => {
            unknown(context, name, section);
            Err(Failure::Reported)
        }
    };
    context.proxies.current = Some(current);
    conclude(context, outcome)
}

/// A `server` line of a `ring` section, which makes a server of `proxy`.
pub(crate) fn server_line(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
    section: &'static str,
) -> ErrorCode {
    proxy.last_line = context.line;
    let outcome = server::server(&mut Line {
        context,
        proxy,
        statement,
        section,
        inherited: Some(Timeouts::default()),
    });
    conclude(context, outcome)
}

/// What a line of a `peers` section has at hand to make a server with.
fn peers_line<'a, 'c>(
    context: &'a mut Context<'c>,
    proxy: &'a mut Proxy,
    statement: &'a Statement,
) -> Line<'a, 'c> {
    proxy.last_line = context.line;
    Line {
        context,
        proxy,
        statement,
        section: "peers",
        inherited: Some(Timeouts::default()),
    }
}

/// The `default-server` line of a `peers` section.
pub(crate) fn peers_default_server(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
) -> ErrorCode {
    let outcome = server::default_server(&mut peers_line(context, proxy, statement));
    conclude(context, outcome)
}

/// A `peer` or `server` line of a `peers` section, with an address to read
/// unless it is the local peer's `server` line.
pub(crate) fn peers_server(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
    parse_address: bool,
) -> (ErrorCode, PeerServer) {
    let mut line = peers_line(context, proxy, statement);
    let (outcome, made) = server::peer_server(&mut line, parse_address);
    (conclude(context, outcome), made)
}

/// Says what is left to say about a line.
fn conclude(context: &mut Context, outcome: Outcome) -> ErrorCode {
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
        Err(Failure::Warned) => ErrorCode::WARN,
    }
}

fn unknown(context: &mut Context, name: &[u8], section: &str) {
    // A keyword we do not have yet is not suggested for itself.
    let sections: &[&str] = match context.state.sections_lost {
        Some(_) => &["spoe-agent", "spoe-group", "spoe-message"],
        None => SECTIONS,
    };
    let known = ORDER.iter().chain(sections).copied();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_handled_keyword_is_in_the_order() {
        for (name, _) in FAMILIES.iter().flat_map(|table| table.iter()) {
            assert_eq!(ORDER.iter().filter(|&o| o == name).count(), 1, "{name}");
        }
    }
}
