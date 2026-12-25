//! `healthcheck` sections: named rulesets which `server` lines ask for.
//! C: tcpcheck.c: cfg_parse_healthchecks(), cfg_post_parse_healthchecks()

use hap_core::msg;
use hap_core::text::invalid_name_char;

use crate::diag::ErrorCode;
use crate::parse::{Context, Section, Statement};
use crate::proxy::checks::{self, Method, Protocol, protocols};
use crate::proxy::{Proxy, TcpChecks};

pub const SECTION: Section = Section {
    name: "healthcheck",
    parse,
    post: Some(close),
};

/// A mistake after which nothing more of the configuration is read.
fn abort(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT | ErrorCode::ABORT
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    // The proxy C parses these sections into is taken out while it is used.
    let mut checks = context
        .proxies
        .tcpchecks
        .take()
        .unwrap_or_else(|| TcpChecks {
            after: context.proxies.list.len(),
            proxy: Proxy::tcpchecks(context.global.startup.max_per_proxy),
        });
    let status = line(context, &mut checks.proxy, statement);
    context.proxies.tcpchecks = Some(checks);
    status
}

fn line(context: &mut Context, proxy: &mut Proxy, statement: &Statement) -> ErrorCode {
    match statement.arg(0) {
        b"healthcheck" => header(context, proxy, statement),
        b"type" => kind(context, proxy, statement),
        b"tcp-check" => rule(context, proxy, statement, Protocol::Tcp),
        b"http-check" => rule(context, proxy, statement, Protocol::Http),
        keyword => abort(
            context,
            &[b"unknown keyword '", keyword, b"' in 'healthcheck' section"],
        ),
    }
}

fn header(context: &mut Context, proxy: &mut Proxy, statement: &Statement) -> ErrorCode {
    proxy.checks = Default::default();
    let name = statement.arg(1);
    if name.is_empty() {
        return abort(context, &[b"missing name for healthcheck section."]);
    }
    if let Some(bad) = invalid_name_char(name) {
        return abort(
            context,
            &[
                b"character '",
                name.get(bad..=bad).unwrap_or_default(),
                b"' is not permitted in 'healthcheck' name '",
                name,
                b"'.",
            ],
        );
    }
    let full = [&b"*healthcheck-"[..], name].concat();
    let rulesets = &mut context.proxies.rulesets;
    let earlier = rulesets.find(&full);
    if let Some(section) = earlier.and_then(|id| rulesets.get(id)?.section.as_ref()) {
        let at = msg!(":{}.", section.line);
        let file = section.file.clone();
        return abort(
            context,
            &[
                b"healthcheck section '",
                name,
                b"' already defined at ",
                &file,
                at.as_slice(),
            ],
        );
    }
    let id = rulesets.find_or_create(&full, Protocol::None, &proxy.name);
    if let Some(ruleset) = rulesets.get_mut(id) {
        ruleset.section = Some(checks::Section {
            file: context.file.to_vec(),
            line: context.line,
            vars: Vec::new(),
            uses_tls: false,
        });
    }
    proxy.checks.rules = Some(id);
    ErrorCode::empty()
}

/// `type <kind>`
fn kind(context: &mut Context, proxy: &mut Proxy, statement: &Statement) -> ErrorCode {
    let wanted = statement.arg(1);
    if wanted.is_empty() {
        let keyword = statement.arg(0);
        return abort(context, &[b"'", keyword, b"' expects a healthcheck type."]);
    }
    if proxy.checks.method.is_some() {
        return abort(context, &[b"healthcheck type already defined."]);
    }
    for (kind, unused, rules) in [
        (&b"tcp-check"[..], proxy.checks.unused_tcp, "tcp-check"),
        (b"httpchk", proxy.checks.unused_http, "http-check"),
    ] {
        if wanted != kind && unused {
            let tail = msg!("' type with '{}' rules", rules);
            return abort(context, &[b"cannot set '", wanted, tail.as_slice()]);
        }
    }
    let Some(kind) = protocols::Kind::named(wanted) else {
        return abort(
            context,
            &[
                b"unknown healthcheck type '",
                wanted,
                b"' (expects 'tcp-check', 'httpchk', 'ssl-hello-chk', 'smtpchk', \
                  'pgsql-check', 'redis-check', 'mysql-check', 'ldap-check', 'spop-check').",
            ],
        );
    };
    let Some(id) = proxy.checks.rules else {
        return ErrorCode::empty();
    };
    if let Some(ruleset) = context.proxies.rulesets.get_mut(id) {
        ruleset.protocol = kind.protocol();
    }
    match protocols::apply(context, proxy, statement, kind, id) {
        Ok(()) => ErrorCode::empty(),
        Err(message) => {
            context.alert(&[b" : ", &message]);
            ErrorCode::ALERT_FATAL
        }
    }
}

/// A `tcp-check` or `http-check` line.
fn rule(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
    wanted: Protocol,
) -> ErrorCode {
    let Some(id) = proxy.checks.rules else {
        return ErrorCode::empty();
    };
    let protocol = context.proxies.rulesets.protocol(Some(id));
    if proxy.checks.method == Some(Method::Rules) && protocol != wanted {
        let tail = msg!("' rule for '{}' healthcheck", protocol.name());
        return abort(
            context,
            &[b"unable to configure '", statement.arg(0), tail.as_slice()],
        );
    }
    let mixed = match wanted {
        Protocol::Http => proxy.checks.unused_tcp,
        _ => proxy.checks.unused_http,
    };
    if mixed {
        return abort(context, &[b"cannot mix 'tcp-check' and 'http-check' rules"]);
    }
    let result = if wanted == Protocol::Http {
        checks::http_check_line(context, proxy, statement, id)
    } else {
        checks::tcp_check_line(context, proxy, statement, id)
    };
    match result {
        Ok(()) => ErrorCode::empty(),
        Err(message) => abort(context, &[&message]),
    }
}

/// Says which rules nothing will run and keeps what the servers need.
fn close(context: &mut Context) -> ErrorCode {
    let Some(mut checks) = context.proxies.tcpchecks.take() else {
        return ErrorCode::empty();
    };
    let mut status = ErrorCode::empty();
    let proxy = &mut checks.proxy;
    let rulesets = &mut context.proxies.rulesets;
    if let Some(ruleset) = proxy.checks.rules.and_then(|id| rulesets.get_mut(id))
        && let Some(section) = &mut ruleset.section
    {
        for (unused, rules, kind) in [
            (proxy.checks.unused_tcp, "tcp-check", "tcp-check"),
            (proxy.checks.unused_http, "http-check", "http-check"),
        ] {
            if !unused {
                continue;
            }
            let at = msg!(":{}] : healthcheck section '", section.line);
            let tail = msg!(
                "' : {} rules without 'type {}', so the rules are ignored.",
                rules,
                kind
            );
            // C prints this warning as an alert.
            context.diag.alert(
                [
                    b"parsing [",
                    &section.file[..],
                    at.as_slice(),
                    &ruleset.name,
                    tail.as_slice(),
                ]
                .concat(),
            );
            status |= ErrorCode::WARN;
        }
        section.vars = std::mem::take(&mut proxy.checks.vars);
        section.uses_tls = proxy.checks.uses_tls;
    }
    proxy.checks = Default::default();
    context.proxies.tcpchecks = Some(checks);
    status
}
