//! `email-alert` and `external-check`, and what is checked of them and of the
//! check options once everything has been read.
//! C: cfgparse-listen.c: proxy_parse_email_alert(), extcheck.c:
//! proxy_parse_extcheck(), proxy.c: proxy_finalize()

use super::{EmailAlert, Method};
use crate::diag::Diagnostics;
use crate::global::Global;
use crate::proxy::Proxy;
use crate::proxy::keywords::{Line, Outcome, alert};
use crate::proxy::logging::LEVELS;
use crate::sections::mailers::Mailers;
use hap_core::msg;

pub(super) fn email_alert(line: &mut Line) -> Outcome {
    let statement = line.statement;
    let (keyword, what, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    if what.is_empty() {
        return Err(alert(&[b"missing argument after '", keyword, b"'."]));
    }
    let email = &mut line.proxy.email_alert;
    let slot = match what {
        b"from" => Some(&mut email.from),
        b"mailers" => Some(&mut email.mailers),
        b"myhostname" => Some(&mut email.myhostname),
        b"to" => Some(&mut email.to),
        b"level" => None,
        _ => {
            return Err(alert(&[b"email-alert: unknown argument '", what, b"'."]));
        }
    };
    if value.is_empty() {
        return Err(alert(&[b"missing argument after '", what, b"'."]));
    }
    match slot {
        Some(slot) => *slot = Some(value.to_vec()),
        None => {
            let level = LEVELS.iter().position(|l| l.as_bytes() == value);
            let Some(level) = level else {
                return Err(alert(&[
                    b"unknown log level '",
                    value,
                    b"' after '",
                    what,
                    b"'",
                ]));
            };
            email.level = level as u8;
        }
    }
    email.set = true;
    Ok(())
}

pub(super) fn external_check_line(line: &mut Line) -> Outcome {
    let statement = line.statement;
    let (keyword, what, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    let slot = match what {
        b"" => {
            return Err(alert(&[b"missing argument after '", keyword, b"'.\n"]));
        }
        b"command" => &mut line.proxy.checks.command,
        b"path" => &mut line.proxy.checks.path,
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"' only supports 'command' and 'path'. but got '",
                what,
                b"'.",
            ]));
        }
    };
    if let extra @ [_, ..] = statement.arg(3) {
        return Err(alert(&[
            b"'",
            keyword,
            b"' cannot handle unexpected argument '",
            extra,
            b"'.",
        ]));
    }
    if value.is_empty() {
        return Err(alert(&[b"missing argument after '", what, b"'."]));
    }
    *slot = Some(value.to_vec());
    Ok(())
}

fn about(proxy: &Proxy) -> Vec<u8> {
    let name = &proxy.name;
    msg!("{} '{}'", proxy.type_name(), name)
}

/// The warning about `http-check` rules nothing runs, then what `option
/// external-check`, `email-alert` and `external-check` miss. Returns the number
/// of errors.
pub(crate) fn external_check(proxy: &mut Proxy, global: &Global, diag: &mut Diagnostics) -> usize {
    let name = proxy.name.to_vec();
    if proxy.checks.unused_http {
        diag.warning(msg!(
            "{} uses http-check rules without 'option httpchk', so the rules are ignored.",
            about(proxy)
        ));
    }
    let external = proxy.checks.method == Some(Method::External);
    let mut errors = 0;
    if external {
        let missing = |what: &str| {
            msg!(
                "Proxy '{}' : 'option external-check' unable to find required '{}'.",
                name,
                what
            )
        };
        if global.external_check.is_none() {
            diag.alert(missing("global.external-check"));
            errors += 1;
        }
        if proxy.checks.command.is_none() {
            diag.alert(missing("external-check command"));
            errors += 1;
        }
        if !global.insecure_fork {
            diag.warning(msg!(
                "Proxy '{}' : 'insecure-fork-wanted' not enabled in the global section, \
                 'option external-check' will likely fail.",
                name
            ));
        }
    }

    let email = &proxy.email_alert;
    if email.set && (email.mailers.is_none() || email.from.is_none() || email.to.is_none()) {
        diag.warning(msg!(
            "'email-alert' will be ignored for {} (the presence any of 'email-alert from', \
             'email-alert level' 'email-alert mailers', 'email-alert myhostname', or \
             'email-alert to' requires each of 'email-alert from', 'email-alert mailers' and \
             'email-alert to' to be present).",
            about(proxy)
        ));
        proxy.email_alert = EmailAlert {
            set: true,
            level: proxy.email_alert.level,
            ..EmailAlert::default()
        };
    }

    let ignored = |what: &str, about: Vec<u8>| {
        msg!(
            "'{}' will be ignored for {} (requires 'option external-check').",
            what,
            about
        )
    };
    if let Some(command) = &proxy.checks.command {
        if !external {
            diag.warning(ignored("external-check command", about(proxy)));
        }
        if command.first() != Some(&b'/') && proxy.checks.path.is_none() {
            diag.alert(msg!(
                "Proxy '{}': 'external-check command' does not have a leading '/' and \
                 'external-check path' is not set.",
                name
            ));
            errors += 1;
        }
        if !external {
            proxy.checks.command = None;
        }
    }
    if proxy.checks.path.is_some() && !external {
        diag.warning(ignored("external-check path", about(proxy)));
        proxy.checks.path = None;
    }
    errors
}

/// The `mailers` section `email-alert mailers` names, which is marked as used.
/// Returns the number of errors.
pub(crate) fn mailers_of(
    proxy: &mut Proxy,
    mailers: &mut Mailers,
    diag: &mut Diagnostics,
) -> usize {
    let Some(wanted) = &proxy.email_alert.mailers else {
        return 0;
    };
    // C prepends the sections to its list.
    let found = mailers.sections.iter_mut().rfind(|s| s.name == *wanted);
    if let Some(section) = found {
        section.used = true;
        return 0;
    }
    let message = [
        b"Proxy '",
        &proxy.name[..],
        b"': unable to find mailers '",
        wanted,
        b"'.",
    ]
    .concat();
    diag.alert(message);
    proxy.email_alert.mailers = None;
    1
}

/// What C says on the way to a start about `mailers` that are used: sending
/// is left to Lua. C: mailers.c: mailers_post_check()
pub(crate) fn email_without_mailers(mailers: &Mailers, diag: &mut Diagnostics) {
    if let Some(section) = mailers.sections.iter().rev().find(|s| s.used) {
        let message = [
            b"mailers '",
            &section.name[..],
            b"' is referenced on at least one proxy but Lua mailers are not configured so the \
              setting will be ignored. Use 'examples/lua/mailers.lua' file for basic mailers \
              support.",
        ]
        .concat();
        diag.warning(message);
    }
}
