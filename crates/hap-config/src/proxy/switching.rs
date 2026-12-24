//! `acl`, `default_backend`, `use_backend` and `use-server`.

use hap_core::text::invalid_name_char;
use hap_sample::acl::{AclSet, Condition};
use hap_sample::expr::ArgContext;
use hap_sample::place::{place_name, val};

use super::keywords::{Failure, Line, Outcome, Table, alert};
use super::sample::with_env;
use super::{Caps, Proxy, ServerRule, ServerTarget, SwitchingRule, Target};
use crate::parse::Context;

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[
    ("acl", acl),
    ("default_backend", default_backend),
    ("use_backend", use_backend),
    ("use-server", use_server),
];

/// `acl <name> <fetch> ...`
pub(super) fn acl(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) && line.proxy.name.is_empty() {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in anonymous 'defaults' section.",
        ]));
    }
    let name = line.statement.arg(1);
    // The NUL that ends an empty name ends C's message too.
    if name.is_empty() {
        return Err(alert(&[b"character '"]));
    }
    if let Some(at) = invalid_name_char(name) {
        return Err(alert(&[
            b"character '",
            &name[at..=at],
            b"' is not permitted in acl name '",
            name,
            b"'.",
        ]));
    }
    if name.eq_ignore_ascii_case(b"or") {
        return Err(alert(&[
            b"acl name '",
            name,
            b"' will never match. 'or' is used to express a logical disjunction within a \
              condition.",
        ]));
    }
    let words: Vec<&[u8]> = line.statement.args_from(1).collect();
    let parsed = with_env(line.context, line.proxy, ArgContext::Acl, |env| {
        AclSet::parse(&words, env)
    });
    parsed.map(drop).map_err(|error| {
        alert(&[
            b"error detected while parsing ACL '",
            name,
            b"' : ",
            error.as_bytes(),
            b".",
        ])
    })
}

/// Parses the condition that starts with `if` or `unless` at `words`.
pub(super) fn condition(
    context: &mut Context,
    proxy: &mut Proxy,
    words: &[&[u8]],
) -> Result<Condition, String> {
    with_env(context, proxy, ArgContext::Acl, |env| {
        Condition::build(words, env)
    })
}

/// `warnif_cond_conflicts()`: says when a condition cannot work at `places`.
pub(super) fn warn_conflicts(context: &mut Context, condition: &Condition, places: u32) {
    if let Some(message) = conflict_message(condition, places) {
        context.warning(&[b" : '", message.as_bytes(), b"'."]);
    }
}

/// Why `condition` cannot work at `places`.
pub(super) fn conflict_message(condition: &Condition, places: u32) -> Option<String> {
    let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let place = place_name(places);
    let message = if let Some(acl) = condition.conflict(places) {
        if acl.name.is_empty() {
            let keyword = acl.exprs().first().map_or("", |e| e.keyword);
            format!(
                "anonymous acl will never match because it uses keyword '{keyword}' which is \
                 incompatible with '{place}'"
            )
        } else {
            format!(
                "acl '{}' will never match because it only involves keywords that are \
                 incompatible with '{place}'",
                lossy(&acl.name)
            )
        }
    } else if let Some((acl, keyword)) = condition.keyword_conflict(places) {
        if acl.name.is_empty() {
            format!(
                "anonymous acl involves keyword '{keyword}' which is incompatible with '{place}'"
            )
        } else {
            format!(
                "acl '{}' involves keywords '{keyword}' which is incompatible with '{place}'",
                lossy(&acl.name)
            )
        }
    } else {
        return None;
    };
    Some(message)
}

/// `use-server <server> {if|unless} <condition>`
pub(super) fn use_server(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in 'defaults' section.",
        ]));
    }
    line.warn_without(Caps::BE, "");
    let (name, word) = (line.statement.arg(1), line.statement.arg(2));
    if name.is_empty() {
        return Err(alert(&[b"'", line.arg(0), b"' expects a server name."]));
    }
    if !matches!(word, b"if" | b"unless") {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' requires either 'if' or 'unless' followed by a condition.",
        ]));
    }
    let words: Vec<&[u8]> = line.statement.args_from(2).collect();
    let parsed = condition(line.context, line.proxy, &words).map_err(|error| {
        alert(&[
            b"error detected while parsing switching rule : ",
            error.as_bytes(),
            b".",
        ])
    })?;
    warn_conflicts(line.context, &parsed, val::BE_SET_SRV);
    line.proxy.server_rules.push(ServerRule {
        target: ServerTarget::Name(name.to_vec()),
        condition: parsed,
        file: line.context.file.to_vec(),
        line: line.context.line,
    });
    line.context.not_served(b"use-server");
    Ok(())
}

/// `default_backend <name>`
pub(super) fn default_backend(line: &mut Line) -> Outcome {
    line.warn_without(Caps::FE, "");
    line.at_most(1)?;
    let name = line.statement.arg(1);
    if name.is_empty() {
        return Err(alert(&[b"'", line.arg(0), b"' expects a backend name."]));
    }
    line.proxy.default_backend = Some(Target::Name(name.to_vec()));
    Ok(())
}

/// `use_backend <name> [{if|unless} <condition>]`
pub(super) fn use_backend(line: &mut Line) -> Outcome {
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in 'defaults' section.",
        ]));
    }
    line.warn_without(Caps::FE, "");
    let (name, word) = (line.statement.arg(1), line.statement.arg(2));
    if name.is_empty() {
        return Err(alert(&[b"'", line.arg(0), b"' expects a backend name."]));
    }
    let mut built = None;
    if matches!(word, b"if" | b"unless") {
        let words: Vec<&[u8]> = line.statement.args_from(2).collect();
        let parsed = condition(line.context, line.proxy, &words).map_err(|error| {
            alert(&[
                b"error detected while parsing switching rule : ",
                error.as_bytes(),
                b".",
            ])
        })?;
        warn_conflicts(line.context, &parsed, val::FE_SET_BCK);
        built = Some(parsed);
    } else if !word.is_empty() {
        return Err(Failure::Alert(
            [
                &b"unexpected keyword '"[..],
                word,
                b"' after switching rule, only 'if' and 'unless' are allowed.",
            ]
            .concat(),
        ));
    }
    line.proxy.switching_rules.push(SwitchingRule {
        target: Target::Name(name.to_vec()),
        condition: built,
        file: line.context.file.to_vec(),
        line: line.context.line,
    });
    Ok(())
}
