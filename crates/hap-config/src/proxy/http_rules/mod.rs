//! `http-request` and `http-response` rules.
//! C: http_rules.c, http_act.c, vars.c: parse_store()

mod actions;
mod reply;

use hap_core::fingerprint::Fingerprint;
use hap_sample::acl::Condition;
use hap_sample::logformat::LogFormat;
use hap_sample::place::{use_, val};
use hap_sample::regex::Regex;
use hap_sample::vars::VarDesc;

pub use reply::{Body, Reply};

use super::keywords::{Failure, Line, Outcome, Table, alert};
use super::switching::{condition, warn_conflicts};
use super::{Caps, Proxy};
use crate::global::UnreliableRules;
use crate::parse::Context;

/// The keywords of this module.
pub(super) const KEYWORDS: Table = &[("http-request", request), ("http-response", response)];

/// One rule.
#[derive(Debug, Clone)]
pub struct HttpRule {
    pub action: Action,
    pub condition: Option<Condition>,
    pub file: Vec<u8>,
    pub line: u32,
}

/// What a rule does.
#[derive(Debug, Clone)]
pub enum Action {
    /// The message goes on without further rules of its set.
    Allow,
    Deny(Box<Reply>),
    Return(Box<Reply>),
    SetHeader {
        name: Vec<u8>,
        value: Box<LogFormat>,
    },
    AddHeader {
        name: Vec<u8>,
        value: Box<LogFormat>,
    },
    DelHeader {
        name: Vec<u8>,
        matching: NameMatch,
    },
    SetMethod(Box<LogFormat>),
    SetVar {
        var: VarDesc,
        /// The `VF_COND_*` flags of `hap_sample::vars::cond`.
        conditions: u32,
        value: VarValue,
    },
    UnsetVar(VarDesc),
}

impl Action {
    /// Whether no later rule is reached once this one applies.
    fn is_final(&self) -> bool {
        matches!(self, Action::Allow | Action::Deny(_) | Action::Return(_))
    }
}

/// How `del-header` compares names.
#[derive(Debug, Clone)]
pub enum NameMatch {
    Exact,
    Prefix,
    Suffix,
    Substring,
    Regex(std::sync::Arc<Regex>),
}

/// What `set-var` and `set-var-fmt` store.
#[derive(Debug, Clone)]
pub enum VarValue {
    Expression(Box<hap_sample::Expr>),
    Format(Box<LogFormat>),
}

/// Which rule set a line adds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Set {
    Request,
    Response,
}

impl Set {
    fn keyword(self) -> &'static str {
        match self {
            Set::Request => "http-request",
            Set::Response => "http-response",
        }
    }

    /// The points of processing where rules of a proxy with `caps` run.
    fn places(self, caps: Caps) -> u32 {
        let (fe, be) = match self {
            Set::Request => (val::FE_HRQ_HDR, val::BE_HRQ_HDR),
            Set::Response => (val::FE_HRS_HDR, val::BE_HRS_HDR),
        };
        let mut places = 0;
        if caps.contains(Caps::FE) {
            places |= fe;
        }
        if caps.contains(Caps::BE) {
            places |= be;
        }
        places
    }
}

pub(super) fn request(line: &mut Line) -> Outcome {
    rule(line, Set::Request)
}

pub(super) fn response(line: &mut Line) -> Outcome {
    rule(line, Set::Response)
}

/// The actions of the reference in registration order; those with `true` are
/// followed by arguments in the same word, shown as `(*)`.
const REQUEST_ACTIONS: &[(&str, bool)] = &[
    ("send-spoe-group", false),
    ("wait-for-handshake", false),
    ("do-ocsp-request", false),
    ("set-retries", false),
    ("set-log-level", false),
    ("set-nice", false),
    ("use-service", false),
    ("sc-add-gpc", true),
    ("sc-inc-gpc", true),
    ("sc-inc-gpc0", true),
    ("sc-inc-gpc1", true),
    ("sc-set-gpt", true),
    ("sc-set-gpt0", true),
    ("do-resolve", true),
    ("cache-use", false),
    ("add-acl", true),
    ("add-header", false),
    ("add-headers-bin", false),
    ("allow", false),
    ("auth", false),
    ("capture", false),
    ("del-acl", true),
    ("del-header", false),
    ("del-headers-bin", false),
    ("del-map", true),
    ("deny", false),
    ("disable-l7-retry", false),
    ("do-log", false),
    ("early-hint", false),
    ("normalize-uri", false),
    ("pause", false),
    ("redirect", false),
    ("reject", false),
    ("replace-header", false),
    ("replace-path", false),
    ("replace-pathq", false),
    ("replace-uri", false),
    ("replace-value", false),
    ("return", false),
    ("set-header", false),
    ("set-headers-bin", false),
    ("set-map", true),
    ("set-method", false),
    ("set-path", false),
    ("set-pathq", false),
    ("set-query", false),
    ("set-uri", false),
    ("strict-mode", false),
    ("tarpit", false),
    ("track-sc", true),
    ("set-timeout", false),
    ("wait-for-body", false),
    ("set-var-fmt", true),
    ("set-var", true),
    ("unset-var", true),
    ("set-vars-from-map", true),
    ("set-bc-mark", false),
    ("set-bc-tos", false),
    ("set-dst", false),
    ("set-dst-port", false),
    ("set-fc-mark", false),
    ("set-fc-tos", false),
    ("set-mark", false),
    ("set-src", false),
    ("set-src-port", false),
    ("set-tos", false),
    ("silent-drop", false),
    ("set-bandwidth-limit", false),
    ("set-priority-class", false),
    ("set-priority-offset", false),
];

const RESPONSE_ACTIONS: &[(&str, bool)] = &[
    ("send-spoe-group", false),
    ("set-log-level", false),
    ("set-nice", false),
    ("sc-add-gpc", true),
    ("sc-inc-gpc", true),
    ("sc-inc-gpc0", true),
    ("sc-inc-gpc1", true),
    ("sc-set-gpt", true),
    ("sc-set-gpt0", true),
    ("cache-store", false),
    ("add-acl", true),
    ("add-header", false),
    ("add-headers-bin", false),
    ("allow", false),
    ("capture", false),
    ("del-acl", true),
    ("del-header", false),
    ("del-headers-bin", false),
    ("del-map", true),
    ("deny", false),
    ("do-log", false),
    ("pause", false),
    ("redirect", false),
    ("replace-header", false),
    ("replace-value", false),
    ("return", false),
    ("set-header", false),
    ("set-headers-bin", false),
    ("set-map", true),
    ("set-status", false),
    ("strict-mode", false),
    ("track-sc", true),
    ("set-timeout", false),
    ("wait-for-body", false),
    ("set-var-fmt", true),
    ("set-var", true),
    ("unset-var", true),
    ("set-vars-from-map", true),
    ("set-fc-mark", false),
    ("set-fc-tos", false),
    ("set-mark", false),
    ("set-tos", false),
    ("silent-drop", false),
    ("set-bandwidth-limit", false),
];

/// The action a word names, if it is one we have (`action_lookup()`).
fn lookup(set: Set, word: &[u8]) -> Option<actions::Kind> {
    let table = match set {
        Set::Request => REQUEST_ACTIONS,
        Set::Response => RESPONSE_ACTIONS,
    };
    let exact = table.iter().find(|(name, _)| name.as_bytes() == word);
    let found = exact.or_else(|| {
        table
            .iter()
            .filter(|(name, prefix)| *prefix && word.starts_with(name.as_bytes()))
            .max_by_key(|(name, _)| name.len())
    });
    actions::Kind::of(set, found?.0)
}

/// The message about a word that is no action.
fn unknown(set: Set, word: &[u8]) -> Vec<u8> {
    let table = match set {
        Set::Request => REQUEST_ACTIONS,
        Set::Response => RESPONSE_ACTIONS,
    };
    let names: Vec<String> = table
        .iter()
        .map(|(name, prefix)| format!("'{name}{}'", if *prefix { "(*)" } else { "" }))
        .collect();
    let mut message = [
        b"'",
        set.keyword().as_bytes(),
        b"' expects ",
        names.join(", ").as_bytes(),
        b", but got '",
        word,
        b"'",
    ]
    .concat();
    if word.is_empty() {
        message.extend_from_slice(b" (missing argument)");
    }
    message.push(b'.');
    // `action_suggest()`, which is more lenient with the prefix actions.
    let wanted = Fingerprint::new(word);
    let best = table
        .iter()
        .filter(|(name, _)| name.as_bytes() != word)
        .map(|&(name, prefix)| {
            let distance = wanted.distance(&Fingerprint::new(name.as_bytes()));
            (distance, name, prefix)
        })
        .min_by_key(|&(distance, ..)| distance);
    if let Some((distance, name, prefix)) = best
        && !word.is_empty()
        && distance <= (2 + usize::from(prefix)) * word.len().min(name.len())
    {
        message.extend(format!(" Did you mean '{name}' maybe ?").into_bytes());
    }
    message
}

fn rule(line: &mut Line, set: Set) -> Outcome {
    let keyword = set.keyword();
    if line.proxy.caps.contains(Caps::DEF) && line.proxy.name.is_empty() {
        return Err(alert(&[
            b"'",
            line.arg(0),
            b"' not allowed in anonymous 'defaults' section.",
        ]));
    }
    let rules = match set {
        Set::Request => &line.proxy.http_request,
        Set::Response => &line.proxy.http_response,
    };
    if rules
        .last()
        .is_some_and(|r| r.condition.is_none() && r.action.is_final())
    {
        let text = format!(
            "]: previous '{keyword}' action is final and has no condition attached, further \
             entries are NOOP."
        );
        let file = String::from_utf8_lossy(line.context.file);
        let message = format!("parsing [{file}:{}{text}", line.context.line);
        line.context.diag.warning(message);
    }
    let rule = parse(line.context, line.proxy, set, line.statement)?;
    if set == Set::Request && !line.proxy.switching_rules.is_empty() {
        line.context.warning(&[
            b" : a '",
            line.statement.arg(0),
            b"' rule placed after a 'use_backend' rule will still be processed before.",
        ]);
    }
    if let Some(condition) = &rule.condition {
        warn_conflicts(line.context, condition, set.places(line.proxy.caps));
    }
    match set {
        Set::Request => line.proxy.http_request.push(rule),
        Set::Response => line.proxy.http_response.push(rule),
    }
    Ok(())
}

/// `parse_http_req_cond()` and `parse_http_res_cond()`.
fn parse(
    context: &mut Context,
    proxy: &mut Proxy,
    set: Set,
    statement: &crate::parse::Statement,
) -> Result<HttpRule, Failure> {
    let keyword = set.keyword();
    let mut words: Vec<&[u8]> = statement.args_from(1).collect();
    let action = words.first().copied().unwrap_or_default();
    let Some(kind) = lookup(set, action) else {
        let file = String::from_utf8_lossy(context.file);
        let mut message = format!("parsing [{file}:{}]: ", context.line).into_bytes();
        message.extend(unknown(set, action));
        context.diag.alert(message);
        return Err(Failure::Reported);
    };

    // Actions that restrict access accept `no-warn` before the condition.
    let access_control = set == Set::Request && kind == actions::Kind::Deny;
    let mut no_warn = false;
    if access_control {
        let condition_at = words
            .iter()
            .skip(1)
            .position(|w| matches!(*w, b"if" | b"unless"))
            .map(|at| at + 1);
        if let Some(at) = condition_at
            && words[at - 1] == b"no-warn"
        {
            words.remove(at - 1);
            no_warn = true;
        }
    }

    let mut at = 1;
    let parsed = actions::parse(context, proxy, set, kind, &words, &mut at);
    let (action_parsed, warning) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            let (kind_name, name) = (proxy.type_name(), proxy.name.clone());
            context.alert(&[
                b" : error detected in ",
                kind_name.as_bytes(),
                b" '",
                &name,
                b"' while parsing '",
                keyword.as_bytes(),
                b" ",
                action,
                b"' rule : ",
                &error,
                b".",
            ]);
            return Err(Failure::Reported);
        }
    };
    if let Some(warning) = warning {
        context.warning(&[b" : ", &warning, b"."]);
    }

    let next = words.get(at).copied().unwrap_or_default();
    let mut built = None;
    if matches!(next, b"if" | b"unless") {
        let parsed = match condition(context, proxy, &words[at..]) {
            Ok(parsed) => parsed,
            Err(error) => {
                context.alert(&[
                    b" : error detected while parsing an '",
                    keyword.as_bytes(),
                    b" ",
                    action,
                    b"' condition : ",
                    error.as_bytes(),
                    b".",
                ]);
                return Err(Failure::Reported);
            }
        };
        if access_control && !no_warn {
            unreliable(context, &parsed, action, next);
        }
        built = Some(parsed);
    } else if !next.is_empty() {
        context.diag.alert(
            [
                &context.located(&[b": '"]),
                keyword.as_bytes(),
                b" ",
                action,
                b"' expects either 'if' or 'unless' followed by a condition but found '",
                next,
                b"'.",
            ]
            .concat(),
        );
        return Err(Failure::Reported);
    }
    Ok(HttpRule {
        action: action_parsed,
        condition: built,
        file: context.file.to_vec(),
        line: context.line,
    })
}

/// Says that a rule which rejects what matches a pattern is easy to get past
/// (`on-unreliable-rules`).
fn unreliable(context: &mut Context, condition: &Condition, action: &[u8], word: &[u8]) {
    if context.global.on_unreliable_rules == UnreliableRules::Ignore {
        return;
    }
    let Some((acl, keyword)) = condition.positive_use(use_::MAY_ALIAS) else {
        return;
    };
    let from = if acl.name.is_empty() {
        String::new()
    } else {
        format!(" (from ACL '{}')", String::from_utf8_lossy(&acl.name))
    };
    let action = String::from_utf8_lossy(action);
    let word = String::from_utf8_lossy(word);
    let text = format!(
        " : 'http-request {action}' applies when '{keyword}'{from} matches a pattern, which may be \
         bypassed since HTTP allows many equivalent forms of a same request (case, %-encoding, \
         '//', '/./', '/../', '\\', etc). Only rejecting what was not explicitly accepted is \
         reliable (e.g. 'http-request {action} unless <accepted>'). If this rule is only an extra \
         filter, add 'no-warn' before '{word}' to silence this warning. See 'Secure filtering of \
         HTTP requests' in the configuration manual."
    );
    let message = context.located(&[text.as_bytes()]);
    if context.global.on_unreliable_rules == UnreliableRules::Warn {
        context.diag.warning(message);
    } else {
        context.diag.notice(message);
    }
}
