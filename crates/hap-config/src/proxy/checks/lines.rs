//! `tcp-check` and `http-check` lines, and how their rules join a ruleset.
//! C: tcpcheck.c: do_parse_tcpcheck(), do_parse_httpcheck(),
//! tcpcheck_add_http_rule(), proxy_parse_tcpcheck(), proxy_parse_httpcheck()

use super::rules::Source;
use super::steps::{Action, HttpSend, Send, Step};
use super::{Method, Protocol, RulesetId};
use crate::parse::{Context, Statement};
use crate::proxy::keywords::{Failure, Line, Outcome, alert};
use crate::proxy::{Caps, Proxy};
use hap_core::msg;

/// The actions `tcp-check` and `http-check` take besides their own, in C's
/// order.
const ACTIONS: [&str; 4] = ["set-var-fmt", "set-var", "unset-var", "set-vars-from-map"];

/// `action_kw_tcp_check_lookup()`: the longest name the word starts with.
fn action(word: &[u8]) -> Option<&'static str> {
    ACTIONS
        .into_iter()
        .filter(|name| word.starts_with(name.as_bytes()))
        .max_by_key(|name| name.len())
}

/// The message about a word that is neither a rule nor an action.
fn unsupported(statement: &Statement, own: &str) -> Vec<u8> {
    let actions: Vec<Vec<u8>> = ACTIONS.iter().map(|a| msg!("'{}(*)'", a)).collect();
    let supports = msg!(
        "' only supports {}, {}. but got '",
        own,
        actions.join(&b", "[..])
    );
    [
        b"'",
        statement.arg(0),
        supports.as_slice(),
        statement.arg(1),
        b"'",
    ]
    .concat()
}

/// `'<keyword> <word>' : <why>.`
fn refused(statement: &Statement, why: &[u8]) -> Vec<u8> {
    [
        b"'",
        statement.arg(0),
        b" ",
        statement.arg(1),
        b"' : ",
        why,
        b".",
    ]
    .concat()
}

/// Whether the proxy chose a check that runs rules of `protocol`, so that
/// lines of that kind take effect.
fn runs(context: &Context, proxy: &Proxy, protocol: Protocol) -> bool {
    // C crashes where the proxy has no ruleset, as a frontend inheriting a
    // check from its `defaults` does.
    proxy.checks.method == Some(Method::Rules)
        && proxy.checks.rules.is_some()
        && context.proxies.rulesets.protocol(proxy.checks.rules) == protocol
}

fn steps<'a>(context: &'a Context, id: RulesetId) -> &'a [Step] {
    context
        .proxies
        .rulesets
        .get(id)
        .map_or(&[], |r| r.steps.as_slice())
}

/// The steps a `connect` is checked against; other lines look at none, and a
/// ruleset may have thousands.
fn before_connect(context: &Context, statement: &Statement, id: RulesetId) -> Vec<Step> {
    if statement.arg(1) != b"connect" {
        return Vec::new();
    }
    // The first `connect` ends what matters.
    let steps = steps(context, id);
    let connect = steps
        .iter()
        .position(|s| matches!(s.action, Action::Connect(_)));
    steps[..connect.map_or(steps.len(), |at| at + 1)].to_vec()
}

fn push(context: &mut Context, id: RulesetId, step: Step) {
    if let Some(ruleset) = context.proxies.rulesets.get_mut(id) {
        ruleset.steps.push(step);
    }
}

/// `do_parse_tcpcheck()`: one `tcp-check` line for the ruleset `id`. The
/// error is the whole message.
pub(crate) fn tcp_check_line(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
    id: RulesetId,
) -> Result<(), Vec<u8>> {
    let index = steps(context, id).last().map_or(0, |s| s.index + 1);
    let rules = before_connect(context, statement, id);
    let mut source = Source {
        context,
        proxy,
        statement,
    };
    let parsed = match statement.arg(1) {
        b"connect" => source.connect(&rules),
        b"send" | b"send-binary" | b"send-lf" | b"send-binary-lf" => source.send(),
        b"expect" => source.expect(false),
        b"comment" => source.comment(),
        word => {
            let Some(name) = action(word) else {
                let own = "'comment', 'connect', 'send', 'send-binary', 'expect'";
                return Err(unsupported(statement, own));
            };
            source.variable(name)
        }
    };
    let mut step = parsed.map_err(|why| refused(statement, &why))?;
    step.index = index;
    push(context, id, step);
    if runs(context, proxy, Protocol::Tcp) {
        proxy.checks.rules = Some(id);
        proxy.checks.unused_tcp = false;
    } else {
        proxy.checks.unused_tcp = true;
    }
    Ok(())
}

/// `do_parse_httpcheck()`
pub(crate) fn http_check_line(
    context: &mut Context,
    proxy: &mut Proxy,
    statement: &Statement,
    id: RulesetId,
) -> Result<(), Vec<u8>> {
    let word = statement.arg(1);
    if matches!(word, b"disable-on-404" | b"send-state") {
        if let Some(ruleset) = context.proxies.rulesets.get_mut(id) {
            if word == b"disable-on-404" {
                ruleset.disable_on_404 = true;
            } else {
                ruleset.send_state = true;
            }
        }
        return match statement.arg(2) {
            [] => Ok(()),
            extra => Err([
                b"'",
                statement.arg(0),
                b"' cannot handle unexpected argument '",
                extra,
                b"'.",
            ]
            .concat()),
        };
    }
    let index = match steps(context, id).last() {
        Some(last) if !from_option(&last.action) => last.index + 1,
        _ => 0,
    };
    let rules = before_connect(context, statement, id);
    let mut source = Source {
        context,
        proxy,
        statement,
    };
    let parsed = match word {
        b"connect" => source.connect(&rules),
        b"send" => source.send_http(),
        b"expect" => source.expect(true),
        b"comment" => source.comment(),
        _ => {
            let Some(name) = action(word) else {
                let own = "'disable-on-404', 'send-state', 'comment', 'connect', 'send', 'expect'";
                return Err(unsupported(statement, own));
            };
            source.variable(name)
        }
    };
    let mut step = parsed.map_err(|why| refused(statement, &why))?;
    step.index = index;
    if runs(context, proxy, Protocol::Http) {
        proxy.checks.rules = Some(id);
        proxy.checks.unused_http = false;
        let Some(ruleset) = context.proxies.rulesets.get_mut(id) else {
            return Ok(());
        };
        if let Err(why) = add_http_rule(&mut ruleset.steps, step) {
            proxy.checks.rules = None;
            return Err(refused(statement, &why));
        }
    } else {
        proxy.checks.unused_http = true;
        push(context, id, step);
    }
    Ok(())
}

/// Whether the step is the request of `option httpchk`.
pub(super) fn from_option(action: &Action) -> bool {
    matches!(action, Action::Send(Send::Http(send)) if send.from_option)
}

/// Writes what `new` says over `old`.
fn overwrite(old: &mut HttpSend, new: HttpSend) {
    old.method = new.method.or(old.method.take());
    old.uri = new.uri.or(old.uri.take());
    old.version = new.version.or(old.version.take());
    if !new.headers.is_empty() {
        old.headers = new.headers;
    }
    old.body = new.body.or(old.body.take());
}

/// `tcpcheck_add_http_rule()`: the request of `option httpchk` and the first
/// `http-check send` become one step.
pub(super) fn add_http_rule(rules: &mut Vec<Step>, mut step: Step) -> Result<(), Vec<u8>> {
    let talking = |rules: &[Step]| {
        rules
            .iter()
            .enumerate()
            .filter(|(_, s)| s.action.talks())
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    };
    if from_option(&step.action) {
        let order = talking(rules);
        let connects = |i: &usize| matches!(rules[*i].action, Action::Connect(_));
        let at = match order.first() {
            Some(first) if connects(first) => order.get(1),
            first => first,
        }
        .copied();
        match at.map(|at| (at, &mut rules[at].action)) {
            Some((at, Action::Send(Send::Http(old)))) if old.from_option => rules[at] = step,
            Some((_, Action::Send(Send::Http(old)))) => {
                if let Action::Send(Send::Http(new)) = step.action {
                    overwrite(old, *new);
                }
            }
            _ => rules.insert(0, step),
        }
        return Ok(());
    }

    if let Some(last) = talking(rules).last().map(|&i| &rules[i].action)
        && !from_option(last)
    {
        let missing = |what: &str, missing: &str| {
            let message = msg!(
                "unable to add http-check {} rule at step {} (missing {} rule).",
                what,
                step.index + 1,
                missing
            );
            Err(message)
        };
        match step.action {
            Action::Send(_) if !matches!(last, Action::Connect(_)) => {
                return missing("send", "connect");
            }
            Action::Expect(_) if !matches!(last, Action::Send(_) | Action::Expect(_)) => {
                return missing("expect", "send");
            }
            Action::Connect(_) if !matches!(last, Action::Expect(_)) => {
                return missing("connect", "expect");
            }
            _ => {}
        }
    }

    if matches!(step.action, Action::Send(_))
        && let Some(&first) = talking(rules).first()
        && from_option(&rules[first].action)
    {
        // The request of the option takes the line's words and its place; the
        // line's comment is lost.
        let mut merged = rules.remove(first);
        if let (Action::Send(Send::Http(old)), Action::Send(Send::Http(new))) =
            (&mut merged.action, step.action)
        {
            overwrite(old, *new);
            old.from_option = false;
        }
        step = merged;
    }
    rules.push(step);
    Ok(())
}

/// The ruleset of the lines of one kind that this section wrote, which is
/// named after it.
pub(super) fn own_ruleset(context: &mut Context, proxy: &Proxy, protocol: Protocol) -> RulesetId {
    let kind: &[u8] = if protocol == Protocol::Http {
        b"*http-check-"
    } else {
        b"*tcp-check-"
    };
    let name: &[u8] = if proxy.caps.contains(Caps::DEF) {
        b"defaults"
    } else {
        &proxy.name
    };
    let line = msg!("-{}", proxy.line);
    let name = [kind, name, b"_", &proxy.file, line.as_slice()].concat();
    context
        .proxies
        .rulesets
        .find_or_create(&name, protocol, &proxy.name)
}

fn proxy_line(line: &mut Line, protocol: Protocol) -> Outcome {
    let warned = line.warn_without(Caps::BE, "");
    let id = own_ruleset(line.context, line.proxy, protocol);
    let result = if protocol == Protocol::Http {
        http_check_line(line.context, line.proxy, line.statement, id)
    } else {
        tcp_check_line(line.context, line.proxy, line.statement, id)
    };
    match result {
        Err(message) => Err(alert(&[&message])),
        Ok(()) if warned => Err(Failure::Warned),
        Ok(()) => Ok(()),
    }
}

pub(super) fn tcp_check(line: &mut Line) -> Outcome {
    proxy_line(line, Protocol::Tcp)
}

pub(super) fn http_check(line: &mut Line) -> Outcome {
    proxy_line(line, Protocol::Http)
}
