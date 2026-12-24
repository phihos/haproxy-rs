//! The arguments of the actions.

use hap_http::chars::is_token;
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::logformat::{self, LogFormat, options};
use hap_sample::place::source_names;
use hap_sample::regex::Regex;
use hap_sample::vars::{self, VarDesc};

use super::reply;
use super::{Action, NameMatch, Set, VarValue};
use crate::parse::Context;
use crate::proxy::Proxy;
use crate::proxy::sample::with_env;

/// The actions that are implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Allow,
    Deny,
    Return,
    SetHeader,
    AddHeader,
    DelHeader,
    SetMethod,
    SetVar,
    SetVarFmt,
    UnsetVar,
}

impl Kind {
    pub(super) fn of(set: Set, name: &str) -> Option<Kind> {
        Some(match name {
            "allow" => Kind::Allow,
            "deny" => Kind::Deny,
            "return" => Kind::Return,
            "set-header" => Kind::SetHeader,
            "add-header" => Kind::AddHeader,
            "del-header" => Kind::DelHeader,
            "set-method" if set == Set::Request => Kind::SetMethod,
            "set-var" => Kind::SetVar,
            "set-var-fmt" => Kind::SetVarFmt,
            "unset-var" => Kind::UnsetVar,
            _ => return None,
        })
    }
}

/// An action and what there is to warn about, or why it was refused.
type Parsed = Result<(Action, Option<Vec<u8>>), Vec<u8>>;

fn word<'a>(words: &[&'a [u8]], at: usize) -> &'a [u8] {
    words.get(at).copied().unwrap_or_default()
}

/// What rule arguments are parsed as.
pub(super) fn arguments(set: Set) -> ArgContext {
    match set {
        Set::Request => ArgContext::Hrq,
        Set::Response => ArgContext::Hrs,
    }
}

/// Compiles a log-format word of a rule.
pub(super) fn format(
    context: &mut Context,
    proxy: &mut Proxy,
    set: Set,
    text: &[u8],
    forced: u32,
) -> Result<Box<LogFormat>, Vec<u8>> {
    let places = set.places(proxy.caps);
    with_env(context, proxy, arguments(set), |env| {
        logformat::compile(text, env, forced, places)
    })
    .map(Box::new)
    .map_err(String::into_bytes)
}

/// Parses the words from `*at` on, which is left after the last one taken.
pub(super) fn parse(
    context: &mut Context,
    proxy: &mut Proxy,
    set: Set,
    kind: Kind,
    words: &[&[u8]],
    at: &mut usize,
) -> Parsed {
    let action = word(words, 0);
    match kind {
        Kind::Allow => Ok((Action::Allow, None)),
        Kind::Deny => {
            reply::deny(context, proxy, set, words, at).map(|reply| (Action::Deny(reply), None))
        }
        Kind::Return => reply::parse(context, proxy, set, words, at, 200)
            .map(|reply| (Action::Return(reply), None)),
        Kind::SetHeader | Kind::AddHeader => {
            let (name, value) = (word(words, *at), word(words, *at + 1));
            if name.is_empty() || value.is_empty() {
                return Err(b"expects exactly 2 arguments".to_vec());
            }
            let value = format(context, proxy, set, value, options::HTTP)?;
            // Only said: some such names work all the same.
            let bad = name
                .iter()
                .enumerate()
                .find(|&(i, &c)| !is_token(c) && !(i == 0 && c == b':'));
            let warning = bad.map(|(_, &c)| {
                [
                    b"header name '",
                    name,
                    b"' contains forbidden character '",
                    &[c],
                    b"'",
                ]
                .concat()
            });
            *at += 2;
            let name = name.to_vec();
            let action = if kind == Kind::SetHeader {
                Action::SetHeader { name, value }
            } else {
                Action::AddHeader { name, value }
            };
            Ok((action, warning))
        }
        Kind::DelHeader => del_header(words, at).map(|action| (action, None)),
        Kind::SetMethod => {
            let (text, next) = (word(words, *at), word(words, *at + 1));
            if text.is_empty() || !(next.is_empty() || next == b"if" || next == b"unless") {
                return Err(b"expects exactly 1 argument <format>".to_vec());
            }
            let value = format(context, proxy, set, text, options::HTTP)?;
            *at += 1;
            Ok((Action::SetMethod(value), None))
        }
        Kind::SetVar | Kind::SetVarFmt | Kind::UnsetVar => {
            variable(context, proxy, set, kind, action, words, at).map(|action| (action, None))
        }
    }
}

fn del_header(words: &[&[u8]], at: &mut usize) -> Result<Action, Vec<u8>> {
    let name = word(words, *at);
    if name.is_empty() {
        return Err(b"expects at least 1 argument".to_vec());
    }
    let mut matching = NameMatch::Exact;
    if word(words, *at + 1) == b"-m" {
        *at += 2;
        let method = word(words, *at);
        matching = match method {
            b"" => return Err(b"-m flag expects exactly 1 argument".to_vec()),
            b"str" => NameMatch::Exact,
            b"beg" => NameMatch::Prefix,
            b"end" => NameMatch::Suffix,
            b"sub" => NameMatch::Substring,
            b"reg" => {
                let regex = Regex::new(name, false).map_err(|error| {
                    [
                        b"regex '",
                        name,
                        b"' is invalid (error=",
                        error.as_bytes(),
                        b")",
                    ]
                    .concat()
                })?;
                NameMatch::Regex(std::sync::Arc::new(regex))
            }
            _ => {
                return Err([b"-m with unsupported matching method '", method, b"'"].concat());
            }
        };
    }
    *at += 1;
    Ok(Action::DelHeader {
        name: name.to_vec(),
        matching,
    })
}

/// `set-var(<name>[,<condition> ...]) <expression>` and its relatives.
fn variable(
    context: &mut Context,
    proxy: &mut Proxy,
    set: Set,
    kind: Kind,
    action: &[u8],
    words: &[&[u8]],
    at: &mut usize,
) -> Result<Action, Vec<u8>> {
    const EXPECTS: &[u8] =
        b"'. Expects 'set-var(<var-name>)', 'set-var-fmt(<var-name>)' or 'unset-var(<var-name>)'";
    let skip = match kind {
        Kind::SetVarFmt => "set-var-fmt".len(),
        Kind::SetVar => "set-var".len(),
        _ => "unset-var".len(),
    };
    let Some(rest) = action.get(skip..).and_then(|r| r.strip_prefix(b"(")) else {
        return Err([b"invalid or incomplete action '", action, EXPECTS].concat());
    };
    let Some(inside) = rest.strip_suffix(b")") else {
        return Err([b"incomplete argument after action '", action, EXPECTS].concat());
    };
    let mut parts = inside.split(|&c| c == b',');
    let name = parts.next().unwrap_or_default();
    let mut conditions = 0;
    for (i, condition) in parts.enumerate() {
        // An empty word ends the list.
        if condition.is_empty() {
            break;
        }
        if i == 0 && kind == Kind::UnsetVar {
            return Err(
                b"unset-var does not expect parameters after the variable name. Only \
                        \"set-var\" and \"set-var-fmt\" manage conditions"
                    .to_vec(),
            );
        }
        conditions |= vars::cond::parse(condition).map_err(String::into_bytes)?;
    }
    let var = VarDesc::parse(name)
        // C leaves no message for some names and prints the null pointer.
        .map_err(|error| error.map_or_else(|| b"(null)".to_vec(), String::into_bytes))?;
    if var.scope == vars::Scope::Proc {
        context.proxies.sample.proc_vars.push(var.clone());
    }
    let value = match kind {
        Kind::UnsetVar => return Ok(Action::UnsetVar(var)),
        Kind::SetVarFmt => {
            let value = format(context, proxy, set, word(words, *at), 0)?;
            *at += 1;
            VarValue::Format(value)
        }
        _ => {
            let expr = with_env(context, proxy, arguments(set), |env| {
                Expr::parse(words, at, env)
            })
            .map_err(String::into_bytes)?;
            if expr.fetch.places() & set.places(proxy.caps) == 0 {
                let message = format!(
                    "' extracts information from '{}', none of which is available here",
                    source_names(expr.fetch.use_bits)
                );
                return Err([b"fetch method '", action, message.as_bytes()].concat());
            }
            VarValue::Expression(Box::new(expr))
        }
    };
    Ok(Action::SetVar {
        var,
        conditions,
        value,
    })
}
