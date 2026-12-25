//! The actions about variables, maps and captures.
//! C: vars.c, http_act.c

use hap_core::msg;
use hap_core::number::{atol, strtol};
use hap_sample::expr::ArgContext;
use hap_sample::place::val;
use hap_sample::vars::{self, Scope, VarDesc};

use super::actions::{Args, Parsed};
use super::{Action, CaptureSlot, MapOp, MapValueType, RuleSet, VarValue};
use crate::parse::Context;
use crate::proxy::sample::with_env;
use crate::proxy::{Caps, Proxy};

/// What the name of a `set-var`, `set-var-fmt` or `unset-var` action says.
pub(crate) struct VariableName {
    pub var: VarDesc,
    pub conditions: u32,
    /// It sets the variable.
    pub store: bool,
    /// With a log-format string.
    pub formatted: bool,
}

/// Reads `set-var(<name>[,<condition> ...])` and its relatives, declaring a
/// `proc` variable.
pub(crate) fn variable_name(context: &mut Context, action: &[u8]) -> Result<VariableName, Vec<u8>> {
    const EXPECTS: &[u8] =
        b"'. Expects 'set-var(<var-name>)', 'set-var-fmt(<var-name>)' or 'unset-var(<var-name>)'";
    let (skip, store, formatted) = if action.starts_with(b"set-var-fmt") {
        ("set-var-fmt".len(), true, true)
    } else if action.starts_with(b"set-var") {
        ("set-var".len(), true, false)
    } else {
        ("unset-var".len(), false, false)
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
        if i == 0 && !store {
            return Err(
                b"unset-var does not expect parameters after the variable name. Only \
                        \"set-var\" and \"set-var-fmt\" manage conditions"
                    .to_vec(),
            );
        }
        conditions |= vars::cond::parse(condition)?;
    }
    let var = VarDesc::parse(name)
        // C leaves no message for some names and prints the null pointer.
        .map_err(|error| error.unwrap_or_else(|| b"(null)".to_vec()))?;
    // A `proc` name exists from here on, whatever becomes of the value. Where
    // it does not fit `tune.vars.proc-max-size` C has no message.
    let sample = &mut context.proxies.sample;
    if var.scope == Scope::Proc && !sample.vars.declare(&var, &sample.var_limits) {
        return Err(b"(null)".to_vec());
    }
    Ok(VariableName {
        var,
        conditions,
        store,
        formatted,
    })
}

/// `set-var(<name>[,<condition> ...]) <expression>` and its relatives.
pub(super) fn variable(a: &mut Args) -> Parsed {
    let action = a.action();
    let VariableName {
        var,
        conditions,
        store,
        formatted,
    } = variable_name(a.context, action)?;
    if !store {
        return Ok(Action::UnsetVar(var));
    }
    let value = if formatted {
        let text = a.peek(0);
        let value = a.format(text, 0)?;
        a.at += 1;
        VarValue::Format(value)
    } else {
        let places = a.set.places(a.proxy.caps);
        let arguments = a.set.arguments();
        VarValue::Expression(a.expression_of(arguments, places, Some(action))?)
    };
    Ok(Action::SetVar {
        var,
        conditions,
        value,
    })
}

/// `set-vars-from-map(<scope>,<map-file>[,<type>]) ...`
pub(super) fn variables_from_map(a: &mut Args) -> Parsed {
    let action = a.action();
    let arguments = a.set.arguments();
    from_map(a.context, a.proxy, arguments, action)
}

/// The same outside the rules of requests and responses.
pub(crate) fn from_map(
    context: &mut Context,
    proxy: &mut Proxy,
    arguments: ArgContext,
    action: &[u8],
) -> Parsed {
    const EXPECTS: &[u8] = b"'. Expects 'set-vars-from-map(<scope>,<map-file>[,<type>])'";
    let Some(open) = action.iter().position(|&c| c == b'(') else {
        return Err([b"invalid or incomplete action '", action, EXPECTS].concat());
    };
    let Some(inside) = action[open + 1..].strip_suffix(b")") else {
        return Err([b"incomplete argument after action '", action, EXPECTS].concat());
    };
    let mut parts = inside.split(|&c| c == b',');
    let mut part = || parts.next().unwrap_or_default();
    let (scope, map, kind) = (part(), part(), part());
    if scope.is_empty() || map.is_empty() {
        return Err([
            b"action '",
            action,
            b"' expects at least a scope and a map file name",
        ]
        .concat());
    }
    let bad = |what: &str, value: &[u8], tail: &str| {
        let head = msg!("invalid {} '", what);
        [
            head.as_slice(),
            value,
            b"' in action '",
            action,
            tail.as_bytes(),
        ]
        .concat()
    };
    // The scope is copied to a small buffer and may end in the dot that would
    // separate a name.
    let found = match scope {
        b"req" | b"req." => Some(Scope::Req),
        b"res" | b"res." => Some(Scope::Res),
        b"txn" | b"txn." => Some(Scope::Txn),
        b"sess" | b"sess." => Some(Scope::Sess),
        b"check" => Some(Scope::Check),
        _ => None,
    };
    let Some(found) = found else {
        let tail = "'. Expects one of 'sess', 'txn', 'req', 'res' or 'check'";
        return Err(bad("scope", scope, tail));
    };
    let value_type = match kind {
        b"" | b"str" => MapValueType::Str,
        b"int" => MapValueType::Int,
        b"bool" => MapValueType::Bool,
        _ => return Err(bad("type", kind, "'. Expects 'str', 'int' or 'bool'")),
    };
    with_env(context, proxy, arguments, |env| {
        env.patterns
            .load_keeping(map, env.read_file)
            .map(|file| file.loaded_by_variables(map, &env.file, env.line))
    })
    .map_err(|error| {
        if hap_core::text::contains(&error, b"is already used as one column") {
            [
                b"the file '",
                map,
                b"' is used as a one-column file elsewhere and cannot be used by \
                  'set-vars-from-map' which requires a two-column (key/value) file",
            ]
            .concat()
        } else {
            error
        }
    })?;
    Ok(Action::SetVarsFromMap {
        scope: found,
        map: map.to_vec(),
        value_type,
    })
}

/// `add-acl(<file>)`, `del-acl(<file>)`, `del-map(<file>)` and `set-map(<file>)`
pub(super) fn update_map(a: &mut Args) -> Parsed {
    let action = a.action();
    let op = match (action.first(), action.get(4)) {
        (Some(b'a'), _) => MapOp::AddAcl,
        (Some(b's'), _) => MapOp::SetMap,
        (_, Some(b'a')) => MapOp::DelAcl,
        _ => MapOp::DelMap,
    };
    let (key, value) = (a.peek(0), a.peek(1));
    if op == MapOp::SetMap && (key.is_empty() || value.is_empty()) {
        return Err(b"expects exactly 2 arguments".to_vec());
    }
    if key.is_empty() {
        return Err(b"expects exactly 1 arguments".to_vec());
    }
    // What is between `xxx-xxx(` and `)`.
    let file = action.get(8..action.len() - 1).unwrap_or_default().to_vec();
    let key = a.format(key, 0)?;
    a.at += 1;
    let mut stored = None;
    if op == MapOp::SetMap {
        stored = Some(a.format(value, 0)?);
        a.at += 1;
    }
    Ok(Action::UpdateMap {
        op,
        file,
        key,
        value: stored,
    })
}

/// `capture <expression> len <length>|id <idx>`
pub(super) fn capture(a: &mut Args) -> Parsed {
    let request = a.set == RuleSet::Request;
    if (0..3).any(|i| a.ends(i)) {
        return Err(if request {
            b"expects <expression> [ 'len' <length> | id <idx> ]".to_vec()
        } else {
            b"expects <expression> id <idx>".to_vec()
        });
    }
    let places = if request {
        val::FE_HRQ_HDR
    } else {
        val::FE_HRS_HDR
    };
    let expr = a.expression_at(places, None)?;
    let keyword = a.peek(0);
    if keyword.is_empty() {
        return Err(if request {
            b"expects 'len or 'id'".to_vec()
        } else {
            b"expects 'id'".to_vec()
        });
    }
    let slot = if request && keyword == b"len" {
        a.at += 1;
        if !a.proxy.caps.contains(Caps::FE) {
            return Err([
                b"proxy '",
                &a.proxy.name[..],
                b"' has no frontend capability",
            ]
            .concat());
        }
        let length = atol(a.peek(0)) as i32;
        if length <= 0 {
            return Err(b"length must be > 0".to_vec());
        }
        a.at += 1;
        let index = a.proxy.request_captures;
        a.proxy.request_captures += 1;
        CaptureSlot::New {
            index,
            length: length as u32,
        }
    } else if keyword == b"id" {
        a.at += 1;
        let word = a.peek(0);
        let (id, used) = strtol(word, 10);
        let id = id as i32;
        if used != word.len() || id < 0 {
            return Err([b"cannot parse id '", word, b"'"].concat());
        }
        a.at += 1;
        CaptureSlot::Id(id as u32)
    } else if request {
        return Err([b"expects 'len' or 'id', found '", keyword, b"'"].concat());
    } else {
        return Err([b"expects 'id', found '", keyword, b"'"].concat());
    };
    // C sets it once the expression has been parsed.
    a.proxy.arguments = ArgContext::Cap;
    Ok(Action::Capture { expr, slot })
}
