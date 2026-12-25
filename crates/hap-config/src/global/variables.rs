//! `set-var` and `set-var-fmt` of the `global` section, which the start of the
//! process runs in order.
//! C: vars.c: vars_parse_global_set_var(), parse_store()

use hap_sample::expr::{ArgContext, Expr};
use hap_sample::logformat;
use hap_sample::place::{source_names, val};
use hap_sample::vars::{Scope, VarDesc};

use super::{KeywordResult, alert};
use crate::parse::{Context, Statement};
use crate::proxy::Proxy;
use crate::proxy::http_rules::{VarValue, state};
use crate::proxy::sample::with_env;

/// One variable to set.
#[derive(Debug, Clone)]
pub struct GlobalVar {
    pub var: VarDesc,
    pub conditions: u32,
    pub value: VarValue,
}

pub(super) fn set_var(context: &mut Context, statement: &Statement) -> KeywordResult {
    let keyword = statement.arg(0);
    let formatted = keyword == b"set-var-fmt";
    let (name, value) = (statement.arg(1), statement.arg(2));
    if name.is_empty() || value.is_empty() {
        let wanted: &[u8] = if formatted {
            b"format string"
        } else {
            b"sample expression"
        };
        return Err(alert(&[
            b"'",
            keyword,
            b"' requires a process-wide variable name ('proc.<name>') and a ",
            wanted,
            b".",
        ]));
    }
    let action = [keyword, b"(", name, b")"].concat();
    // A `proc` name exists from here on, whatever becomes of the value.
    let state::VariableName {
        var, conditions, ..
    } = state::variable_name(context, &action).map_err(|error| alert(&[&error]))?;
    let mut proxy = Proxy::of_global();
    let value = if formatted {
        let format = with_env(context, &mut proxy, ArgContext::Cfg, |env| {
            logformat::compile(value, env, 0, val::CFG_PARSER)
        })
        .map_err(|error| alert(&[error.as_bytes()]))?;
        VarValue::Format(Box::new(format))
    } else {
        let words: Vec<&[u8]> = statement.args_from(2).collect();
        let expr = with_env(context, &mut proxy, ArgContext::Cfg, |env| {
            Expr::parse(&words, &mut 0, env)
        })
        .map_err(|error| alert(&[error.as_bytes()]))?;
        if expr.fetch.places() & val::CFG_PARSER == 0 {
            let from = source_names(expr.fetch.use_bits);
            let tail =
                format!("' extracts information from '{from}', none of which is available here");
            return Err(alert(&[b"fetch method '", &action, tail.as_bytes()]));
        }
        VarValue::Expression(Box::new(expr))
    };
    if var.scope != Scope::Proc {
        return Err(alert(&[
            b"'",
            keyword,
            b"': cannot set variable '",
            name,
            b"', only scope 'proc' is permitted in the global section.",
        ]));
    }
    context.global.variables.push(GlobalVar {
        var,
        conditions,
        value,
    });
    Ok(())
}
