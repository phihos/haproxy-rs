//! `set-var` and `unset-var` as converters.
//! C: vars.c: smp_conv_store, smp_conv_clear

use super::string::variable_arg;
use crate::args::{Arg, ArgType, Args, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::registry::{Conv, new_conv as conv};
use crate::sample::{Sample, SmpType as T};
use crate::vars::cond;

pub(super) const TABLE: &[Conv] = &[
    conv(
        "set-var",
        Spec {
            min: 1,
            types: &[
                ArgType::Str,
                ArgType::Str,
                ArgType::Str,
                ArgType::Str,
                ArgType::Str,
            ],
        },
        Some(check),
        T::Any,
        T::Any,
        set,
    ),
    conv(
        "unset-var",
        Spec {
            min: 1,
            types: &[ArgType::Str],
        },
        Some(check),
        T::Any,
        T::Any,
        unset,
    ),
];

fn check(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    variable_arg(args, 0, env).map_err(|e| e.unwrap_or_else(|| "(null)".to_string()))?;
    let mut flags = 0;
    for word in args.iter().skip(1) {
        let Arg::Str(word) = word else { break };
        flags |= cond::parse(word)?;
    }
    args.truncate(1);
    args.push(Arg::Sint(i64::from(flags)));
    Ok(())
}

fn set(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let (Some(Arg::Var(desc)), flags) = (args.first(), args.sint_at(1).unwrap_or(0) as u32) else {
        return false;
    };
    let mut stored = false;
    ctx.with_vars(&mut |scopes, limits| {
        stored = scopes.set(desc, Some(&smp.data), flags, limits);
    });
    stored
}

fn unset(args: &[Arg], _: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(Arg::Var(desc)) = args.first() else {
        return false;
    };
    let mut done = false;
    ctx.with_vars(&mut |scopes, limits| done = scopes.unset(desc, limits));
    done
}
