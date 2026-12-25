//! `set-var` and `set-var-fmt` of the `global` section, which are run where
//! they stand: they see the environment, the variables and the limits of that
//! line.
//! C: vars.c: vars_parse_global_set_var(), parse_store(), action_store()

use hap_core::msg;
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::logformat::{self, LogContext};
use hap_sample::place::{source_names, val};
use hap_sample::vars::{Scope, VarDesc, VarLimits, VarScopes, Vars, cond};
use hap_sample::{Context as SampleContext, Data, LocalTime, Measure, Names, Sample, opt};

use super::{KeywordResult, System, alert};
use crate::env::Environment;
use crate::parse::{Context, Statement};
use crate::proxy::Proxy;
use crate::proxy::http_rules::{VarValue, state};
use crate::proxy::sample::with_env;

/// What the expressions see: no connection, only the process as it is now.
struct Parsing<'a> {
    system: &'a dyn System,
    env: &'a Environment,
    hostname: Vec<u8>,
    bufsize: usize,
    vars: &'a mut Vars,
    limits: VarLimits,
}

impl SampleContext for Parsing<'_> {
    fn bufsize(&self) -> usize {
        self.bufsize
    }

    fn local_time(&self, seconds: i64) -> LocalTime {
        self.system.local_time(seconds)
    }

    fn random(&mut self) -> u32 {
        self.system.random()
    }

    fn env_var(&self, name: &[u8]) -> Option<&[u8]> {
        self.env.get(name)
    }

    fn hostname(&self) -> &[u8] {
        &self.hostname
    }

    fn measure(&self, what: Measure) -> Option<i64> {
        (what == Measure::Connections).then_some(0)
    }

    /// C's stand-in proxy is called `CFG`.
    fn names(&self) -> Names<'_> {
        let cfg = Some((&b"CFG"[..], 0));
        Names {
            frontend: cfg,
            backend: cfg,
            server: None,
            listener: None,
        }
    }

    fn with_vars(&mut self, f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {
        let mut scopes = VarScopes {
            proc: self.vars,
            sess: None,
            txn: None,
            reqres: None,
            check: None,
        };
        f(&mut scopes, &self.limits);
    }
}

impl LogContext for Parsing<'_> {}

/// The variables of the process as this line may change them.
fn parsing<'a>(context: &'a mut Context) -> Parsing<'a> {
    let tune = &context.global.tune;
    let limits = VarLimits {
        global: tune.vars.global.into(),
        proc: tune.vars.process.into(),
        ..VarLimits::default()
    };
    Parsing {
        system: context.system,
        env: context.env,
        hostname: context.system.host_name(),
        bufsize: tune.bufsize as usize,
        vars: &mut context.global.process_vars,
        limits,
    }
}

/// Sets `var` to what `value` gives, which may be nothing.
fn store(context: &mut Context, var: &VarDesc, conditions: u32, value: &VarValue) {
    let mut parsing = parsing(context);
    let bufsize = parsing.bufsize;
    let data = match value {
        VarValue::Format(format) => Some(Data::Str(format.render(&mut parsing, bufsize))),
        VarValue::Expression(expr) => {
            let mut sample = Sample::new(opt::DIR_REQ | opt::FINAL);
            expr.process(&mut sample, &mut parsing)
                .then_some(sample.data)
        }
    };
    if let Some(data) = data {
        parsing.with_vars(&mut |scopes, limits| {
            scopes.set(var, Some(&data), conditions, limits);
        });
    }
}

/// Makes a `proc` variable exist, if the size limits leave room for it.
pub(crate) fn declare(context: &mut Context, var: &VarDesc) -> bool {
    let mut fits = true;
    parsing(context).with_vars(&mut |scopes, limits| {
        fits = scopes.set(var, None, cond::CREATEONLY | cond::PERMANENT, limits);
    });
    fits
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
    let state::VariableName {
        var, conditions, ..
    } = state::variable_name(context, &action).map_err(|error| alert(&[&error]))?;
    // A `proc` name exists from here on, whatever becomes of the value. Where
    // it does not fit `tune.vars.proc-max-size` C has no message.
    if var.scope == Scope::Proc && !declare(context, &var) {
        return Err(alert(&[b"(null)"]));
    }
    let mut proxy = Proxy::of_global();
    let value = if formatted {
        let format = with_env(context, &mut proxy, ArgContext::Cfg, |env| {
            logformat::compile(value, env, 0, val::CFG_PARSER)
        })
        .map_err(|error| alert(&[error.as_slice()]))?;
        VarValue::Format(Box::new(format))
    } else {
        let words: Vec<&[u8]> = statement.args_from(2).collect();
        let expr = with_env(context, &mut proxy, ArgContext::Cfg, |env| {
            Expr::parse(&words, &mut 0, env)
        })
        .map_err(|error| alert(&[error.as_slice()]))?;
        if expr.fetch.places() & val::CFG_PARSER == 0 {
            let from = source_names(expr.fetch.use_bits);
            let tail = msg!(
                "' extracts information from '{}', none of which is available here",
                from
            );
            return Err(alert(&[b"fetch method '", &action, tail.as_slice()]));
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
    store(context, &var, conditions, &value);
    Ok(())
}
