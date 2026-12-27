//! `set-var` and `set-var-fmt` of the `global` section, which are run where
//! they stand: they see the environment, the variables and the limits of that
//! line.
//! C: vars.c: vars_parse_global_set_var(), parse_store(), action_store()

use hap_core::msg;
use hap_sample::expr::{ArgContext, Expr};
use hap_sample::logformat::{self, LogContext, LogProxy};
use hap_sample::place::{source_names, val};
use hap_sample::vars::{Scope, VarDesc, VarLimits, VarScopes, Vars};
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
    /// The `sess` variables of the session C makes for a format string.
    session: Option<Vars>,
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
            sess: self.session.as_mut(),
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
        vars: &mut context.proxies.sample.vars,
        limits,
        session: None,
    }
}

/// `lf_expr_postcheck()`, which C runs at once for its stand-in proxy of mode
/// TCP.
fn check_format(
    context: &mut Context,
    proxy: &mut Proxy,
    format: &mut logformat::LogFormat,
    from: ArgContext,
    id: &[u8],
) -> Result<(), String> {
    let about = LogProxy {
        without_transaction: true,
        http: false,
        defaults: false,
        kind: "proxy",
        id,
    };
    with_env(context, proxy, from, |env| format.check_late(about, env))
}

/// What `set var` of the command line asks for.
pub struct CliVariable {
    pub var: VarDesc,
    pub conditions: u32,
    pub value: VarValue,
    /// The names which the value's expressions brought into being.
    pub mentioned: Vec<VarDesc>,
    /// Arguments which name proxies and such, to be resolved (`smp_resolve_args`).
    pub late: Vec<hap_sample::LateArg>,
}

/// `set var <name> [fmt|expr] <value>` up to the point where the value is
/// taken. `declare` makes a `proc` variable exist, which C does as soon as it
/// has read the name. The error is `None` where C leaves no message.
/// C: vars.c: vars_parse_cli_set_var(), parse_store()
pub(crate) fn cli_variable(
    context: &mut Context,
    name: &[u8],
    value: &[u8],
    formatted: bool,
    declare: &mut dyn FnMut(&VarDesc) -> bool,
) -> Result<CliVariable, Option<Vec<u8>>> {
    let keyword: &[u8] = if formatted {
        b"set-var-fmt"
    } else {
        b"set-var"
    };
    let action = [keyword, b"(", name, b")"].concat();
    let bare = name.split(|&c| c == b',').next().unwrap_or_default();
    if let Err(None) = VarDesc::parse(bare) {
        return Err(None);
    }
    // The names are kept by the runtime, not here.
    context.proxies.sample.vars = Vars::default();
    let state::VariableName {
        var, conditions, ..
    } = state::variable_name(context, &action).map_err(Some)?;
    if var.scope == Scope::Proc && !declare(&var) {
        return Err(None);
    }
    context.proxies.sample.vars = Vars::default();
    let mut proxy = Proxy::of_cli();
    let value = if formatted {
        let mut format = with_env(context, &mut proxy, ArgContext::Cli, |env| {
            logformat::compile(value, env, 0, val::CLI_PARSER)
        })
        .map_err(|error| Some(error.as_slice().to_vec()))?;
        check_format(context, &mut proxy, &mut format, ArgContext::Cli, b"CLI")
            .map_err(|error| Some(error.into_bytes()))?;
        VarValue::Format(Box::new(format))
    } else {
        let expr = with_env(context, &mut proxy, ArgContext::Cli, |env| {
            Expr::parse(&[value], &mut 0, env)
        })
        .map_err(|error| Some(error.as_slice().to_vec()))?;
        if expr.fetch.places() & val::CLI_PARSER == 0 {
            let from = source_names(expr.fetch.use_bits);
            let tail = msg!(
                "' extracts information from '{}', none of which is available here",
                from
            );
            return Err(Some(
                [b"fetch method '", &action[..], tail.as_slice()].concat(),
            ));
        }
        VarValue::Expression(Box::new(expr))
    };
    let mentioned = std::mem::take(&mut context.proxies.sample.vars)
        .entries()
        .into_iter()
        .filter_map(|(name, ..)| name.map(|n| VarDesc::new(Scope::Proc, false, n)))
        .collect();
    if var.scope != Scope::Proc {
        let tail = [name, b"', only scope 'proc' is permitted here."].concat();
        let head: &[u8] = b"'set var': cannot set variable '";
        return Err(Some([head, &tail].concat()));
    }
    Ok(CliVariable {
        var,
        conditions,
        value,
        mentioned,
        late: proxy.take_late_arguments(),
    })
}

/// Sets `var` to what `value` gives, which may be nothing.
fn store(context: &mut Context, var: &VarDesc, conditions: u32, value: &VarValue) {
    let mut parsing = parsing(context);
    let bufsize = parsing.bufsize;
    let data = match value {
        VarValue::Format(format) => {
            parsing.session = Some(Vars::default());
            Some(Data::Str(format.render(&mut parsing, bufsize)))
        }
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
    let mut proxy = Proxy::of_global();
    match context.proxies.acls_left_behind() {
        Some(acls) => proxy.acls = acls,
        None => proxy.without_acls = true,
    }
    let value = if formatted {
        let mut format = with_env(context, &mut proxy, ArgContext::Cfg, |env| {
            logformat::compile(value, env, 0, val::CFG_PARSER)
        })
        .map_err(|error| alert(&[error.as_slice()]))?;
        check_format(context, &mut proxy, &mut format, ArgContext::Cfg, b"CFG")
            .map_err(|error| alert(&[error.as_bytes()]))?;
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
    if formatted {
        context.global.formatted_sets += 1;
    }
    store(context, &var, conditions, &value);
    Ok(())
}
