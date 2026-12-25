//! The limits on variables.
//! C: vars.c

use hap_core::number::strtol;

use super::{KeywordResult, alert};
use crate::parse::{Context, Statement};

/// How many bytes the variables of each scope may hold, 0 for no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarLimits {
    pub global: u32,
    pub process: u32,
    pub session: u32,
    pub transaction: u32,
    pub request_response: u32,
    pub check: u32,
    /// `tune.vars.from-map.max`: entries one `set-vars-from-map` takes.
    pub from_map_max: u32,
}

impl Default for VarLimits {
    fn default() -> Self {
        Self {
            global: 0,
            process: 0,
            session: 0,
            transaction: 0,
            request_response: 0,
            check: 0,
            from_map_max: 100,
        }
    }
}

/// `tune.vars.*`: no argument counts as 0, further words are ignored.
pub(super) fn limit(context: &mut Context, statement: &Statement) -> KeywordResult {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    let limits = &mut context.global.tune.vars;
    let slot = match keyword {
        b"tune.vars.global-max-size" => &mut limits.global,
        b"tune.vars.proc-max-size" => &mut limits.process,
        b"tune.vars.sess-max-size" => &mut limits.session,
        b"tune.vars.txn-max-size" => &mut limits.transaction,
        b"tune.vars.reqres-max-size" => &mut limits.request_response,
        b"tune.vars.check-max-size" => &mut limits.check,
        _ => &mut limits.from_map_max,
    };
    let (number, used) = strtol(value, 10);
    *slot = number as u32;
    let read = &mut context.proxies.sample.var_limits;
    read.global = limits.global.into();
    read.proc = limits.process.into();
    if used != value.len() {
        return Err(alert(&[keyword, b": '", value, b"' is an invalid size"]));
    }
    Ok(())
}
