//! Constants, process information, variables and `acl()`.
//! C: sample.c: smp_fetch_*, vars.c: smp_fetch_var, acl.c: smp_fetch_acl

use crate::acl::{Condition, Term, Test};
use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::Context;
use crate::conv::check_date_unit;
use crate::expr::ParseEnv;
use crate::place::use_;
use crate::registry::{Fetch, new_fetch as fetch};
use crate::sample::{Data, Meth, Sample, SmpType as T, flag};
use crate::vars::{self, VarDesc};
use hap_http::chars::is_token;
use std::sync::Arc;

const STR: Spec = Spec {
    min: 1,
    types: &[ArgType::Str],
};

pub(super) const TABLE: &[Fetch] = &[
    fetch(
        "always_false",
        NONE,
        None,
        T::Bool,
        use_::CONST,
        always_false,
    ),
    fetch("always_true", NONE, None, T::Bool, use_::CONST, always_true),
    fetch("env", STR, None, T::Str, use_::CONST, env),
    fetch(
        "date",
        Spec {
            min: 0,
            types: &[ArgType::Sint, ArgType::Str],
        },
        Some(check_date_unit),
        T::Sint,
        use_::CONST,
        date,
    ),
    fetch("date_us", NONE, None, T::Sint, use_::CONST, date_us),
    fetch("hostname", NONE, None, T::Str, use_::CONST, hostname),
    fetch("nbproc", NONE, None, T::Sint, use_::CONST, one),
    fetch("pid", NONE, None, T::Sint, use_::CONST, pid),
    fetch("proc", NONE, None, T::Sint, use_::CONST, one),
    fetch("thread", NONE, None, T::Sint, use_::CONST, thread),
    fetch("tgroup", NONE, None, T::Sint, use_::CONST, tgroup),
    fetch(
        "rand",
        Spec {
            min: 0,
            types: &[ArgType::Sint],
        },
        None,
        T::Sint,
        use_::CONST,
        rand,
    ),
    fetch("stopping", NONE, None, T::Bool, use_::INTRN, stopping),
    fetch("uptime", NONE, None, T::Sint, use_::CONST, uptime),
    fetch("str", STR, None, T::Str, use_::CONST, const_str),
    fetch(
        "bool",
        STR,
        Some(check_bool),
        T::Bool,
        use_::CONST,
        const_bool,
    ),
    fetch(
        "int",
        Spec {
            min: 1,
            types: &[ArgType::Sint],
        },
        None,
        T::Sint,
        use_::CONST,
        const_int,
    ),
    fetch(
        "ipv4",
        Spec {
            min: 1,
            types: &[ArgType::Ipv4],
        },
        None,
        T::Ipv4,
        use_::CONST,
        const_ipv4,
    ),
    fetch(
        "ipv6",
        Spec {
            min: 1,
            types: &[ArgType::Ipv6],
        },
        None,
        T::Ipv6,
        use_::CONST,
        const_ipv6,
    ),
    fetch("bin", STR, Some(check_bin), T::Bin, use_::CONST, const_bin),
    fetch(
        "meth",
        STR,
        Some(check_meth),
        T::Meth,
        use_::CONST,
        const_meth,
    ),
    fetch(
        "var",
        Spec {
            min: 1,
            types: &[ArgType::Str, ArgType::Str],
        },
        Some(check_var),
        T::Any,
        use_::CONST,
        var,
    ),
    fetch(
        "acl",
        Spec {
            min: 1,
            types: &[ArgType::Str; 12],
        },
        Some(check_acl),
        T::Bool,
        use_::CONST,
        acl,
    ),
];

fn always_false(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.set_bool(false);
    true
}

fn always_true(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.set_bool(true);
    true
}

fn env(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let Some(name) = args.str_at(0) else {
        return false;
    };
    let name = name.split(|&c| c == 0).next().unwrap_or_default();
    // `getenv` finds nothing under an empty name or one with `=`.
    if name.is_empty() || name.contains(&b'=') {
        return false;
    }
    match std::env::var_os(std::ffi::OsStr::from_bytes(name)) {
        Some(value) => {
            smp.set_str(value.into_vec());
            smp.flags = flag::CONST;
            true
        }
        None => false,
    }
}

fn date(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let (seconds, micros) = ctx.now();
    let value = match args.sint_at(1) {
        Some(1000) => seconds * 1000 + i64::from(micros / 1000),
        Some(1_000_000) => seconds * 1_000_000 + i64::from(micros),
        _ => seconds,
    };
    smp.set_sint(value.wrapping_add(args.sint_at(0).unwrap_or(0)));
    smp.flags |= flag::VOL_TEST | flag::MAY_CHANGE;
    true
}

fn date_us(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    smp.set_sint(ctx.now().1.into());
    smp.flags |= flag::VOL_TEST | flag::MAY_CHANGE;
    true
}

fn hostname(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let name = ctx.hostname().to_vec();
    smp.set_str(name);
    smp.flags = flag::CONST;
    true
}

fn one(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.set_sint(1);
    true
}

fn pid(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    smp.set_sint(ctx.pid());
    true
}

fn thread(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    smp.set_sint(ctx.thread().0);
    true
}

fn tgroup(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    smp.set_sint(ctx.thread().1);
    true
}

fn rand(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let mut value = u64::from(ctx.random());
    if let Some(range) = args.sint_at(0) {
        value = value.wrapping_mul(range as u64) >> 32;
    }
    smp.set_sint(value as i64);
    smp.flags |= flag::VOL_TEST | flag::MAY_CHANGE;
    true
}

fn stopping(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    smp.set_bool(ctx.stopping());
    true
}

fn uptime(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    smp.set_sint(ctx.uptime());
    true
}

fn const_str(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.flags |= flag::CONST;
    smp.set_str(args.str_at(0).unwrap_or_default());
    true
}

fn check_bool(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let word = args.str_at(0).unwrap_or_default();
    let value = if word.eq_ignore_ascii_case(b"true") || word == b"1" {
        1
    } else if word.eq_ignore_ascii_case(b"false") || word == b"0" {
        0
    } else {
        return Err("Expects 'true', 'false', '0' or '1'".to_string());
    };
    args[0] = Arg::Sint(value);
    Ok(())
}

fn const_bool(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.data = Data::Bool(args.sint_at(0).unwrap_or(0));
    true
}

fn const_int(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.set_sint(args.sint_at(0).unwrap_or(0));
    true
}

fn const_ipv4(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let Some(Arg::Ipv4(a)) = args.first() else {
        return false;
    };
    smp.data = Data::Ipv4(*a);
    true
}

fn const_ipv6(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let Some(Arg::Ipv6(a)) = args.first() else {
        return false;
    };
    smp.data = Data::Ipv6(*a);
    true
}

fn check_bin(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let text = args.str_at(0).unwrap_or_default();
    // C takes the empty result for a failure without a message.
    if text.is_empty() {
        return Err("(null)".to_string());
    }
    let bytes =
        hap_core::text::parse_binary(text).map_err(|e| String::from_utf8_lossy(&e).into_owned())?;
    args[0] = Arg::Str(bytes);
    Ok(())
}

fn const_bin(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.flags |= flag::CONST;
    smp.data = Data::Bin(args.str_at(0).unwrap_or_default().to_vec());
    true
}

fn check_meth(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let name = args.str_at(0).unwrap_or_default();
    if hap_http::method::Method::from_bytes(name) == hap_http::method::Method::Other
        && !name.iter().all(|&c| is_token(c))
    {
        return Err("expects valid method.".to_string());
    }
    Ok(())
}

fn const_meth(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let meth = Meth::new(args.str_at(0).unwrap_or_default());
    if meth.other.is_empty() {
        smp.flags &= !flag::CONST;
    } else {
        smp.flags |= flag::CONST;
    }
    smp.data = Data::Meth(meth);
    true
}

fn check_var(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    let name = args.str_at(0).unwrap_or_default();
    // glibc prints the message C leaves unset as "(null)"
    let desc = VarDesc::parse(name).map_err(|e| e.unwrap_or_else(|| "(null)".to_string()))?;
    if desc.scope == vars::Scope::Proc {
        env.proc_vars.push(desc.clone());
    }
    args[0] = Arg::Var(desc);
    Ok(())
}

fn var(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(Arg::Var(desc)) = args.first() else {
        return false;
    };
    vars::fetch(ctx, desc, smp, args.str_at(1))
}

fn check_acl(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    let mut suite = Vec::new();
    let mut condition = Condition {
        places: !0,
        ..Condition::default()
    };
    for arg in args.iter() {
        let Arg::Str(name) = arg else { break };
        let (negated, name) = match name.strip_prefix(b"!") {
            Some(rest) => (true, rest),
            None => (false, &name[..]),
        };
        let acl = crate::acl::find_or_default(name, env)
            .map_err(|_| format!("ACL '{}' not found", String::from_utf8_lossy(name)))?;
        condition.use_bits |= acl.use_bits();
        condition.places &= acl.places();
        suite.push(Term { acl, negated });
    }
    condition.suites.push(suite);
    *args = vec![Arg::Acls(Arc::new(condition))];
    Ok(())
}

fn acl(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(Arg::Acls(condition)) = args.first() else {
        return false;
    };
    match condition.test(smp.opt, ctx) {
        Test::Miss => false,
        result => {
            smp.set_bool(result == Test::Pass);
            true
        }
    }
}
