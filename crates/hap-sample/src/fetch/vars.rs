//! `dump_all_vars`.
//! C: vars.c: smp_fetch_dump_all_vars, smp_check_dump_all_vars

use crate::args::{Arg, ArgType, Args, Spec};
use crate::context::{Context, Direction};
use crate::expr::ParseEnv;
use crate::place::use_;
use crate::registry::{Fetch, new_fetch as fetch};
use crate::sample::{Data, Sample, SmpType as T, flag};
use crate::vars::Scope;
use hap_core::ip;

pub(super) const TABLE: &[Fetch] = &[fetch(
    "dump_all_vars",
    Spec {
        min: 0,
        types: &[ArgType::Str, ArgType::Str, ArgType::Str],
    },
    Some(check),
    T::Str,
    use_::CONST,
    dump,
)];

const SCOPES: [Scope; 6] = [
    Scope::Sess,
    Scope::Txn,
    Scope::Req,
    Scope::Res,
    Scope::Proc,
    Scope::Check,
];

/// Turns the scope into its number, -1 for all of them.
fn check(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let name = args.str_at(0).unwrap_or_default();
    let number = if name.is_empty() {
        -1
    } else {
        SCOPES
            .iter()
            .position(|s| s.prefix().as_bytes().strip_suffix(b".") == Some(name))
            .map(|i| i as i64)
            .ok_or_else(|| {
                format!(
                    "invalid scope '{}', must be one of: sess, txn, req, res, proc",
                    String::from_utf8_lossy(name)
                )
            })?
    };
    args[0] = Arg::Sint(number);
    Ok(())
}

/// `chunk_escape_string()`.
fn quoted(out: &mut Vec<u8>, text: &[u8]) {
    out.push(b'"');
    for &c in text {
        match c {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\n' => out.extend_from_slice(b"\\n"),
            8 => out.extend_from_slice(b"\\b"),
            0 => out.extend_from_slice(b"\\0"),
            _ => out.push(c),
        }
    }
    out.push(b'"');
}

fn value(out: &mut Vec<u8>, data: Option<&Data>) {
    match data {
        None => out.extend_from_slice(b"(type:0)"),
        Some(Data::Str(s)) => quoted(out, s),
        Some(Data::Bin(b)) => {
            for byte in b {
                out.extend_from_slice(format!("{byte:02X}").as_bytes());
            }
        }
        Some(Data::Sint(v)) => out.extend_from_slice(v.to_string().as_bytes()),
        Some(Data::Bool(v)) => {
            out.extend_from_slice(if *v != 0 { b"true" } else { b"false" });
        }
        Some(Data::Ipv4(a)) => out.extend_from_slice(ip::format_ip((*a).into()).as_bytes()),
        Some(Data::Ipv6(a)) => out.extend_from_slice(ip::format_ip((*a).into()).as_bytes()),
        Some(Data::Meth(m)) => quoted(out, m.name()),
    }
}

/// `name=value` of the variables of a scope, the transaction's without one.
fn dump(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let scopes: &[Scope] = match args.sint_at(0) {
        None => &[Scope::Txn],
        Some(-1) => &SCOPES[..5],
        Some(i) => usize::try_from(i)
            .ok()
            .and_then(|i| SCOPES.get(i..=i))
            .unwrap_or_default(),
    };
    let prefix = args.str_at(1);
    let delimiter = args.str_at(2).unwrap_or(b", ");
    // the request's and the response's variables share one list
    let absent = match Direction::of(smp.opt) {
        Direction::Request => Scope::Res,
        Direction::Response => Scope::Req,
    };
    let limit = ctx.bufsize();
    let mut out = Vec::new();
    let mut first = true;
    let mut fits = true;
    ctx.with_vars(&mut |lists, _| {
        for &scope in scopes {
            if scope == absent || scope == Scope::Check {
                continue;
            }
            let Some(list) = lists.list(scope) else {
                continue;
            };
            for (name, data) in list.entries() {
                if prefix.is_some_and(|p| !name.starts_with(p)) {
                    continue;
                }
                if !first {
                    out.extend_from_slice(delimiter);
                }
                first = false;
                out.extend_from_slice(scope.prefix().as_bytes());
                out.extend_from_slice(name);
                out.push(b'=');
                value(&mut out, data);
                fits &= out.len() < limit;
                if !fits {
                    return;
                }
            }
        }
    });
    if !fits {
        return false;
    }
    smp.set_str(out);
    smp.flags &= !flag::CONST;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_and_values() {
        let mut args = vec![Arg::Str(b"req".to_vec())];
        let mut env = ParseEnv::new(&|_| None, &|_| Err(std::io::ErrorKind::NotFound.into()));
        check(&mut args, &mut env).expect("scope");
        assert_eq!(args.sint_at(0), Some(2));
        args[0] = Arg::Str(b"nope".to_vec());
        assert_eq!(
            check(&mut args, &mut env),
            Err("invalid scope 'nope', must be one of: sess, txn, req, res, proc".to_string())
        );
        let mut out = Vec::new();
        value(&mut out, Some(&Data::Str(b"a\"\n\0".to_vec())));
        value(&mut out, Some(&Data::Bin(vec![0xab, 1])));
        value(&mut out, None);
        assert_eq!(out, b"\"a\\\"\\n\\0\"AB01(type:0)");
    }
}
