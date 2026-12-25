//! The `map` converters.
//! C: map.c

use crate::args::{Arg, ArgType, Args, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::pattern::{IndexKind, Map, Match, MatchFlags, Usage};
use crate::regex;
use crate::registry::{Conv, new_conv as conv};
use crate::sample::{Data, Sample, SmpType as T, flag};
use std::sync::Arc;

const STR2: Spec = Spec {
    min: 1,
    types: &[ArgType::Str, ArgType::Str],
};
const SINT2: Spec = Spec {
    min: 1,
    types: &[ArgType::Str, ArgType::Sint],
};
const KEY: Spec = Spec {
    min: 1,
    types: &[ArgType::Str],
};

macro_rules! map {
    ($name:literal, $spec:ident, $method:ident, $input:ident, $output:ident, $run:ident) => {{
        fn check(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
            load(args, env, Match::$method, T::$output)
        }
        conv($name, $spec, Some(check), T::$input, T::$output, $run)
    }};
}

#[rustfmt::skip]
pub(super) const TABLE: &[Conv] = &[
    map!("map", STR2, Str, Str, Str, value),
    map!("map_str", STR2, Str, Str, Str, value),
    map!("map_beg", STR2, Beg, Str, Str, value),
    map!("map_sub", STR2, Sub, Str, Str, value),
    map!("map_dir", STR2, Dir, Str, Str, value),
    map!("map_dom", STR2, Dom, Str, Str, value),
    map!("map_end", STR2, End, Str, Str, value),
    map!("map_reg", STR2, Reg, Str, Str, value),
    map!("map_regm", STR2, Regm, Str, Str, value),
    map!("map_int", STR2, Int, Sint, Str, value),
    map!("map_ip", STR2, Ip, Addr, Str, value),
    map!("map_str_int", SINT2, Str, Str, Sint, value),
    map!("map_beg_int", SINT2, Beg, Str, Sint, value),
    map!("map_sub_int", SINT2, Sub, Str, Sint, value),
    map!("map_dir_int", SINT2, Dir, Str, Sint, value),
    map!("map_dom_int", SINT2, Dom, Str, Sint, value),
    map!("map_end_int", SINT2, End, Str, Sint, value),
    map!("map_reg_int", SINT2, Reg, Str, Sint, value),
    map!("map_int_int", SINT2, Int, Sint, Sint, value),
    map!("map_ip_int", SINT2, Ip, Addr, Sint, value),
    map!("map_str_ip", STR2, Str, Str, Addr, value),
    map!("map_beg_ip", STR2, Beg, Str, Addr, value),
    map!("map_sub_ip", STR2, Sub, Str, Addr, value),
    map!("map_dir_ip", STR2, Dir, Str, Addr, value),
    map!("map_dom_ip", STR2, Dom, Str, Addr, value),
    map!("map_end_ip", STR2, End, Str, Addr, value),
    map!("map_reg_ip", STR2, Reg, Str, Addr, value),
    map!("map_int_ip", STR2, Int, Sint, Addr, value),
    map!("map_ip_ip", STR2, Ip, Addr, Addr, value),
    map!("map_str_key", KEY, Str, Str, Str, key),
    map!("map_beg_key", KEY, Beg, Str, Str, key),
    map!("map_sub_key", KEY, Sub, Str, Str, key),
    map!("map_dir_key", KEY, Dir, Str, Str, key),
    map!("map_dom_key", KEY, Dom, Str, Str, key),
    map!("map_end_key", KEY, End, Str, Str, key),
    map!("map_reg_key", KEY, Reg, Str, Str, key),
    map!("map_int_key", KEY, Int, Sint, Str, key),
    map!("map_ip_key", KEY, Ip, Addr, Str, key),
];

/// Reads the map file of the first argument (`sample_load_map`).
fn load(args: &mut [Arg], env: &mut ParseEnv<'_>, method: Match, output: T) -> Result<(), String> {
    let name = args.str_at(0).unwrap_or_default().to_vec();
    let file = env.patterns.load(&name, true, env.read_file)?;
    let usage = Usage {
        map: true,
        acl: false,
    };
    file.used_by(usage, &name, &env.file, env.line);
    let kind = IndexKind {
        method,
        flags: MatchFlags {
            ignore_case: false,
            no_dns: true,
            ..MatchFlags::default()
        },
        values: Some(output),
    };
    let index = file.index(kind, env.parser()).map_err(|e| {
        format!(
            "{} at line {} of file '{}'",
            e.message,
            e.line,
            String::from_utf8_lossy(&name)
        )
    })?;
    if output == T::Addr
        && let Some(default) = args.str_at(1)
    {
        let mut data = Data::Str(default.to_vec());
        args[1] = match data.convert(T::Addr).then_some(data) {
            Some(Data::Ipv4(a)) => Arg::Ipv4(a),
            Some(Data::Ipv6(a)) => Arg::Ipv6(a),
            _ => {
                return Err(format!(
                    "map: cannot parse default ip <{}>.",
                    String::from_utf8_lossy(default)
                ));
            }
        };
    }
    args[0] = Arg::Map(Arc::new(Map { file, index }));
    Ok(())
}

/// The input in the type the matching method takes.
fn input(map: &Map, smp: &Sample) -> Option<Data> {
    let mut data = smp.data.clone();
    data.convert(map.index.method().expects()).then_some(data)
}

fn value(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(Arg::Map(map)) = args.first() else {
        return false;
    };
    let Some(wanted) = input(map, smp) else {
        return false;
    };
    if map.index.method() == Match::Regm {
        if let Some((entry, found)) = map.index.find_captures(wanted.bytes()) {
            let with = entry.data.as_ref().map_or(&[][..], Data::bytes);
            let Some(out) = regex::replace(with, wanted.bytes(), &found, ctx.bufsize()) else {
                return false;
            };
            smp.set_str(out);
            return true;
        }
    } else if let Some(entry) = map.index.find(&wanted) {
        smp.data = entry.data.clone().unwrap_or(Data::Sint(1));
        smp.flags |= flag::CONST;
        return true;
    }
    smp.data = match args.get(1) {
        Some(Arg::Str(s)) => Data::Str(s.clone()),
        Some(Arg::Sint(v)) => Data::Sint(*v),
        Some(Arg::Ipv4(a)) => Data::Ipv4(*a),
        Some(Arg::Ipv6(a)) => Data::Ipv6(*a),
        _ => return false,
    };
    smp.flags |= flag::CONST;
    true
}

/// The `_key` forms: the pattern that matched.
fn key(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let Some(Arg::Map(map)) = args.first() else {
        return false;
    };
    let Some(wanted) = input(map, smp) else {
        return false;
    };
    match map.index.find(&wanted) {
        Some(entry) => {
            smp.set_str(entry.key.clone());
            smp.flags |= flag::CONST;
            true
        }
        None => false,
    }
}
