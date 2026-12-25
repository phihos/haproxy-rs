//! Integer converters and hashes.
//! C: sample.c: sample_conv_binary_*, sample_conv_arith_*, sample_conv_crc32 ...

use super::string::{operand, operand_value};
use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::registry::{Conv, new_conv as conv};
use crate::sample::{Data, Sample, SmpType as T};
use hap_core::hash;
use std::net::Ipv6Addr;
use xxhash_rust::{xxh3::xxh3_64_with_seed, xxh32::xxh32, xxh64::xxh64};

const OPERAND: Spec = Spec {
    min: 1,
    types: &[ArgType::Str],
};
const SEED: Spec = Spec {
    min: 0,
    types: &[ArgType::Sint],
};

macro_rules! operator {
    ($name:literal, $run:ident) => {
        conv($name, OPERAND, Some(check_operand), T::Sint, T::Sint, $run)
    };
}

pub(super) const TABLE: &[Conv] = &[
    operator!("and", and),
    operator!("or", or),
    operator!("xor", xor),
    conv("cpl", NONE, None, T::Sint, T::Sint, cpl),
    conv("bool", NONE, None, T::Sint, T::Bool, boolean),
    conv("not", NONE, None, T::Sint, T::Bool, not),
    conv("odd", NONE, None, T::Sint, T::Bool, odd),
    conv("even", NONE, None, T::Sint, T::Bool, even),
    operator!("add", add),
    operator!("sub", sub),
    operator!("mul", mul),
    operator!("div", div),
    operator!("mod", modulo),
    conv("neg", NONE, None, T::Sint, T::Sint, neg),
    conv("htonl", NONE, None, T::Sint, T::Bin, htonl),
    conv("crc32", SEED, None, T::Bin, T::Sint, crc32),
    conv("crc32c", SEED, None, T::Bin, T::Sint, crc32c),
    conv("djb2", SEED, None, T::Bin, T::Sint, djb2),
    conv("sdbm", SEED, None, T::Bin, T::Sint, sdbm),
    conv("wt6", SEED, None, T::Bin, T::Sint, wt6),
    conv("xxh3", SEED, None, T::Bin, T::Sint, xxh3),
    conv("xxh32", SEED, None, T::Bin, T::Sint, hash_xxh32),
    conv("xxh64", SEED, None, T::Bin, T::Sint, hash_xxh64),
    conv(
        "ipmask",
        Spec {
            min: 1,
            types: &[ArgType::Mask4, ArgType::Mask6],
        },
        None,
        T::Addr,
        T::Addr,
        ipmask,
    ),
];

fn check_operand(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    operand(args, 0, env)
}

/// Replaces the integer, keeping the type as C does.
fn map(smp: &mut Sample, f: impl FnOnce(i64) -> i64) -> bool {
    match &mut smp.data {
        Data::Bool(v) | Data::Sint(v) => {
            *v = f(*v);
            true
        }
        _ => false,
    }
}

fn combine(
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
    f: impl FnOnce(i64, i64) -> i64,
) -> bool {
    match operand_value(args, 0, smp, ctx) {
        Some(other) => map(smp, |v| f(v, other)),
        None => false,
    }
}

macro_rules! binary {
    ($name:ident, $f:expr) => {
        fn $name(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
            combine(args, smp, ctx, $f)
        }
    };
}

binary!(and, |a, b| a & b);
binary!(or, |a, b| a | b);
binary!(xor, |a, b| a ^ b);
binary!(add, i64::saturating_add);
binary!(sub, i64::saturating_sub);
binary!(mul, i64::saturating_mul);
binary!(div, |a: i64, b| if b == 0 {
    i64::MAX
} else {
    a.saturating_div(b)
});
binary!(modulo, |a: i64, b| if b == 0 {
    0
} else {
    a.checked_rem(b).unwrap_or(0)
});

fn cpl(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    map(smp, |v| !v)
}

fn neg(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    map(smp, i64::saturating_neg)
}

fn boolean(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let v = smp.data.sint();
    smp.set_bool(v != 0);
    true
}

fn not(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let v = smp.data.sint();
    smp.set_bool(v == 0);
    true
}

fn odd(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let v = smp.data.sint();
    smp.set_bool(v & 1 != 0);
    true
}

fn even(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let v = smp.data.sint();
    smp.set_bool(v & 1 == 0);
    true
}

fn htonl(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.data = Data::Bin((smp.data.sint() as u32).to_be_bytes().to_vec());
    true
}

/// A 32 bit hash, with a full avalanche if the argument is not zero.
fn hash32(args: &[Arg], smp: &mut Sample, f: fn(&[u8]) -> u32) -> bool {
    let mut value = f(smp.data.bytes());
    if args.sint_at(0).is_some_and(|v| v != 0) {
        value = hash::full_hash(value);
    }
    smp.set_sint(i64::from(value));
    true
}

macro_rules! hash32 {
    ($name:ident) => {
        fn $name(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
            hash32(args, smp, hash::$name)
        }
    };
}

hash32!(crc32);
hash32!(crc32c);
hash32!(djb2);
hash32!(sdbm);
hash32!(wt6);

fn seed(args: &[Arg]) -> u64 {
    args.sint_at(0).unwrap_or(0) as u64
}

fn xxh3(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let value = xxh3_64_with_seed(smp.data.bytes(), seed(args));
    smp.set_sint(value as i64);
    true
}

fn hash_xxh32(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let value = xxh32(smp.data.bytes(), seed(args) as u32);
    smp.set_sint(i64::from(value));
    true
}

fn hash_xxh64(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let value = xxh64(smp.data.bytes(), seed(args));
    smp.set_sint(value as i64);
    true
}

/// Masks an address with the IPv4 or IPv6 mask of the arguments.
fn ipmask(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let _ = smp.data.convert(T::Ipv4);
    match smp.data {
        Data::Ipv4(a) => {
            let Some(Arg::Ipv4(mask)) = args.first() else {
                return true;
            };
            smp.data = Data::Ipv4(a & *mask);
        }
        Data::Ipv6(a) => {
            let Some(Arg::Ipv6(mask)) = args.get(1) else {
                return false;
            };
            smp.data = Data::Ipv6(Ipv6Addr::from(u128::from(a) & u128::from(*mask)));
        }
        _ => {}
    }
    true
}
