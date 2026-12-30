//! Converters on strings and binary blocks.
//! C: sample.c: sample_conv_*

use crate::args::{Arg, ArgType, Args, NONE, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::regex;
use crate::registry::{Conv, new_conv as conv};
use crate::sample::{Data, Sample, SmpType as T, flag, opt};
use crate::vars::{self, VarDesc};
use hap_core::msg;
use hap_core::number::{hex_value, str2ui_unchecked, strtol};

const STR1: Spec = Spec {
    min: 1,
    types: &[ArgType::Str],
};
const STR3_2: Spec = Spec {
    min: 2,
    types: &[ArgType::Str, ArgType::Str, ArgType::Str],
};
const STR3_1: Spec = Spec {
    min: 1,
    types: &[ArgType::Str, ArgType::Str, ArgType::Str],
};
const DEC: Spec = Spec {
    min: 1,
    types: &[ArgType::Str, ArgType::Sint, ArgType::Sint],
};
const FIELD: Spec = Spec {
    min: 2,
    types: &[ArgType::Sint, ArgType::Str, ArgType::Sint],
};
const STR2_1: Spec = Spec {
    min: 1,
    types: &[ArgType::Str, ArgType::Str],
};
const STR2_2: Spec = Spec {
    min: 2,
    types: &[ArgType::Str, ArgType::Str],
};

pub(super) const TABLE: &[Conv] = &[
    conv(
        "add_item",
        STR3_2,
        Some(check_add_item),
        T::Str,
        T::Str,
        add_item,
    ),
    conv("b64dec", NONE, None, T::Str, T::Bin, b64dec),
    conv("base64", NONE, None, T::Bin, T::Str, base64),
    conv("concat", STR3_1, Some(check_concat), T::Str, T::Str, concat),
    conv("ub64enc", NONE, None, T::Bin, T::Str, ub64enc),
    conv("ub64dec", NONE, None, T::Str, T::Bin, ub64dec),
    conv("upper", NONE, None, T::Str, T::Str, upper),
    conv("lower", NONE, None, T::Str, T::Str, lower),
    conv("length", NONE, None, T::Str, T::Sint, length),
    conv("base2", NONE, None, T::Bin, T::Str, base2),
    conv("be2dec", DEC, Some(check_dec), T::Bin, T::Str, be2dec),
    conv("le2dec", DEC, Some(check_dec), T::Bin, T::Str, le2dec),
    conv("be2hex", DEC, Some(check_be2hex), T::Bin, T::Str, be2hex),
    conv(
        "be_sort",
        Spec {
            min: 1,
            types: &[ArgType::Sint],
        },
        Some(check_be_sort),
        T::Bin,
        T::Bin,
        be_sort,
    ),
    conv(
        "has_ctl",
        Spec {
            min: 0,
            types: &[ArgType::Str],
        },
        Some(check_has_ctl),
        T::Bin,
        T::Bool,
        has_ctl,
    ),
    conv("hex", NONE, None, T::Bin, T::Str, hex),
    conv("hex2i", NONE, None, T::Str, T::Sint, hex2i),
    conv("bytes", STR2_1, Some(check_bytes), T::Bin, T::Bin, bytes),
    conv("field", FIELD, Some(check_field), T::Str, T::Str, field),
    conv("word", FIELD, Some(check_field), T::Str, T::Str, word),
    conv("param", STR2_1, Some(check_param), T::Str, T::Str, param),
    conv(
        "regsub",
        Spec {
            min: 2,
            types: &[ArgType::Reg, ArgType::Str, ArgType::Str],
        },
        Some(check_regsub),
        T::Str,
        T::Str,
        regsub,
    ),
    conv("sha1", NONE, None, T::Bin, T::Bin, sha1),
    conv("strcmp", STR1, Some(check_strcmp), T::Str, T::Sint, strcmp),
    conv("host_only", NONE, None, T::Str, T::Str, host_only),
    conv("port_only", NONE, None, T::Str, T::Sint, port_only),
    conv("reverse", NONE, None, T::Str, T::Str, reverse),
    conv("reverse_dom", NONE, None, T::Str, T::Str, reverse_dom),
    conv("iif", STR2_2, None, T::Bool, T::Str, iif),
    conv("cut_crlf", NONE, None, T::Str, T::Str, cut_crlf),
    conv("ltrim", STR1, None, T::Str, T::Str, ltrim),
    conv("rtrim", STR1, None, T::Str, T::Str, rtrim),
];

/// Where in its input the output of a converter which only cuts it begins:
/// C moves the sample's pointer there and copies nothing.
pub fn cut_start(name: &str, args: &[Arg], input: &[u8]) -> usize {
    let range = match name {
        "field" => field_range(args, input),
        "word" => word_range(args, input),
        "param" => param_range(args, input),
        "bytes" => {
            let start = args.sint_at(0).and_then(|v| usize::try_from(v).ok());
            start.map(|start| (start.min(input.len()), input.len()))
        }
        "ltrim" => {
            let kept = text(args, 0);
            let start = input.iter().position(|c| !kept.contains(c));
            start.map(|start| (start, input.len()))
        }
        _ => None,
    };
    range.map_or(0, |(start, _)| start)
}

fn text(args: &[Arg], at: usize) -> &[u8] {
    args.str_at(at).unwrap_or_default()
}

/// Appends as much of `part` as leaves room for the terminating zero.
fn append(out: &mut Vec<u8>, part: &[u8], size: usize) {
    let room = size.saturating_sub(1).saturating_sub(out.len());
    out.extend_from_slice(&part[..part.len().min(room)]);
}

/// The variable of argument `at` as a string, if there is one.
fn variable(args: &[Arg], at: usize, smp: &Sample, ctx: &mut dyn Context) -> Vec<u8> {
    if let Some(Arg::Var(desc)) = args.get(at) {
        let mut tmp = Sample::new(smp.opt);
        if vars::fetch(ctx, desc, &mut tmp, None) && tmp.data.convert(T::Str) {
            return tmp.data.take_bytes();
        }
    }
    Vec::new()
}

/// Makes argument `at` a variable if it names one (`vars_check_arg`). The error
/// is `None` where C leaves it unset.
pub(crate) fn variable_arg(
    args: &mut [Arg],
    at: usize,
    env: &mut ParseEnv,
) -> Result<(), Option<Vec<u8>>> {
    let Some(Arg::Str(name)) = args.get(at) else {
        return Err(Some("unexpected argument type".into()));
    };
    let desc = VarDesc::parse(name)?;
    if desc.scope == vars::Scope::Proc && !env.vars.declare(&desc, &env.var_limits) {
        return Err(None);
    }
    args[at] = Arg::Var(desc);
    Ok(())
}

fn check_concat(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let name = text(args, 1).to_vec();
    if !name.is_empty() && variable_arg(args, 1, env).is_err() {
        return Err(msg!("failed to register variable name '{}'", &name));
    }
    Ok(())
}

fn check_add_item(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    check_concat(args, env)?;
    let has_var = matches!(args.get(1), Some(Arg::Var(_)));
    if !has_var && text(args, 2).is_empty() {
        return Err("one of the optional arguments has to be nonempty".into());
    }
    Ok(())
}

/// The size of the buffer C gets for all the parts together (`alloc_best_trash_chunk`), if there is
/// one: none beyond `tune.bufsize`, unless the input alone is longer and there are large buffers.
fn room(args: &[Arg], var: &[u8], input: &[u8], (size, large): (usize, usize)) -> Option<usize> {
    let wanted = input.len() + text(args, 0).len() + var.len() + text(args, 2).len();
    if wanted <= size {
        Some(size)
    } else {
        (input.len() > size && wanted <= large).then_some(large)
    }
}

fn concat(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let var = variable(args, 1, smp, ctx);
    let sizes = (ctx.bufsize(), ctx.large_bufsize());
    let Some(size) = room(args, &var, smp.data.bytes(), sizes) else {
        return false;
    };
    let mut out = smp.data.take_bytes();
    out.truncate(size.saturating_sub(1));
    // Room for all three at once.
    let more = text(args, 0).len() + var.len() + text(args, 2).len();
    out.reserve(more.min(size.saturating_sub(out.len())));
    append(&mut out, text(args, 0), size);
    append(&mut out, &var, size);
    append(&mut out, text(args, 2), size);
    smp.set_str(out);
    true
}

fn add_item(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let var = variable(args, 1, smp, ctx);
    let sizes = (ctx.bufsize(), ctx.large_bufsize());
    let Some(size) = room(args, &var, smp.data.bytes(), sizes) else {
        return false;
    };
    let mut out = smp.data.take_bytes();
    let had_input = !out.is_empty();
    out.truncate(size.saturating_sub(1));
    if had_input && (!var.is_empty() || !text(args, 2).is_empty()) {
        append(&mut out, text(args, 0), size);
    }
    append(&mut out, &var, size);
    append(&mut out, text(args, 2), size);
    smp.set_str(out);
    true
}

fn decoded(smp: &mut Sample, out: Result<Vec<u8>, hap_core::base64::DecodeError>) -> bool {
    match out {
        Ok(out) => {
            smp.data = Data::Bin(out);
            smp.flags &= !flag::CONST;
            true
        }
        Err(_) => false,
    }
}

fn b64dec(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let out = hap_core::base64::decode(smp.data.bytes());
    decoded(smp, out)
}

fn ub64dec(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let out = hap_core::base64::decode_url(smp.data.bytes());
    decoded(smp, out)
}

/// Stores an encoding if it fits in a buffer.
fn encoded(smp: &mut Sample, out: Vec<u8>, size: usize) -> bool {
    // C sizes the trash from the input and needs room for the terminating zero
    if (smp.data.bytes().len() + 2) * 4 / 3 > size || out.len() >= size {
        return false;
    }
    smp.set_str(out);
    smp.flags &= !flag::CONST;
    true
}

fn base64(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let out = hap_core::base64::encode(smp.data.bytes());
    encoded(smp, out, ctx.bufsize())
}

fn ub64enc(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let out = hap_core::base64::encode_url(smp.data.bytes());
    encoded(smp, out, ctx.bufsize())
}

fn change_case(smp: &mut Sample, change: fn(&mut [u8])) -> bool {
    match smp.data.bytes_mut() {
        Some(b) => {
            change(b);
            smp.flags &= !flag::CONST;
            true
        }
        None => false,
    }
}

fn lower(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    change_case(smp, <[u8]>::make_ascii_lowercase)
}

fn upper(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    change_case(smp, <[u8]>::make_ascii_uppercase)
}

fn length(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let len = smp.data.bytes().len();
    smp.set_sint(len as i64);
    true
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn push_hex(out: &mut Vec<u8>, byte: u8) {
    out.push(HEX[usize::from(byte >> 4)]);
    out.push(HEX[usize::from(byte & 15)]);
}

fn hex(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let size = ctx.bufsize();
    let input = smp.data.bytes();
    if input.len() * 2 > size {
        return false;
    }
    let mut out = Vec::with_capacity(input.len() * 2);
    for &b in input.iter().take((size - 2) / 2 + 1) {
        push_hex(&mut out, b);
    }
    smp.set_str(out);
    smp.flags &= !flag::CONST;
    true
}

fn base2(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let size = ctx.bufsize();
    let input = smp.data.bytes();
    if input.len() * 8 > size {
        return false;
    }
    let out: Vec<u8> = input
        .iter()
        .flat_map(|&b| (0..8).rev().map(move |bit| b'0' + ((b >> bit) & 1)))
        .collect();
    smp.set_str(out);
    smp.flags &= !flag::CONST;
    true
}

fn hex2i(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let mut n: i64 = 0;
    for &c in smp.data.bytes() {
        let Some(digit) = hex_value(c) else {
            return false;
        };
        n = n.wrapping_shl(4).wrapping_add(i64::from(digit));
    }
    smp.set_sint(n);
    smp.flags &= !flag::CONST;
    true
}

fn check_dec(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let chunk = args.sint_at(1).unwrap_or(0);
    if !(1..=8).contains(&chunk) {
        return Err(msg!("chunk_size out of [1..8] range ({})", chunk));
    }
    let truncate = args.sint_at(2).unwrap_or(0);
    if truncate != 0 && truncate != 1 {
        return Err(msg!("Unsupported truncate value ({})", truncate));
    }
    Ok(())
}

fn dec(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, big_endian: bool) -> bool {
    let size = ctx.bufsize();
    let input = smp.data.bytes();
    let sep = text(args, 0);
    let chunk = args.sint_at(1).unwrap_or(1).max(1) as usize;
    let last = match args.sint_at(2) {
        Some(t) if t != 0 => (input.len() + 1).saturating_sub(chunk),
        _ => input.len(),
    };
    if input.len() > size {
        return false;
    }
    let mut max_size = size.saturating_sub(2);
    let mut out = Vec::new();
    let mut at = 0;
    while at < last && out.len() <= max_size {
        let start = out.len();
        if at > 0 {
            out.extend_from_slice(sep);
        } else {
            max_size = max_size.saturating_sub(sep.len());
        }
        let group = &input[at..input.len().min(at + chunk)];
        at += group.len();
        let number = if big_endian {
            group
                .iter()
                .fold(0u64, |n, &b| (n << 8).wrapping_add(u64::from(b)))
        } else {
            // C shifts an `int`: the count wraps at 32 and the sign extends.
            group.iter().enumerate().fold(0u64, |n, (i, &b)| {
                n | i32::from(b).wrapping_shl(i as u32 * 8) as u64
            })
        };
        let number = number.to_string();
        if out.len() + number.len() >= size {
            out.truncate(start);
            break;
        }
        out.extend_from_slice(number.as_bytes());
    }
    smp.set_str(out);
    smp.flags &= !flag::CONST;
    true
}

fn be2dec(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    dec(args, smp, ctx, true)
}

fn le2dec(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    dec(args, smp, ctx, false)
}

fn check_be2hex(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let chunk = args.sint_at(1).unwrap_or(0);
    let truncate = args.sint_at(2).unwrap_or(0);
    if chunk <= 0 && (!text(args, 0).is_empty() || truncate != 0) {
        return Err(msg!("chunk_size needs to be positive ({})", chunk));
    }
    if truncate != 0 && truncate != 1 {
        return Err(msg!("Unsupported truncate value ({})", truncate));
    }
    Ok(())
}

fn be2hex(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let size = ctx.bufsize();
    let input = smp.data.bytes();
    let sep = text(args, 0);
    let truncate = args.sint_at(2).unwrap_or(0) != 0;
    let mut chunk = args.sint_at(1).unwrap_or(0) as i32;
    let last = if truncate {
        input.len() as i64 - i64::from(chunk) + 1
    } else {
        input.len() as i64
    };
    if sep.is_empty() && !truncate {
        chunk = input.len() as i32;
    }
    let chunk = chunk as usize;
    if chunk.saturating_mul(2).saturating_add(sep.len()) > size {
        return false;
    }
    let mut max_size = size - 2 * chunk;
    let mut out = Vec::new();
    let mut at = 0;
    while (at as i64) < last && out.len() <= max_size {
        if at > 0 {
            out.extend_from_slice(sep);
        } else {
            max_size = max_size.saturating_sub(sep.len());
        }
        let group = &input[at..input.len().min(at + chunk)];
        if group.is_empty() {
            break;
        }
        at += group.len();
        group.iter().for_each(|&b| push_hex(&mut out, b));
    }
    smp.set_str(out);
    smp.flags &= !flag::CONST;
    true
}

fn check_be_sort(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    match args.sint_at(0).unwrap_or(0) {
        1 | 2 | 4 | 8 => Ok(()),
        other => Err(msg!("element size must be 1, 2, 4 or 8 (got {})", other)),
    }
}

fn be_sort(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let size = args.sint_at(0).unwrap_or(1).max(1) as usize;
    let input = smp.data.bytes();
    if !input.len().is_multiple_of(size) {
        return false;
    }
    let mut elements: Vec<&[u8]> = input.chunks(size).collect();
    elements.sort_unstable();
    smp.data = Data::Bin(elements.concat());
    smp.flags &= !flag::CONST;
    true
}

fn check_has_ctl(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let value = match text(args, 0) {
        b"" => &b"0x1FFFFFDFF"[..],
        b"any" => b"0x1FFFFFFFF",
        b"http" => b"0x2401",
        other => other,
    };
    let (mask, used) = strtol(value, 0);
    if used < value.len() {
        return Err(msg!(
            "cannot parse value '{}', problem at position {}; expecting an integer value (decimal or hex with '0x' prefix).\n",
            value,
            used
        ));
    }
    if mask & !0x1_FFFF_FFFF != 0 {
        return Err(msg!(
            "unsupported excess bits 0x{} in argument value {}",
            format!("{:x}", mask & !0x1_FFFF_FFFF),
            value
        ));
    }
    *args = vec![Arg::Sint(mask)];
    Ok(())
}

fn has_ctl(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let mask = args.sint_at(0).unwrap_or(0) as u64;
    let found = smp
        .data
        .bytes()
        .iter()
        .any(|&c| (c < 0x20 && mask & (1 << c) != 0) || (c == 0x7f && mask & (1 << 32) != 0));
    smp.set_bool(found);
    smp.flags &= !flag::CONST;
    true
}

/// An integer or a variable name (`check_operator`).
pub(crate) fn operand(args: &mut [Arg], at: usize, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    if variable_arg(args, at, env).is_ok() {
        return Ok(());
    }
    let word = text(args, at);
    let word = word.split(|&c| c == 0).next().unwrap_or_default();
    let (value, used) = hap_core::number::read_i64(word);
    if used < word.len() {
        return Err("expects an integer or a variable name".into());
    }
    args[at] = Arg::Sint(value);
    Ok(())
}

/// The integer of an operand (`sample_conv_var2smp_sint`).
pub(crate) fn operand_value(
    args: &[Arg],
    at: usize,
    smp: &Sample,
    ctx: &mut dyn Context,
) -> Option<i64> {
    match args.get(at)? {
        Arg::Sint(v) => Some(*v),
        Arg::Var(desc) => {
            let mut tmp = Sample::new(smp.opt);
            (vars::fetch(ctx, desc, &mut tmp, None) && tmp.data.convert(T::Sint))
                .then(|| tmp.data.sint())
        }
        _ => None,
    }
}

fn check_bytes(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    operand(args, 0, env)?;
    if !matches!(args.first(), Some(Arg::Var(_))) && args.sint_at(0).is_none_or(|v| v < 0) {
        return Err("expects a non-negative integer".into());
    }
    if args.len() > 1 {
        operand(args, 1, env)?;
        if !matches!(args.get(1), Some(Arg::Var(_))) && args.sint_at(1).is_none_or(|v| v <= 0) {
            return Err("expects a positive integer".into());
        }
    }
    Ok(())
}

fn bytes(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let fail = |smp: &mut Sample, may_change: bool| {
        if !may_change {
            smp.flags &= !flag::MAY_CHANGE;
        }
        if let Some(b) = smp.data.bytes_mut() {
            b.clear();
        }
        false
    };
    let len = smp.data.bytes().len() as i64;
    let Some(start) = operand_value(args, 0, smp, ctx).filter(|&v| v >= 0) else {
        return fail(smp, false);
    };
    if start >= len {
        if smp.opt & opt::FINAL == 0 {
            return fail(smp, true);
        }
        if let Some(b) = smp.data.bytes_mut() {
            b.clear();
        }
        return true;
    }
    let mut length = len - start;
    if args.len() > 1 {
        let Some(wanted) = operand_value(args, 1, smp, ctx).filter(|&v| v >= 0) else {
            return fail(smp, false);
        };
        if wanted > length {
            if smp.opt & opt::FINAL == 0 {
                return fail(smp, true);
            }
        } else {
            length = wanted;
        }
    }
    if let Some(b) = smp.data.bytes_mut() {
        b.truncate((start + length) as usize);
        b.drain(..start as usize);
    }
    true
}

fn check_field(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    match args.sint_at(0) {
        None => Err("Unexpected arg type".into()),
        Some(0) => Err("Unexpected value 0 for index".into()),
        Some(_) => match args.str_at(1) {
            None => Err("Unexpected arg type".into()),
            Some([]) => Err("Empty separators list".into()),
            Some(_) => Ok(()),
        },
    }
}

/// Keeps `range` of the value.
fn keep(smp: &mut Sample, start: usize, end: usize) {
    if let Some(b) = smp.data.bytes_mut() {
        b.truncate(end);
        b.drain(..start.min(b.len()));
    }
}

fn clear(smp: &mut Sample) -> bool {
    keep(smp, 0, 0);
    false
}

/// The `index`th field, and the `count - 1` fields after it (before it when
/// counting from the end).
fn field(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    if args.sint_at(0).is_none_or(|index| index == 0) {
        return false;
    }
    match field_range(args, smp.data.bytes()) {
        Some((start, end)) => {
            keep(smp, start, end);
            true
        }
        None => clear(smp),
    }
}

/// Where in `input` what `field` keeps lies.
fn field_range(args: &[Arg], input: &[u8]) -> Option<(usize, usize)> {
    let index = args.sint_at(0).filter(|&v| v != 0)?;
    let seps = text(args, 1);
    let mut count = args.sint_at(2).map_or(1, |v| v as i32);
    let (start, end, field) = if index < 0 {
        let mut field: i64 = -1;
        let (mut start, mut end) = (input.len(), input.len());
        while start > 0 {
            if seps.contains(&input[start - 1]) {
                if field == index {
                    if count == 1 {
                        break;
                    } else if count > 1 {
                        count -= 1;
                    }
                } else {
                    end = start - 1;
                    field -= 1;
                }
            }
            start -= 1;
        }
        (start, end, field)
    } else {
        let mut field: i64 = 1;
        let (mut start, mut end) = (0, 0);
        while end < input.len() {
            if seps.contains(&input[end]) {
                if field == index {
                    if count == 1 {
                        break;
                    } else if count > 1 {
                        count -= 1;
                    }
                } else {
                    start = end + 1;
                    field += 1;
                }
            }
            end += 1;
        }
        (start, end, field)
    };
    (field == index).then_some((start, end))
}

/// Like `field`, but runs of separators count as one.
fn word(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    if args.sint_at(0).is_none_or(|index| index == 0) {
        return false;
    }
    match word_range(args, smp.data.bytes()) {
        Some((start, end)) => {
            keep(smp, start, end);
            true
        }
        None => clear(smp),
    }
}

/// Where in `input` what `word` keeps lies.
fn word_range(args: &[Arg], input: &[u8]) -> Option<(usize, usize)> {
    let index = args.sint_at(0).filter(|&v| v != 0)?;
    let seps = text(args, 1);
    let mut count = args.sint_at(2).map_or(1, |v| v as i32);
    let mut word: i64 = 0;
    let mut inside = false;
    let backwards = index < 0;
    let len = input.len();
    let (mut start, mut end) = if backwards { (len, len) } else { (0, 0) };
    while if backwards { start > 0 } else { end < len } {
        let at = if backwards { start - 1 } else { end };
        let sep = seps.contains(&input[at]);
        if !inside {
            if !sep {
                if word != index {
                    if backwards {
                        word -= 1;
                        end = start;
                    } else {
                        word += 1;
                        start = end;
                    }
                }
                inside = true;
            }
        } else if sep {
            if word == index {
                if count == 1 {
                    break;
                } else if count > 1 {
                    count -= 1;
                }
            }
            inside = false;
        }
        if backwards {
            start -= 1;
        } else {
            end += 1;
        }
    }
    (word == index).then_some((start, end))
}

fn check_param(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let Some(delim) = args.str_at(1) else {
        return Ok(());
    };
    if delim.len() == 4 && delim.starts_with(b"0x") {
        let (value, used) = strtol(delim, 0);
        if used == delim.len() {
            args[1] = Arg::Str(vec![value as u8]);
            return Ok(());
        }
    }
    if args.str_at(1).is_some_and(|d| d.len() != 1) {
        return Err(
            "Delimiter must be either exactly 1 character, or 0xHH for an ASCII code .".into(),
        );
    }
    Ok(())
}

fn param(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    match param_range(args, smp.data.bytes()) {
        Some((start, end)) => {
            keep(smp, start, end);
            true
        }
        None => clear(smp),
    }
}

/// Where in `input` the value which `param` keeps lies.
fn param_range(args: &[Arg], input: &[u8]) -> Option<(usize, usize)> {
    let name = text(args, 0);
    let delim = args
        .str_at(1)
        .and_then(|d| d.first().copied())
        .unwrap_or(b'&');
    let find_delim = |from: usize| {
        input[from..]
            .iter()
            .position(|&c| c == delim)
            .map(|i| from + i)
    };
    let mut at = 0;
    while at < input.len() {
        let equal = at + name.len();
        if equal > input.len() {
            break;
        }
        if equal == input.len() || input[equal] == delim {
            if &input[at..equal] == name {
                return Some((0, 0));
            }
            at = equal + 1;
            continue;
        }
        if input[equal] == b'=' && &input[at..equal] == name {
            let start = equal + 1;
            let end = find_delim(start).unwrap_or(input.len());
            return Some((start, end));
        }
        at = find_delim(at).map_or(input.len(), |i| i + 1);
    }
    None
}

fn check_regsub(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let mut ignore_case = false;
    let mut global = false;
    for &c in args.str_at(2).unwrap_or_default() {
        match c {
            b'i' => ignore_case = true,
            b'g' => global = true,
            other => {
                return Err(msg!(
                    "invalid regex flag '{}', only 'i' and 'g' are supported",
                    [other]
                ));
            }
        }
    }
    env.compile_regex(args, 0, ignore_case);
    args.truncate(2);
    args.push(Arg::Sint(i64::from(global)));
    Ok(())
}

fn regsub(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(Arg::Regex(re)) = args.first() else {
        return false;
    };
    let size = ctx.bufsize();
    let global = args.sint_at(2) == Some(1);
    let with = text(args, 1);
    let input = smp.data.bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut first = true;
    loop {
        // C searches the rest of the input as a text of its own, telling only
        // `^` that it is not at the beginning.
        let rest = &input[start..];
        let found = if first {
            re.captures(rest)
        } else if global {
            re.captures_inside(rest)
        } else {
            None
        };
        let found = found.map(|mut found| {
            for m in found.iter_mut().flatten() {
                *m = (m.0 + start, m.1 + start);
            }
            found
        });
        let head = found.and_then(|f| f[0]).map_or(input.len(), |(s, _)| s);
        append_bounded(&mut out, &input[start..head], size);
        let Some(mut found) = found else {
            break;
        };
        // offsets relative to where this round started
        let match_end = found[0].map_or(0, |(_, e)| e) - start;
        for m in found.iter_mut().flatten() {
            *m = (m.0 - start, m.1 - start);
        }
        let Some(new) = regex::replace(with, &input[start..], &found, size) else {
            break;
        };
        append_bounded(&mut out, &new, size);
        if start >= input.len() {
            break;
        }
        // An empty match is in front of a character: copy it and go on.
        let mut advance = match_end;
        if advance == 0 {
            append_bounded(&mut out, &input[start..start + 1], size);
            advance = 1;
        }
        start += advance;
        first = false;
    }
    smp.set_str(out);
    true
}

fn append_bounded(out: &mut Vec<u8>, part: &[u8], size: usize) {
    let room = size.saturating_sub(out.len());
    out.extend_from_slice(&part[..part.len().min(room)]);
}

fn sha1(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    use sha1::{Digest, Sha1};
    let digest = Sha1::digest(smp.data.bytes());
    smp.data = Data::Bin(digest.to_vec());
    smp.flags &= !flag::CONST;
    true
}

fn check_strcmp(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let name = text(args, 0).to_vec();
    if name.is_empty() {
        return Err("missing variable name".into());
    }
    variable_arg(args, 0, env).map_err(|_| msg!("failed to register variable name '{}'", &name))
}

fn strcmp(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let Some(Arg::Var(desc)) = args.first() else {
        return false;
    };
    let mut other = Sample::new(smp.opt);
    if !vars::fetch(ctx, desc, &mut other, None) || !other.data.convert(T::Str) {
        return false;
    }
    let (a, b) = (smp.data.bytes(), other.data.bytes());
    let common = a
        .iter()
        .zip(b)
        .find(|&(x, y)| x != y || *x == 0)
        .map(|(&x, &y)| i64::from(x) - i64::from(y));
    let result = match common {
        Some(d) if d != 0 => d,
        _ => match a.len().cmp(&b.len()) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        },
    };
    smp.set_sint(result);
    true
}

/// Where the port of `host[:port]` starts, after its colon.
fn port_colon(host: &[u8]) -> Option<usize> {
    let at = host.iter().rposition(|&c| c == b':' || c == b']')?;
    (host[at] == b':').then_some(at)
}

fn host_only(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    if let Some(at) = port_colon(smp.data.bytes()) {
        keep(smp, 0, at);
    }
    let value = smp.data.take_bytes();
    smp.set_str(value);
    lower(&[], smp, ctx)
}

fn port_only(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let input = smp.data.bytes();
    let port = port_colon(input).map_or(0, |at| str2ui_unchecked(&input[at + 1..]));
    smp.set_sint(i64::from(port));
    true
}

fn reverse(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let mut out = smp.data.take_bytes();
    out.reverse();
    smp.set_str(out);
    smp.flags &= !flag::CONST;
    true
}

fn reverse_dom(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let input = smp.data.bytes();
    let input = input.strip_suffix(b".").unwrap_or(input);
    if input.is_empty() || input.split(|&c| c == b'.').any(<[u8]>::is_empty) {
        return false;
    }
    let mut labels: Vec<&[u8]> = input.split(|&c| c == b'.').collect();
    labels.reverse();
    let out = labels.join(&b'.');
    smp.set_str(out);
    smp.flags &= !flag::CONST;
    true
}

fn iif(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let chosen = usize::from(smp.data.sint() == 0);
    smp.set_str(text(args, chosen));
    smp.flags |= flag::CONST;
    true
}

fn cut_crlf(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let input = smp.data.bytes();
    let len = input
        .iter()
        .position(|&c| c == b'\r' || c == b'\n')
        .unwrap_or(input.len());
    keep(smp, 0, len);
    true
}

fn ltrim(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let set = text(args, 0);
    let input = smp.data.bytes();
    let start = input.iter().take_while(|c| set.contains(c)).count();
    let end = input.len();
    keep(smp, start, end);
    true
}

fn rtrim(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let set = text(args, 0);
    let input = smp.data.bytes();
    let end = input.len() - input.iter().rev().take_while(|c| set.contains(c)).count();
    keep(smp, 0, end);
    true
}
