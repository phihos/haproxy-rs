//! `protobuf` and `ungrpc`: one field of a protocol buffers message, found by
//! its path of field numbers, alone or in a stream of gRPC messages.
//! C: protobuf.h, sample.c

use crate::args::{Arg, ArgType as A, Args, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::registry::{Conv, new_conv as conv, spec};
use crate::sample::{Data, Sample, SmpType as T, flag};
use hap_core::msg;

use super::c_str;

/// The types a field may be read as, in the order of `PBUF_T_*`, which starts
/// at 1.
const TYPES: [&str; 15] = [
    "binary", "int32", "uint32", "int64", "uint64", "bool", "enum", "sint32", "sint64", "fixed32",
    "sfixed32", "float", "fixed64", "sfixed64", "double",
];

const BINARY: i64 = 1;
const INT32: i64 = 2;
const ENUM: i64 = 7;
const SINT32: i64 = 8;
const SINT64: i64 = 9;
const FIXED32: i64 = 10;
const SFIXED32: i64 = 11;
const FLOAT: i64 = 12;
const FIXED64: i64 = 13;
const SFIXED64: i64 = 14;
const DOUBLE: i64 = 15;

// The wire types a field can have (`PBUF_TYPE_*`). Groups are not supported.
const WIRE_VARINT: u64 = 0;
const WIRE_64BIT: u64 = 1;
const WIRE_LENGTH_DELIMITED: u64 = 2;
const WIRE_32BIT: u64 = 5;

/// Leaves the number of the type, `binary` by default
/// (`sample_conv_protobuf_check`).
fn check(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let kind = match args.str_at(1) {
        None => BINARY,
        Some(name) => {
            let name = c_str(name);
            // `binary` is only the default, it cannot be given
            let at = TYPES
                .iter()
                .skip(1)
                .position(|t| t.as_bytes() == name)
                .ok_or_else(|| msg!("Wrong protocol buffer type '{}'", name))?;
            at as i64 + INT32
        }
    };
    args.truncate(1);
    args.push(Arg::Sint(kind));
    Ok(())
}

const PBUFFNUM_STR_1: Spec = spec(1, &[A::PbufFnum, A::Str]);

pub(super) const TABLE: &[Conv] = &[
    conv(
        "protobuf",
        PBUFFNUM_STR_1,
        Some(check),
        T::Bin,
        T::Bin,
        protobuf,
    ),
    conv(
        "ungrpc",
        PBUFFNUM_STR_1,
        Some(check),
        T::Bin,
        T::Bin,
        ungrpc,
    ),
];

/// Takes the varint at the start of `text` (`protobuf_decode_varint`).
fn varint(text: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    while let Some((&byte, rest)) = text.split_first() {
        value |= u64::from(byte & 0x7f) << shift;
        *text = rest;
        if byte & 0x80 == 0 {
            break;
        }
        if rest.is_empty() {
            return None;
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
    Some(value)
}

/// What was found: a range of the message, a number from a varint, which
/// leaves the flags of the sample alone, or a number of fixed size.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    Bytes(usize, usize),
    Varint(i64),
    Fixed(i64),
}

/// `double` to `uint64_t` as the compiler of the reference does it, out of
/// range values included.
fn double_bits(value: f64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        const HIGH: f64 = 9_223_372_036_854_775_808.0;
        // `cvttsd2si`, which answers the lowest integer for what does not fit
        let truncate = |v: f64| {
            if (-HIGH..HIGH).contains(&v) {
                v as i64 as u64
            } else {
                1 << 63
            }
        };
        if value >= HIGH {
            truncate(value - HIGH) ^ (1 << 63)
        } else {
            truncate(value)
        }
    } else {
        value as u64
    }
}

/// `float` to `uint32_t`, likewise.
fn float_bits(value: f32) -> u32 {
    if cfg!(target_arch = "x86_64") {
        const HIGH: f32 = 9_223_372_036_854_775_808.0;
        if (-HIGH..HIGH).contains(&value) {
            value as i64 as u32
        } else {
            0
        }
    } else {
        value as u32
    }
}

/// The value of a field of `wire` type whose data starts `rest`, read as
/// `kind` (`smp_store`). `length` is that of a delimited field.
fn store(kind: i64, wire: u64, message: &[u8], rest: &[u8], length: usize) -> Option<Found> {
    let start = message.len() - rest.len();
    let bytes = |len: usize| Found::Bytes(start, start + len);
    match wire {
        WIRE_VARINT => {
            let mut after = rest;
            let value = varint(&mut after)?;
            match kind {
                BINARY => Some(bytes(rest.len() - after.len())),
                INT32..=ENUM => Some(Found::Varint(value as i64)),
                SINT32..=SINT64 => Some(Found::Varint(
                    ((value >> 1) ^ (value & 1).wrapping_neg()) as i64,
                )),
                _ => None,
            }
        }
        WIRE_64BIT => {
            let raw = *rest.first_chunk::<8>()?;
            let value = match kind {
                BINARY => return Some(bytes(8)),
                FIXED64 | SFIXED64 => u64::from_le_bytes(raw),
                DOUBLE => double_bits(f64::from_le_bytes(raw)),
                _ => return None,
            };
            Some(Found::Fixed(value as i64))
        }
        WIRE_32BIT => {
            let raw = *rest.first_chunk::<4>()?;
            let value = match kind {
                BINARY => return Some(bytes(4)),
                FIXED32 => i64::from(u32::from_le_bytes(raw)),
                SFIXED32 => i64::from(i32::from_le_bytes(raw)),
                FLOAT => i64::from(float_bits(f32::from_le_bytes(raw))),
                _ => return None,
            };
            Some(Found::Fixed(value))
        }
        _ => (kind == BINARY && length <= rest.len()).then(|| bytes(length)),
    }
}

/// Walks `message` for the field at `path` (`protobuf_field_lookup`). A found
/// range is relative to `message`.
fn lookup(path: &[u32], kind: i64, message: &[u8]) -> Option<Found> {
    // the sub-message being looked at, and what of it is left
    let mut end = message.len();
    let mut at = 0;
    let mut depth = 0;
    while at < end && depth < path.len() {
        let mut rest = &message[at..end];
        let key = varint(&mut rest)?;
        let wire = key & 7;
        if !matches!(
            wire,
            WIRE_VARINT | WIRE_64BIT | WIRE_LENGTH_DELIMITED | WIRE_32BIT
        ) {
            return None;
        }
        let mut length = 0;
        if wire == WIRE_LENGTH_DELIMITED {
            length = usize::try_from(varint(&mut rest)?).ok()?;
            if length > rest.len() {
                return None;
            }
        }
        if (key >> 3) as u32 == path[depth] {
            let start = end - rest.len();
            if depth == path.len() - 1 {
                return store(kind, wire, &message[..end], rest, length);
            }
            if wire != WIRE_LENGTH_DELIMITED {
                return None;
            }
            // only the sub-message is left to look at
            (at, end) = (start, start + length);
            depth += 1;
            continue;
        }
        match wire {
            WIRE_VARINT => {
                varint(&mut rest)?;
            }
            WIRE_64BIT => rest = rest.get(8..)?,
            WIRE_32BIT => rest = rest.get(4..)?,
            _ => rest = &rest[length..],
        }
        at = end - rest.len();
    }
    None
}

/// Puts what was found into the sample, whose value starts with the message at
/// `offset`.
fn give(found: Found, offset: usize, smp: &mut Sample) {
    match found {
        Found::Bytes(start, end) => {
            let mut bytes = smp.data.take_bytes();
            bytes.truncate(offset + end);
            bytes.drain(..offset + start);
            smp.data = Data::Bin(bytes);
            // every other flag goes, `MAY_CHANGE` too
            smp.flags = flag::VOL_TEST;
        }
        Found::Varint(v) => smp.set_sint(v),
        Found::Fixed(v) => {
            smp.set_sint(v);
            smp.flags = flag::VOL_TEST;
        }
    }
}

fn path_and_type(args: &[Arg]) -> Option<(&[u32], i64)> {
    match args.first() {
        Some(Arg::Fields(path)) => Some((path, args.sint_at(1)?)),
        _ => None,
    }
}

fn protobuf(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let Some((path, kind)) = path_and_type(args) else {
        return false;
    };
    let Some(found) = lookup(path, kind, smp.data.bytes()) else {
        return false;
    };
    give(found, 0, smp);
    true
}

/// Looks for the field in each message of a gRPC body that is not compressed.
fn grpc_lookup(path: &[u32], kind: i64, body: &[u8]) -> Option<(usize, Found)> {
    // the flag of compression and the length of the message
    const HEADER: usize = 5;
    let mut at = 0;
    while body.len() - at > HEADER {
        let compressed = body[at];
        if compressed > 1 {
            return None;
        }
        let length = u32::from_be_bytes(body[at + 1..at + HEADER].try_into().ok()?) as usize;
        at += HEADER;
        let message = body.get(at..)?.get(..length)?;
        if compressed == 0
            && let Some(found) = lookup(path, kind, message)
        {
            return Some((at, found));
        }
        at += length;
    }
    None
}

fn ungrpc(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let Some((path, kind)) = path_and_type(args) else {
        return false;
    };
    let Some((offset, found)) = grpc_lookup(path, kind, smp.data.bytes()) else {
        return false;
    };
    give(found, offset, smp);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walking_a_message() {
        // field 1 holding fields 1 and 2
        let nested = [0x0a, 4, 8, 7, 0x10, 9];
        assert_eq!(lookup(&[1, 2], INT32, &nested), Some(Found::Varint(9)));
        assert_eq!(lookup(&[2], INT32, &nested), None);
        assert_eq!(lookup(&[1], BINARY, &nested), Some(Found::Bytes(2, 6)));
        assert_eq!(lookup(&[1, 1], BINARY, &nested), Some(Found::Bytes(3, 4)));
        assert_eq!(lookup(&[1], INT32, &nested), None);
        assert_eq!(lookup(&[1], SINT32, &[8, 3]), Some(Found::Varint(-2)));
        assert_eq!(
            lookup(&[1], SFIXED32, &[0x0d, 0xfe, 0xff, 0xff, 0xff]),
            Some(Found::Fixed(-2))
        );
        assert_eq!(lookup(&[1], FIXED32, &[0x0d, 1, 0, 0]), None);
    }

    #[test]
    fn grpc_messages() {
        let body = [
            0, 0, 0, 0, 10, 0x0a, 8, 0, 0, 0, 0, 3, 8, 0xb9, 10, 0, 0, 0, 0, 3, 8, 0x8f, 0x4e,
        ];
        assert_eq!(
            grpc_lookup(&[1], INT32, &body),
            Some((20, Found::Varint(9999)))
        );
        assert_eq!(grpc_lookup(&[1], INT32, &body[..22]), None);
    }
}
