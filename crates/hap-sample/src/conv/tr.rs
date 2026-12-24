//! The `tr` converter.
//! C: sample.c: tr_set_next, sample_conv_tr_check

use crate::args::{Arg, ArgType, Args, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::registry::{Conv, new_conv as conv};
use crate::sample::{Sample, SmpType as T, flag};
use std::sync::Arc;

pub(super) const TABLE: &[Conv] = &[conv(
    "tr",
    Spec {
        min: 2,
        types: &[ArgType::Str, ArgType::Str, ArgType::Str],
    },
    Some(check),
    T::Bin,
    T::Bin,
    run,
)];

const DELETE: i64 = 1;
const COMPLEMENT: i64 = 2;

fn class(name: &[u8]) -> Option<fn(u8) -> bool> {
    Some(match name {
        b"alnum" => |c| c.is_ascii_alphanumeric(),
        b"alpha" => |c| c.is_ascii_alphabetic(),
        b"blank" => |c| c == b' ' || c == b'\t',
        b"cntrl" => |c| c.is_ascii_control(),
        b"digit" => |c| c.is_ascii_digit(),
        b"graph" => |c| c.is_ascii_graphic(),
        b"lower" => |c| c.is_ascii_lowercase(),
        b"print" => |c| c.is_ascii_graphic() || c == b' ',
        b"punct" => |c| c.is_ascii_punctuation(),
        b"space" => hap_core::number::is_space,
        b"upper" => |c| c.is_ascii_uppercase(),
        b"xdigit" => |c| c.is_ascii_hexdigit(),
        _ => return None,
    })
}

/// One possibly escaped character, and what follows it.
fn read_char(set: &[u8]) -> (u8, &[u8]) {
    let (&first, mut rest) = set.split_first().unwrap_or((&0, &[]));
    if first != b'\\' || rest.is_empty() {
        return (first, rest);
    }
    let mut c = rest[0];
    rest = &rest[1..];
    if (b'0'..=b'7').contains(&c) {
        let mut value = u32::from(c - b'0');
        for _ in 1..3 {
            match rest.first() {
                Some(&d @ b'0'..=b'7') if value * 8 + u32::from(d - b'0') <= 255 => {
                    value = value * 8 + u32::from(d - b'0');
                    rest = &rest[1..];
                }
                _ => break,
            }
        }
        return (value as u8, rest);
    }
    c = match c {
        b'a' => 7,
        b'b' => 8,
        b'f' => 12,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 11,
        other => other,
    };
    (c, rest)
}

/// The characters of a set definition, in order.
fn expand(mut set: &[u8]) -> impl Iterator<Item = Result<u8, String>> {
    let mut pending: std::collections::VecDeque<u8> = Default::default();
    std::iter::from_fn(move || {
        loop {
            if let Some(c) = pending.pop_front() {
                return Some(Ok(c));
            }
            if set.is_empty() {
                return None;
            }
            if set.len() >= 4
                && set.starts_with(b"[:")
                && let Some(end) = set[2..].windows(2).position(|w| w == b":]")
            {
                let name = &set[2..2 + end];
                let Some(member) = class(name) else {
                    let shown = String::from_utf8_lossy(&set[..end + 4]).into_owned();
                    set = &[];
                    return Some(Err(format!("unknown character class '{shown}'")));
                };
                pending.extend((0..128).filter(|&c| member(c)));
                set = &set[end + 4..];
                continue;
            }
            let start = set;
            let (first, rest) = read_char(set);
            if rest.len() >= 2 && rest[0] == b'-' {
                let (last, after) = read_char(&rest[1..]);
                if last < first {
                    let used = start.len() - after.len();
                    set = &[];
                    return Some(Err(format!(
                        "range '{}' is in reverse order",
                        String::from_utf8_lossy(&start[..used])
                    )));
                }
                pending.extend(first..=last);
                set = after;
                continue;
            }
            set = rest;
            return Some(Ok(first));
        }
    })
}

fn check(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let first = args.str_at(0).unwrap_or_default();
    let mut flags = 0;
    let (set1, set2) = if first.len() > 1 && first[0] == b'-' {
        for &c in &first[1..] {
            match c {
                b'd' => flags |= DELETE,
                b'c' => flags |= COMPLEMENT,
                other => {
                    return Err(format!(
                        "invalid flag '{}' in '{}', only 'c' and 'd' are supported (a set starting with '-' must be written '\\-...')",
                        char::from(other),
                        String::from_utf8_lossy(first)
                    ));
                }
            }
        }
        (args.str_at(1).unwrap_or_default(), args.str_at(2))
    } else if args.str_at(2).is_some() {
        return Err("too many sets, flags must start with '-' (e.g. '-d')".to_string());
    } else {
        (first, args.str_at(1))
    };
    let set2 = set2.unwrap_or_default();
    if flags & DELETE != 0 {
        if !set2.is_empty() {
            return Err("a replacement set is not supported with flag 'd'".to_string());
        }
    } else if set2.is_empty() {
        return Err("a non-empty replacement set is required without flag 'd'".to_string());
    }

    let mut in_set = [false; 256];
    for c in expand(set1) {
        in_set[usize::from(c?)] = true;
    }
    let mut table = [0u8; 256];
    if flags & DELETE != 0 {
        // 1 keeps the byte
        for (c, slot) in table.iter_mut().enumerate() {
            *slot = u8::from(in_set[c] == (flags & COMPLEMENT != 0));
        }
    } else {
        for (c, slot) in table.iter_mut().enumerate() {
            *slot = c as u8;
        }
        let from: Vec<u8> = if flags & COMPLEMENT != 0 {
            (0..=255).filter(|&c| !in_set[usize::from(c)]).collect()
        } else {
            expand(set1).collect::<Result<_, _>>()?
        };
        let mut to = expand(set2);
        let mut last = 0;
        for c in from {
            if let Some(r) = to.next() {
                last = r?;
            }
            table[usize::from(c)] = last;
        }
        for r in to {
            r?;
        }
    }
    *args = vec![Arg::Sint(flags), Arg::Table(Arc::new(table))];
    Ok(())
}

fn run(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let (Some(flags), Some(Arg::Table(table))) = (args.sint_at(0), args.get(1)) else {
        return false;
    };
    let Some(bytes) = smp.data.bytes_mut() else {
        return false;
    };
    if flags & DELETE != 0 {
        bytes.retain(|&c| table[usize::from(c)] != 0);
    } else {
        bytes.iter_mut().for_each(|c| *c = table[usize::from(*c)]);
    }
    smp.flags &= !flag::CONST;
    true
}
