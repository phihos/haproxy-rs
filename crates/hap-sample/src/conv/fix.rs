//! `fix_is_valid` and `fix_tag_value`: messages of the Financial Information
//! eXchange protocol, `tag=value` pairs that each end in the byte 1.
//! C: fix.c, fix.h, sample.c

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::registry::{Conv, new_conv as conv, spec};
use crate::sample::{Sample, SmpType as T, flag};
use hap_core::msg;
use hap_core::number::read_uint;

const DELIMITER: u8 = 1;
const BEGIN_STRING: u32 = 8;
const BODY_LENGTH: u32 = 9;
const CHECKSUM: u32 = 10;
const MSG_TYPE: u32 = 35;
/// Nothing shorter is a whole message.
const MIN_SIZE: usize = 26;

/// The names of tags that may be given instead of their numbers
/// (`fix_tagid`).
const TAGS: [(&str, u32); 6] = [
    ("MsgType", MSG_TYPE),
    ("CheckSum", CHECKSUM),
    ("BodyLength", BODY_LENGTH),
    ("TargetCompID", 56),
    ("BeginString", BEGIN_STRING),
    ("SenderCompID", 49),
];

/// The known versions and the highest tag of each.
const VERSIONS: [(&str, u32); 6] = [
    ("FIX.4.0", 140),
    ("FIX.4.1", 211),
    ("FIX.4.2", 446),
    ("FIX.4.3", 659),
    ("FIX.4.4", 956),
    ("FIXT.1.1", 1621),
];

/// A text that is nothing but a number above 0 (`fix_check_id`).
fn number(text: &[u8]) -> Option<u32> {
    let (number, used) = read_uint(text);
    (used == text.len() && number != 0).then_some(number)
}

fn check_tag(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let text = args.str_at(0).unwrap_or_default();
    let tag = number(text).or_else(|| {
        TAGS.iter()
            .find(|(name, _)| name.as_bytes().eq_ignore_ascii_case(text))
            .map(|&(_, tag)| tag)
    });
    let tag = tag.ok_or_else(|| msg!("Unknown FIX tag name '{}'", text))?;
    args[0] = Arg::Sint(tag.into());
    Ok(())
}

const STR_1: Spec = spec(1, &[A::Str]);

pub(super) const TABLE: &[Conv] = &[
    conv("fix_is_valid", NONE, None, T::Bin, T::Bool, is_valid),
    conv(
        "fix_tag_value",
        STR_1,
        Some(check_tag),
        T::Bin,
        T::Bin,
        tag_value,
    ),
];

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Valid,
    Invalid,
    NeedMore,
}

/// The first pair of `text`: the tag, the value and what follows its
/// delimiter. Nothing if the delimiter after a `=` has not come.
fn pair(text: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let equals = text.iter().position(|&c| c == b'=')?;
    let end = equals + text[equals..].iter().position(|&c| c == DELIMITER)?;
    Some((&text[..equals], &text[equals + 1..end], &text[end + 1..]))
}

/// The number as `strl2ui()` reads it.
fn unchecked_number(text: &[u8]) -> u32 {
    text.iter().fold(0u32, |v, &c| {
        v.wrapping_mul(10)
            .wrapping_sub(u32::from(b'0'))
            .wrapping_add(u32::from(c))
    })
}

/// `fix_validate_message()`: the version, the length of the body and the type
/// come first, the checksum of everything before it last.
fn validate(message: &[u8]) -> Verdict {
    use Verdict::{Invalid, NeedMore, Valid};
    if message.len() < MIN_SIZE {
        return NeedMore;
    }
    let mut rest = message;
    let mut highest = u32::MAX;
    let mut checksum = 0u8;
    let mut count = 0usize;
    let mut body_length = 0;
    // where the body starts
    let mut body = None;
    while !rest.is_empty() {
        let Some((tag, value, after)) = pair(rest) else {
            return NeedMore;
        };
        if tag.is_empty() {
            return Invalid;
        }
        let Some(id) = number(tag).filter(|&id| id <= highest || (10000..=19999).contains(&id))
        else {
            return Invalid;
        };
        count += 1;
        match count {
            1 => {
                if id != BEGIN_STRING {
                    return Invalid;
                }
                let Some(&(_, max)) = VERSIONS.iter().find(|(name, _)| name.as_bytes() == value)
                else {
                    return Invalid;
                };
                highest = max;
            }
            2 => {
                if id != BODY_LENGTH {
                    return Invalid;
                }
                let (length, used) = read_uint(value);
                if used != value.len() || length == 0 {
                    return Invalid;
                }
                body_length = length;
                body = Some(message.len() - after.len());
            }
            3 => {
                if id != MSG_TYPE {
                    return Invalid;
                }
            }
            _ if id == CHECKSUM => {
                let at = message.len() - rest.len();
                let fits = body.is_some_and(|start| at - start == body_length as usize);
                let sum_fits = value.len() == 3 && u32::from(checksum) == unchecked_number(value);
                return if fits && sum_fits { Valid } else { Invalid };
            }
            _ => {}
        }
        checksum = rest[..rest.len() - after.len()]
            .iter()
            .fold(checksum, |sum, &c| sum.wrapping_add(c));
        rest = after;
    }
    if body.is_some() { NeedMore } else { Invalid }
}

/// What looking for a tag gave.
#[derive(Debug, PartialEq, Eq)]
enum Lookup<'a> {
    Value(&'a [u8]),
    NeedMore,
    NotFound,
}

/// `fix_tag_value()`
fn find(message: &[u8], tag: u32) -> Lookup<'_> {
    let mut rest = message;
    while !rest.is_empty() {
        let Some((name, value, after)) = pair(rest) else {
            break;
        };
        let Some(id) = number(name) else {
            return Lookup::NotFound;
        };
        if id == tag {
            return Lookup::Value(value);
        }
        // the last one of a message
        if id == CHECKSUM {
            return Lookup::NotFound;
        }
        rest = after;
    }
    Lookup::NeedMore
}

fn is_valid(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.flags &= !flag::MAY_CHANGE;
    let valid = match validate(smp.data.bytes()) {
        Verdict::Valid => true,
        Verdict::Invalid => false,
        Verdict::NeedMore => {
            smp.flags |= flag::MAY_CHANGE;
            return false;
        }
    };
    smp.set_bool(valid);
    true
}

fn tag_value(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.flags &= !flag::MAY_CHANGE;
    let Some(tag) = args.sint_at(0) else {
        return false;
    };
    let message = smp.data.bytes();
    let (start, len) = match find(message, tag as u32) {
        Lookup::Value([]) | Lookup::NeedMore => {
            smp.flags |= flag::MAY_CHANGE;
            return false;
        }
        Lookup::NotFound => return false,
        Lookup::Value(value) => (value.as_ptr().addr() - message.as_ptr().addr(), value.len()),
    };
    if let Some(bytes) = smp.data.bytes_mut() {
        bytes.truncate(start + len);
        bytes.drain(..start);
    }
    smp.flags |= flag::CONST;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(text: &str) -> Vec<u8> {
        text.replace('|', "\x01").into_bytes()
    }

    #[test]
    fn whole_and_partial_messages() {
        let logon = message("8=FIX.4.4|9=5|35=A|10=180|");
        assert_eq!(validate(&logon), Verdict::Valid);
        assert_eq!(validate(&logon[..25]), Verdict::NeedMore);
        assert_eq!(
            validate(&message("8=FIX.4.4|9=5|35=A|10=181|")),
            Verdict::Invalid
        );
        assert_eq!(
            validate(&message("8=FIX.4.4|9=50|35=A|58=abc|")),
            Verdict::NeedMore
        );
        // tags above the highest of the version
        assert_eq!(
            validate(&message("8=FIX.4.0|9=50|35=A|141=a|")),
            Verdict::Invalid
        );
        assert_eq!(find(&logon, 35), Lookup::Value(b"A"));
        assert_eq!(find(&logon, 99), Lookup::NotFound);
        assert_eq!(find(&logon[..12], 9), Lookup::NeedMore);
    }
}
