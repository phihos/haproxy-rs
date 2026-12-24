//! Converters for protocol buffers, gRPC, FIX, MQTT and the Forwarded header.
//! Declared only, with the argument checks: `served.rs` has them.
//! C: sample.c, http_ext.c, protobuf.h, fix.h, mqtt.c

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::expr::ParseEnv;
use crate::registry::{Conv, later_conv as conv, spec};
use crate::sample::SmpType as T;
use hap_core::number::{read_uint, str2ui_unchecked};

use super::{c_str, shown};

/// The wire types a field may be read as, in the order of `PBUF_T_*`, which
/// starts at 1.
const PROTOBUF_TYPES: [&str; 15] = [
    "binary", "int32", "uint32", "int64", "uint64", "bool", "enum", "sint32", "sint64", "fixed32",
    "sfixed32", "float", "fixed64", "sfixed64", "double",
];

/// Leaves the number of the type, `binary` by default
/// (`sample_conv_protobuf_check`).
fn check_protobuf(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let kind = match args.str_at(1) {
        None => 1,
        Some(name) => {
            let name = c_str(name);
            // `binary` is only the default, it cannot be given
            let at = PROTOBUF_TYPES
                .iter()
                .skip(1)
                .position(|t| t.as_bytes() == name)
                .ok_or_else(|| format!("Wrong protocol buffer type '{}'", shown(name)))?;
            at as i64 + 2
        }
    };
    args.truncate(1);
    args.push(Arg::Sint(kind));
    Ok(())
}

/// The names of FIX tags that may be given instead of their numbers
/// (`fix_tagid`).
const FIX_TAGS: [(&str, u32); 6] = [
    ("MsgType", 35),
    ("CheckSum", 10),
    ("BodyLength", 9),
    ("TargetCompID", 56),
    ("BeginString", 8),
    ("SenderCompID", 49),
];

fn check_fix_tag(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let text = args.str_at(0).unwrap_or_default();
    let (number, used) = read_uint(text);
    let tag = if used == text.len() && number != 0 {
        Some(number)
    } else {
        FIX_TAGS
            .iter()
            .find(|(name, _)| name.as_bytes().eq_ignore_ascii_case(text))
            .map(|&(_, tag)| tag)
    };
    let tag = tag.ok_or_else(|| format!("Unknown FIX tag name '{}'", shown(c_str(text))))?;
    args[0] = Arg::Sint(tag.into());
    Ok(())
}

/// The MQTT packet types, from `MQTT_CPT_CONNECT` = 1.
const MQTT_TYPES: [&str; 15] = [
    "CONNECT",
    "CONNACK",
    "PUBLISH",
    "PUBACK",
    "PUBREC",
    "PUBREL",
    "PUBCOMP",
    "SUBSCRIBE",
    "SUBACK",
    "UNSUBSCRIBE",
    "UNSUBACK",
    "PINGREQ",
    "PINGRESP",
    "DISCONNECT",
    "AUTH",
];

/// The MQTT fields, from `MQTT_FN_FLAGS` = 1: the first ten by name, those of
/// MQTT 5 by their property number.
const MQTT_FIELDS: [&str; 37] = [
    "flags",
    "reason_code",
    "protocol_name",
    "protocol_version",
    "client_identifier",
    "will_topic",
    "will_payload",
    "username",
    "password",
    "keepalive",
    "1",
    "2",
    "3",
    "8",
    "9",
    "11",
    "17",
    "18",
    "19",
    "21",
    "22",
    "23",
    "24",
    "25",
    "26",
    "28",
    "31",
    "33",
    "34",
    "35",
    "36",
    "37",
    "38",
    "39",
    "40",
    "41",
    "42",
];

/// The fields each packet type has (`mqtt_fields_per_packet`), by name.
const MQTT_PACKET_FIELDS: [&str; 15] = [
    "protocol_name protocol_version flags keepalive 17 33 39 34 25 23 38 21 22 \
     client_identifier 24 1 2 3 8 9 will_topic will_payload username password",
    "flags protocol_version reason_code 17 33 36 37 39 18 34 31 40 41 42 19 26 28 38 21 22",
    "1 2 3 8 9 11 35 38",
    "reason_code 31 38",
    "reason_code 31 38",
    "reason_code 31 38",
    "reason_code 31 38",
    "11 38",
    "31 38",
    "38",
    "31 38",
    "",
    "",
    "reason_code 17 28 31 38",
    "21 22 31 38",
];

/// Leaves the numbers of the packet type and the field
/// (`sample_conv_mqtt_field_value_check`).
fn check_mqtt_field(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let kind = args.str_at(0).unwrap_or_default();
    let field = args.str_at(1).unwrap_or_default();
    // `strl2ui` checks nothing: every byte counts as a digit
    let number = str2ui_unchecked(kind) as i32;
    let id = if (1..=MQTT_TYPES.len() as i32).contains(&number) {
        Some(number as usize)
    } else {
        MQTT_TYPES
            .iter()
            .position(|t| t.as_bytes().eq_ignore_ascii_case(kind))
            .map(|at| at + 1)
    };
    let id = id.ok_or_else(|| format!("Unknown MQTT type '{}'", shown(c_str(kind))))?;
    let fields = MQTT_PACKET_FIELDS[id - 1];
    let found = MQTT_FIELDS
        .iter()
        .position(|f| f.as_bytes().eq_ignore_ascii_case(field))
        .filter(|&at| fields.split(' ').any(|f| f == MQTT_FIELDS[at]));
    let Some(at) = found else {
        return Err(format!(
            "Unknown MQTT field name '{}' for packet type '{}'",
            shown(c_str(field)),
            shown(c_str(kind))
        ));
    };
    args.clear();
    args.push(Arg::Sint(id as i64));
    args.push(Arg::Sint(at as i64 + 1));
    Ok(())
}

const PBUFFNUM_STR_1: Spec = spec(1, &[A::PbufFnum, A::Str]);
const STR_1: Spec = spec(1, &[A::Str]);
const STR_STR_2: Spec = spec(2, &[A::Str, A::Str]);

#[rustfmt::skip]
pub(super) const LATER: &[Conv] = &[
    // src/http_ext.c
    conv("rfc7239_field", STR_1, None, T::Str, T::Str),
    conv("rfc7239_is_valid", NONE, None, T::Str, T::Bool),
    conv("rfc7239_n2nn", NONE, None, T::Str, T::Any),
    conv("rfc7239_n2np", NONE, None, T::Str, T::Any),
    conv("rfc7239_nn", NONE, None, T::Any, T::Str),
    conv("rfc7239_np", NONE, None, T::Any, T::Str),
    // src/sample.c
    conv("fix_is_valid", NONE, None, T::Bin, T::Bool),
    conv("fix_tag_value", STR_1, Some(check_fix_tag), T::Bin, T::Bin),
    conv("mqtt_field_value", STR_STR_2, Some(check_mqtt_field), T::Bin, T::Str),
    conv("mqtt_is_valid", NONE, None, T::Bin, T::Bool),
    conv("protobuf", PBUFFNUM_STR_1, Some(check_protobuf), T::Bin, T::Bin),
    conv("ungrpc", PBUFFNUM_STR_1, Some(check_protobuf), T::Bin, T::Bin),
];
