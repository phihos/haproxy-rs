//! `mqtt_is_valid` and `mqtt_field_value`: MQTT 3.1, 3.1.1 and 5.0 control
//! packets, of which only CONNECT and CONNACK are read.
//! C: mqtt.c, mqtt-t.h, sample.c

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::registry::{Conv, new_conv as conv, spec};
use crate::sample::{Sample, SmpType as T, flag};
use hap_core::msg;
use hap_core::number::str2ui_unchecked;

/// The packet types, from `MQTT_CPT_CONNECT` = 1.
const TYPES: [&str; 15] = [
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

const CONNECT: u8 = 1;
const CONNACK: u8 = 2;
const PUBLISH: u8 = 3;

/// The fields, from `MQTT_FN_FLAGS` = 1: the first ten by name, those of MQTT 5
/// by their property number.
const FIELDS: [&str; 37] = [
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
const PACKET_FIELDS: [&str; 15] = [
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

/// Leaves the number of the packet type and the field
/// (`sample_conv_mqtt_field_value_check`).
fn check_field(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let kind = args.str_at(0).unwrap_or_default();
    let field = args.str_at(1).unwrap_or_default();
    // `strl2ui` checks nothing: every byte counts as a digit
    let number = str2ui_unchecked(kind) as i32;
    let id = if (1..=TYPES.len() as i32).contains(&number) {
        Some(number as usize)
    } else {
        TYPES
            .iter()
            .position(|t| t.as_bytes().eq_ignore_ascii_case(kind))
            .map(|at| at + 1)
    };
    let id = id.ok_or_else(|| msg!("Unknown MQTT type '{}'", kind))?;
    let fields = PACKET_FIELDS[id - 1];
    let found = FIELDS
        .iter()
        .find(|f| f.as_bytes().eq_ignore_ascii_case(field))
        .filter(|&found| fields.split(' ').any(|f| f == *found));
    let Some(&name) = found else {
        return Err(msg!(
            "Unknown MQTT field name '{}' for packet type '{}'",
            field,
            kind
        ));
    };
    args.clear();
    args.push(Arg::Sint(id as i64));
    args.push(Arg::Str(name.into()));
    Ok(())
}

const STR_STR_2: Spec = spec(2, &[A::Str, A::Str]);

pub(super) const TABLE: &[Conv] = &[
    conv(
        "mqtt_field_value",
        STR_STR_2,
        Some(check_field),
        T::Bin,
        T::Str,
        field_value,
    ),
    conv("mqtt_is_valid", NONE, None, T::Bin, T::Bool, is_valid),
];

/// Why a packet was not read.
#[derive(Debug, PartialEq, Eq)]
enum Error {
    Invalid,
    NeedMore,
}

/// What is left of a packet. Every read takes from its front.
#[derive(Clone, Copy)]
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(Error::Invalid)?;
        self.0 = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }

    /// An integer of `len` bytes, the highest first.
    fn int(&mut self, len: usize) -> Result<u32, Error> {
        let bytes = self.bytes(len)?;
        Ok(bytes.iter().fold(0, |v, &b| v << 8 | u32::from(b)))
    }

    /// Two bytes of length and that much.
    fn string(&mut self) -> Result<&'a [u8], Error> {
        let len = self.int(2)?;
        self.bytes(len as usize)
    }

    /// An integer of seven bits a byte, at most four bytes
    /// (`mqtt_read_varint`).
    fn varint(&mut self) -> Result<u32, Error> {
        let mut value = 0;
        for at in 0..4 {
            let Ok(byte) = self.byte() else {
                return Ok(value);
            };
            value |= u32::from(byte & 127) << (7 * at);
            if byte <= 127 {
                return Ok(value);
            }
        }
        Err(Error::Invalid)
    }

    /// The properties of a version 5 packet, which start with their length.
    fn properties(&mut self) -> Result<Reader<'a>, Error> {
        let len = self.varint()?;
        Ok(Reader(self.bytes(len as usize)?))
    }
}

/// The value of a field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Value<'a> {
    /// The packet has no such field, or an empty one.
    #[default]
    Missing,
    Number(u32),
    Text(&'a [u8]),
}

/// The fields of a packet, by their number less one.
struct Packet<'a> {
    kind: u8,
    fields: [Value<'a>; FIELDS.len()],
}

fn index(name: &str) -> usize {
    FIELDS.iter().position(|&f| f == name).unwrap_or_default()
}

impl<'a> Packet<'a> {
    fn set_number(&mut self, name: &str, number: u32) {
        self.fields[index(name)] = Value::Number(number);
    }

    fn set_text(&mut self, name: &str, text: &'a [u8]) {
        if !text.is_empty() {
            self.fields[index(name)] = Value::Text(text);
        }
    }
}

/// How a property is encoded and what it may hold.
#[derive(Clone, Copy)]
enum Kind {
    /// A number of so many bytes.
    Int(usize),
    /// A byte that is 0 or 1.
    Flag,
    /// A number that must not be 0.
    Positive(usize),
    Text,
    /// A text that must not be empty.
    Name,
    /// A name and a value, which may come again. Nothing reads them.
    Pair,
}

/// Which list of properties is being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    Connect,
    Will,
    Connack,
}

fn property(list: List, id: u8) -> Option<(Kind, &'static str)> {
    use Kind::{Flag, Int, Name, Pair, Positive, Text};
    use List::{Connack, Connect, Will};
    Some(match (list, id) {
        (_, 0x26) => (Pair, "38"),
        (Connect | Connack, 0x11) => (Int(4), "17"),
        (Connect | Connack, 0x21) => (Positive(2), "33"),
        (Connect | Connack, 0x27) => (Positive(4), "39"),
        (Connect | Connack, 0x22) => (Int(2), "34"),
        (Connect | Connack, 0x15) => (Text, "21"),
        (Connect | Connack, 0x16) => (Text, "22"),
        (Connect, 0x19) => (Flag, "25"),
        (Connect, 0x17) => (Flag, "23"),
        (Will, 0x18) => (Int(4), "24"),
        (Will, 0x01) => (Flag, "1"),
        (Will, 0x02) => (Int(4), "2"),
        (Will, 0x03) => (Text, "3"),
        (Will, 0x08) => (Text, "8"),
        (Will, 0x09) => (Text, "9"),
        (Connack, 0x24) => (Flag, "36"),
        (Connack, 0x25) => (Flag, "37"),
        (Connack, 0x12) => (Name, "18"),
        (Connack, 0x1f) => (Text, "31"),
        (Connack, 0x28) => (Flag, "40"),
        (Connack, 0x29) => (Flag, "41"),
        (Connack, 0x2a) => (Flag, "42"),
        (Connack, 0x13) => (Int(2), "19"),
        (Connack, 0x1a) => (Text, "26"),
        (Connack, 0x1c) => (Text, "28"),
        _ => return None,
    })
}

/// Reads the properties of `list`, each at most once, and gives the fields of
/// the absent numbers their 0.
fn read_properties<'a>(
    list: List,
    from: &mut Reader<'a>,
    packet: &mut Packet<'a>,
) -> Result<(), Error> {
    let mut properties = from.properties()?;
    // one bit for each identifier seen
    let mut seen = 0u64;
    for id in 0..=0x2a {
        if let Some((Kind::Int(_) | Kind::Flag | Kind::Positive(_), name)) = property(list, id) {
            packet.set_number(name, 0);
        }
    }
    while !properties.0.is_empty() {
        let id = properties.byte()?;
        let (kind, name) = property(list, id).ok_or(Error::Invalid)?;
        if !matches!(kind, Kind::Pair) {
            if seen & (1 << id) != 0 {
                return Err(Error::Invalid);
            }
            seen |= 1 << id;
        }
        match kind {
            Kind::Int(len) => packet.set_number(name, properties.int(len)?),
            Kind::Flag => {
                let value = properties.byte()?;
                if value > 1 {
                    return Err(Error::Invalid);
                }
                packet.set_number(name, value.into());
            }
            Kind::Positive(len) => {
                let value = properties.int(len)?;
                if value == 0 {
                    return Err(Error::Invalid);
                }
                packet.set_number(name, value);
            }
            Kind::Text => packet.set_text(name, properties.string()?),
            Kind::Name => {
                let text = properties.string()?;
                if text.is_empty() {
                    return Err(Error::Invalid);
                }
                packet.set_text(name, text);
            }
            Kind::Pair => {
                properties.string()?;
                properties.string()?;
            }
        }
    }
    Ok(())
}

/// `mqtt_parse_connect()`, `data` being all that follows the remaining length.
fn read_connect<'a>(data: &mut Reader<'a>, packet: &mut Packet<'a>) -> Result<(), Error> {
    let protocol = data.string()?;
    if !protocol.eq_ignore_ascii_case(b"MQTT") && !protocol.eq_ignore_ascii_case(b"MQIsdp") {
        return Err(Error::Invalid);
    }
    packet.set_text("protocol_name", protocol);
    let version = data.byte()?;
    if !(3..=5).contains(&version) {
        return Err(Error::Invalid);
    }
    packet.set_number("protocol_version", version.into());
    let flags = data.byte()?;
    let will = flags & 0x04 != 0;
    let reserved = flags & 0x01 != 0;
    let will_options_alone = !will && flags & 0x38 != 0;
    let bad_qos = flags & 0x18 == 0x18;
    let password_alone = version == 4 && flags & 0xc0 == 0x40;
    if reserved || will_options_alone || bad_qos || password_alone {
        return Err(Error::Invalid);
    }
    packet.set_number("flags", flags.into());
    let keepalive = data.int(2)?;
    packet.set_number("keepalive", keepalive);
    let v5 = version == 5;
    if v5 {
        read_properties(List::Connect, data, packet)?;
    }
    if packet.fields[index("21")] == Value::Missing && packet.fields[index("22")] != Value::Missing
    {
        return Err(Error::Invalid);
    }
    let client = data.string()?;
    packet.set_text("client_identifier", client);
    if v5 && will {
        read_properties(List::Will, data, packet)?;
    }
    let payload: &[(bool, &str)] = &[
        (will, "will_topic"),
        (will, "will_payload"),
        (flags & 0x80 != 0, "username"),
        (flags & 0x40 != 0, "password"),
    ];
    for &(there, name) in payload {
        if there {
            let text = data.string()?;
            packet.set_text(name, text);
        }
    }
    Ok(())
}

/// `mqtt_parse_connack()`
fn read_connack<'a>(data: &mut Reader<'a>, packet: &mut Packet<'a>) -> Result<(), Error> {
    let v5 = data.0.len() != 2;
    packet.set_number("protocol_version", if v5 { 5 } else { 4 });
    let flags = data.byte()?;
    if flags & 0xfe != 0 {
        return Err(Error::Invalid);
    }
    packet.set_number("flags", flags.into());
    let reason = data.byte()?;
    packet.set_number("reason_code", reason.into());
    if v5 {
        read_properties(List::Connack, data, packet)
    } else if reason > 5 {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}

/// `mqtt_validate_message()`
fn read(message: &[u8]) -> Result<Packet<'_>, Error> {
    if message.len() < 2 {
        return Err(Error::NeedMore);
    }
    let mut data = Reader(message);
    let first = data.byte()?;
    let (kind, flags) = (first >> 4, first & 0x0f);
    // PUBREL, SUBSCRIBE and UNSUBSCRIBE have one flag that must be set.
    let wanted = if matches!(kind, 6 | 8 | 10) { 2 } else { 0 };
    if kind == 0 || (kind != PUBLISH && flags != wanted) {
        return Err(Error::Invalid);
    }
    let remaining = data.varint()? as usize;
    if data.0.len() < remaining {
        return Err(Error::NeedMore);
    }
    let mut packet = Packet {
        kind,
        fields: [Value::Missing; FIELDS.len()],
    };
    let all = data.0.len();
    match kind {
        CONNECT => read_connect(&mut data, &mut packet)?,
        CONNACK => read_connack(&mut data, &mut packet)?,
        _ => return Err(Error::Invalid),
    }
    // exactly the announced length must be used
    if all - data.0.len() != remaining {
        return Err(Error::Invalid);
    }
    Ok(packet)
}

fn is_valid(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.flags &= !flag::MAY_CHANGE;
    let valid = match read(smp.data.bytes()) {
        Ok(_) => true,
        Err(Error::Invalid) => false,
        Err(Error::NeedMore) => {
            smp.flags |= flag::MAY_CHANGE;
            return false;
        }
    };
    smp.set_bool(valid);
    true
}

/// The value stays of the type the input had, although the keyword says
/// `str`.
fn field_value(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    smp.flags &= !flag::MAY_CHANGE;
    let (Some(kind), Some(name)) = (args.sint_at(0), args.str_at(1)) else {
        return false;
    };
    let value = match read(smp.data.bytes()) {
        Ok(packet) if i64::from(packet.kind) == kind => {
            let at = FIELDS.iter().position(|f| f.as_bytes() == name);
            match at.map(|at| packet.fields[at]) {
                Some(Value::Text(text)) => text.to_vec(),
                Some(Value::Number(number)) => number.to_string().into_bytes(),
                _ => return false,
            }
        }
        Ok(_) | Err(Error::Invalid) => return false,
        Err(Error::NeedMore) => {
            smp.flags |= flag::MAY_CHANGE;
            return false;
        }
    };
    if let Some(bytes) = smp.data.bytes_mut() {
        *bytes = value;
    }
    smp.flags |= flag::CONST;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field<'a>(message: &'a [u8], name: &str) -> Value<'a> {
        read(message).map_or(Value::Missing, |p| p.fields[index(name)])
    }

    #[test]
    fn connect_and_connack() {
        let connect = b"\x10\x0e\x00\x04MQTT\x04\x02\x00\x3c\x00\x02id";
        assert_eq!(field(connect, "client_identifier"), Value::Text(b"id"));
        assert_eq!(field(connect, "keepalive"), Value::Number(60));
        assert_eq!(field(connect, "username"), Value::Missing);
        assert_eq!(read(&connect[..15]).err(), Some(Error::NeedMore));
        assert_eq!(read(b"\x10\x00").err(), Some(Error::Invalid));
        assert_eq!(field(b"\x20\x02\x00\x05", "reason_code"), Value::Number(5));
        assert_eq!(read(b"\x20\x02\x00\x06").err(), Some(Error::Invalid));
    }
}
