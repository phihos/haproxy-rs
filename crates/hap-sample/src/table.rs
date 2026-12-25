//! What expressions and stick tables share: which values make keys.
//! C: stick_table.c: smp_to_stkey(), stktable_compatible_sample()

use hap_stick::{KeyType, KeyValue, Table};

use crate::sample::{Data, SmpType};

/// The sample type a value has as a key of this type.
pub fn key_sample_type(key_type: KeyType) -> SmpType {
    match key_type {
        KeyType::Integer => SmpType::Sint,
        KeyType::Ip => SmpType::Ipv4,
        KeyType::Ipv6 => SmpType::Ipv6,
        KeyType::Str => SmpType::Str,
        KeyType::Binary => SmpType::Bin,
    }
}

/// Converts `data` to the table's type (`smp_to_stkey`, which also leaves the
/// sample converted) and gives the key, `None` if it cannot be one.
pub fn key_of<'a>(table: &Table, data: &'a mut Data) -> Option<hap_stick::Key<'a>> {
    let key_type = table.settings().key_type;
    if !data.convert(key_sample_type(key_type)) {
        return None;
    }
    let value = match (key_type, &*data) {
        // The low 32 bits of the number.
        (KeyType::Integer, data) => KeyValue::Integer(data.sint() as u32),
        (KeyType::Ip, Data::Ipv4(a)) => KeyValue::Ip(*a),
        (KeyType::Ipv6, Data::Ipv6(a)) => KeyValue::Ipv6(*a),
        (KeyType::Str, data) => KeyValue::Str(data.bytes()),
        (KeyType::Binary, data) => KeyValue::Binary(data.bytes()),
        _ => return None,
    };
    table.key(value)
}
