//! The variable length integers of RFC 9000 16 (`quic_enc.h`), not those of
//! the peers protocol.

/// The largest value.
pub const MAX: u64 = (1 << 62) - 1;

/// The bytes of the shortest encoding, 0 when `value` has none
/// (`quic_int_getsize()`).
pub fn size(value: u64) -> usize {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        0x4000_0000..=MAX => 8,
        _ => 0,
    }
}

/// Takes an integer from the front of `data`; `None` when it ends early. Any
/// of the four lengths is accepted for any value.
pub fn get(data: &mut &[u8]) -> Option<u64> {
    let first = *data.first()?;
    let (bytes, rest) = data.split_at_checked(1 << (first >> 6))?;
    *data = rest;
    Some(
        bytes
            .iter()
            .skip(1)
            .fold(u64::from(first & 0x3f), |v, &b| (v << 8) | u64::from(b)),
    )
}

/// Takes a length and that many bytes.
pub fn get_bytes<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::try_from(get(data)?).ok()?;
    let (bytes, rest) = data.split_at_checked(length)?;
    *data = rest;
    Some(bytes)
}

/// Appends the shortest encoding of `value`, which is at most [`MAX`]: the
/// values that are sent come from our own counters and limits, and a larger
/// one is cut to [`MAX`].
pub fn put(out: &mut Vec<u8>, value: u64) {
    let value = value.min(MAX);
    // One arm a length: a copy of a known size needs no call of `memcpy`.
    match size(value) {
        1 => out.push(value as u8),
        2 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Appends a length and the bytes.
pub fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// The largest length which fits with its own length field into `room`, 0 when
/// none does (`quic_int_cap_length()`).
pub fn cap_length(room: usize) -> usize {
    let field = size(room as u64);
    if room <= field {
        return 0;
    }
    if field == size((room - field) as u64) {
        return room - field;
    }
    let half = field / 2;
    let largest = match half {
        1 => 0x3f,
        2 => 0x3fff,
        _ => 0x3fff_ffff,
    };
    largest.min(room - half)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_examples_of_the_rfc() {
        for (bytes, value) in [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c][..],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
        ] {
            let mut data = bytes;
            assert_eq!(get(&mut data), Some(value));
            assert!(data.is_empty());
            let mut out = Vec::new();
            put(&mut out, value);
            assert_eq!(out, bytes);
            assert_eq!(get(&mut &bytes[..bytes.len() - 1]), None);
        }
        assert_eq!(get(&mut &[0x40, 0x25][..]), Some(37));
    }

    #[test]
    fn each_length_comes_back() {
        for value in [0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, MAX] {
            let mut out = vec![0xff];
            put(&mut out, value);
            assert_eq!(out.len(), 1 + size(value), "{value}");
            let mut data = &out[1..];
            assert_eq!(get(&mut data), Some(value));
            assert!(data.is_empty());
        }
    }

    #[test]
    fn lengths_that_fit() {
        for (room, length) in [
            (0, 0),
            (1, 0),
            (64, 63),
            (65, 63),
            (66, 64),
            (16383, 16381),
            (16384, 16382),
            (16386, 16383),
            (16388, 16384),
        ] {
            assert_eq!(cap_length(room), length, "{room}");
        }
    }
}
