//! Base64 with the leniencies of the decoders the converters use.

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/// The value of `=` in the reverse tables.
const PAD: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError;

fn encode_with(table: &[u8; 64], data: &[u8], pad: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(table[(bits >> (18 - 6 * i)) as usize & 63]);
        }
        if pad {
            out.extend(std::iter::repeat_n(b'=', 4 - chars));
        }
    }
    out
}

/// `a2base64()`.
pub fn encode(data: &[u8]) -> Vec<u8> {
    encode_with(STANDARD, data, true)
}

/// `a2base64url()`: URL alphabet, no padding.
pub fn encode_url(data: &[u8]) -> Vec<u8> {
    encode_with(URL, data, false)
}

/// The value of each byte in an alphabet, [`NONE`] for those not in it.
const fn reverse(table: &[u8; 64]) -> [u8; 256] {
    let mut values = [NONE; 256];
    let mut i = 0;
    while i < 64 {
        values[table[i] as usize] = i as u8;
        i += 1;
    }
    values
}

const NONE: u8 = 255;
static STANDARD_VALUES: [u8; 256] = reverse(STANDARD);
static URL_VALUES: [u8; 256] = reverse(URL);

fn value(table: &[u8; 256], c: u8, pad: bool) -> Option<u8> {
    if c == b'=' && pad {
        return Some(PAD);
    }
    let found = table[usize::from(c)];
    (found != NONE).then_some(found)
}

fn push_group(out: &mut Vec<u8>, t: [u8; 4], len: usize) {
    let bytes = [
        (t[0] << 2).wrapping_add(t[1] >> 4),
        (t[1] << 4).wrapping_add(t[2] >> 2),
        (t[2] << 6).wrapping_add(t[3]),
    ];
    out.extend_from_slice(&bytes[..len]);
}

/// `base64dec()`: whole groups of four. Like C, a padded group may be followed
/// by further ones.
pub fn decode(text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    if !text.len().is_multiple_of(4) {
        return Err(DecodeError);
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    for group in text.chunks_exact(4) {
        let mut t = [0; 4];
        let mut pads = 0;
        for (i, &c) in group.iter().enumerate() {
            let v = value(&STANDARD_VALUES, c, true).ok_or(DecodeError)?;
            // Padding goes on to the end and does not start the group.
            if pads > 0 && (v != PAD || i < 2) {
                return Err(DecodeError);
            }
            if v == PAD {
                pads += 1;
            }
            t[i] = v;
        }
        // C: "X===" slips through the checks and decodes to nothing.
        push_group(&mut out, t, 3 - pads);
    }
    Ok(out)
}

/// `base64urldec()`: URL alphabet, no padding.
pub fn decode_url(text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let pads = match text.len() % 4 {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => return Err(DecodeError),
    };
    let mut out = Vec::with_capacity((text.len() + pads) / 4 * 3);
    for group in text.chunks(4) {
        let mut t = [PAD; 4];
        for (slot, &c) in t.iter_mut().zip(group) {
            // C: its reverse table also reads '=' as 63.
            *slot = match c {
                b'=' => 63,
                _ => value(&URL_VALUES, c, false).ok_or(DecodeError)?,
            };
        }
        push_group(&mut out, t, 3);
    }
    out.truncate(out.len() - pads);
    Ok(out)
}

/// `s30tob64()`: the low 30 bits as five characters, as in cookie dates.
pub fn encode_30bits(value: u32) -> [u8; 5] {
    std::array::from_fn(|i| STANDARD[(value >> (24 - 6 * i)) as usize & 63])
}

/// `b64tos30()`.
pub fn decode_30bits(text: &[u8]) -> Option<u32> {
    text.get(..5)?.iter().try_fold(0, |v, &c| {
        Some((v << 6) | u32::from(value(&STANDARD_VALUES, c, false)?))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coding() {
        assert_eq!(encode(b""), b"");
        assert_eq!(encode(b"a"), b"YQ==");
        assert_eq!(encode(b"ab"), b"YWI=");
        assert_eq!(encode(b"\xfb\xef\xbe"), b"++++");
        assert_eq!(encode_url(b"\xfb\xef"), b"--8");
        assert_eq!(decode(b"YQ==YWI=").unwrap(), b"aab");
        assert_eq!(decode(b"YQ="), Err(DecodeError));
        assert_eq!(decode(b"Y===").unwrap(), b"");
        assert_eq!(decode(b"===="), Err(DecodeError));
        assert_eq!(decode(b"YW=J"), Err(DecodeError));
        assert_eq!(decode_url(b"--8").unwrap(), b"\xfb\xef");
        assert_eq!(decode_url(b"YQ=").unwrap(), b"a\x0f");
        assert_eq!(decode_url(b"Y"), Err(DecodeError));
    }

    #[test]
    fn thirty_bits() {
        assert_eq!(&encode_30bits(0x3fff_ffff), b"/////");
        assert_eq!(decode_30bits(&encode_30bits(123_456)), Some(123_456));
        assert_eq!(decode_30bits(b"AAAA="), None);
    }
}
