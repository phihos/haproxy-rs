//! WebSocket handshake keys (RFC 6455).
//! C: h1.c: h1_generate_random_ws_input_key, h1_calculate_ws_output_key

use sha1::{Digest, Sha1};

const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn base64(data: &[u8], out: &mut [u8]) {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (group, quad) in data.chunks(3).zip(out.chunks_mut(4)) {
        let mut bytes = [0; 3];
        bytes[..group.len()].copy_from_slice(group);
        let n = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        for (i, c) in quad.iter_mut().enumerate() {
            *c = if i <= group.len() {
                ALPHABET[(n >> (18 - 6 * i)) as usize & 63]
            } else {
                b'='
            };
        }
    }
}

/// A `Sec-WebSocket-Key` from 16 random bytes.
pub fn key_from_random(random: [u8; 16]) -> [u8; 24] {
    let mut key = [0; 24];
    base64(&random, &mut key);
    key
}

/// The `Sec-WebSocket-Accept` value answering `key`.
pub fn accept_key(key: &[u8; 24]) -> [u8; 28] {
    let mut hash = Sha1::new();
    hash.update(key);
    hash.update(GUID);
    let mut out = [0; 28];
    base64(&hash.finalize(), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_example() {
        assert_eq!(
            &accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_eq!(&key_from_random([0; 16]), b"AAAAAAAAAAAAAAAAAAAAAA==");
    }
}
