//! Huffman decoding of HPACK strings (RFC 7541 appendix B). C never writes
//! Huffman strings, so there is no encoder.
//! C: hpack-huff.c: huff_dec

/// Code length of each byte and of the end-of-string symbol. The code is
/// canonical, so the codes follow from the lengths.
const LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

const MIN_LEN: usize = 5;
const MAX_LEN: usize = 30;
const EOS: u16 = 256;

/// The symbols sorted by code, and per code length the first code, the number
/// of codes and where they start in `symbols`.
struct Code {
    symbols: [u16; 257],
    first: [u32; MAX_LEN + 1],
    count: [u32; MAX_LEN + 1],
    start: [u32; MAX_LEN + 1],
}

const CODE: Code = build();

const fn build() -> Code {
    let mut c = Code {
        symbols: [0; 257],
        first: [0; MAX_LEN + 1],
        count: [0; MAX_LEN + 1],
        start: [0; MAX_LEN + 1],
    };
    let (mut len, mut code, mut at) = (1, 0u32, 0u32);
    while len <= MAX_LEN {
        code <<= 1;
        c.first[len] = code;
        c.start[len] = at;
        let mut symbol = 0;
        while symbol < 257 {
            if LENGTHS[symbol] as usize == len {
                c.symbols[at as usize] = symbol as u16;
                at += 1;
                code += 1;
                c.count[len] += 1;
            }
            symbol += 1;
        }
        len += 1;
    }
    c
}

/// The symbol whose code starts the window, and the code's length.
fn lookup(window: u32) -> (u16, u32) {
    for len in MIN_LEN..=MAX_LEN {
        let index = (window >> (32 - len)).wrapping_sub(CODE.first[len]);
        if index < CODE.count[len] {
            return (CODE.symbols[(CODE.start[len] + index) as usize], len as u32);
        }
    }
    // the code is complete, so this is not reached
    (EOS, MAX_LEN as u32)
}

/// The 32 bits from bit `at` on, zeros after the end.
fn window(input: &[u8], at: usize) -> u32 {
    let mut bytes = [0; 8];
    let tail = input.get(at / 8..).unwrap_or_default();
    let n = tail.len().min(5);
    bytes[..n].copy_from_slice(&tail[..n]);
    (u64::from_be_bytes(bytes) >> (32 - at % 8)) as u32
}

/// The string is not a valid Huffman string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadString;

/// Decodes at most `max` bytes. As in C, what follows once `max` is reached is
/// only checked roughly: no more than 7 bits may remain, and the check for the
/// padding then looks at the last code.
pub fn decode(input: &[u8], max: usize) -> Result<Vec<u8>, BadString> {
    let mut out = Vec::with_capacity(max.min(input.len() * 8 / MIN_LEN));
    let bits = input.len() * 8;
    let (mut at, mut last) = (0, 0);
    while at < bits && out.len() < max {
        last = window(input, at);
        let (mut symbol, len) = lookup(last);
        // C only knows the three other 30 bit codes (LF, CR and SYN) if two
        // zero bits follow; anything else it takes for the end of string
        if len == 30 && last & 3 != 0 {
            symbol = EOS;
        }
        if symbol == EOS || len as usize > bits - at {
            break;
        }
        at += len as usize;
        out.push(symbol as u8);
    }
    let left = bits - at;
    if left > 0 {
        if left > 7 {
            return Err(BadString);
        }
        let mask = !0u32 << (32 - left);
        if last & mask != mask {
            return Err(BadString);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_rfc_examples() {
        let coded = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(decode(&coded, 100).as_deref(), Ok(&b"www.example.com"[..]));
        assert_eq!(
            decode(&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf], 100).as_deref(),
            Ok(&b"no-cache"[..])
        );
    }

    #[test]
    fn thirty_bit_codes_need_two_zeros_after_them() {
        // LF, '0' (00000) and padding
        let line = [0xff, 0xff, 0xff, 0xf0, 0x1f];
        assert_eq!(decode(&line, 9).as_deref(), Ok(&b"\n0"[..]));
        // LF followed by 'a' (00011), or by nothing but padding
        assert_eq!(
            decode(&[0xff, 0xff, 0xff, 0xf0, 0x7f], 9),
            Ok(b"\na".to_vec())
        );
        assert_eq!(decode(&[0xff, 0xff, 0xff, 0xf3], 9), Err(BadString));
    }

    #[test]
    fn padding_and_room() {
        assert_eq!(decode(&[], 0), Ok(Vec::new()));
        // 'a' and three one bits
        assert_eq!(decode(&[0x1f], 10).as_deref(), Ok(&b"a"[..]));
        assert_eq!(decode(&[0x18], 10), Err(BadString));
        assert_eq!(decode(&[0xff], 10), Err(BadString));
        assert_eq!(decode(&[0xff, 0xff, 0xff, 0xfc], 10), Err(BadString));
        // no room: the padding check sees the code of 'a', not the padding
        assert_eq!(decode(&[0x1f], 1), Err(BadString));
        assert_eq!(decode(&[0x1f], 0), Err(BadString));
    }
}
