//! The DES based methods. DES is here because the salt of `crypt()` swaps bits
//! inside the cipher, which no crate offers.
//! C: libxcrypt: alg-des.c, crypt-des.c

use super::{ALPHABET, number, value};

#[rustfmt::skip]
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

#[rustfmt::skip]
const KEY_PERM: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2,
    59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39,
    31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
    29, 21, 13, 5, 28, 20, 12, 4,
];

#[rustfmt::skip]
const COMP_PERM: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
    26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

#[rustfmt::skip]
const PBOX: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
];

#[rustfmt::skip]
const SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
        0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
        4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
        15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
        3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
        0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
        13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
        13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
        13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
        1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
        13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
        10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
        3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
        14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
        4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
        11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
        10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
        9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
        4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
        13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
        1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
        6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
        1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
        7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
        2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// S-boxes and the permutation P in one step (`m_sbox`, `psbox`).
const SP: [[u32; 64]; 8] = {
    let mut sp = [[0; 64]; 8];
    let mut at = 0;
    while at < 8 * 64 {
        let (from, input) = (at / 64, at % 64);
        let index = (input & 0x20) | (input & 1) << 4 | (input >> 1) & 0xf;
        let bits = (SBOX[from][index] as u32) << (28 - 4 * from);
        let mut i = 0;
        while i < 32 {
            sp[from][input] |= (bits >> (32 - PBOX[i] as u32) & 1) << (31 - i);
            i += 1;
        }
        at += 1;
    }
    sp
};

/// Bit `i` of the result, counted from the highest of `width`, is bit
/// `from(i)` of `input`, counted from 1 at the highest of `of`.
fn permute(input: u64, of: u32, width: u32, from: impl Fn(u32) -> u32) -> u64 {
    (0..width).fold(0, |out, i| out << 1 | (input >> (of - from(i)) & 1))
}

/// The keys of the sixteen rounds, each as two halves of 24 bits.
type Schedule = [(u32, u32); 16];

fn schedule(key: [u8; 8]) -> Schedule {
    let both = permute(u64::from_be_bytes(key), 64, 56, |i| {
        u32::from(KEY_PERM[i as usize])
    });
    let (mut c, mut d) = (both >> 28, both & 0x0fff_ffff);
    let turn = |half: u64, by: u32| (half << by | half >> (28 - by)) & 0x0fff_ffff;
    std::array::from_fn(|round| {
        let by = if matches!(round, 0 | 1 | 8 | 15) {
            1
        } else {
            2
        };
        (c, d) = (turn(c, by), turn(d, by));
        let chosen = permute(c << 28 | d, 56, 48, |i| u32::from(COMP_PERM[i as usize]));
        ((chosen >> 24) as u32, (chosen & 0x00ff_ffff) as u32)
    })
}

/// The bits of the two halves of the expansion which the salt swaps.
fn salt_bits(salt: u32) -> u32 {
    (0..24).fold(0, |bits, i| bits | (salt >> i & 1) << (23 - i))
}

/// Encrypts `block` `count` times with the salted cipher (`des_crypt_block`).
fn encrypt(keys: &Schedule, salt: u32, block: u64, count: u32) -> u64 {
    let initial = permute(block, 64, 64, |i| u32::from(IP[i as usize]));
    let (mut l, mut r) = ((initial >> 32) as u32, initial as u32);
    for _ in 0..count.max(1) {
        for &(key_left, key_right) in keys {
            let mut left = (r & 0x0000_0001) << 23
                | (r & 0xf800_0000) >> 9
                | (r & 0x1f80_0000) >> 11
                | (r & 0x01f8_0000) >> 13
                | (r & 0x001f_8000) >> 15;
            let mut right = (r & 0x0001_f800) << 7
                | (r & 0x0000_1f80) << 5
                | (r & 0x0000_01f8) << 3
                | (r & 0x0000_001f) << 1
                | (r & 0x8000_0000) >> 31;
            let swap = (left ^ right) & salt;
            left ^= swap ^ key_left;
            right ^= swap ^ key_right;
            let mut f = 0;
            for (i, half) in [left, right].into_iter().enumerate() {
                for j in 0..4 {
                    f |= SP[4 * i + j][(half >> (18 - 6 * j) & 0x3f) as usize];
                }
            }
            f ^= l;
            l = r;
            r = f;
        }
        std::mem::swap(&mut l, &mut r);
    }
    // The inverse of the initial permutation.
    let out = u64::from(l) << 32 | u64::from(r);
    IP.iter().enumerate().fold(0, |all, (i, &from)| {
        all | (out >> (63 - i) & 1) << (64 - u32::from(from))
    })
}

/// The first eight bytes of the passphrase as a key, and what follows them.
fn key_of(phrase: &[u8], mix: u64) -> ([u8; 8], &[u8]) {
    let mut key = mix.to_be_bytes();
    for (byte, &c) in key.iter_mut().zip(phrase) {
        *byte ^= c << 1;
    }
    (key, phrase.get(8..).unwrap_or_default())
}

/// The eleven characters of a block of output.
fn write(out: &mut Vec<u8>, block: u64) {
    let [a, b, c, d, e, f, g, h] = block.to_be_bytes();
    for [x, y, z] in [[a, b, c], [d, e, f], [g, h, 0]] {
        let bits = u32::from(x) << 16 | u32::from(y) << 8 | u32::from(z);
        for i in 0..4 {
            out.push(ALPHABET[(bits >> (18 - 6 * i) & 0x3f) as usize]);
        }
    }
    // Two bytes remained: the last character stands for nothing.
    out.pop();
}

/// Traditional DES, and bigcrypt for a long passphrase with a long setting:
/// both `descrypt` and `bigcrypt` of libxcrypt, which gets such settings
/// first.
pub(super) fn traditional(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let mut salt = number(setting.get(..2)?)?;
    let mut out = setting.get(..2)?.to_vec();
    let blocks = if phrase.len() > 8 && setting.len() > 13 {
        16
    } else {
        1
    };
    let mut rest = phrase;
    for _ in 0..blocks {
        let (key, after) = key_of(rest, 0);
        rest = after;
        let start = out.len();
        write(&mut out, encrypt(&schedule(key), salt_bits(salt), 0, 25));
        if rest.is_empty() {
            break;
        }
        // The next block is salted with the hash of this one.
        salt = value(out[start])? | value(out[start + 1])? << 6;
    }
    Some(out)
}

/// BSDI's `_`, four characters of iteration count and four of salt, with a
/// passphrase of any length.
pub(super) fn extended(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let fields = setting.get(..9)?;
    let count = number(&fields[1..5])?;
    let salt = number(&fields[5..9])?;
    // The passphrase is folded into one key.
    let (key, mut rest) = key_of(phrase, 0);
    let mut keys = schedule(key);
    let mut key = key;
    while !rest.is_empty() {
        let mixed = encrypt(&keys, 0, u64::from_be_bytes(key), 1);
        (key, rest) = key_of(rest, mixed);
        keys = schedule(key);
    }
    let mut out = fields.to_vec();
    write(&mut out, encrypt(&keys, salt_bits(salt), 0, count));
    Some(out)
}
