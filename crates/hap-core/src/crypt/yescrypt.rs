//! scrypt (`$7$`), yescrypt (`$y$`) and gost-yescrypt (`$gy$`): the settings as
//! libxcrypt reads them.
//! C: libxcrypt: alg-yescrypt-common.c: yescrypt_r(), crypt-scrypt.c,
//! crypt-gost-yescrypt.c

use hmac::{Hmac, KeyInit, Mac};
use streebog::{Digest, Streebog256};

use super::kdf::{Cost, Flavour, derive};
use super::{ALPHABET, OUTPUT_SIZE, number, value};

/// The characters of the 32 bytes of a hash.
const HASH_CHARACTERS: usize = 43;

/// The flags of yescrypt's own form as `$y$` writes them: six rounds, four
/// lanes of two words, 12 KiB S-boxes.
const RW: u32 = 47;

/// yescrypt's integers of variable length, at least `min`.
fn variable(text: &mut &[u8], min: u32) -> Option<u32> {
    let mut next = || {
        let (&c, rest) = text.split_first()?;
        *text = rest;
        value(c)
    };
    let first = next()?;
    let (mut start, mut end, mut more, mut bits) = (0u32, 47u32, 0u32, 0u32);
    let mut result = min;
    while first > end {
        result = result.wrapping_add((end + 1 - start) << bits);
        start = end + 1;
        end = start + (62 - end) / 2;
        more += 1;
        bits += 6;
    }
    result = result.wrapping_add((first - start) << bits);
    for _ in 0..more {
        bits -= 6;
        result = result.wrapping_add(next()? << bits);
    }
    Some(result)
}

/// yescrypt's base64 of at most 64 bytes: no left over bits may be set, and no
/// character may stand alone (`decode64`).
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    for group in text.chunks(4) {
        let all = number(group)?;
        let whole = 6 * group.len() / 8;
        if whole == 0 || all >> (8 * whole) != 0 || bytes.len() + whole > 64 {
            return None;
        }
        bytes.extend_from_slice(&all.to_le_bytes()[..whole]);
    }
    Some(bytes)
}

fn encode(out: &mut Vec<u8>, bytes: &[u8]) {
    for group in bytes.chunks(3) {
        let mut all = group
            .iter()
            .rev()
            .fold(0u32, |all, &b| all << 8 | u32::from(b));
        for _ in 0..(8 * group.len()).div_ceil(6) {
            out.push(ALPHABET[(all & 0x3f) as usize]);
            all >>= 6;
        }
    }
}

/// The salt ends at the last `$`, after which the hash of the setting stands.
fn salt_of(text: &[u8]) -> &[u8] {
    match text.iter().rposition(|&c| c == b'$') {
        Some(end) => &text[..end],
        None => text,
    }
}

/// `$y$<flavour><N><r>[<optional parameters>]$<salt>[$<hash>]`: the wanted
/// computation, the salt, and how much of the setting the output repeats.
fn read(setting: &[u8]) -> Option<(Cost, Vec<u8>, usize)> {
    let mut text = setting.strip_prefix(b"$y$")?;
    let flavour = variable(&mut text, 0)?;
    let flavour = match flavour {
        0 => Flavour::Classic,
        1 => Flavour::Worm,
        RW => Flavour::Rw,
        _ => return None,
    };
    let log2_n = variable(&mut text, 1)?;
    let r = variable(&mut text, 1)?;
    let (mut p, mut t) = (1, 0);
    if text.first() != Some(&b'$') {
        let have = variable(&mut text, 1)?;
        if have & 1 != 0 {
            p = variable(&mut text, 2)?;
        }
        if have & 2 != 0 {
            t = variable(&mut text, 1)?;
        }
        // Upgrades and a ROM, neither of which can be used.
        if have & 4 != 0 {
            variable(&mut text, 1)?;
            return None;
        }
        if have & 8 != 0 {
            return None;
        }
    }
    let text = text.strip_prefix(b"$")?;
    let salt = salt_of(text);
    let kept = setting.len() - text.len() + salt.len();
    let cost = Cost {
        flavour,
        log2_n,
        r,
        p,
        t,
    };
    Some((cost, decode(salt)?, kept))
}

/// Whether the whole hash made from `setting` fits the output buffer.
fn fits(setting: &[u8]) -> bool {
    setting.len() + 1 + HASH_CHARACTERS < OUTPUT_SIZE
}

fn finish(prefix: &[u8], hash: &[u8]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    out.push(b'$');
    encode(&mut out, hash);
    out
}

pub(super) fn yescrypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    if !fits(setting) {
        return None;
    }
    let (cost, salt, kept) = read(setting)?;
    let hash = derive(cost, phrase, &salt)?;
    Some(finish(&setting[..kept], &hash))
}

/// `$7$<N><r: 5><p: 5><salt>[$<hash>]`, where the salt is taken as it is.
pub(super) fn scrypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    // Only salt characters up to and including the one after a `$`
    // (`verify_salt`).
    for at in 14..setting.len() {
        let c = setting[at];
        if value(c).is_none() && c != b'$' {
            if setting[at - 1] == b'$' {
                break;
            }
            return None;
        }
    }
    if !fits(setting) {
        return None;
    }
    let cost = Cost {
        flavour: Flavour::Classic,
        log2_n: value(*setting.get(3)?)?,
        r: number(setting.get(4..9)?)?,
        p: number(setting.get(9..14)?)?,
        t: 0,
    };
    let salt = salt_of(&setting[14..]);
    let hash = derive(cost, phrase, salt)?;
    Some(finish(&setting[..14 + salt.len()], &hash))
}

fn hmac(key: &[u8], data: &[u8]) -> Option<[u8; 32]> {
    let mut mac = Hmac::<Streebog256>::new_from_slice(key).ok()?;
    mac.update(data);
    Some(mac.finalize().into_bytes().into())
}

/// yescrypt, its result sealed with the GOST hashes of passphrase and setting.
pub(super) fn gost_yescrypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    if !fits(setting) {
        return None;
    }
    let plain = [b"$y$", setting.strip_prefix(b"$gy$")?].concat();
    let (cost, salt, kept) = read(&plain)?;
    let hash = derive(cost, phrase, &salt)?;
    // What the output repeats of the setting, one byte longer for the `g`.
    let repeated = setting.get(..kept + 1)?;
    // The `$` before the hash is not sealed.
    let sealed = hmac(&Streebog256::digest(phrase), repeated)?;
    let sealed = hmac(&sealed, &hash)?;
    Some(finish(repeated, &sealed))
}
