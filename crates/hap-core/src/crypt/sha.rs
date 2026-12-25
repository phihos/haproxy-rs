//! SHA-256 and SHA-512 crypt, and NetBSD's iterated HMAC-SHA1.
//! C: libxcrypt: crypt-sha256.c, crypt-sha512.c, crypt-pbkdf1-sha1.c

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use super::{OUTPUT_SIZE, decimal, encode24, rounds, value};

/// Takes `length` bytes of `block` repeated for ever.
fn recycled<D: Digest>(hash: &mut D, block: &[u8], length: usize) {
    for _ in 0..length / block.len() {
        hash.update(block);
    }
    hash.update(&block[..length % block.len()]);
}

/// The settings `[rounds=<n>$]<salt>[$...]` after the prefix, and the digest.
/// Returns what the output starts with and the digest.
fn sha2<D: Digest>(phrase: &[u8], setting: &[u8], prefix: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut salt = setting.strip_prefix(prefix)?;
    let mut count = 5000;
    let mut out = prefix.to_vec();
    if let Some(text) = salt.strip_prefix(b"rounds=") {
        let (rounds, after) = rounds(text)?;
        if !(1000..=999_999_999).contains(&rounds) {
            return None;
        }
        (count, salt) = (rounds, after);
        out.extend_from_slice(format!("rounds={count}$").as_bytes());
    }
    let salt = salt.split(|&c| c == b'$').next().unwrap_or_default();
    let salt = &salt[..salt.len().min(16)];
    out.extend_from_slice(salt);
    out.push(b'$');

    let inner = D::new()
        .chain_update(phrase)
        .chain_update(salt)
        .chain_update(phrase)
        .finalize();
    let mut hash = D::new().chain_update(phrase).chain_update(salt);
    recycled(&mut hash, &inner, phrase.len());
    let mut length = phrase.len();
    while length > 0 {
        hash.update(if length & 1 != 0 { &inner[..] } else { phrase });
        length >>= 1;
    }
    let mut result = hash.finalize();

    let mut p = D::new();
    for _ in 0..phrase.len() {
        p.update(phrase);
    }
    let p = p.finalize();
    let mut s = D::new();
    for _ in 0..16 + usize::from(result[0]) {
        s.update(salt);
    }
    let s = s.finalize();

    for round in 0..count {
        let mut hash = D::new();
        let odd = round & 1 != 0;
        if odd {
            recycled(&mut hash, &p, phrase.len());
        } else {
            hash.update(&result);
        }
        if round % 3 != 0 {
            recycled(&mut hash, &s, salt.len());
        }
        if round % 7 != 0 {
            recycled(&mut hash, &p, phrase.len());
        }
        if odd {
            hash.update(&result);
        } else {
            recycled(&mut hash, &p, phrase.len());
        }
        result = hash.finalize();
    }
    Some((out, result.to_vec()))
}

pub(super) fn sha256(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let (mut out, r) = sha2::<Sha256>(phrase, setting, b"$5$")?;
    // Ten groups, each taking a byte of each third, turning.
    for i in 0..10 {
        let mut three = [i, i + 10, i + 20];
        three.rotate_right(i % 3);
        let [a, b, c] = three;
        encode24(&mut out, r[a], r[b], r[c], 4);
    }
    encode24(&mut out, 0, r[31], r[30], 3);
    Some(out)
}

pub(super) fn sha512(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let (mut out, r) = sha2::<Sha512>(phrase, setting, b"$6$")?;
    for i in 0..21 {
        let mut three = [i, i + 21, i + 42];
        three.rotate_left(i % 3);
        let [a, b, c] = three;
        encode24(&mut out, r[a], r[b], r[c], 4);
    }
    encode24(&mut out, 0, 0, r[63], 2);
    Some(out)
}

/// `$sha1$<iterations>$<salt>`
pub(super) fn sha1(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let text = setting.strip_prefix(b"$sha1$")?;
    // As strtoul() reads: an optional sign, and no digits at all give 0.
    let (negative, unsigned) = match text.first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let (number, mut after) = decimal(unsigned);
    let iterations = match number {
        _ if after.len() == unsigned.len() => {
            after = text;
            0
        }
        Some(number) if negative => number.wrapping_neg(),
        Some(number) => number,
        None => u64::MAX,
    };
    let salt = after.strip_prefix(b"$")?;
    let length = salt.iter().take_while(|&&c| value(c).is_some()).count();
    if length == 0 || !matches!(salt.get(length), None | Some(b'$')) {
        return None;
    }
    let salt = &salt[..length];

    let mut out = format!("$sha1${iterations}$").into_bytes();
    out.extend_from_slice(salt);
    out.push(b'$');
    let key = Hmac::<Sha1>::new_from_slice(phrase).ok()?;
    let turn = |data: &[u8]| key.clone().chain_update(data).finalize().into_bytes();
    let mut digest = turn(&[salt, format!("$sha1${iterations}").as_bytes()].concat());
    for _ in 1..iterations {
        digest = turn(&digest);
    }
    for i in (0..18).step_by(3) {
        encode24(&mut out, digest[i], digest[i + 1], digest[i + 2], 4);
    }
    encode24(&mut out, digest[18], digest[19], digest[0], 4);
    // C: snprintf() ends the string where its buffer of this size ends, and
    // what is written past that is seen only if the salt fitted.
    let fitted = out.len() - 28 < OUTPUT_SIZE;
    if !fitted {
        out.truncate(OUTPUT_SIZE - 1);
    }
    Some(out)
}
