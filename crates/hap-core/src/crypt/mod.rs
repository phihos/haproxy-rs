//! `crypt(3)` as libxcrypt 4.4 computes it, for the passwords of userlists.
//! C: libxcrypt: crypt.c: do_crypt(), get_hashfn(), and `crypt-*.c`
//!
//! Every method of crypt(5) is here: yescrypt, gost-yescrypt, scrypt, bcrypt
//! (`$2a$`, `$2b$`, `$2x$`, `$2y$`), SHA-512, SHA-256, SHA-1, SunMD5, MD5,
//! NT, and DES (traditional, BSDI extended, bigcrypt).

mod bcrypt;
mod des;
mod kdf;
mod md5;
mod sha;
mod yescrypt;

/// The size of libxcrypt's output buffer (`CRYPT_OUTPUT_SIZE`).
const OUTPUT_SIZE: usize = 384;

/// A passphrase as long as this is refused (`CRYPT_MAX_PASSPHRASE_SIZE`).
const MAX_PHRASE: usize = 512;

/// The hash of `phrase` with the method and salt of `setting`, which may be a
/// hash itself. `None` where `crypt()` returns a failure token: nothing may
/// match then.
///
/// Both are C strings: what follows a NUL byte is not part of them.
///
/// The caller compares the result with the whole stored hash, in constant
/// time. A result may be empty, which is never a stored hash.
pub fn crypt(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let (phrase, setting) = (c_string(phrase), c_string(setting));
    // C: check_badsalt_chars()
    let forbidden = |&c: &u8| c <= b' ' || c >= 0x7f || b"!*:;\\".contains(&c);
    if phrase.len() >= MAX_PHRASE || setting.iter().any(forbidden) {
        return None;
    }
    // In the order of libxcrypt's table: a prefix, or the salt of DES.
    let method: fn(&[u8], &[u8]) -> Option<Vec<u8>> = match setting {
        s if s.starts_with(b"$y$") => yescrypt::yescrypt,
        s if s.starts_with(b"$gy$") => yescrypt::gost_yescrypt,
        s if s.starts_with(b"$7$") => yescrypt::scrypt,
        [b'$', b'2', b'b' | b'y' | b'a' | b'x', b'$', ..] => bcrypt::hash,
        s if s.starts_with(b"$6$") => sha::sha512,
        s if s.starts_with(b"$5$") => sha::sha256,
        s if s.starts_with(b"$sha1") => sha::sha1,
        s if s.starts_with(b"$md5") => md5::sunmd5,
        s if s.starts_with(b"$1$") => md5::md5,
        s if s.starts_with(b"$3$") => md5::nt,
        s if s.starts_with(b"_") => des::extended,
        [a, b, ..] if value(*a).is_some() && value(*b).is_some() => des::traditional,
        _ => return None,
    };
    method(phrase, setting)
}

fn c_string(text: &[u8]) -> &[u8] {
    text.split(|&c| c == 0).next().unwrap_or_default()
}

/// The alphabet of the hashes, `./0-9A-Za-z`.
const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// The value of a character of [`ALPHABET`].
fn value(c: u8) -> Option<u32> {
    let value = match c {
        b'.' | b'/' => c - b'.',
        b'0'..=b'9' => c - b'0' + 2,
        b'A'..=b'Z' => c - b'A' + 12,
        b'a'..=b'z' => c - b'a' + 38,
        _ => return None,
    };
    Some(u32::from(value))
}

/// Characters of six bits each, the lowest first.
fn number(text: &[u8]) -> Option<u32> {
    text.iter()
        .rev()
        .try_fold(0, |all, &c| Some(all << 6 | value(c)?))
}

/// Appends `count` characters of the 24 bits `b2 b1 b0`, the lowest first.
fn encode24(out: &mut Vec<u8>, b2: u8, b1: u8, b0: u8, count: usize) {
    let mut bits = u32::from(b2) << 16 | u32::from(b1) << 8 | u32::from(b0);
    for _ in 0..count {
        out.push(ALPHABET[(bits & 0x3f) as usize]);
        bits >>= 6;
    }
}

/// The digits `text` starts with, `None` if they do not fit, and what follows
/// them.
fn decimal(text: &[u8]) -> (Option<u64>, &[u8]) {
    let digits = text.iter().take_while(|c| c.is_ascii_digit()).count();
    let number = text[..digits].iter().try_fold(0u64, |n, &c| {
        n.checked_mul(10)?.checked_add(u64::from(c - b'0'))
    });
    (number, &text[digits..])
}

/// `<n>$`, where `n` must not start with a zero. Returns `n` and what follows
/// the `$`.
fn rounds(text: &[u8]) -> Option<(u64, &[u8])> {
    if !matches!(text.first(), Some(b'1'..=b'9')) {
        return None;
    }
    let (rounds, rest) = decimal(text);
    Some((rounds?, rest.strip_prefix(b"$")?))
}

#[cfg(test)]
mod tests;
