//! What libxcrypt's `crypt(3)` accepts as a hash: all that reading the
//! configuration needs of it. Verifying passwords is left to the part that
//! will serve authentication.
//! C: libxcrypt 4.4: crypt.c and the `crypt-*.c` of each method

/// The size of libxcrypt's output buffer (`CRYPT_OUTPUT_SIZE`).
const OUTPUT_SIZE: usize = 384;

/// `None` if `crypt()` would refuse `setting`, otherwise about how many
/// milliseconds it takes to hash with it.
///
/// C measures the time. The estimate made here from the cost written in the
/// setting, with what the reference takes on a current x86-64 server, is
/// temporary: the work item `auth-crypt` implements the hashes and measures.
pub(super) fn check(setting: &[u8]) -> Option<u64> {
    let forbidden = |&c: &u8| c <= b' ' || c >= 0x7f || b"!*:;\\".contains(&c);
    if setting.iter().any(forbidden) {
        return None;
    }
    let cost: u64 = if setting.starts_with(b"$1$") || setting.starts_with(b"$3$") {
        0
    } else if let Some(rest) = setting.strip_prefix(b"$5$") {
        sha2(rest)? * 344
    } else if let Some(rest) = setting.strip_prefix(b"$6$") {
        sha2(rest)? * 440
    } else if let Some(rest) = setting.strip_prefix(b"$sha1$") {
        sha1(rest)?.saturating_mul(1150)
    } else if let Some(rest) = setting.strip_prefix(b"$md5") {
        sunmd5(rest)? * 1500
    } else if setting.starts_with(b"$2") {
        (1u64 << bcrypt(setting)?) * 64_000
    } else if setting.starts_with(b"$y$") {
        yescrypt(setting)?
    } else if setting.starts_with(b"$gy$") {
        yescrypt(&[b"$y$", &setting[4..]].concat()).filter(|_| fits(setting))?
    } else if setting.starts_with(b"$7$") {
        scrypt(setting)?
    } else if setting.starts_with(b"$") {
        return None;
    } else if setting.starts_with(b"_") {
        // `_`, four characters of iteration count and four of salt.
        let fields = setting.get(1..9)?;
        let count = number(fields.get(..4)?)?;
        number(fields.get(4..)?)?;
        u64::from(count) * 170
    } else {
        // DES: two characters of salt.
        number(setting.get(..2)?)?;
        0
    };
    // The costs above are in nanoseconds.
    Some(cost / 1_000_000)
}

/// The value of a character of the alphabet `./0-9A-Za-z`.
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

/// The digits `text` starts with, saturating, and what follows them.
fn decimal(text: &[u8]) -> (u64, &[u8]) {
    let digits = text.iter().take_while(|c| c.is_ascii_digit()).count();
    let number = text[..digits].iter().fold(0u64, |n, &c| {
        n.saturating_mul(10).saturating_add(u64::from(c - b'0'))
    });
    (number, &text[digits..])
}

/// `rounds=<n>$`, which must not start with a zero. Returns `n`.
fn rounds(text: &[u8]) -> Option<(u64, &[u8])> {
    if !matches!(text.first(), Some(b'1'..=b'9')) {
        return None;
    }
    let (rounds, rest) = decimal(text);
    Some((rounds, rest.strip_prefix(b"$")?))
}

/// The rounds of a SHA-256 or SHA-512 setting.
fn sha2(rest: &[u8]) -> Option<u64> {
    let Some(text) = rest.strip_prefix(b"rounds=") else {
        return Some(5000);
    };
    let (rounds, _) = rounds(text)?;
    (1000..=999_999_999).contains(&rounds).then_some(rounds)
}

/// `$sha1$<iterations>$<salt>`
fn sha1(text: &[u8]) -> Option<u64> {
    // As strtoul() reads: an optional sign, and no digits at all give 0.
    let (negative, unsigned) = match text.first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let (mut iterations, mut after) = decimal(unsigned);
    if after.len() == unsigned.len() {
        after = text;
    } else if negative {
        iterations = iterations.wrapping_neg();
    }
    let salt = after.strip_prefix(b"$")?;
    let end = salt.iter().position(|&c| value(c).is_none());
    let ok = match end {
        None => !salt.is_empty(),
        Some(end) => end > 0 && salt[end] == b'$',
    };
    ok.then_some(iterations)
}

/// Sun's MD5: returns the number of rounds.
fn sunmd5(rest: &[u8]) -> Option<u64> {
    // What is kept of the setting, a `$` and 22 characters of hash have to fit
    // the output.
    let length = rest.len() + 4;
    let mut text = rest
        .strip_prefix(b"$")
        .or_else(|| rest.strip_prefix(b","))?;
    let mut total = 4096u32;
    if let Some(number) = text.strip_prefix(b"rounds=") {
        let (extra, after) = rounds(number)?;
        let extra = u32::try_from(extra).ok()?;
        // The sum wraps.
        total = total.wrapping_add(extra);
        text = after;
    }
    let end = text.iter().position(|&c| value(c).is_none());
    let mut used = length - text.len() + end.unwrap_or(text.len());
    if let Some(end) = end {
        if text[end] != b'$' {
            return None;
        }
        // A `$` before another one or the end belongs to the salt.
        used += usize::from(matches!(text.get(end + 1), None | Some(b'$')));
    }
    (used + 24 <= OUTPUT_SIZE).then_some(u64::from(total))
}

/// `$2[abxy]$<cost>$<22 characters of salt>`; returns the cost.
fn bcrypt(setting: &[u8]) -> Option<u32> {
    let head = setting.get(..7)?;
    if !matches!(head[2], b'a' | b'b' | b'x' | b'y')
        || head[3] != b'$'
        || head[6] != b'$'
        || !head[4].is_ascii_digit()
        || !head[5].is_ascii_digit()
    {
        return None;
    }
    let cost = u32::from(head[4] - b'0') * 10 + u32::from(head[5] - b'0');
    let salt = setting.get(7..29)?;
    ((4..=31).contains(&cost) && salt.iter().all(|&c| value(c).is_some())).then_some(cost)
}

/// Whether the whole hash made from `setting` fits the output buffer.
fn fits(setting: &[u8]) -> bool {
    setting.len() + 45 <= OUTPUT_SIZE
}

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

/// Whether yescrypt's base64 decodes `salt` to at most 64 bytes: no left over
/// bits may be set, and no character may stand alone.
fn salt_decodes(salt: &[u8]) -> bool {
    let mut bytes = 0;
    for group in salt.chunks(4) {
        let Some(all) = number(group) else {
            return false;
        };
        let bits = 6 * group.len();
        let whole = bits / 8;
        if whole == 0 || all >> (8 * whole) != 0 {
            return false;
        }
        bytes += whole;
    }
    bytes <= 64
}

/// The memory and swap of the machine, which bounds what the hashing of
/// scrypt and yescrypt can allocate.
fn memory() -> u64 {
    let info = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kilobytes = |name: &str| {
        let line = info.lines().find_map(|l| l.strip_prefix(name));
        line.and_then(|l| l.split_whitespace().next()?.parse::<u64>().ok())
    };
    match kilobytes("MemTotal:") {
        Some(total) => (total + kilobytes("SwapTotal:").unwrap_or(0)) * 1024,
        None => u64::MAX,
    }
}

/// The checks of `yescrypt_kdf_body()` that do not depend on the flavour.
fn parameters(log2_n: u32, r: u32, p: u32) -> Option<(u64, u64, u64)> {
    let (r, p) = (u64::from(r), u64::from(p));
    if !(2..=31).contains(&log2_n) || r < 1 || p < 1 || r * p >= 1 << 30 {
        return None;
    }
    let n = 1u64 << log2_n;
    let need = 128 * u128::from(r) * (u128::from(n) + u128::from(p));
    (need <= u128::from(memory())).then_some((n, r, p))
}

/// The nanoseconds of a `$y$` setting:
/// `$y$<flavour><N><r>[<optional parameters>]$<salt>[$<hash>]`.
fn yescrypt(setting: &[u8]) -> Option<u64> {
    let mut text = setting.get(3..)?;
    let flavour = variable(&mut text, 0)?;
    let log2_n = variable(&mut text, 1)?;
    if log2_n > 63 {
        return None;
    }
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
    let salt = text.strip_prefix(b"$")?;
    let salt = match salt.iter().rposition(|&c| c == b'$') {
        Some(end) => &salt[..end],
        None => salt,
    };
    if !salt_decodes(salt) || !fits(setting) {
        return None;
    }
    let (n, r, p) = parameters(log2_n, r, p)?;
    let work = n.saturating_mul(r);
    // Classic scrypt, its write-once form, and the only supported form of
    // yescrypt's own: six rounds, four lanes of two words, 12 KiB S-boxes.
    let nanoseconds = match flavour {
        0 if t == 0 => work.saturating_mul(p).saturating_mul(280),
        1 => work.saturating_mul(p).saturating_mul(280),
        47 if n / p > 3 => work.saturating_mul(120 * (1 + u64::from(t))),
        _ => return None,
    };
    Some(nanoseconds)
}

/// The nanoseconds of a `$7$` setting: `$7$<N><r: 5><p: 5><salt>[$<hash>]`.
fn scrypt(setting: &[u8]) -> Option<u64> {
    // Only salt characters up to and including the one after a `$`.
    for at in 14..setting.len() {
        let c = setting[at];
        if value(c).is_none() && c != b'$' {
            if setting[at - 1] == b'$' {
                break;
            }
            return None;
        }
    }
    let log2_n = value(*setting.get(3)?)?;
    let r = number(setting.get(4..9)?)?;
    let p = number(setting.get(9..14)?)?;
    if !fits(setting) {
        return None;
    }
    let (n, r, p) = parameters(log2_n, r, p)?;
    Some(n.saturating_mul(r).saturating_mul(p).saturating_mul(280))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_what_libxcrypt_does() {
        let good = [
            "ab",
            "abmF1QH4PEr.E",
            "_J9..rasm",
            "$1$",
            "$3$abc",
            "$5$salt",
            "$5$rounds=1000$salt",
            "$6$salt",
            "$2b$04$abcdefghijklmnopqrstuu",
            "$sha1$$salt",
            "$sha1$+5$salt",
            "$md5$salt$",
            "$md5,rounds=4294963200$s$",
            "$7$C6..../....SodiumChloride",
            "$y$j9T$saltsalt",
            "$y$j9T$ab.",
            "$y$./.$salt",
            "$gy$j9T$salt$whatever",
        ];
        for setting in good {
            assert!(check(setting.as_bytes()).is_some(), "{setting}");
        }
        let bad = [
            "",
            "a",
            "ab!",
            "a b",
            "_J9..ras",
            "$",
            "$1",
            "$4$x",
            "$5$rounds=10$salt",
            "$5$rounds=0100$salt",
            "$5$rounds=1000",
            "$2a$05$abcdefghijklmnopqrstu",
            "$2b$03$abcdefghijklmnopqrstuu",
            "$2c$05$abcdefghijklmnopqrstuu",
            "$sha1$salt",
            "$sha1x1000$salt",
            "$sha1$-1x$salt",
            "$md5x$s",
            "$7$",
            "$y$$",
            "$y$j9T$a",
            "$y$j9T$ab",
            "{SHA}xyz",
        ];
        for setting in bad {
            assert_eq!(check(setting.as_bytes()), None, "{setting}");
        }
    }

    #[test]
    fn slow_settings_are_told_apart() {
        let slow = |s: &str| check(s.as_bytes()).is_some_and(|ms| ms >= 10);
        assert!(slow("$2y$10$abcdefghijklmnopqrstuu"));
        assert!(!slow("$2y$05$abcdefghijklmnopqrstuu"));
        assert!(slow("$6$rounds=100000$salt"));
        assert!(!slow("$6$salt"));
        assert!(!slow("$5$salt"));
        assert!(slow("$y$j9T$saltsalt"));
        assert!(!slow("$y$j75$saltsalt"));
        assert!(!slow("$1$salt"));
    }
}
