//! bcrypt, on RustCrypto's Blowfish.
//! C: libxcrypt: crypt-bcrypt.c: BF_crypt(), BF_set_key()

use blowfish::Blowfish;

/// The alphabet of bcrypt, which is not the one of the other methods.
const ALPHABET: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Settings are `$2?$<cost: 2 digits>$<22 characters of salt>`.
const SETTING: usize = 7 + 22;

fn value(c: u8) -> Option<u32> {
    ALPHABET.iter().position(|&a| a == c).map(|i| i as u32)
}

fn words(bytes: &[u32; 18]) -> [u8; 72] {
    std::array::from_fn(|i| bytes[i / 4].to_be_bytes()[i % 4])
}

/// The passphrase as the eighteen words of the key schedule, for the first
/// expansion and for those of the loop. `$2x$` keeps an old sign extension
/// bug, and `$2a$` makes what collides with it differ in the first expansion.
fn key(phrase: &[u8], variant: u8) -> ([u8; 72], [u8; 72]) {
    let mut bytes = phrase.iter().copied().chain([0]).cycle();
    let mut expanded = [0u32; 18];
    let (mut sign, mut difference) = (0u32, 0u32);
    for word in &mut expanded {
        let (mut right, mut buggy) = (0u32, 0u32);
        for i in 0..4 {
            let c = bytes.next().unwrap_or(0);
            right = right << 8 | u32::from(c);
            buggy = buggy << 8 | c as i8 as u32;
            if i > 0 {
                sign |= buggy & 0x80;
            }
        }
        difference |= right ^ buggy;
        *word = if variant == b'x' { buggy } else { right };
    }
    let mut initial = expanded;
    if variant == b'a' && sign != 0 && difference == 0 {
        initial[0] ^= 0x10000;
    }
    (words(&initial), words(&expanded))
}

pub(super) fn hash(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let head = setting.get(..SETTING)?;
    let &[
        _,
        _,
        variant,
        _,
        tens @ b'0'..=b'3',
        ones @ b'0'..=b'9',
        b'$',
    ] = &head[..7]
    else {
        return None;
    };
    let cost = u32::from(tens - b'0') * 10 + u32::from(ones - b'0');
    if !(4..=31).contains(&cost) {
        return None;
    }
    // Twenty-two characters are sixteen bytes and four bits which are not used.
    let mut salt = [0u8; 16];
    let (mut bits, mut held, mut at) = (0u32, 0, 0);
    for &c in &head[7..] {
        bits = bits << 6 | value(c)?;
        held += 6;
        if held >= 8 && at < salt.len() {
            held -= 8;
            salt[at] = (bits >> held) as u8;
            at += 1;
        }
    }

    let (initial, expanded) = key(phrase, variant);
    let mut state: Blowfish = Blowfish::bc_init_state();
    state.salted_expand_key(&salt, &initial);
    for _ in 0..1u32 << cost {
        state.bc_expand_key(&expanded);
        state.bc_expand_key(&salt);
    }
    let mut digest = Vec::with_capacity(24);
    for block in b"OrpheanBeholderScryDoubt".chunks_exact(8) {
        let word = |i: usize| u32::from_be_bytes(std::array::from_fn(|j| block[i + j]));
        let mut pair = [word(0), word(4)];
        for _ in 0..64 {
            pair = state.bc_encrypt(pair);
        }
        digest.extend(pair.iter().flat_map(|w| w.to_be_bytes()));
    }

    // The last character of the salt is rewritten without the unused bits.
    let mut out = head[..SETTING - 1].to_vec();
    out.push(ALPHABET[(value(head[SETTING - 1])? & 0x30) as usize]);
    // Only 23 of the 24 bytes, as the first implementation did.
    for group in digest[..23].chunks(3) {
        let bits = (0..3).fold(0u32, |all, i| {
            all << 8 | u32::from(group.get(i).copied().unwrap_or(0))
        });
        let characters = group.len() + 1;
        for i in 0..characters {
            out.push(ALPHABET[(bits >> (18 - 6 * i) & 0x3f) as usize]);
        }
    }
    Some(out)
}
