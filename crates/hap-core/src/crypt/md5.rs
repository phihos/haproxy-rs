//! MD5 crypt, SunMD5 and NT.
//! C: libxcrypt: crypt-md5.c, crypt-sunmd5.c, crypt-nthash.c

use md4::Md4;
use md5::{Digest, Md5};

use super::{OUTPUT_SIZE, encode24, rounds, value};

pub(super) fn md5(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let salt = setting.strip_prefix(b"$1$")?;
    let salt = salt.split(|&c| c == b'$').next().unwrap_or_default();
    let salt = &salt[..salt.len().min(8)];

    let inner = Md5::new()
        .chain_update(phrase)
        .chain_update(salt)
        .chain_update(phrase)
        .finalize();
    let mut hash = Md5::new()
        .chain_update(phrase)
        .chain_update(b"$1$")
        .chain_update(salt);
    for chunk in phrase.chunks(16) {
        hash.update(&inner[..chunk.len()]);
    }
    let mut length = phrase.len();
    while length > 0 {
        let odd = length & 1 != 0;
        hash.update(if odd { &[0][..] } else { &phrase[..1] });
        length >>= 1;
    }
    let mut result = hash.finalize();
    for round in 0..1000 {
        let mut hash = Md5::new();
        let odd = round & 1 != 0;
        hash.update(if odd { phrase } else { &result[..] });
        if round % 3 != 0 {
            hash.update(salt);
        }
        if round % 7 != 0 {
            hash.update(phrase);
        }
        hash.update(if odd { &result[..] } else { phrase });
        result = hash.finalize();
    }

    let mut out = [b"$1$", salt, b"$"].concat();
    for [a, b, c] in [[0, 6, 12], [1, 7, 13], [2, 8, 14], [3, 9, 15], [4, 10, 5]] {
        encode24(&mut out, result[a], result[b], result[c], 4);
    }
    encode24(&mut out, 0, 0, result[11], 2);
    Some(out)
}

/// `$3$`, then the MD4 of the passphrase as UCS-2 of Latin-1.
pub(super) fn nt(phrase: &[u8], _setting: &[u8]) -> Option<Vec<u8>> {
    let wide: Vec<u8> = phrase.iter().flat_map(|&c| [c, 0]).collect();
    let mut out = b"$3$$".to_vec();
    for byte in Md4::digest(&wide) {
        out.extend_from_slice(format!("{byte:02x}").as_bytes());
    }
    Some(out)
}

/// What SunMD5 feeds its hash on a coin toss, the NUL byte included.
const HAMLET: &[u8] = b"\
To be, or not to be,--that is the question:--\n\
Whether 'tis nobler in the mind to suffer\n\
The slings and arrows of outrageous fortune\n\
Or to take arms against a sea of troubles,\n\
And by opposing end them?--To die,--to sleep,--\n\
No more; and by a sleep to say we end\n\
The heartache, and the thousand natural shocks\n\
That flesh is heir to,--'tis a consummation\n\
Devoutly to be wish'd. To die,--to sleep;--\n\
To sleep! perchance to dream:--ay, there's the rub;\n\
For in that sleep of death what dreams may come,\n\
When we have shuffled off this mortal coil,\n\
Must give us pause: there's the respect\n\
That makes calamity of so long life;\n\
For who would bear the whips and scorns of time,\n\
The oppressor's wrong, the proud man's contumely,\n\
The pangs of despis'd love, the law's delay,\n\
The insolence of office, and the spurns\n\
That patient merit of the unworthy takes,\n\
When he himself might his quietus make\n\
With a bare bodkin? who would these fardels bear,\n\
To grunt and sweat under a weary life,\n\
But that the dread of something after death,--\n\
The undiscover'd country, from whose bourn\n\
No traveller returns,--puzzles the will,\n\
And makes us rather bear those ills we have\n\
Than fly to others that we know not of?\n\
Thus conscience does make cowards of us all;\n\
And thus the native hue of resolution\n\
Is sicklied o'er with the pale cast of thought;\n\
And enterprises of great pith and moment,\n\
With this regard, their currents turn awry,\n\
And lose the name of action.--Soft you now!\n\
The fair Ophelia!--Nymph, in thy orisons\n\
Be all my sins remember'd.\n\
\0";

fn bit(digest: &[u8], n: u32) -> u32 {
    u32::from(digest[(n % 128 / 8) as usize] >> (n % 8) & 1)
}

/// Whether the round takes [`HAMLET`] in (`muffet_coin_toss`).
fn coin(digest: &[u8], round: u32) -> bool {
    let (mut x, mut y) = (0u32, 0u32);
    let at = |i: u32| u32::from(digest[(i % 16) as usize]);
    let pick = |a: u32, b: u32| {
        let r = a >> (b % 5);
        let mut v = at(r);
        if b & 1 << (a % 8) != 0 {
            v /= 2;
        }
        bit(digest, v)
    };
    for i in 0..8 {
        x |= pick(at(i), at(i + 3)) << i;
        y |= pick(at(i + 8), at(i + 11)) << i;
    }
    if bit(digest, round) != 0 {
        x /= 2;
    }
    if bit(digest, round.wrapping_add(64)) != 0 {
        y /= 2;
    }
    bit(digest, x) != bit(digest, y)
}

/// `$md5$` or `$md5,`, `rounds=<n>$` if wanted, and the salt.
pub(super) fn sunmd5(phrase: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    let rest = setting.strip_prefix(b"$md5")?;
    let mut text = rest
        .strip_prefix(b"$")
        .or_else(|| rest.strip_prefix(b","))?;
    let mut total = 4096u32;
    if let Some(number) = text.strip_prefix(b"rounds=") {
        let (extra, after) = rounds(number)?;
        // The sum wraps.
        total = total.wrapping_add(u32::try_from(extra).ok()?);
        text = after;
    }
    let mut end = setting.len() - text.len();
    end += text.iter().take_while(|&&c| value(c).is_some()).count();
    match setting.get(end) {
        None => {}
        // A `$` before another one or the end belongs to the salt.
        Some(b'$') => end += usize::from(matches!(setting.get(end + 1), None | Some(b'$'))),
        Some(_) => return None,
    }
    let salt = &setting[..end];
    if salt.len() + 24 > OUTPUT_SIZE {
        return None;
    }

    let mut digest = Md5::new()
        .chain_update(phrase)
        .chain_update(salt)
        .finalize();
    for round in 0..total {
        let mut hash = Md5::new().chain_update(digest);
        if coin(&digest, round) {
            hash.update(HAMLET);
        }
        hash.update(round.to_string().as_bytes());
        digest = hash.finalize();
    }

    let mut out = [salt, b"$"].concat();
    for [a, b, c] in [[12, 6, 0], [13, 7, 1], [14, 8, 2], [15, 9, 3], [5, 10, 4]] {
        encode24(&mut out, digest[c], digest[b], digest[a], 4);
    }
    encode24(&mut out, 0, 0, digest[11], 2);
    Some(out)
}
