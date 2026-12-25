//! The computation of scrypt and yescrypt, up to 32 bytes.
//!
//! RustCrypto's `yescrypt` gives the same results but takes more than twice as
//! long as C for the settings Linux distributions use, in which time a thread
//! serves nothing else; it also aborts where C fails for lack of memory.
//! C: libxcrypt: alg-yescrypt-opt.c: smix1(), smix2(), pwxform, blockmix()

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// 64 bytes, their words in the order of C's SIMD code: word `i` here is word
/// `i * 5 % 16` of the block, two of them in each `u64`.
type Block = [u64; 8];

/// The blocks of one S-box lane memory: three boxes of 256 pairs each.
const S_BLOCKS: usize = 3 * 256 * 2 / 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Flavour {
    /// scrypt
    Classic,
    /// scrypt with a longer second loop
    Worm,
    /// yescrypt's own, with pwxform
    Rw,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Cost {
    pub(super) flavour: Flavour,
    pub(super) log2_n: u32,
    pub(super) r: u32,
    pub(super) p: u32,
    pub(super) t: u32,
}

/// `yescrypt_kdf()`: `None` for parameters it refuses and for memory which
/// cannot be had.
pub(super) fn derive(cost: Cost, phrase: &[u8], salt: &[u8]) -> Option<[u8; 32]> {
    let Cost {
        flavour,
        log2_n,
        r,
        p,
        t,
    } = cost;
    // N is more than 3 and has at most 32 bits.
    if !(2..=31).contains(&log2_n) || u64::from(r) * u64::from(p) >= 1 << 30 || r < 1 || p < 1 {
        return None;
    }
    let n = 1u64 << log2_n;
    let per_lane = n / u64::from(p);
    match flavour {
        Flavour::Classic if t != 0 => return None,
        Flavour::Rw if per_lane <= 3 => return None,
        _ => {}
    }
    let (n, r, p) = (
        usize::try_from(n).ok()?,
        usize::try_from(r).ok()?,
        usize::try_from(p).ok()?,
    );
    let mut memory = Memory::new(n, r, p, flavour)?;
    // A first, smaller run whose result stands for the passphrase.
    if flavour == Flavour::Rw && per_lane >= 0x100 && per_lane * r as u64 >= 0x20000 {
        let first = Run {
            n: n >> 6,
            t: 0,
            flavour,
            r,
            p,
        };
        let key = first.body(&mut memory, phrase, salt, true)?;
        let run = Run {
            n,
            t,
            flavour,
            r,
            p,
        };
        return run.body(&mut memory, &key, salt, false);
    }
    let run = Run {
        n,
        t,
        flavour,
        r,
        p,
    };
    run.body(&mut memory, phrase, salt, false)
}

/// What C gets in one piece; all of it is had before anything is computed.
struct Memory {
    b: Vec<u8>,
    v: Vec<Block>,
    x: Vec<Block>,
    y: Vec<Block>,
    lanes: Vec<Lane>,
}

fn reserve<T>(length: usize) -> Option<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(length).ok()?;
    Some(v)
}

impl Memory {
    fn new(n: usize, r: usize, p: usize, flavour: Flavour) -> Option<Memory> {
        let lanes = if flavour == Flavour::Rw { p } else { 0 };
        // Linux refuses one piece larger than memory and swap, which C fails
        // on: ask for the sum first, so that several smaller pieces do not
        // get what C does not.
        let boxes = lanes.checked_mul(S_BLOCKS * 64)?;
        let total = r
            .checked_mul(n.checked_add(p)?.checked_add(2)?)?
            .checked_mul(128)?
            .checked_add(boxes)?;
        drop(std::hint::black_box(reserve::<u8>(total)?));
        let mut b = reserve(r.checked_mul(p)?.checked_mul(128)?)?;
        b.resize(r * p * 128, 0);
        Some(Memory {
            b,
            v: reserve(r.checked_mul(n)?.checked_mul(2)?)?,
            x: reserve(2 * r)?,
            y: reserve(2 * r)?,
            lanes: reserve(lanes)?,
        })
    }
}

fn mac(key: &[u8]) -> Option<Hmac<Sha256>> {
    Hmac::new_from_slice(key).ok()
}

/// PBKDF2 of HMAC-SHA256 with one iteration.
fn pbkdf2(phrase: &[u8], salt: &[u8], out: &mut [u8]) -> Option<()> {
    let keyed = mac(phrase)?.chain_update(salt);
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let index = u32::try_from(i + 1).ok()?.to_be_bytes();
        let digest = keyed.clone().chain_update(index).finalize().into_bytes();
        chunk.copy_from_slice(&digest[..chunk.len()]);
    }
    Some(())
}

struct Run {
    flavour: Flavour,
    n: usize,
    r: usize,
    p: usize,
    t: u32,
}

impl Run {
    /// `yescrypt_kdf_body()`
    fn body(
        &self,
        memory: &mut Memory,
        phrase: &[u8],
        salt: &[u8],
        first: bool,
    ) -> Option<[u8; 32]> {
        let classic = self.flavour == Flavour::Classic;
        let hashed;
        let mut phrase = phrase;
        if !classic {
            let name: &[u8] = if first {
                b"yescrypt-prehash"
            } else {
                b"yescrypt"
            };
            hashed = mac(name)?.chain_update(phrase).finalize().into_bytes();
            phrase = &hashed;
        }
        pbkdf2(phrase, salt, &mut memory.b)?;
        let mut key: [u8; 32] = memory.b.get(..32)?.try_into().ok()?;
        if !classic {
            phrase = &key;
        }
        let mut chain;
        match self.flavour {
            Flavour::Rw => {
                chain = <[u8; 32]>::try_from(phrase).ok()?;
                self.smix_lanes(memory, &mut chain)?;
                phrase = &chain;
            }
            _ => {
                let lane = 128 * self.r;
                for at in 0..self.p {
                    memory.v.clear();
                    let bytes = &mut memory.b[at * lane..][..lane];
                    load(&mut memory.x, bytes);
                    let mut mixer = Mixer {
                        x: &mut memory.x,
                        y: &mut memory.y,
                        lane: None,
                    };
                    mixer.fill(&mut memory.v, self.n, false);
                    mixer.mix(&mut memory.v, self.n, self.loops(self.n), false);
                    store(&memory.x, bytes);
                }
            }
        }
        let mut hash = [0; 32];
        pbkdf2(phrase, &memory.b, &mut hash)?;
        // Kept from the server, as SCRAM does.
        if !classic && !first {
            let client = mac(&hash)?.chain_update(b"Client Key").finalize();
            key = Sha256::digest(client.into_bytes()).into();
            hash = key;
        }
        Some(hash)
    }

    /// The iterations of the second loop (`Nloop_all`).
    fn loops(&self, per_lane: usize) -> u64 {
        let mut all = per_lane as u64;
        let t = u64::from(self.t);
        if self.flavour == Flavour::Rw {
            all = match t {
                0 => all.div_ceil(3),
                1 => (all * 2).div_ceil(3),
                _ => all * (t - 1),
            };
        } else if t != 0 {
            if t == 1 {
                all += all.div_ceil(2);
            }
            all = all.saturating_mul(t);
        }
        all.saturating_add(1) & !1
    }

    /// `smix()` with pwxform: each lane fills and mixes its own part of V,
    /// then all of them read the whole.
    fn smix_lanes(&self, memory: &mut Memory, chain: &mut [u8; 32]) -> Option<()> {
        let lane = 128 * self.r;
        let per_lane = self.n / self.p;
        // As C counts them: from the loop's length before it was made even.
        let mine = match self.t {
            0 => (per_lane as u64).div_ceil(3),
            1 => (per_lane as u64 * 2).div_ceil(3),
            t => per_lane as u64 * u64::from(t - 1),
        };
        let shared = (mine / self.p as u64).saturating_add(1) & !1;
        let all = self.loops(per_lane);
        let chunk = per_lane & !1;
        memory.v.clear();
        memory.lanes.clear();
        for at in 0..self.p {
            let length = if at + 1 < self.p {
                chunk
            } else {
                self.n - at * chunk
            };
            let bytes = &mut memory.b[at * lane..][..lane];
            memory.lanes.push(Lane::new(&mut bytes[..128])?);
            if at == 0 {
                let digest = mac(&bytes[lane - 64..])?.chain_update(*chain).finalize();
                *chain = digest.into_bytes().into();
            }
            load(&mut memory.x, bytes);
            let mut mixer = Mixer {
                x: &mut memory.x,
                y: &mut memory.y,
                lane: memory.lanes.last_mut(),
            };
            let start = memory.v.len();
            mixer.fill(&mut memory.v, length, true);
            let part = &mut memory.v[start..];
            mixer.mix(part, floor_power_of_two(length), shared, true);
            store(&memory.x, bytes);
        }
        if all > shared {
            for (at, state) in memory.lanes.iter_mut().enumerate() {
                let bytes = &mut memory.b[at * lane..][..lane];
                load(&mut memory.x, bytes);
                let mut mixer = Mixer {
                    x: &mut memory.x,
                    y: &mut memory.y,
                    lane: Some(state),
                };
                mixer.mix(&mut memory.v, self.n, all - shared, false);
                store(&memory.x, bytes);
            }
        }
        Some(())
    }
}

fn floor_power_of_two(n: usize) -> usize {
    1 << n.max(1).ilog2()
}

/// Reads little-endian blocks, shuffled.
fn load(x: &mut Vec<Block>, bytes: &[u8]) {
    x.clear();
    x.extend(bytes.chunks_exact(64).map(|block| {
        let word = |i: usize| {
            let at = 4 * (i * 5 % 16);
            u64::from(u32::from_le_bytes(std::array::from_fn(|j| block[at + j])))
        };
        std::array::from_fn(|k| word(2 * k) | word(2 * k + 1) << 32)
    }));
}

fn store(x: &[Block], bytes: &mut [u8]) {
    for (block, out) in x.iter().zip(bytes.chunks_exact_mut(64)) {
        for i in 0..16 {
            let word = (block[i / 2] >> (32 * (i % 2))) as u32;
            out[4 * (i * 5 % 16)..][..4].copy_from_slice(&word.to_le_bytes());
        }
    }
}

fn xor(into: &mut [Block], from: &[Block]) {
    for (into, from) in into.iter_mut().zip(from) {
        for (a, b) in into.iter_mut().zip(from) {
            *a ^= b;
        }
    }
}

/// `block` plus its Salsa20 of `ROUNDS` double rounds.
#[inline]
fn salsa20<const ROUNDS: usize>(block: &mut Block) {
    let mut w = [0u32; 16];
    for i in 0..16 {
        w[i * 5 % 16] = (block[i / 2] >> (32 * (i % 2))) as u32;
    }
    let mut x = w;
    let mut quarter = |a: usize, b: usize, c: usize, d: usize| {
        x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
        x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
        x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
        x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
    };
    for _ in 0..ROUNDS {
        quarter(0, 4, 8, 12);
        quarter(5, 9, 13, 1);
        quarter(10, 14, 2, 6);
        quarter(15, 3, 7, 11);
        quarter(0, 1, 2, 3);
        quarter(5, 6, 7, 4);
        quarter(10, 11, 8, 9);
        quarter(15, 12, 13, 14);
    }
    for (i, pair) in block.iter_mut().enumerate() {
        let word = |i: usize| u64::from(x[i * 5 % 16].wrapping_add(w[i * 5 % 16]));
        *pair = word(2 * i) | word(2 * i + 1) << 32;
    }
}

type SBox = [[u64; 2]; 256];

/// The S-boxes of one lane and where it writes into them (`pwxform_ctx_t`).
struct Lane {
    boxes: Box<[SBox; 3]>,
    /// Which box is S0, S1 and S2.
    order: [usize; 3],
    w: usize,
}

impl Lane {
    /// Fills the boxes by classic mixing of the lane's first 128 bytes.
    fn new(bytes: &mut [u8]) -> Option<Lane> {
        let mut x = reserve(2)?;
        let mut y = reserve(2)?;
        let mut v: Vec<Block> = reserve(S_BLOCKS)?;
        load(&mut x, bytes);
        let mut mixer = Mixer {
            x: &mut x,
            y: &mut y,
            lane: None,
        };
        mixer.fill(&mut v, S_BLOCKS / 2, false);
        store(&x, bytes);
        let pair = |i: usize| [v[i / 4][2 * (i % 4)], v[i / 4][2 * (i % 4) + 1]];
        let boxes = Box::new(std::array::from_fn(|b| {
            std::array::from_fn(|i| pair(256 * b + i))
        }));
        Some(Lane {
            boxes,
            order: [2, 1, 0],
            w: 0,
        })
    }

    /// `blockmix()` with pwxform, in place.
    fn blockmix(&mut self, b: &mut [Block]) {
        let Some(mut x) = b.last().copied() else {
            return;
        };
        let [mut s0, mut s1, mut s2] = self.order;
        let mut w = self.w;
        for block in b.iter_mut() {
            for (a, b) in x.iter_mut().zip(block.iter()) {
                *a ^= b;
            }
            for round in 0..6 {
                let (first, second) = (&self.boxes[s0], &self.boxes[s1]);
                for pair in x.chunks_exact_mut(2) {
                    let p0 = first[(pair[0] >> 4) as u8 as usize];
                    let p1 = second[(pair[0] >> 36) as u8 as usize];
                    for (lane, value) in pair.iter_mut().enumerate() {
                        let product = (*value >> 32) * (*value & 0xffff_ffff);
                        *value = product.wrapping_add(p0[lane]) ^ p1[lane];
                    }
                }
                if (1..5).contains(&round) {
                    let into = &mut self.boxes[s2];
                    for (i, pair) in x.chunks_exact(2).enumerate() {
                        into[(w + i) % 256] = [pair[0], pair[1]];
                    }
                    w += 4;
                }
            }
            w %= 256;
            (s0, s1, s2) = (s2, s0, s1);
            *block = x;
        }
        if let Some(last) = b.last_mut() {
            salsa20::<1>(last);
        }
        (self.order, self.w) = ([s0, s1, s2], w);
    }
}

/// X and what turns it into its successor.
struct Mixer<'a> {
    x: &'a mut Vec<Block>,
    y: &'a mut Vec<Block>,
    lane: Option<&'a mut Lane>,
}

impl Mixer<'_> {
    /// One blockmix: pwxform if there is a lane, else salsa20/8.
    fn step(&mut self) {
        if let Some(lane) = self.lane.as_deref_mut() {
            lane.blockmix(self.x);
            return;
        }
        let Some(mut z) = self.x.last().copied() else {
            return;
        };
        let half = self.x.len() / 2;
        self.y.clear();
        self.y.resize(self.x.len(), [0; 8]);
        for (i, block) in self.x.iter().enumerate() {
            for (a, b) in z.iter_mut().zip(block) {
                *a ^= b;
            }
            salsa20::<4>(&mut z);
            self.y[i / 2 + half * (i % 2)] = z;
        }
        std::mem::swap(self.x, self.y);
    }

    /// The last word which decides where to read next.
    fn integer(&self) -> usize {
        self.x.last().map_or(0, |b| b[0] as u32 as usize)
    }

    /// `smix1()`: appends `n` states to `v`; with `rw` each step also reads
    /// one of those already there.
    fn fill(&mut self, v: &mut Vec<Block>, n: usize, rw: bool) {
        let start = v.len();
        for i in 0..n {
            v.extend_from_slice(self.x);
            if rw && i > 1 {
                let back = floor_power_of_two(i);
                let j = (self.integer() & (back - 1)) + (i - back);
                let size = self.x.len();
                xor(self.x, &v[start + j * size..][..size]);
            }
            self.step();
        }
    }

    /// `smix2()`: `loops` steps, each reading one of the first `n` states of
    /// `v`, and with `rw` writing to it.
    fn mix(&mut self, v: &mut [Block], n: usize, loops: u64, rw: bool) {
        for _ in 0..loops {
            let size = self.x.len();
            let j = self.integer() & (n - 1);
            let other = &mut v[j * size..][..size];
            xor(self.x, other);
            if rw {
                other.copy_from_slice(self.x);
            }
            self.step();
        }
    }
}
