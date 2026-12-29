//! The checksums of the gzip and zlib trailers, continued over the calls.

const CRC_TABLES: [[u32; 256]; 8] = crc_tables();

const fn crc_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[0][n] = c;
        n += 1;
    }
    let mut i = 1;
    while i < 8 {
        let mut n = 0;
        while n < 256 {
            let c = t[i - 1][n];
            t[i][n] = (c >> 8) ^ t[0][(c & 0xff) as usize];
            n += 1;
        }
        i += 1;
    }
    t
}

/// CRC-32 of gzip. `crc` is the value of the data before, 0 at the start.
// C: slz_crc32_by4, crc32_pclmul. `hash::crc32` cannot be continued and takes a byte at a time.
pub(crate) fn crc32(crc: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if data.len() >= 64
        && std::arch::is_x86_feature_detected!("pclmulqdq")
        && std::arch::is_x86_feature_detected!("sse4.1")
    {
        let (blocks, rest) = data.as_chunks::<16>();
        // SAFETY: the processor has the two features the function is compiled for.
        let state = unsafe { clmul::fold(!crc, blocks) };
        return by_table(!state, rest);
    }
    by_table(crc, data)
}

/// The same by folding with carry-less multiplications, several times as fast: the method of
/// Intel's paper "Fast CRC Computation for Generic Polynomials Using PCLMULQDQ Instruction".
#[cfg(target_arch = "x86_64")]
mod clmul {
    use std::arch::x86_64::{
        __m128i, _mm_and_si128, _mm_clmulepi64_si128, _mm_cvtsi32_si128, _mm_extract_epi32,
        _mm_set_epi64x, _mm_setr_epi32, _mm_srli_si128, _mm_xor_si128,
    };

    #[target_feature(enable = "pclmulqdq,sse4.1")]
    fn load(block: &[u8; 16]) -> __m128i {
        let value = u128::from_le_bytes(*block);
        _mm_set_epi64x((value >> 64) as i64, value as i64)
    }

    /// `x` moved on by the distance which `keys` are for, onto `next`.
    #[target_feature(enable = "pclmulqdq,sse4.1")]
    fn step(x: __m128i, keys: __m128i, next: __m128i) -> __m128i {
        let low = _mm_clmulepi64_si128::<0x00>(x, keys);
        let high = _mm_clmulepi64_si128::<0x11>(x, keys);
        _mm_xor_si128(_mm_xor_si128(high, low), next)
    }

    /// The register of the CRC after `blocks`, of which there are four at least, from `state`.
    #[target_feature(enable = "pclmulqdq,sse4.1")]
    pub(super) fn fold(state: u32, blocks: &[[u8; 16]]) -> u32 {
        let by_four = _mm_set_epi64x(0x1_c6e4_1596, 0x1_5444_2bd4);
        let by_one = _mm_set_epi64x(0xccaa_009e, 0x1_7519_97d0);
        let (first, rest) = blocks.split_at(4);
        let mut x = [
            load(&first[0]),
            load(&first[1]),
            load(&first[2]),
            load(&first[3]),
        ];
        x[0] = _mm_xor_si128(x[0], _mm_cvtsi32_si128(state as i32));
        let (fours, ones) = rest.as_chunks::<4>();
        for four in fours {
            for (x, block) in x.iter_mut().zip(four) {
                *x = step(*x, by_four, load(block));
            }
        }
        let mut one = x[0];
        for next in [x[1], x[2], x[3]] {
            one = step(one, by_one, next);
        }
        for block in ones {
            one = step(one, by_one, load(block));
        }
        // From 128 bits to 64, then the Barrett reduction to 32.
        let low_words = _mm_setr_epi32(!0, 0, !0, 0);
        let folded = _mm_clmulepi64_si128::<0x10>(one, by_one);
        let one = _mm_xor_si128(_mm_srli_si128::<8>(one), folded);
        let high = _mm_srli_si128::<4>(one);
        let k5 = _mm_set_epi64x(0, 0x1_63cd_6124);
        let one = _mm_clmulepi64_si128::<0x00>(_mm_and_si128(one, low_words), k5);
        let one = _mm_xor_si128(one, high);
        let polynomial = _mm_set_epi64x(0x1_f701_1641, 0x1_db71_0641);
        let t = _mm_clmulepi64_si128::<0x10>(_mm_and_si128(one, low_words), polynomial);
        let t = _mm_clmulepi64_si128::<0x00>(_mm_and_si128(t, low_words), polynomial);
        _mm_extract_epi32::<1>(_mm_xor_si128(one, t)) as u32
    }
}

/// Eight bytes at a time.
fn by_table(crc: u32, data: &[u8]) -> u32 {
    let at = |table: usize, value: u32| CRC_TABLES[table][(value & 0xff) as usize];
    let mut crc = !crc;
    let (words, tail) = data.as_chunks::<8>();
    for word in words {
        let word = u64::from_le_bytes(*word);
        let low = word as u32 ^ crc;
        let high = (word >> 32) as u32;
        crc = at(7, low)
            ^ at(6, low >> 8)
            ^ at(5, low >> 16)
            ^ at(4, low >> 24)
            ^ at(3, high)
            ^ at(2, high >> 8)
            ^ at(1, high >> 16)
            ^ at(0, high >> 24);
    }
    for &byte in tail {
        crc = (crc >> 8) ^ at(0, crc ^ u32::from(byte));
    }
    !crc
}

const ADLER: u32 = 65521;

/// The most bytes whose sums cannot overflow 32 bits before the reduction.
const ADLER_RUN: usize = 5552;

/// Adler-32 of zlib, 1 at the start.
// C: slz_adler32_block
pub(crate) fn adler32(sum: u32, data: &[u8]) -> u32 {
    let mut a = sum & 0xffff;
    let mut b = sum >> 16;
    for run in data.chunks(ADLER_RUN) {
        let (blocks, tail) = run.as_chunks::<32>();
        for block in blocks {
            // the sums of a block do not depend on each other, so that
            // they can be computed with vector instructions
            let mut bytes = 0u32;
            let mut weighted = 0u32;
            for (i, &byte) in block.iter().enumerate() {
                bytes += u32::from(byte);
                weighted += (32 - i as u32) * u32::from(byte);
            }
            b += 32 * a + weighted;
            a += bytes;
        }
        for &byte in tail {
            a += u32::from(byte);
            b += a;
        }
        a %= ADLER;
        b %= ADLER;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folding_gives_what_the_tables_give() {
        let mut seed = 0x1234_5678_u32;
        let data: Vec<u8> = std::iter::repeat_with(|| {
            seed = seed.wrapping_mul(0x0101_0193).wrapping_add(0x3039);
            (seed >> 23) as u8
        })
        .take(5000)
        .collect();
        for len in (0..600).chain([1023, 4096, 4999]) {
            for start in [0, 1] {
                let part = &data[start..start + len];
                for crc in [0, 0xffff_ffff, seed] {
                    assert_eq!(crc32(crc, part), by_table(crc, part), "{len} {start} {crc}");
                }
            }
        }
    }
}
