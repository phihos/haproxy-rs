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

/// CRC-32 of gzip, eight bytes at a time. `crc` is the value of the data
/// before, 0 at the start.
// C: slz_crc32_by4. `hash::crc32` cannot be continued and takes a byte at a time.
pub(crate) fn crc32(crc: u32, data: &[u8]) -> u32 {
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
