//! The checksums of the gzip and zlib trailers, continued over the calls.

/// CRC-32 of gzip. `crc` is the value of the data before, 0 at the start.
// C: slz_crc32_by4, crc32_pclmul. `hash::crc32` cannot be continued and takes a byte at a time.
pub(crate) fn crc32(crc: u32, data: &[u8]) -> u32 {
    let mut sum = crc32fast::Hasher::new_with_initial(crc);
    sum.update(data);
    sum.finalize()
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
    fn a_continued_sum_is_the_sum_of_the_whole() {
        let data: Vec<u8> = (0..5000_u32).map(|n| ((n * n) >> 3) as u8).collect();
        let whole = crate::hash::crc32(&data);
        for at in (0..200).chain([1023, 4096, 5000]) {
            assert_eq!(crc32(crc32(0, &data[..at]), &data[at..]), whole, "{at}");
        }
    }
}
