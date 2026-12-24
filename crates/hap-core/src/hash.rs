//! Non-cryptographic hashes used for balancing, sticking and the converters.
//! Their values are visible, so they are exactly C's.

pub use xxhash_rust::xxh3::xxh3_64_with_seed as xxh3;
pub use xxhash_rust::xxh32::xxh32;
pub use xxhash_rust::xxh64::xxh64;

pub fn wt6(data: &[u8]) -> u32 {
    let (mut h0, mut h1) = (0xa53c_965a_u32, 0x5ca6_953a_u32);
    let (mut step0, mut step1) = (6u32, 18u32);
    for &byte in data {
        let t = u32::from(byte);
        h0 = !(h0 ^ t);
        h1 = !h1.wrapping_add(t);
        let t = h1.rotate_left(step0);
        h1 = h0.rotate_left(step1);
        h0 = t;
        let t = ((h0 >> 16) ^ h1) & 0xffff;
        step0 = t & 0x1f;
        step1 = t >> 11;
    }
    h0 ^ h1
}

pub fn djb2(data: &[u8]) -> u32 {
    data.iter().fold(5381u32, |h, &c| {
        h.wrapping_mul(33).wrapping_add(u32::from(c))
    })
}

pub fn sdbm(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |h, &c| {
        u32::from(c)
            .wrapping_add(h << 6)
            .wrapping_add(h << 16)
            .wrapping_sub(h)
    })
}

/// The table of a reflected CRC with polynomial `poly`.
const fn crc_table(poly: u32) -> [u32; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = (c >> 1) ^ if c & 1 != 0 { poly } else { 0 };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

fn crc(table: &[u32; 256], data: &[u8]) -> u32 {
    !data
        .iter()
        .fold(!0u32, |h, &c| (h >> 8) ^ table[usize::from(h as u8 ^ c)])
}

pub fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = crc_table(0xedb8_8320);
    crc(&TABLE, data)
}

pub fn crc32c(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = crc_table(0x82f6_3b78);
    crc(&TABLE, data)
}

/// Bob Jenkins' full avalanche hash of an integer, spread over 32 bits
/// (`full_hash()`).
pub fn full_hash(a: u32) -> u32 {
    let a = a.wrapping_add(0x7ed5_5d16).wrapping_add(a << 12);
    let a = (a ^ 0xc761_c23c) ^ (a >> 19);
    let a = a.wrapping_add(0x1656_67b1).wrapping_add(a << 5);
    let a = a.wrapping_add(0xd3a2_646c) ^ (a << 9);
    let a = a.wrapping_add(0xfd70_46c5).wrapping_add(a << 3);
    let a = (a ^ 0xb55a_4f09) ^ (a >> 16);
    a.wrapping_mul(3_221_225_473)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Recorded from the converters of the reference.
    #[test]
    fn like_the_converters() {
        for (input, values) in super::vectors::HASHES {
            let got = [
                u64::from(crc32(input)),
                u64::from(crc32c(input)),
                u64::from(djb2(input)),
                u64::from(sdbm(input)),
                u64::from(wt6(input)),
                u64::from(full_hash(djb2(input))),
                u64::from(xxh32(input, 0)),
                xxh64(input, 0),
                xxh3(input, 0),
            ];
            assert_eq!(got, *values, "{input:?}");
        }
    }
}

#[cfg(test)]
#[path = "hash_vectors.rs"]
mod vectors;
