//! Whether a public point is on a binary curve: all that is done with one of
//! those here, for the `-c` check of a literal JSON web key.
//! C (OpenSSL 3.5): ec2_smpl.c, ec_curve.c
//!
//! For public values only.

/// `y^2 + xy = x^3 + ax^2 + b` over GF(2^degree).
struct Curve {
    names: &'static [&'static str],
    degree: usize,
    /// The exponents of the field polynomial below `degree`.
    terms: &'static [usize],
    a: &'static str,
    b: &'static str,
}

#[rustfmt::skip]
const CURVES: &[Curve] = &[
    Curve {
        names: &["sect163k1", "K-163"],
        degree: 163,
        terms: &[7, 6, 3, 0],
        a: "1",
        b: "1",
    },
    Curve {
        names: &["sect163r1"],
        degree: 163,
        terms: &[7, 6, 3, 0],
        a: "7b6882caaefa84f9554ff8428bd88e246d2782ae2",
        b: "713612dcddcb40aab946bda29ca91f73af958afd9",
    },
    Curve {
        names: &["sect163r2", "B-163"],
        degree: 163,
        terms: &[7, 6, 3, 0],
        a: "1",
        b: "20a601907b8c953ca1481eb10512f78744a3205fd",
    },
    Curve {
        names: &["sect193r1"],
        degree: 193,
        terms: &[15, 0],
        a: "17858feb7a98975169e171f77b4087de098ac8a911df7b01",
        b: "fdfb49bfe6c3a89facadaa7a1e5bbc7cc1c2e5d831478814",
    },
    Curve {
        names: &["sect193r2"],
        degree: 193,
        terms: &[15, 0],
        a: "163f35a5137c2ce3ea6ed8667190b0bc43ecd69977702709b",
        b: "c9bb9e8927d4d64c377e2ab2856a5b16e3efb7f61d4316ae",
    },
    Curve {
        names: &["sect233k1", "K-233"],
        degree: 233,
        terms: &[74, 0],
        a: "0",
        b: "1",
    },
    Curve {
        names: &["sect233r1", "B-233"],
        degree: 233,
        terms: &[74, 0],
        a: "1",
        b: "66647ede6c332c7f8c0923bb58213b333b20e9ce4281fe115f7d8f90ad",
    },
    Curve {
        names: &["sect239k1"],
        degree: 239,
        terms: &[158, 0],
        a: "0",
        b: "1",
    },
    Curve {
        names: &["sect283k1", "K-283"],
        degree: 283,
        terms: &[12, 7, 5, 0],
        a: "0",
        b: "1",
    },
    Curve {
        names: &["sect283r1", "B-283"],
        degree: 283,
        terms: &[12, 7, 5, 0],
        a: "1",
        b: "27b680ac8b8596da5a4af8a19a0303fca97fd7645309fa2a581485af6263e313b79a2f5",
    },
    Curve {
        names: &["sect409k1", "K-409"],
        degree: 409,
        terms: &[87, 0],
        a: "0",
        b: "1",
    },
    Curve {
        names: &["sect409r1", "B-409"],
        degree: 409,
        terms: &[87, 0],
        a: "1",
        b: "21a5c2c8ee9feb5c4b9a753b7b476b7fd6422ef1f3dd674761fa99d6ac27c8a9a197b272822f6cd57a55aa4f50ae317b13545f",
    },
    Curve {
        names: &["sect571k1", "K-571"],
        degree: 571,
        terms: &[10, 5, 2, 0],
        a: "0",
        b: "1",
    },
    Curve {
        names: &["sect571r1", "B-571"],
        degree: 571,
        terms: &[10, 5, 2, 0],
        a: "1",
        b: "2f40e7e2221f295de297117b7f3d62f5c6a97ffcb8ceff1cd6ba8ce4a9a18ad84ffabbd8efa59332be7ad6756a66e294afd185a78ff12aa520e4de739baca0c7ffeff7f2955727a",
    },
];

/// Enough for 571 bits.
const WORDS: usize = 9;

/// A polynomial over GF(2), the lowest word first.
type Element = [u64; WORDS];

fn bit(of: &Element, at: usize) -> bool {
    of[at / 64] >> (at % 64) & 1 != 0
}

fn add(a: &Element, b: &Element) -> Element {
    std::array::from_fn(|i| a[i] ^ b[i])
}

impl Curve {
    /// The element which big endian bytes give, if it is one of the field.
    fn element(&self, bytes: &[u8]) -> Option<Element> {
        let mut out = [0; WORDS];
        for (at, &byte) in bytes.iter().rev().enumerate() {
            for i in (0..8).filter(|i| byte >> i & 1 != 0) {
                let exponent = at * 8 + i;
                if exponent >= self.degree {
                    return None;
                }
                out[exponent / 64] |= 1 << (exponent % 64);
            }
        }
        Some(out)
    }

    fn multiply(&self, a: &Element, b: &Element) -> Element {
        let mut out = [0; WORDS];
        for at in (0..self.degree).rev() {
            let mut carry = 0;
            for word in &mut out {
                (*word, carry) = (*word << 1 | carry, *word >> 63);
            }
            if bit(&out, self.degree) {
                out[self.degree / 64] ^= 1 << (self.degree % 64);
                for &term in self.terms {
                    out[term / 64] ^= 1 << (term % 64);
                }
            }
            if bit(b, at) {
                out = add(&out, a);
            }
        }
        out
    }

    fn constant(&self, text: &str) -> Option<Element> {
        let digits: Vec<u8> = text
            .chars()
            .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
            .collect::<Option<_>>()?;
        let bytes: Vec<u8> = digits
            .rchunks(2)
            .rev()
            .map(|pair| pair.iter().fold(0, |n, &d| n << 4 | d))
            .collect();
        self.element(&bytes)
    }

    fn holds(&self, x: &[u8], y: &[u8]) -> Option<bool> {
        let (x, y) = (self.element(x)?, self.element(y)?);
        let (a, b) = (self.constant(self.a)?, self.constant(self.b)?);
        let left = self.multiply(&y, &add(&y, &x));
        let squared = self.multiply(&x, &x);
        let right = add(&self.multiply(&squared, &add(&x, &a)), &b);
        Some(left == right)
    }
}

/// Whether `x` and `y` are a point of the binary curve of that name; `None`
/// for a name that is none.
pub fn on_binary_curve(name: &[u8], x: &[u8], y: &[u8]) -> Option<bool> {
    let curve = CURVES
        .iter()
        .find(|c| c.names.iter().any(|n| n.as_bytes() == name))?;
    Some(curve.holds(x, y) == Some(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On `y^2 + xy = x^3 + x^2 + 1`, K-163, the point of order two is
    /// `(0, 1)`.
    #[test]
    fn a_point_of_a_binary_curve() {
        assert_eq!(on_binary_curve(b"K-163", &[0], &[1]), Some(true));
        assert_eq!(on_binary_curve(b"sect163k1", &[0], &[0]), Some(false));
        assert_eq!(on_binary_curve(b"P-256", &[0], &[1]), None);
    }
}
