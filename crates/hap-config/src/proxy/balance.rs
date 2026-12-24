//! How `balance` hashes: `hash-type` and `hash-balance-factor`.
//! C: cfgparse-listen.c: proxy_parse_balance()

use hap_core::number::atol;

use super::Caps;
use super::keywords::{Line, Outcome, Table, alert};

pub(super) const KEYWORDS: Table = &[
    ("hash-balance-factor", hash_balance_factor),
    ("hash-type", hash_type),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashFunction {
    Sdbm,
    Djb2,
    Wt6,
    Crc32,
    None,
}

/// `hash-type`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashType {
    /// `consistent`; `map-based` otherwise.
    pub consistent: bool,
    pub function: HashFunction,
    pub avalanche: bool,
}

/// The hashing settings of a backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct Hashing {
    /// `None` without a line: what the algorithm does by default.
    pub kind: Option<HashType>,
    /// `hash-balance-factor`, 0 for none.
    pub balance_factor: u32,
}

fn hash_type(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    line.proxy.hashing.kind = None;
    let (keyword, method) = (line.statement.arg(0), line.statement.arg(1));
    let consistent = match method {
        b"consistent" => true,
        b"map-based" => false,
        b"avalanche" => {
            return Err(alert(&[
                b"experimental feature '",
                keyword,
                b" ",
                method,
                b"' is not supported anymore, please use '",
                keyword,
                b" map-based sdbm avalanche' instead.",
            ]));
        }
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"' only supports 'consistent' and 'map-based'.",
            ]));
        }
    };
    let (function, avalanche) = match line.arg(2) {
        // `consistent` alone brings the avalanche along.
        b"" => (HashFunction::Sdbm, consistent),
        name => {
            let function = match name {
                b"sdbm" => HashFunction::Sdbm,
                b"djb2" => HashFunction::Djb2,
                b"wt6" => HashFunction::Wt6,
                b"crc32" => HashFunction::Crc32,
                b"none" => HashFunction::None,
                _ => {
                    return Err(alert(&[
                        b"'",
                        keyword,
                        b"' only supports 'sdbm', 'djb2', 'crc32', or 'wt6' hash functions.",
                    ]));
                }
            };
            let modifier = line.arg(3);
            if !modifier.is_empty() && modifier != b"avalanche" {
                return Err(alert(&[
                    b"'",
                    keyword,
                    b"' only supports 'avalanche' as a modifier for hash functions.",
                ]));
            }
            (function, !modifier.is_empty())
        }
    };
    line.proxy.hashing.kind = Some(HashType {
        consistent,
        function,
        avalanche,
    });
    line.context.not_served(b"hash-type");
    Ok(())
}

fn hash_balance_factor(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an integer argument."]));
    }
    // C keeps an `int`.
    let factor = atol(value) as i32;
    if factor != 0 && factor <= 100 {
        return Err(alert(&[b"'", keyword, b"' must be 0 or greater than 100."]));
    }
    line.proxy.hashing.balance_factor = factor as u32;
    if factor != 0 {
        line.context.not_served(b"hash-balance-factor");
    }
    Ok(())
}
