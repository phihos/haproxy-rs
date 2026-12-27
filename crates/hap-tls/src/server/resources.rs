//! The address blocks and AS numbers of RFC 3779: a certificate may delegate
//! only what its issuer holds.
//! C (OpenSSL 3.5): v3_addr.c, v3_asid.c

use std::cmp::Ordering;

use crate::x509::der::{self, Der, DerError, Value, context};

/// The content of a BIT STRING: how many bits of the last byte count for
/// nothing, and the bytes.
#[derive(Clone, Debug)]
struct Bits {
    unused: u8,
    bytes: Vec<u8>,
}

impl Bits {
    fn parse(value: Value) -> Result<Bits, DerError> {
        let (&unused, bytes) = value.content.split_first().ok_or(DerError::ShortString)?;
        if value.tag != der::BIT_STRING {
            return Err(DerError::WrongTag);
        }
        if unused > 7 {
            return Err(DerError::BitsLeft);
        }
        Ok(Bits {
            unused,
            bytes: bytes.to_vec(),
        })
    }

    /// `addr_expand()`: an address of `length` bytes, the bits not given all
    /// clear or all set.
    fn expand(&self, length: usize, set: bool) -> Option<[u8; 16]> {
        let given = self.bytes.len();
        if given > length {
            return None;
        }
        let mut out = [0; 16];
        out[..length].fill(if set { 0xff } else { 0 });
        out[..given].copy_from_slice(&self.bytes);
        if given > 0 && self.unused != 0 {
            let mask = 0xff >> (8 - self.unused);
            if set {
                out[given - 1] |= mask;
            } else {
                out[given - 1] &= !mask;
            }
        }
        Some(out)
    }
}

/// A prefix, or a range from one address to another.
#[derive(Clone, Debug)]
enum Addresses {
    Prefix(Bits),
    Range(Bits, Bits),
}

impl Addresses {
    /// The first and last address, `extract_min_max()`.
    fn ends(&self, length: usize) -> Option<([u8; 16], [u8; 16])> {
        let (min, max) = match self {
            Self::Prefix(prefix) => (prefix, prefix),
            Self::Range(min, max) => (min, max),
        };
        Some((min.expand(length, false)?, max.expand(length, true)?))
    }
}

/// `range_should_be_prefix()`
fn is_prefix(min: &[u8], max: &[u8]) -> bool {
    let same = min.iter().zip(max).take_while(|(a, b)| a == b).count();
    let full = min.iter().zip(max).rev();
    let full = full.take_while(|&(&a, &b)| a == 0 && b == 0xff).count();
    // How many bytes are before the full ones.
    let before = min.len() - full;
    if same < before.saturating_sub(1) {
        return false;
    }
    if same >= before {
        return true;
    }
    let mask = min[same] ^ max[same];
    matches!(mask, 0x01 | 0x03 | 0x07 | 0x0f | 0x1f | 0x3f | 0x7f)
        && min[same] & mask == 0
        && max[same] & mask == mask
}

#[derive(Clone, Debug)]
struct Family {
    family: Vec<u8>,
    /// None for what is taken over from the issuer.
    addresses: Option<Vec<Addresses>>,
}

impl Family {
    fn length(&self) -> usize {
        match self.family[..] {
            [0, 1, ..] => 4,
            [0, 2, ..] => 16,
            _ => 0,
        }
    }

    fn well_named(&self) -> bool {
        (2..=3).contains(&self.family.len())
    }
}

/// The `IPAddrBlocks` of a certificate.
#[derive(Clone, Debug, Default)]
pub struct Blocks(Vec<Family>);

impl Blocks {
    /// The value of the extension.
    pub fn parse(value: &[u8]) -> Result<Blocks, DerError> {
        let mut families = Der::new(value).enter(der::SEQUENCE)?;
        let mut out = Vec::new();
        while !families.is_empty() {
            let mut fields = families.enter(der::SEQUENCE)?;
            let family = fields.expect(der::OCTET_STRING)?.content.to_vec();
            let choice = fields.any()?;
            fields.end()?;
            let addresses = match choice.tag {
                0x05 if choice.content.is_empty() => None,
                der::SEQUENCE => {
                    let mut list = Der::new(choice.content);
                    let mut all = Vec::new();
                    while !list.is_empty() {
                        let one = list.any()?;
                        all.push(if one.tag == der::SEQUENCE {
                            let mut ends = Der::new(one.content);
                            let min = Bits::parse(ends.any()?)?;
                            let max = Bits::parse(ends.any()?)?;
                            ends.end()?;
                            Addresses::Range(min, max)
                        } else {
                            Addresses::Prefix(Bits::parse(one)?)
                        });
                    }
                    Some(all)
                }
                _ => return Err(DerError::WrongTag),
            };
            out.push(Family { family, addresses });
        }
        Ok(Blocks(out))
    }

    /// `X509v3_addr_is_canonical()`
    fn canonical(&self) -> bool {
        let ordered = self
            .0
            .windows(2)
            .all(|w| w[0].well_named() && w[1].well_named() && w[0].family < w[1].family);
        ordered
            && self.0.iter().all(|f| {
                let Some(all) = &f.addresses else {
                    return true;
                };
                f.well_named() && canonical_addresses(all, f.length())
            })
    }
}

fn canonical_addresses(all: &[Addresses], length: usize) -> bool {
    if all.is_empty() {
        return false;
    }
    let apart = all.windows(2).all(|w| {
        let (Some(a), Some(b)) = (w[0].ends(length), w[1].ends(length)) else {
            return false;
        };
        let (a_min, a_max) = (&a.0[..length], &a.1[..length]);
        let (b_min, b_max) = (&b.0[..length], &b.1[..length]);
        if a_min >= b_min || a_min > a_max || b_min > b_max {
            return false;
        }
        // Neither may they touch: one less than the second's start.
        let mut before = b.0;
        for byte in before[..length].iter_mut().rev() {
            let borrow = *byte == 0;
            *byte = byte.wrapping_sub(1);
            if !borrow {
                break;
            }
        }
        a_max < &before[..length]
            && !(matches!(w[0], Addresses::Range(..)) && is_prefix(a_min, a_max))
    });
    apart
        && match all.last() {
            Some(range @ Addresses::Range(..)) => range.ends(length).is_some_and(|(min, max)| {
                let (min, max) = (&min[..length], &max[..length]);
                min <= max && !is_prefix(min, max)
            }),
            _ => true,
        }
}

/// `addr_contains()`
fn contains_addresses(parent: &[Addresses], child: &[Addresses], length: usize) -> bool {
    let mut parent = parent.iter().peekable();
    child.iter().all(|one| {
        let Some((min, max)) = one.ends(length) else {
            return false;
        };
        loop {
            let Some(held) = parent.peek() else {
                return false;
            };
            let Some((from, to)) = held.ends(length) else {
                return false;
            };
            if to[..length] < max[..length] {
                parent.next();
                continue;
            }
            return from[..length] <= min[..length];
        }
    })
}

/// The content of an INTEGER, as a number to compare.
fn compare(a: &[u8], b: &[u8]) -> Ordering {
    let negative = |n: &[u8]| n.first().is_some_and(|&b| b & 0x80 != 0);
    match (negative(a), negative(b)) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
        (true, true) => b.len().cmp(&a.len()).then_with(|| a.cmp(b)),
    }
}

/// One more than a number.
fn next(number: &[u8]) -> Vec<u8> {
    let negative = number.first().is_some_and(|&b| b & 0x80 != 0);
    let mut out = number.to_vec();
    let mut carry = true;
    for byte in out.iter_mut().rev() {
        (*byte, carry) = byte.overflowing_add(u8::from(carry));
    }
    if !negative && out.first().is_some_and(|&b| b & 0x80 != 0) {
        out.insert(0, 0);
    }
    while matches!(out[..], [0xff, second, ..] if second & 0x80 != 0)
        || matches!(out[..], [0, second, ..] if second & 0x80 == 0)
    {
        out.remove(0);
    }
    out
}

/// A range of AS numbers, one alone being a range of itself.
#[derive(Clone, Debug)]
struct Span {
    min: Vec<u8>,
    max: Vec<u8>,
}

/// `ASIdentifierChoice`: none for what is taken over from the issuer.
type Choice = Option<Vec<Span>>;

/// The `ASIdentifiers` of a certificate.
#[derive(Clone, Debug, Default)]
pub struct Numbers {
    asnum: Option<Choice>,
    rdi: Option<Choice>,
}

fn choice(content: &[u8]) -> Result<Choice, DerError> {
    let mut inner = der::explicit(content)?;
    let choice = inner.any()?;
    inner.end_explicit()?;
    match choice.tag {
        0x05 if choice.content.is_empty() => Ok(None),
        der::SEQUENCE => {
            let mut list = Der::new(choice.content);
            let mut all = Vec::new();
            while !list.is_empty() {
                let one = list.any()?;
                all.push(match one.tag {
                    der::INTEGER => Span {
                        min: one.content.to_vec(),
                        max: one.content.to_vec(),
                    },
                    der::SEQUENCE => {
                        let mut ends = Der::new(one.content);
                        let min = ends.expect(der::INTEGER)?.content.to_vec();
                        let max = ends.expect(der::INTEGER)?.content.to_vec();
                        ends.end()?;
                        Span { min, max }
                    }
                    _ => return Err(DerError::WrongTag),
                });
            }
            Ok(Some(all))
        }
        _ => Err(DerError::WrongTag),
    }
}

/// `ASIdentifierChoice_is_canonical()`
fn canonical_spans(choice: Option<&Choice>) -> bool {
    let Some(Some(all)) = choice else {
        return true;
    };
    let less = |a: &[u8], b: &[u8]| compare(a, b) == Ordering::Less;
    !all.is_empty()
        && all.windows(2).all(|w| {
            let (a, b) = (&w[0], &w[1]);
            less(&a.min, &b.min)
                && !less(&a.max, &a.min)
                && !less(&b.max, &b.min)
                && less(&next(&a.max), &b.min)
        })
        && all.last().is_none_or(|s| !less(&s.max, &s.min))
}

/// `asid_contains()`
fn contains_spans(parent: &[Span], child: Option<&[Span]>) -> bool {
    let mut parent = parent.iter().peekable();
    child.into_iter().flatten().all(|one| {
        loop {
            let Some(held) = parent.peek() else {
                return false;
            };
            if compare(&held.max, &one.max) == Ordering::Less {
                parent.next();
                continue;
            }
            return compare(&held.min, &one.min) != Ordering::Greater;
        }
    })
}

impl Numbers {
    /// The value of the extension.
    pub fn parse(value: &[u8]) -> Result<Numbers, DerError> {
        let mut fields = Der::new(value).enter(der::SEQUENCE)?;
        let mut out = Numbers::default();
        if let Some(asnum) = fields.optional(context(0))? {
            out.asnum = Some(choice(asnum.content)?);
        }
        if let Some(rdi) = fields.optional(context(1))? {
            out.rdi = Some(choice(rdi.content)?);
        }
        fields.end()?;
        Ok(out)
    }

    fn canonical(&self) -> bool {
        canonical_spans(self.asnum.as_ref()) && canonical_spans(self.rdi.as_ref())
    }
}

/// What is wrong, and whether to go on: told with the depth.
pub type Complain<'a> = dyn FnMut(usize, Fault) -> bool + 'a;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Not in the canonical form.
    Form,
    /// More than the issuer holds.
    Unnested,
}

/// One of `asnum` and `rdi` on the way up.
#[derive(Clone, Copy)]
struct Claimed<'a> {
    spans: Option<&'a [Span]>,
    inherit: bool,
}

impl<'a> Claimed<'a> {
    fn of(choice: Option<&'a Choice>) -> Self {
        Self {
            spans: choice.and_then(|c| c.as_deref()),
            inherit: matches!(choice, Some(None)),
        }
    }

    /// Holds what is claimed against an issuer's choice.
    fn under(&mut self, held: Option<&'a Choice>) -> bool {
        match held {
            None if self.spans.is_some() => {
                *self = Self::of(None);
                false
            }
            Some(Some(held)) => {
                if self.inherit || contains_spans(held, self.spans) {
                    *self = Self {
                        spans: Some(held),
                        inherit: false,
                    };
                    true
                } else {
                    false
                }
            }
            _ => true,
        }
    }
}

/// `X509v3_asid_validate_path()` over the chain, from the leaf up.
pub fn check_numbers(chain: &[Option<&Numbers>], complain: &mut Complain) -> bool {
    let Some(Some(leaf)) = chain.first() else {
        return true;
    };
    if !leaf.canonical() && !complain(0, Fault::Form) {
        return false;
    }
    let mut asnum = Claimed::of(leaf.asnum.as_ref());
    let mut rdi = Claimed::of(leaf.rdi.as_ref());
    for (depth, held) in chain.iter().enumerate().skip(1) {
        let Some(held) = held else {
            let claims = asnum.spans.is_some() || rdi.spans.is_some();
            if claims && !complain(depth, Fault::Unnested) {
                return false;
            }
            continue;
        };
        if !held.canonical() && !complain(depth, Fault::Form) {
            return false;
        }
        for (claimed, choice) in [(&mut asnum, &held.asnum), (&mut rdi, &held.rdi)] {
            if !claimed.under(choice.as_ref()) && !complain(depth, Fault::Unnested) {
                return false;
            }
        }
    }
    // A trust anchor has nothing to inherit from.
    if let Some(Some(anchor)) = chain.last() {
        for choice in [&anchor.asnum, &anchor.rdi] {
            if matches!(choice, Some(None)) && !complain(chain.len(), Fault::Unnested) {
                return false;
            }
        }
    }
    true
}

/// `X509v3_addr_validate_path()` over the chain, from the leaf up.
pub fn check_blocks(chain: &[Option<&Blocks>], complain: &mut Complain) -> bool {
    let Some(Some(leaf)) = chain.first() else {
        return true;
    };
    if !leaf.canonical() && !complain(0, Fault::Form) {
        return false;
    }
    let mut claimed: Vec<&Family> = leaf.0.iter().collect();
    claimed.sort_by(|a, b| a.family.cmp(&b.family));
    for (depth, held) in chain.iter().enumerate().skip(1) {
        if held.is_some_and(|h| !h.canonical()) && !complain(depth, Fault::Form) {
            return false;
        }
        let Some(held) = held else {
            for family in &claimed {
                if !family.well_named() {
                    return false;
                }
                if family.addresses.is_some() {
                    if !complain(depth, Fault::Unnested) {
                        return false;
                    }
                    break;
                }
            }
            continue;
        };
        let mut held: Vec<&Family> = held.0.iter().collect();
        held.sort_by(|a, b| a.family.cmp(&b.family));
        for child in &mut claimed {
            let Some(parent) = held.iter().find(|p| p.family == child.family) else {
                if child.addresses.is_some() {
                    if !complain(depth, Fault::Unnested) {
                        return false;
                    }
                    break;
                }
                continue;
            };
            if !child.well_named() || !parent.well_named() {
                return false;
            }
            if let Some(of_parent) = &parent.addresses {
                let within = child
                    .addresses
                    .as_ref()
                    .is_none_or(|own| contains_addresses(of_parent, own, child.length()));
                if within {
                    *child = parent;
                } else if !complain(depth, Fault::Unnested) {
                    return false;
                }
            }
        }
    }
    if let Some(Some(anchor)) = chain.last() {
        for family in &anchor.0 {
            if !family.well_named() {
                return false;
            }
            let inherits =
                family.addresses.is_none() && claimed.iter().any(|c| c.family == family.family);
            if inherits && !complain(chain.len(), Fault::Unnested) {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(tag: u8, content: &[u8]) -> Vec<u8> {
        [&[tag, content.len() as u8], content].concat()
    }

    /// The faults of a chain whose certificates hold these AS numbers.
    fn walk(chain: &[&[(u8, u8)]]) -> Vec<(usize, Fault)> {
        let parsed: Vec<Numbers> = chain
            .iter()
            .map(|spans| {
                let items: Vec<u8> = spans
                    .iter()
                    .flat_map(|&(min, max)| {
                        if min == max {
                            value(0x02, &[min])
                        } else {
                            value(0x30, &[value(0x02, &[min]), value(0x02, &[max])].concat())
                        }
                    })
                    .collect();
                let asnum = value(0xa0, &value(0x30, &items));
                Numbers::parse(&value(0x30, &asnum)).expect("numbers")
            })
            .collect();
        let chain: Vec<_> = parsed.iter().map(Some).collect();
        let mut faults = Vec::new();
        check_numbers(&chain, &mut |depth, fault| {
            faults.push((depth, fault));
            true
        });
        faults
    }

    #[test]
    fn numbers_must_be_the_issuers() {
        assert_eq!(walk(&[&[(2, 3)], &[(1, 5)]]), []);
        assert_eq!(walk(&[&[(2, 6)], &[(1, 5)]]), [(1, Fault::Unnested)]);
        // Two that touch should be one.
        assert_eq!(walk(&[&[(1, 2), (3, 3)]]), [(0, Fault::Form)]);
    }

    #[test]
    fn a_range_which_is_a_prefix() {
        assert!(is_prefix(&[10, 0, 0, 0], &[10, 0, 255, 255]));
        assert!(!is_prefix(&[10, 0, 0, 0], &[10, 2, 255, 255]));
        assert!(is_prefix(&[0; 4], &[255; 4]));
    }
}
