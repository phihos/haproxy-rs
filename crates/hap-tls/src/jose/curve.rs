//! Elliptic curves over prime fields, given by their numbers: those OpenSSL
//! has beside the ones of the curve crates, and those a key spells out.
//!
//! The formulas are complete for curves of prime order (Renes, Costello and
//! Batina, "Complete addition formulas for prime order elliptic curves",
//! algorithm 1), and every step with a private scalar is the same whatever its
//! bits are.

mod table;

use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Choice, CtAssign, NonZero, Odd, U256, U384, U512, U576, U704, Uint};

use crate::x509::der::{self, Der, Value};

/// A curve of `EC_get_builtin_curves()`.
#[derive(Debug, PartialEq, Eq)]
pub struct Named {
    oid: &'static str,
    /// The names a JSON web key can have for it.
    names: &'static [&'static str],
    p: &'static str,
    a: &'static str,
    b: &'static str,
    gx: &'static str,
    gy: &'static str,
    n: &'static str,
}

/// Whether this is a binary curve OpenSSL has; nothing here computes with
/// those.
fn binary(oid: &str) -> bool {
    let Some((arc, last)) = oid.rsplit_once('.') else {
        return false;
    };
    let Ok(last) = last.parse::<u32>() else {
        return false;
    };
    match arc {
        "1.3.132.0" => matches!(last, 1..=5 | 15..=17 | 22..=27 | 36..=39),
        "1.2.840.10045.3.0" => (1..=20).contains(&last),
        "2.23.43.1.4" => matches!(last, 1 | 3..=5 | 10 | 11),
        _ => false,
    }
}

/// SM2, whose keys OpenSSL signs with in another way.
const SM2: &str = "1.2.156.10197.1.301";

/// `OPENSSL_ECC_MAX_FIELD_BITS`
const MAX_BITS: u32 = 661;

fn hex(text: &str) -> U704 {
    text.bytes().fold(U704::ZERO, |n, digit| {
        let value = (digit as char).to_digit(16).unwrap_or(0);
        n.shl_vartime(4).wrapping_add(&U704::from(value))
    })
}

impl Named {
    pub fn by_name(name: &[u8]) -> Option<&'static Named> {
        table::CURVES
            .iter()
            .find(|c| c.names.iter().any(|n| n.as_bytes() == name))
    }

    pub fn by_oid(oid: &str) -> Option<&'static Named> {
        table::CURVES.iter().find(|c| c.oid == oid)
    }

    /// Its own name, the first of the list.
    pub fn name(&self) -> Option<&'static str> {
        self.names.first().copied()
    }

    pub fn params(&self) -> Params {
        Params {
            p: hex(self.p),
            a: hex(self.a),
            b: hex(self.b),
            gx: hex(self.gx),
            gy: hex(self.gy),
            n: hex(self.n),
        }
    }
}

/// The numbers of a curve `y^2 = x^3 + ax + b` and of its base point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    p: U704,
    a: U704,
    b: U704,
    gx: U704,
    gy: U704,
    /// The order of the base point.
    n: U704,
}

/// What the parameters of an EC key say.
pub enum Parameters {
    Prime {
        /// The curve of the table which it is, if it is one.
        named: Option<&'static Named>,
        params: Params,
    },
    /// A curve over a binary field.
    Binary,
    /// SM2, on whose curve a point must be all the same.
    Sm2(Params),
}

/// `bytes` of any length modulo `modulus`, whose value only is public.
fn modulo(bytes: &[u8], modulus: &U704) -> Option<U704> {
    let modulus = Option::<NonZero<U704>>::from(NonZero::new(*modulus))?;
    // One byte at a time: the number may be longer than any here.
    Some(bytes.iter().fold(U704::ZERO, |n, &byte| {
        n.shl_vartime(8)
            .wrapping_add(&U704::from(byte))
            .rem_vartime(&modulus)
    }))
}

/// A number of at most [`MAX_BITS`] bits.
fn number(bytes: &[u8]) -> Option<U704> {
    let bytes = der::magnitude(bytes);
    let fill = (U704::BITS as usize / 8).checked_sub(bytes.len())?;
    let mut all = [0; U704::BITS as usize / 8];
    all[fill..].copy_from_slice(bytes);
    let n = U704::from_be_slice(&all);
    (n.bit_width_vartime() <= MAX_BITS).then_some(n)
}

/// An `ECParameters` which spells out its curve.
fn explicit(content: &[u8]) -> Option<Parameters> {
    let mut fields = Der::new(content);
    fields.expect(der::INTEGER).ok()?;
    let mut field = fields.enter(der::SEQUENCE).ok()?;
    let kind = der::oid_text(field.expect(der::OID).ok()?.content);
    if kind == "1.2.840.10045.1.2" {
        return Some(Parameters::Binary);
    }
    if kind != "1.2.840.10045.1.1" {
        return None;
    }
    let p = number(field.expect(der::INTEGER).ok()?.content)?;
    let mut curve = fields.enter(der::SEQUENCE).ok()?;
    let a = number(curve.expect(der::OCTET_STRING).ok()?.content)?;
    let b = number(curve.expect(der::OCTET_STRING).ok()?.content)?;
    let base = fields.expect(der::OCTET_STRING).ok()?.content;
    let n = number(fields.expect(der::INTEGER).ok()?.content)?;
    let odd = |n: &U704| bool::from(n.is_odd()) && n.bit_width_vartime() > 2;
    if !odd(&p) || !odd(&n) || a >= p || b >= p {
        return None;
    }
    let mut params = Params {
        p,
        a,
        b,
        gx: U704::ZERO,
        gy: U704::ZERO,
        n,
    };
    (params.gx, params.gy) = params.decode(base)?;
    let named = table::CURVES.iter().find(|c| c.params() == params);
    if named.is_some_and(|c| c.oid == SM2) {
        return Some(Parameters::Sm2(params));
    }
    Some(Parameters::Prime { named, params })
}

/// The parameters of an EC key: the name of a curve or the curve itself.
pub fn parameters(value: Value) -> Option<Parameters> {
    if value.tag == der::SEQUENCE {
        return explicit(value.content);
    }
    if value.tag != der::OID {
        return None;
    }
    let oid = der::oid_text(value.content);
    if let Some(named) = Named::by_oid(&oid) {
        let params = named.params();
        if oid == SM2 {
            return Some(Parameters::Sm2(params));
        }
        return Some(Parameters::Prime {
            named: Some(named),
            params,
        });
    }
    binary(&oid).then_some(Parameters::Binary)
}

/// The arithmetic of one curve in numbers of `L` limbs.
struct Field<const L: usize> {
    params: FixedMontyParams<L>,
    a: FixedMontyForm<L>,
    b3: FixedMontyForm<L>,
}

/// A point in projective coordinates.
#[derive(Clone, Copy)]
struct Point<const L: usize> {
    x: FixedMontyForm<L>,
    y: FixedMontyForm<L>,
    z: FixedMontyForm<L>,
}

fn narrow<const L: usize>(n: &U704) -> Uint<L> {
    n.resize::<L>()
}

impl<const L: usize> Field<L> {
    fn new(curve: &Params) -> Option<Self> {
        let p = Option::<Odd<Uint<L>>>::from(Odd::new(narrow(&curve.p)))?;
        let params = FixedMontyParams::new_vartime(p);
        let form = |n: &U704| FixedMontyForm::new(&narrow(n), &params);
        let b = form(&curve.b);
        Some(Self {
            a: form(&curve.a),
            b3: b + b + b,
            params,
        })
    }

    fn element(&self, n: &U704) -> FixedMontyForm<L> {
        FixedMontyForm::new(&narrow(n), &self.params)
    }

    fn point(&self, x: &U704, y: &U704) -> Point<L> {
        Point {
            x: self.element(x),
            y: self.element(y),
            z: FixedMontyForm::one(&self.params),
        }
    }

    fn infinity(&self) -> Point<L> {
        Point {
            x: FixedMontyForm::zero(&self.params),
            y: FixedMontyForm::one(&self.params),
            z: FixedMontyForm::zero(&self.params),
        }
    }

    fn add(&self, p: &Point<L>, q: &Point<L>) -> Point<L> {
        let mut t0 = p.x * q.x;
        let mut t1 = p.y * q.y;
        let mut t2 = p.z * q.z;
        let t3 = (p.x + p.y) * (q.x + q.y) - (t0 + t1);
        let mut t4 = (p.x + p.z) * (q.x + q.z) - (t0 + t2);
        let t5 = (p.y + p.z) * (q.y + q.z) - (t1 + t2);
        let mut z = self.b3 * t2 + self.a * t4;
        let mut x = t1 - z;
        z = t1 + z;
        let mut y = x * z;
        t1 = t0 + t0 + t0;
        t2 = self.a * t2;
        t4 = self.b3 * t4;
        t1 = t1 + t2;
        t2 = self.a * (t0 - t2);
        t4 = t4 + t2;
        t0 = t1 * t4;
        y = y + t0;
        t0 = t5 * t4;
        x = t3 * x - t0;
        t0 = t3 * t1;
        z = t5 * z + t0;
        Point { x, y, z }
    }

    /// `scalar` times `point`, over `bits` bits of the scalar.
    fn multiply(&self, point: &Point<L>, scalar: &U704, bits: u32) -> Point<L> {
        let mut sum = self.infinity();
        for at in (0..bits).rev() {
            sum = self.add(&sum, &sum);
            let added = self.add(&sum, point);
            let one = Choice::from_u8_lsb(u8::from(scalar.bit(at).to_bool()));
            for (to, from) in [
                (&mut sum.x, &added.x),
                (&mut sum.y, &added.y),
                (&mut sum.z, &added.z),
            ] {
                to.as_montgomery_mut().ct_assign(from.as_montgomery(), one);
            }
        }
        sum
    }

    /// `u * g + v * q` of public numbers, with one row of doublings.
    fn combine(&self, g: &Point<L>, u: &U704, q: &Point<L>, v: &U704, bits: u32) -> Point<L> {
        let both = self.add(g, q);
        let mut sum = self.infinity();
        for at in (0..bits).rev() {
            sum = self.add(&sum, &sum);
            sum = match (u.bit(at).to_bool(), v.bit(at).to_bool()) {
                (true, true) => self.add(&sum, &both),
                (true, false) => self.add(&sum, g),
                (false, true) => self.add(&sum, q),
                (false, false) => sum,
            };
        }
        sum
    }

    /// The coordinates of a point which is not the one at infinity.
    fn affine(&self, point: &Point<L>) -> Option<(Uint<L>, Uint<L>)> {
        let inverse = Option::from(point.z.invert())?;
        let inverse: FixedMontyForm<L> = inverse;
        Some((
            (point.x * inverse).retrieve(),
            (point.y * inverse).retrieve(),
        ))
    }

    /// `x^3 + ax + b`
    fn right_side(&self, x: FixedMontyForm<L>, b: &U704) -> FixedMontyForm<L> {
        (x.square() + self.a) * x + self.element(b)
    }

    /// A square root, by Tonelli and Shanks. The number is public.
    fn square_root(&self, n: FixedMontyForm<L>, p: &U704) -> Option<FixedMontyForm<L>> {
        let one = FixedMontyForm::one(&self.params);
        let zero = FixedMontyForm::zero(&self.params);
        if n == zero {
            return Some(zero);
        }
        let below = p.wrapping_sub(&U704::ONE);
        let twos = below.trailing_zeros_vartime();
        let odd = below.shr_vartime(twos);
        let half = below.shr_vartime(1);
        let power = |base: &FixedMontyForm<L>, e: &U704| base.pow_vartime(&narrow::<L>(e));
        if power(&n, &half) != one {
            return None;
        }
        let mut other = one + one;
        for _ in 0..1000 {
            if power(&other, &half) != one {
                break;
            }
            other = other + one;
        }
        let mut order = twos;
        let mut c = power(&other, &odd);
        let mut t = power(&n, &odd);
        let mut root = power(&n, &odd.wrapping_add(&U704::ONE).shr_vartime(1));
        while t != one {
            let mut squared = t;
            let mut steps = 0;
            while squared != one {
                squared = squared.square();
                steps += 1;
                if steps >= order {
                    return None;
                }
            }
            let mut b = c;
            for _ in 0..order - steps - 1 {
                b = b.square();
            }
            order = steps;
            c = b.square();
            t = t * c;
            root = root * b;
        }
        (root.square() == n).then_some(root)
    }
}

/// Runs `$body` with the [`Field`] of `$curve` in numbers wide enough for its
/// prime and its order.
macro_rules! with_field {
    ($curve:expr, $field:ident => $body:expr) => {{
        let bits = $curve
            .p
            .bit_width_vartime()
            .max($curve.n.bit_width_vartime());
        if bits <= U256::BITS {
            let $field = Field::<{ U256::LIMBS }>::new($curve)?;
            $body
        } else if bits <= U384::BITS {
            let $field = Field::<{ U384::LIMBS }>::new($curve)?;
            $body
        } else if bits <= U512::BITS {
            let $field = Field::<{ U512::LIMBS }>::new($curve)?;
            $body
        } else if bits <= U576::BITS {
            let $field = Field::<{ U576::LIMBS }>::new($curve)?;
            $body
        } else {
            let $field = Field::<{ U704::LIMBS }>::new($curve)?;
            $body
        }
    }};
}

impl Params {
    /// The bytes of a coordinate.
    pub fn field_size(&self) -> usize {
        self.p.bit_width_vartime().div_ceil(8) as usize
    }

    /// The bytes of a private scalar.
    pub fn scalar_size(&self) -> usize {
        self.n.bit_width_vartime().div_ceil(8) as usize
    }

    fn bytes(&self, n: &U704) -> Option<Vec<u8>> {
        super::fixed(&n.to_be_bytes(), self.field_size())
    }

    /// The uncompressed form of a point.
    pub fn encode(&self, x: &U704, y: &U704) -> Option<Vec<u8>> {
        let mut out = vec![4];
        out.extend(self.bytes(x)?);
        out.extend(self.bytes(y)?);
        Some(out)
    }

    /// The point of `coordinates`, which OpenSSL takes modulo the prime, if it
    /// is on the curve.
    pub fn point(&self, x: &[u8], y: &[u8]) -> Option<(U704, U704)> {
        let (x, y) = (modulo(x, &self.p)?, modulo(y, &self.p)?);
        self.on_curve(&x, &y).then_some((x, y))
    }

    pub fn on_curve(&self, x: &U704, y: &U704) -> bool {
        let check = || -> Option<bool> {
            Some(with_field!(self, field => {
                let right = field.right_side(field.element(x), &self.b);
                field.element(y).square() == right
            }))
        };
        x < &self.p && y < &self.p && check() == Some(true)
    }

    /// A point as `EC_POINT_oct2point()` takes it: uncompressed, compressed or
    /// hybrid.
    pub fn decode(&self, point: &[u8]) -> Option<(U704, U704)> {
        let size = self.field_size();
        let (&form, rest) = point.split_first()?;
        let full = matches!(form, 4 | 6 | 7) && rest.len() == 2 * size;
        let compressed = matches!(form, 2 | 3) && rest.len() == size;
        if !full && !compressed {
            return None;
        }
        let x = number(&rest[..size])?;
        let parity = form & 1 == 1;
        let y = if full {
            let y = number(&rest[size..])?;
            if form != 4 && bool::from(y.is_odd()) != parity {
                return None;
            }
            y
        } else {
            if x >= self.p {
                return None;
            }
            let root = || -> Option<Option<U704>> {
                Some(with_field!(self, field => {
                    let right = field.right_side(field.element(&x), &self.b);
                    field
                        .square_root(right, &self.p)
                        .map(|r| r.retrieve().resize::<{ U704::LIMBS }>())
                }))
            };
            let y = root()??;
            if bool::from(y.is_odd()) == parity {
                y
            } else if y == U704::ZERO {
                return None;
            } else {
                self.p.wrapping_sub(&y)
            }
        };
        self.on_curve(&x, &y).then_some((x, y))
    }

    /// ECDSA verification (FIPS 186-4 section 6.4). Everything is public.
    pub fn verify(&self, key: &(U704, U704), digest: &[u8], r: &[u8], s: &[u8]) -> bool {
        self.verify_numbers(key, digest, r, s) == Some(true)
    }

    fn verify_numbers(
        &self,
        key: &(U704, U704),
        digest: &[u8],
        r: &[u8],
        s: &[u8],
    ) -> Option<bool> {
        let (r, s) = (number(r)?, number(s)?);
        let zero = U704::ZERO;
        if r == zero || r >= self.n || s == zero || s >= self.n {
            return Some(false);
        }
        // The leftmost bits of the digest, as many as the order has.
        let bits = self.n.bit_width_vartime();
        let taken = digest.len().min(bits.div_ceil(8) as usize);
        let excess = (taken as u32 * 8).saturating_sub(bits);
        let z = number(&digest[..taken])?.shr_vartime(excess);
        let order = Option::<Odd<U704>>::from(Odd::new(self.n))?;
        let order_params = FixedMontyParams::new_vartime(order);
        let form = |n: &U704| FixedMontyForm::new(n, &order_params);
        let w: FixedMontyForm<{ U704::LIMBS }> = Option::from(form(&s).invert_vartime())?;
        let first = (form(&z) * w).retrieve();
        let second = (form(&r) * w).retrieve();
        let x = with_field!(self, field => {
            let base = field.point(&self.gx, &self.gy);
            let point = field.point(&key.0, &key.1);
            let sum = field.combine(&base, &first, &point, &second, bits);
            field.affine(&sum)?.0.resize::<{ U704::LIMBS }>()
        });
        let modulus = Option::<NonZero<U704>>::from(NonZero::new(self.n))?;
        Some(x.rem_vartime(&modulus) == r)
    }

    /// A private scalar, which OpenSSL takes at any length and uses modulo
    /// the order, in [`Params::scalar_size`] bytes.
    pub fn reduce(&self, scalar: &[u8]) -> Option<Vec<u8>> {
        super::fixed(&modulo(scalar, &self.n)?.to_be_bytes(), self.scalar_size())
    }

    /// The x coordinate of `scalar` times the point of a peer, which has been
    /// checked to be on the curve.
    pub fn agree(&self, scalar: &[u8], peer: &[u8]) -> Option<Vec<u8>> {
        let scalar = number(scalar)?;
        if scalar == U704::ZERO || scalar >= self.n {
            return None;
        }
        let (x, y) = self.decode(peer)?;
        let bits = self.n.bit_width_vartime();
        let shared = with_field!(self, field => {
            let shared = field.multiply(&field.point(&x, &y), &scalar, bits);
            field.affine(&shared)?.0.resize::<{ U704::LIMBS }>()
        });
        self.bytes(&shared)
    }
}

#[cfg(test)]
mod tests;
