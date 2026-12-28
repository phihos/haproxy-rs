//! Just enough DER to walk certificates, CRLs and keys without trusting them,
//! with the error strings OpenSSL gives for the framing, which C prints.
//! C (OpenSSL): asn1_lib.c: ASN1_get_object()

use std::borrow::Cow;

/// Why bytes are not the structure that was expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerError {
    HeaderTooLong,
    TooLong,
    WrongTag,
    MissingEoc,
    /// A date or a name value of a type that may not stand there.
    OtherType,
    NotUniversal,
    ShortUtcTime,
    ShortGeneralizedTime,
    BmpLength,
    UniversalLength,
    Characters,
    Utf8,
    FieldMissing,
    LengthMismatch,
    UnexpectedEoc,
    NotConstructed,
    NotPrimitive,
    ExplicitNotConstructed,
    ZeroContent,
    Padding,
    ObjectEncoding,
    BooleanLength,
    NullLength,
    ShortString,
    BitsLeft,
    ExplicitLength,
    /// A `PrivateKeyInfo` of a version there is none of.
    Version,
    /// A key of an algorithm OpenSSL does not know.
    UnknownAlgorithm,
    /// A public key that is not a point of its curve.
    Point,
    /// What a PKCS#8 key wraps is no RSA key.
    RsaKey,
    /// What a PKCS#8 key wraps is no Edwards curve key.
    EdKey,
    /// Nothing where a value is read.
    TooSmall,
    TypeNotConstructed,
    /// An elliptic curve nothing is known of.
    Group,
}

impl DerError {
    /// `ERR_reason_error_string()`.
    pub fn reason(self) -> &'static str {
        match self {
            Self::HeaderTooLong => "header too long",
            Self::TooLong => "too long",
            Self::WrongTag => "wrong tag",
            Self::Version => "aux error",
            Self::UnknownAlgorithm => "unsupported private key algorithm",
            Self::MissingEoc => "missing eoc",
            Self::OtherType => "mstring wrong tag",
            Self::NotUniversal => "mstring not universal",
            Self::ShortUtcTime => "utctime is too short",
            Self::ShortGeneralizedTime => "generalizedtime is too short",
            Self::BmpLength => "bmpstring is wrong length",
            Self::UniversalLength => "universalstring is wrong length",
            Self::Characters => "illegal characters",
            Self::Utf8 => "invalid utf8string",
            Self::FieldMissing => "field missing",
            Self::LengthMismatch => "sequence length mismatch",
            Self::UnexpectedEoc => "unexpected eoc",
            Self::NotConstructed => "sequence not constructed",
            Self::NotPrimitive => "type not primitive",
            Self::ExplicitNotConstructed => "explicit tag not constructed",
            Self::ZeroContent => "illegal zero content",
            Self::Padding => "illegal padding",
            Self::ObjectEncoding => "invalid object encoding",
            Self::BooleanLength => "boolean is wrong length",
            Self::NullLength => "null is wrong length",
            Self::ShortString => "string too short",
            Self::BitsLeft => "invalid bit string bits left",
            Self::ExplicitLength => "explicit length mismatch",
            Self::Point => "decode error",
            Self::RsaKey => "private key decode error",
            Self::EdKey => "invalid encoding",
            Self::TooSmall => "too small",
            Self::TypeNotConstructed => "type not constructed",
            Self::Group => "unknown group",
        }
    }
}

/// What an explicit tag wraps, which must be something.
pub fn explicit(content: &[u8]) -> Result<Der<'_>, DerError> {
    if content.is_empty() {
        Err(DerError::TooSmall)
    } else {
        Ok(Der::new(content))
    }
}

/// The content of the outer SEQUENCE of a structure, and whether its length is
/// indefinite. BER allows that; it is read so far as to say what OpenSSL says
/// of a damaged one, and is refused at its end.
pub fn outer(der: &[u8]) -> Result<(&[u8], bool), DerError> {
    match der {
        [SEQUENCE, 0x80, content @ ..] => Ok((content, true)),
        _ => Ok((Der::new(der).top(SEQUENCE)?.content, false)),
    }
}

/// A certificate or revocation list whose outer SEQUENCE has an indefinite
/// length, written with its length as OpenSSL writes it out again; what follows
/// it is kept. Anything else, a broken one too, comes back as it is.
pub fn definite(der: &[u8]) -> Cow<'_, [u8]> {
    let [SEQUENCE, 0x80, content @ ..] = der else {
        return Cow::Borrowed(der);
    };
    // The structure, how it was signed and the signature.
    let mut fields = Der::new(content);
    for tag in [SEQUENCE, SEQUENCE, BIT_STRING] {
        if fields.expect(tag).is_err() {
            return Cow::Borrowed(der);
        }
    }
    let length = content.len() - fields.rest.len();
    let [0, 0, after @ ..] = fields.rest else {
        return Cow::Borrowed(der);
    };
    let digits = length.to_be_bytes();
    let digits = &digits[digits.iter().take_while(|&&d| d == 0).count()..];
    let mut out = vec![SEQUENCE];
    if length < 0x80 {
        out.push(length as u8);
    } else {
        out.push(0x80 | digits.len() as u8);
        out.extend_from_slice(digits);
    }
    out.extend_from_slice(&content[..length]);
    out.extend_from_slice(after);
    Cow::Owned(out)
}

/// What a refusal for an indefinite length further in is to say: OpenSSL reads
/// those, so it complains of the first thing wrong with what they hold, which
/// `read` finds in a copy written with its lengths. Nothing that was refused is
/// taken on account of the copy.
pub fn relaxed(
    der: &[u8],
    error: DerError,
    read: impl Fn(&[u8]) -> Result<(), DerError>,
) -> DerError {
    if error != DerError::MissingEoc {
        return error;
    }
    let mut copy = Vec::new();
    with_lengths(der, 0, &mut copy);
    match read(&copy) {
        Err(found) => found,
        Ok(()) => error,
    }
}

/// Appends the values of `der` with definite lengths, up to the end marker of
/// the one they are in, and returns how much of `der` that took. One whose end
/// is missing has what there is. What cannot be read is copied as it stands.
fn with_lengths(der: &[u8], depth: u8, out: &mut Vec<u8>) -> usize {
    let mut at = 0;
    while let Some(rest) = der.get(at..).filter(|r| !r.is_empty()) {
        if depth > 0 && rest.starts_with(&[0, 0]) {
            return at + 2;
        }
        if let [tag, 0x80, content @ ..] = rest
            && tag & CONSTRUCTED != 0
            && tag & 0x1f != 0x1f
            && depth < 30
        {
            let mut inner = Vec::new();
            at += 2 + with_lengths(content, depth + 1, &mut inner);
            header(*tag, inner.len(), out);
            out.extend_from_slice(&inner);
            continue;
        }
        let Ok(value) = Der::new(rest).any() else {
            out.extend_from_slice(rest);
            return der.len();
        };
        at += value.whole.len();
        if value.tag & CONSTRUCTED != 0 && value.tag & 0x1f != 0x1f && depth < 30 {
            let mut inner = Vec::new();
            with_lengths(value.content, depth + 1, &mut inner);
            header(value.tag, inner.len(), out);
            out.extend_from_slice(&inner);
        } else {
            out.extend_from_slice(value.whole);
        }
    }
    der.len()
}

/// The identifier and length octets of a value.
fn header(tag: u8, length: usize, out: &mut Vec<u8>) {
    out.push(tag);
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let digits = length.to_be_bytes();
        let digits = &digits[digits.iter().take_while(|&&d| d == 0).count()..];
        out.push(0x80 | digits.len() as u8);
        out.extend_from_slice(digits);
    }
}

/// An outer SEQUENCE of indefinite length that has run out of data lacks its
/// end marker, not a field.
pub fn more(rest: &Der, indefinite: bool) -> Result<(), DerError> {
    if indefinite && rest.is_empty() {
        Err(DerError::MissingEoc)
    } else {
        Ok(())
    }
}

/// The content of a string in the place of `value`, which BER lets come in
/// pieces; OpenSSL does not mind of what kind those are (`asn1_collect()`).
pub fn string(value: Value, depth: u8) -> Result<Vec<u8>, DerError> {
    if value.tag & CONSTRUCTED == 0 {
        return Ok(value.content.to_vec());
    }
    let mut pieces = Der::new(value.content);
    let mut out = Vec::new();
    while !pieces.is_empty() {
        let piece = pieces.any()?;
        let depth = depth.checked_sub(1).ok_or(DerError::WrongTag)?;
        out.extend(string(piece, depth)?);
    }
    Ok(out)
}

/// A value of a type which the reader does not know (`ANY`): sequences and
/// sets and what is not universal stay as they are, a string may come in
/// pieces, and the content is checked as that of the type it says.
pub fn any_type(value: Value) -> Result<(), DerError> {
    let number = value.tag & !CONSTRUCTED;
    if value.tag & 0xc0 != 0 {
        return Ok(());
    }
    if number == 16 || number == 17 {
        return match value.tag & CONSTRUCTED {
            0 => Err(DerError::TypeNotConstructed),
            _ => Ok(()),
        };
    }
    if value.tag & CONSTRUCTED == 0 {
        return primitive(value);
    }
    if matches!(number, BOOLEAN | INTEGER | 0x05 | OID | 0x0a) {
        return Err(DerError::NotPrimitive);
    }
    let content = string(value, 5)?;
    primitive(Value {
        tag: number,
        content: &content,
        whole: value.whole,
    })
}

/// The bit of an identifier that says the content is made of values.
const CONSTRUCTED: u8 = 0x20;
pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const BMP_STRING: u8 = 0x1e;
pub const UNIVERSAL_STRING: u8 = 0x1c;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// `[n]` of a constructed value.
pub const fn context(n: u8) -> u8 {
    0xa0 | n
}

#[derive(Clone, Copy, Debug)]
pub struct Value<'a> {
    /// The identifier octet; tags above 30 keep only that.
    pub tag: u8,
    pub content: &'a [u8],
    /// Header and content.
    pub whole: &'a [u8],
}

/// Takes values off the front of a buffer.
#[derive(Clone, Copy)]
pub struct Der<'a> {
    rest: &'a [u8],
}

impl<'a> Der<'a> {
    pub fn new(content: &'a [u8]) -> Self {
        Self { rest: content }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The tag of the next value.
    pub fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next value, whatever it is. Indefinite lengths are not taken.
    pub fn any(&mut self) -> Result<Value<'a>, DerError> {
        let bytes = self.rest;
        let tag = *bytes.first().ok_or(DerError::HeaderTooLong)?;
        let mut at = 1;
        if tag & 0x1f == 0x1f {
            // A long tag number.
            while *bytes.get(at).ok_or(DerError::HeaderTooLong)? & 0x80 != 0 {
                at += 1;
            }
            at += 1;
        }
        let first = *bytes.get(at).ok_or(DerError::HeaderTooLong)?;
        at += 1;
        let mut length = usize::from(first);
        if first & 0x80 != 0 {
            let count = usize::from(first & 0x7f);
            // An indefinite length, which BER has and DER has not.
            if count == 0 {
                return Err(if tag & 0x20 == 0 {
                    DerError::HeaderTooLong
                } else {
                    DerError::MissingEoc
                });
            }
            let digits = bytes.get(at..at + count).ok_or(DerError::HeaderTooLong)?;
            at += count;
            length = 0;
            for &d in digits {
                if length > usize::MAX >> 8 {
                    return Err(DerError::HeaderTooLong);
                }
                length = length << 8 | usize::from(d);
            }
        }
        if length > bytes.len() - at {
            return Err(DerError::TooLong);
        }
        self.rest = &bytes[at + length..];
        Ok(Value {
            tag,
            content: &bytes[at..at + length],
            whole: &bytes[..at + length],
        })
    }

    /// The next field of a SEQUENCE, which must have this tag, with the
    /// complaints of OpenSSL's templates in their order: the framing of the
    /// value, then its tag, then its form. Primitive contents are checked.
    pub fn expect(&mut self, tag: u8) -> Result<Value<'a>, DerError> {
        let value = self.field()?;
        if value.tag & !CONSTRUCTED != tag & !CONSTRUCTED {
            return Err(DerError::WrongTag);
        }
        match (tag & CONSTRUCTED != 0, value.tag & CONSTRUCTED != 0) {
            (true, false) if tag & 0xc0 != 0 => return Err(DerError::ExplicitNotConstructed),
            (true, false) => return Err(DerError::NotConstructed),
            (false, true) => return Err(DerError::NotPrimitive),
            _ => {}
        }
        // Implicitly tagged values are checked by who knows their type.
        if tag & 0xc0 == 0 {
            primitive(value)?;
        }
        Ok(value)
    }

    /// The next field, whatever it is; there must be one.
    pub fn field(&mut self) -> Result<Value<'a>, DerError> {
        if self.rest.is_empty() {
            return Err(DerError::FieldMissing);
        }
        if self.rest.starts_with(&[0, 0]) {
            return Err(DerError::UnexpectedEoc);
        }
        self.any()
    }

    /// A whole structure, which is no field: an end-of-contents marker in its
    /// place is only a wrong tag.
    pub fn top(&mut self, tag: u8) -> Result<Value<'a>, DerError> {
        if self.rest.starts_with(&[0, 0]) {
            return Err(DerError::WrongTag);
        }
        self.expect(tag)
    }

    /// The content of the next field, which must have this tag.
    pub fn enter(&mut self, tag: u8) -> Result<Der<'a>, DerError> {
        Ok(Der::new(self.expect(tag)?.content))
    }

    /// The next field if it has this tag.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Value<'a>>, DerError> {
        if self
            .peek()
            .is_some_and(|next| next & !CONSTRUCTED == tag & !CONSTRUCTED)
        {
            self.expect(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    /// The last field of a SEQUENCE when it may be left out. OpenSSL does not
    /// treat it as optional when something is there.
    pub fn last(&mut self, tag: u8) -> Result<Option<Value<'a>>, DerError> {
        if self.rest.is_empty() {
            Ok(None)
        } else {
            self.expect(tag).map(Some)
        }
    }

    /// The end of what an explicit tag wraps.
    pub fn end_explicit(&self) -> Result<(), DerError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(DerError::ExplicitLength)
        }
    }

    /// The end of a SEQUENCE: nothing may follow.
    pub fn end(&self) -> Result<(), DerError> {
        match self.rest {
            [] => Ok(()),
            _ => Err(DerError::LengthMismatch),
        }
    }
}

/// What OpenSSL checks of a primitive content when it decodes it.
pub fn primitive(value: Value) -> Result<(), DerError> {
    let content = value.content;
    match value.tag {
        BOOLEAN if content.len() != 1 => Err(DerError::BooleanLength),
        0x05 if !content.is_empty() => Err(DerError::NullLength),
        INTEGER | 0x0a => match content {
            [] => Err(DerError::ZeroContent),
            [0, next, ..] if *next < 0x80 => Err(DerError::Padding),
            [0xff, next, ..] if *next >= 0x80 => Err(DerError::Padding),
            _ => Ok(()),
        },
        OID => {
            // The last byte ends a number, and no number starts with a zero
            // digit.
            let mut start = true;
            for &b in content {
                if start && b == 0x80 {
                    return Err(DerError::ObjectEncoding);
                }
                start = b & 0x80 == 0;
            }
            if content.is_empty() || !start {
                return Err(DerError::ObjectEncoding);
            }
            Ok(())
        }
        BIT_STRING => match content.first() {
            None => Err(DerError::ShortString),
            Some(&left) if left > 7 => Err(DerError::BitsLeft),
            Some(_) => Ok(()),
        },
        BMP_STRING if !content.len().is_multiple_of(2) => Err(DerError::BmpLength),
        UNIVERSAL_STRING if !content.len().is_multiple_of(4) => Err(DerError::UniversalLength),
        UTC_TIME if content.len() < 13 => Err(DerError::ShortUtcTime),
        GENERALIZED_TIME if content.len() < 15 => Err(DerError::ShortGeneralizedTime),
        _ => Ok(()),
    }
}

/// An unsigned INTEGER without its leading zeros.
pub fn magnitude(content: &[u8]) -> &[u8] {
    let zeros = content.iter().take_while(|&&b| b == 0).count();
    &content[zeros..]
}

/// The number of bits of an unsigned INTEGER.
pub fn bits(content: &[u8]) -> u32 {
    match magnitude(content) {
        [] => 0,
        [first, rest @ ..] => (rest.len() as u32).saturating_mul(8) + (8 - first.leading_zeros()),
    }
}

/// The dotted form of an OBJECT IDENTIFIER, empty when it is malformed.
pub fn oid_text(content: &[u8]) -> String {
    let mut out = String::new();
    let mut value: u128 = 0;
    for (i, &b) in content.iter().enumerate() {
        if value > u128::MAX >> 8 {
            return String::new();
        }
        value = value << 7 | u128::from(b & 0x7f);
        if b & 0x80 != 0 {
            if i + 1 == content.len() {
                return String::new();
            }
            continue;
        }
        if out.is_empty() {
            let first = (value / 40).min(2);
            out = format!("{first}.{}", value - first * 40);
        } else {
            out.push('.');
            out.push_str(&value.to_string());
        }
        value = 0;
    }
    out
}
