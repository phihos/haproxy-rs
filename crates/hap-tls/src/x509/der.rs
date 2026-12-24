//! Just enough DER to walk certificates, CRLs and keys without trusting them,
//! with the error strings OpenSSL gives for the framing, which C prints.
//! C (OpenSSL): asn1_lib.c: ASN1_get_object()

/// Why bytes are not the structure that was expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerError {
    HeaderTooLong,
    TooLong,
    WrongTag,
    MissingEoc,
    /// A date or a name value of a type that may not stand there.
    OtherType,
    ShortUtcTime,
    ShortGeneralizedTime,
    BmpLength,
    UniversalLength,
    Characters,
}

impl DerError {
    /// `ERR_reason_error_string()`.
    pub fn reason(self) -> &'static str {
        match self {
            Self::HeaderTooLong => "header too long",
            Self::TooLong => "too long",
            Self::WrongTag => "wrong tag",
            Self::MissingEoc => "missing eoc",
            Self::OtherType => "mstring wrong tag",
            Self::ShortUtcTime => "utctime is too short",
            Self::ShortGeneralizedTime => "generalizedtime is too short",
            Self::BmpLength => "bmpstring is wrong length",
            Self::UniversalLength => "universalstring is wrong length",
            Self::Characters => "illegal characters",
        }
    }
}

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

    /// The next value, which must have this tag.
    pub fn expect(&mut self, tag: u8) -> Result<Value<'a>, DerError> {
        let value = self.any()?;
        if value.tag != tag {
            return Err(DerError::WrongTag);
        }
        Ok(value)
    }

    /// The content of the next value, which must have this tag.
    pub fn enter(&mut self, tag: u8) -> Result<Der<'a>, DerError> {
        Ok(Der::new(self.expect(tag)?.content))
    }

    /// The next value if it has this tag.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Value<'a>>, DerError> {
        if self.peek() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }
}

/// The first framing error of `content`, looking into every constructed
/// value: OpenSSL meets it before it can tell that the structure is wrong.
pub fn framing(content: &[u8]) -> Option<DerError> {
    let mut left = vec![Der::new(content)];
    while let Some(mut values) = left.pop() {
        if values.is_empty() {
            continue;
        }
        match values.any() {
            Ok(value) => {
                left.push(values);
                if value.tag & 0x20 != 0 {
                    left.push(Der::new(value.content));
                }
            }
            Err(e) => return Some(e),
        }
    }
    None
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
    let mut value: u64 = 0;
    for (i, &b) in content.iter().enumerate() {
        if value > u64::MAX >> 8 {
            return String::new();
        }
        value = value << 7 | u64::from(b & 0x7f);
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
