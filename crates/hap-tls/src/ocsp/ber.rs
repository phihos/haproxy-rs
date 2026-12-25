//! The encoding as OpenSSL's `d2i` functions read it, which is BER: lengths may
//! be indefinite or longer than needed, and strings may come in pieces.
//! C (OpenSSL 3.5): asn1_lib.c: ASN1_get_object(), tasn_dec.c:
//! asn1_check_tlen(), asn1_find_end(), asn1_collect(), asn1_ex_c2i()

use std::borrow::Cow;

pub const UNIVERSAL: u8 = 0x00;
pub const CONTEXT: u8 = 0x80;

pub const BOOLEAN: u32 = 1;
pub const INTEGER: u32 = 2;
pub const BIT_STRING: u32 = 3;
pub const OCTET_STRING: u32 = 4;
pub const NULL: u32 = 5;
pub const OID: u32 = 6;
pub const ENUMERATED: u32 = 10;
pub const UTF8_STRING: u32 = 12;
pub const SEQUENCE: u32 = 16;
pub const SET: u32 = 17;
pub const UTC_TIME: u32 = 23;
pub const GENERALIZED_TIME: u32 = 24;
pub const UNIVERSAL_STRING: u32 = 28;
pub const BMP_STRING: u32 = 30;

/// `ASN1_MAX_STRING_NEST`
const MAX_NEST: usize = 5;

/// The encoding is not one OpenSSL takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bad;

pub type Result<T> = std::result::Result<T, Bad>;

#[derive(Clone, Copy)]
struct Header {
    class: u8,
    constructed: bool,
    tag: u32,
    /// `None` when indefinite.
    length: Option<usize>,
    size: usize,
}

/// `ASN1_get_object()`
fn header(input: &[u8]) -> Result<Header> {
    let mut rest = input.iter().copied();
    let mut next = || rest.next().ok_or(Bad);
    let first = next()?;
    let mut size = 1;
    let mut tag = u32::from(first & 0x1f);
    if tag == 0x1f {
        tag = 0;
        loop {
            let byte = next()?;
            size += 1;
            tag = tag << 7 | u32::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                break;
            }
            if tag > (i32::MAX as u32) >> 7 {
                return Err(Bad);
            }
        }
    }
    let constructed = first & 0x20 != 0;
    let byte = next()?;
    size += 1;
    let length = if byte == 0x80 {
        if !constructed {
            return Err(Bad);
        }
        None
    } else if byte & 0x80 == 0 {
        Some(usize::from(byte))
    } else {
        let mut count = usize::from(byte & 0x7f);
        if count > input.len() - size {
            return Err(Bad);
        }
        let mut digit = next()?;
        size += 1;
        while digit == 0 && count > 1 {
            digit = next()?;
            size += 1;
            count -= 1;
        }
        if digit == 0 {
            count = 0;
        }
        if count > size_of::<i64>() {
            return Err(Bad);
        }
        let mut length: u64 = 0;
        for at in 0..count {
            if at > 0 {
                digit = next()?;
                size += 1;
            }
            length = length << 8 | u64::from(digit);
        }
        Some(
            usize::try_from(length)
                .ok()
                .filter(|_| length <= i64::MAX as u64)
                .ok_or(Bad)?,
        )
    };
    if length.is_some_and(|l| l > input.len() - size) {
        return Err(Bad);
    }
    Ok(Header {
        class: first & 0xc0,
        constructed,
        tag,
        length,
        size,
    })
}

/// `asn1_check_eoc()`
fn is_end(input: &[u8]) -> bool {
    input.starts_with(&[0, 0])
}

/// One value.
#[derive(Clone, Copy, Debug)]
pub struct Element<'a> {
    pub class: u8,
    pub constructed: bool,
    pub tag: u32,
    /// Without the end marker of an indefinite length.
    pub content: &'a [u8],
    /// With header and end marker.
    pub whole: &'a [u8],
}

/// What is left to read of the content of a constructed value.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Nothing may follow.
    pub fn end(&self) -> Result<()> {
        if self.is_empty() { Ok(()) } else { Err(Bad) }
    }

    /// The next value. An end marker where no value can end is an error.
    pub fn element(&mut self) -> Result<Element<'a>> {
        let input = self.0;
        if is_end(input) {
            return Err(Bad);
        }
        let head = header(input)?;
        let (content, total) = if let Some(length) = head.length {
            (&input[head.size..head.size + length], head.size + length)
        } else {
            // `asn1_find_end()`
            let mut open = 1_usize;
            let mut at = head.size;
            loop {
                let rest = &input[at..];
                if rest.is_empty() {
                    return Err(Bad);
                }
                if is_end(rest) {
                    at += 2;
                    open -= 1;
                    if open == 0 {
                        break;
                    }
                    continue;
                }
                let inner = header(rest)?;
                at += inner.size;
                match inner.length {
                    Some(length) => at += length,
                    None => open += 1,
                }
            }
            (&input[head.size..at - 2], at)
        };
        self.0 = &input[total..];
        Ok(Element {
            class: head.class,
            constructed: head.constructed,
            tag: head.tag,
            content,
            whole: &input[..total],
        })
    }

    /// Whether the next value has this tag. An unreadable one is an error,
    /// also where an optional value is looked for.
    pub fn starts(&self, class: u8, tag: u32) -> Result<bool> {
        if self.is_empty() {
            return Ok(false);
        }
        if is_end(self.0) {
            return Err(Bad);
        }
        let head = header(self.0)?;
        Ok(head.class == class && head.tag == tag)
    }

    fn tagged(&mut self, class: u8, tag: u32) -> Result<Element<'a>> {
        let element = self.element()?;
        if element.class == class && element.tag == tag {
            Ok(element)
        } else {
            Err(Bad)
        }
    }

    /// A `SEQUENCE` with named fields.
    pub fn sequence(&mut self) -> Result<Reader<'a>> {
        let element = self.tagged(UNIVERSAL, SEQUENCE)?;
        element.fields()
    }

    /// A `SEQUENCE OF` or `SET OF`, for which OpenSSL does not ask that it be
    /// constructed.
    pub fn list(&mut self, tag: u32) -> Result<Reader<'a>> {
        Ok(Reader(self.tagged(UNIVERSAL, tag)?.content))
    }

    /// The one value in an explicit tag, if the next one is that tag.
    pub fn explicit(&mut self, number: u32) -> Result<Option<Reader<'a>>> {
        if !self.starts(CONTEXT, number)? {
            return Ok(None);
        }
        Ok(Some(self.element()?.fields()?))
    }

    /// The content of a value of a universal type.
    pub fn primitive(&mut self, tag: u32) -> Result<Cow<'a, [u8]>> {
        self.tagged(UNIVERSAL, tag)?.value(tag)
    }
}

impl<'a> Element<'a> {
    /// The fields, which only a constructed value has.
    pub fn fields(&self) -> Result<Reader<'a>> {
        if self.constructed {
            Ok(Reader(self.content))
        } else {
            Err(Bad)
        }
    }

    /// The content of the value read as the universal type `kind`, checked as
    /// `asn1_ex_c2i()` checks it.
    pub fn value(&self, kind: u32) -> Result<Cow<'a, [u8]>> {
        let content = if self.constructed {
            if matches!(kind, BOOLEAN | INTEGER | NULL | OID | ENUMERATED) {
                return Err(Bad);
            }
            let mut pieces = Vec::new();
            collect(self.content, 0, &mut pieces)?;
            Cow::Owned(pieces)
        } else {
            Cow::Borrowed(self.content)
        };
        if is_valid(kind, &content) {
            Ok(content)
        } else {
            Err(Bad)
        }
    }

    /// A value of `ANY`: what is not of a universal type is kept as it is.
    pub fn any(&self) -> Result<()> {
        if self.class != UNIVERSAL {
            return Ok(());
        }
        match self.tag {
            SEQUENCE | SET => self.fields().map(drop),
            kind => self.value(kind).map(drop),
        }
    }
}

/// `asn1_collect()`: the pieces of a string, whatever their tags.
fn collect(content: &[u8], depth: usize, out: &mut Vec<u8>) -> Result<()> {
    let mut pieces = Reader(content);
    while !pieces.is_empty() {
        let piece = pieces.element()?;
        if piece.constructed {
            if depth >= MAX_NEST {
                return Err(Bad);
            }
            collect(piece.content, depth + 1, out)?;
        } else {
            out.extend_from_slice(piece.content);
        }
    }
    Ok(())
}

fn is_valid(kind: u32, content: &[u8]) -> bool {
    match kind {
        BOOLEAN => content.len() == 1,
        NULL => content.is_empty(),
        // `ossl_c2i_ASN1_INTEGER()`: no byte of padding.
        INTEGER | ENUMERATED => match *content {
            [] => false,
            [_] => true,
            [0, next, ..] => next >= 0x80,
            [0xff, next, ..] => next < 0x80,
            _ => true,
        },
        // `ossl_c2i_ASN1_OBJECT()`
        OID => {
            content.last().is_some_and(|&b| b < 0x80)
                && !content
                    .iter()
                    .enumerate()
                    .any(|(at, &b)| b == 0x80 && (at == 0 || content[at - 1] < 0x80))
        }
        BIT_STRING => content.first().is_some_and(|&b| b <= 7),
        BMP_STRING => content.len().is_multiple_of(2),
        UNIVERSAL_STRING => content.len().is_multiple_of(4),
        GENERALIZED_TIME => content.len() >= 15,
        UTC_TIME => content.len() >= 13,
        _ => true,
    }
}
