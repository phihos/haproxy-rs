//! An OCSP response as `d2i_OCSP_RESPONSE()` takes it apart. The whole of it
//! is read before anything in it is looked at.
//! C (OpenSSL 3.5): ocsp_asn.c, ocsp_cl.c: OCSP_response_get1_basic()

use std::borrow::Cow;

use super::ber::{self, Bad, CONTEXT, Element, Reader, Result, UNIVERSAL};
use crate::x509::{Attribute, Certificate};

/// `id-pkix-ocsp-basic`
const BASIC: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 1, 1];

/// `OCSP_RESPONSE`
pub struct Response<'a> {
    /// `successful` is 0.
    pub successful: bool,
    /// The type and the content of the `responseBytes`.
    bytes: Option<Bytes<'a>>,
}

/// `OCSP_RESPBYTES`
struct Bytes<'a> {
    kind: Cow<'a, [u8]>,
    content: Cow<'a, [u8]>,
}

impl<'a> Response<'a> {
    /// What follows the response is not looked at.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut fields = Reader(bytes).sequence()?;
        let status = fields.primitive(ber::ENUMERATED)?;
        let mut response = None;
        if let Some(mut explicit) = fields.explicit(0)? {
            let mut pair = explicit.sequence()?;
            explicit.end()?;
            let kind = pair.primitive(ber::OID)?;
            let content = pair.primitive(ber::OCTET_STRING)?;
            pair.end()?;
            response = Some(Bytes { kind, content });
        }
        fields.end()?;
        Ok(Self {
            successful: *status == [0],
            bytes: response,
        })
    }

    /// The single responses of a basic response.
    pub fn singles(&self) -> Result<Vec<Single>> {
        let Some(Bytes { kind, content }) = &self.bytes else {
            return Err(Bad);
        };
        if **kind != *BASIC {
            return Err(Bad);
        }
        basic(content)
    }
}

/// `OCSP_CERTID`: the algorithm by its OID alone, which is all
/// `OCSP_id_cmp()` compares.
pub struct CertIdRead {
    pub algorithm: Vec<u8>,
    pub name_hash: Vec<u8>,
    pub key_hash: Vec<u8>,
    pub serial: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked,
    Unknown,
}

/// `OCSP_SINGLERESP`
pub struct Single {
    pub id: CertIdRead,
    pub status: Status,
    pub this_update: Vec<u8>,
    pub next_update: Option<Vec<u8>>,
}

/// `OCSP_BASICRESP`; trailing data is let be.
fn basic(bytes: &[u8]) -> Result<Vec<Single>> {
    let mut fields = Reader(bytes).sequence()?;
    let mut data = fields.sequence()?;
    algorithm(&mut fields)?;
    fields.primitive(ber::BIT_STRING)?;
    if let Some(mut explicit) = fields.explicit(0)? {
        let mut certificates = explicit.list(ber::SEQUENCE)?;
        explicit.end()?;
        while !certificates.is_empty() {
            certificate(&certificates.element()?)?;
        }
    }
    fields.end()?;

    if let Some(mut explicit) = data.explicit(0)? {
        explicit.primitive(ber::INTEGER)?;
        explicit.end()?;
    }
    responder(&mut data)?;
    data.primitive(ber::GENERALIZED_TIME)?;
    let mut list = data.list(ber::SEQUENCE)?;
    let mut singles = Vec::new();
    while !list.is_empty() {
        singles.push(single(list.sequence()?)?);
    }
    extensions(&mut data, 1)?;
    data.end()?;
    Ok(singles)
}

/// `X509_ALGOR`: the content of the OID.
fn algorithm<'a>(fields: &mut Reader<'a>) -> Result<Cow<'a, [u8]>> {
    let mut pair = fields.sequence()?;
    let oid = pair.primitive(ber::OID)?;
    if !pair.is_empty() {
        pair.element()?.any()?;
    }
    pair.end()?;
    Ok(oid)
}

/// The `responderID`, a `CHOICE`.
fn responder(data: &mut Reader) -> Result<()> {
    let choice = data.element()?;
    if choice.class != CONTEXT {
        return Err(Bad);
    }
    let mut inner = choice.fields()?;
    match choice.tag {
        1 => name(&mut inner)?,
        2 => drop(inner.primitive(ber::OCTET_STRING)?),
        _ => return Err(Bad),
    }
    inner.end()
}

/// `X509_NAME`, its strings convertible to UTF-8 to be compared.
fn name(fields: &mut Reader) -> Result<()> {
    let mut sets = fields.list(ber::SEQUENCE)?;
    while !sets.is_empty() {
        let mut members = sets.list(ber::SET)?;
        while !members.is_empty() {
            let mut pair = members.sequence()?;
            pair.primitive(ber::OID)?;
            name_value(&pair.element()?)?;
            pair.end()?;
        }
    }
    Ok(())
}

/// A value of `ASN1_PRINTABLE`, unknown types included.
fn name_value(value: &Element) -> Result<()> {
    let tag = value.tag;
    if value.class != UNIVERSAL || tag > 30 || matches!(tag, 0..=2 | 4..=6 | 10 | 17 | 21 | 23..=27)
    {
        return Err(Bad);
    }
    if tag == ber::SEQUENCE {
        return value.fields().map(drop);
    }
    let content = value.value(tag)?;
    let readable = match tag {
        ber::UTF8_STRING => std::str::from_utf8(&content).is_ok(),
        ber::BMP_STRING | ber::UNIVERSAL_STRING => Attribute {
            oid: Vec::new(),
            tag: tag as u8,
            value: content.into_owned(),
            set: 0,
        }
        .utf8()
        .is_some(),
        _ => true,
    };
    if readable { Ok(()) } else { Err(Bad) }
}

/// `[number] EXPLICIT SEQUENCE OF X509_EXTENSION OPTIONAL`
fn extensions(fields: &mut Reader, number: u32) -> Result<()> {
    let Some(mut explicit) = fields.explicit(number)? else {
        return Ok(());
    };
    let mut list = explicit.list(ber::SEQUENCE)?;
    explicit.end()?;
    while !list.is_empty() {
        let mut extension = list.sequence()?;
        extension.primitive(ber::OID)?;
        if extension.starts(UNIVERSAL, ber::BOOLEAN)? {
            extension.primitive(ber::BOOLEAN)?;
        }
        extension.primitive(ber::OCTET_STRING)?;
        extension.end()?;
    }
    Ok(())
}

fn single(mut fields: Reader) -> Result<Single> {
    let mut id = fields.sequence()?;
    let id_read = CertIdRead {
        algorithm: algorithm(&mut id)?.into_owned(),
        name_hash: id.primitive(ber::OCTET_STRING)?.into_owned(),
        key_hash: id.primitive(ber::OCTET_STRING)?.into_owned(),
        serial: id.primitive(ber::INTEGER)?.into_owned(),
    };
    id.end()?;
    let status = status(&fields.element()?)?;
    let this_update = fields.primitive(ber::GENERALIZED_TIME)?.into_owned();
    let mut next_update = None;
    if let Some(mut explicit) = fields.explicit(0)? {
        next_update = Some(explicit.primitive(ber::GENERALIZED_TIME)?.into_owned());
        explicit.end()?;
    }
    extensions(&mut fields, 1)?;
    fields.end()?;
    Ok(Single {
        id: id_read,
        status,
        this_update,
        next_update,
    })
}

/// The `certStatus`, a `CHOICE` of implicitly tagged values.
fn status(value: &Element) -> Result<Status> {
    if value.class != CONTEXT {
        return Err(Bad);
    }
    let empty = || value.value(ber::NULL).map(drop);
    match value.tag {
        0 => empty().map(|()| Status::Good),
        1 => {
            let mut info = value.fields()?;
            info.primitive(ber::GENERALIZED_TIME)?;
            if let Some(mut explicit) = info.explicit(0)? {
                explicit.primitive(ber::ENUMERATED)?;
                explicit.end()?;
            }
            info.end()?;
            Ok(Status::Revoked)
        }
        2 => empty().map(|()| Status::Unknown),
        _ => Err(Bad),
    }
}

/// A certificate that comes with the response: it only has to be one.
fn certificate(value: &Element) -> Result<()> {
    let mut der = Vec::new();
    normalise(value, Place::Certificate, 0, &mut der)?;
    Certificate::parse(&der).map(drop).map_err(|_| Bad)
}

/// Where a value of a certificate stands, as far as it tells which values are
/// a `SEQUENCE OF` or `SET OF`: those OpenSSL takes also in one piece.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    Certificate,
    Signed,
    /// `[3] EXPLICIT`
    Explicit,
    Name,
    /// The extensions, or one part of a name.
    List,
    Other,
}

impl Place {
    /// The place of a child, with the number of those before it that are
    /// not tagged.
    fn child(self, index: usize, child: &Element) -> Self {
        match self {
            Self::Certificate if index == 0 => Self::Signed,
            Self::Signed if child.class == CONTEXT && child.tag == 3 => Self::Explicit,
            // The issuer and the subject.
            Self::Signed if child.class == UNIVERSAL && matches!(index, 2 | 4) => Self::Name,
            Self::Explicit | Self::Name => Self::List,
            _ => Self::Other,
        }
    }
}

/// The same value with lengths as DER writes them and strings in one piece,
/// which is what the certificate parser reads.
fn normalise(value: &Element, place: Place, depth: u8, out: &mut Vec<u8>) -> Result<()> {
    // `ASN1_MAX_CONSTRUCTED_NEST`
    if depth > 30 {
        return Err(Bad);
    }
    // `asn1_d2i_ex_primitive()` takes these in one piece only, also where a
    // parameter may be anything.
    if value.class == UNIVERSAL && value.constructed && matches!(value.tag, 1 | 2 | 5 | 6 | 10) {
        return Err(Bad);
    }
    // A `SEQUENCE` or `SET` in one piece: only a list may be.
    let structure = value.class == UNIVERSAL && matches!(value.tag, 16 | 17);
    let constructed = value.constructed || structure && matches!(place, Place::Name | Place::List);
    if structure && !constructed {
        return Err(Bad);
    }
    let string = value.class == UNIVERSAL && matches!(value.tag, 3 | 4 | 12 | 18..=30);
    let content: Cow<[u8]> = if string {
        value.value(value.tag)?
    } else if constructed {
        let mut inner = Reader(value.content);
        let mut pieces = Vec::new();
        let mut index = 0;
        while !inner.is_empty() {
            let child = inner.element()?;
            let place = place.child(index, &child);
            index += usize::from(child.class == UNIVERSAL);
            normalise(&child, place, depth + 1, &mut pieces)?;
        }
        Cow::Owned(pieces)
    } else {
        Cow::Borrowed(value.content)
    };
    // The high tag numbers do not occur where the structure matters.
    if value.tag >= 0x1f {
        out.extend_from_slice(value.whole);
        return Ok(());
    }
    let constructed = if constructed && !string { 0x20 } else { 0 };
    out.push(value.class | constructed | value.tag as u8);
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else {
        let bytes = content.len().to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(&content);
    Ok(())
}
