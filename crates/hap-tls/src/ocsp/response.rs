//! An OCSP response as `d2i_OCSP_RESPONSE()` takes it apart. The whole of it
//! is read before anything in it is looked at.
//! C (OpenSSL 3.5): ocsp_asn.c, ocsp_cl.c: OCSP_response_get1_basic()

use std::borrow::Cow;

use super::ber::{self, Bad, CONTEXT, Element, Reader, Result, UNIVERSAL};
use crate::x509::{Attribute, Certificate};

/// `id-pkix-ocsp-basic`
pub const BASIC: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 1, 1];

/// `OCSP_RESPONSE`
pub struct Response<'a> {
    /// The `responseStatus`, the content of an `ENUMERATED`.
    status: Cow<'a, [u8]>,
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
            status,
            bytes: response,
        })
    }

    /// `OCSP_response_status()`
    pub fn status(&self) -> i64 {
        number(&self.status)
    }

    /// The type of the `responseBytes`, where there are some.
    pub fn kind(&self) -> Option<&[u8]> {
        self.bytes.as_ref().map(|b| &b.kind[..])
    }

    /// `OCSP_response_get1_basic()`
    pub fn basic(&self) -> Result<Basic> {
        let Some(Bytes { kind, content }) = &self.bytes else {
            return Err(Bad);
        };
        if **kind != *BASIC {
            return Err(Bad);
        }
        basic(content)
    }
}

/// `ASN1_INTEGER_get()` and `ASN1_ENUMERATED_get()`: -1 for what does not
/// fit.
pub fn number(content: &[u8]) -> i64 {
    let negative = content.first().is_some_and(|&b| b >= 0x80);
    if content.len() > 8 {
        return -1;
    }
    let start = if negative { -1 } else { 0 };
    content
        .iter()
        .fold(start, |n: i64, &b| n << 8 | i64::from(b))
}

/// `d2i_OCSP_CERTID()`
pub fn cert_id(der: &[u8]) -> Option<CertIdRead> {
    let mut outer = Reader(der);
    cert_id_of(&mut outer).ok()
}

fn cert_id_of(fields: &mut Reader) -> Result<CertIdRead> {
    let mut id = fields.sequence()?;
    let (oid, parameters) = algorithm(&mut id)?;
    let read = CertIdRead {
        algorithm: oid.into_owned(),
        parameters,
        name_hash: id.primitive(ber::OCTET_STRING)?.into_owned(),
        key_hash: id.primitive(ber::OCTET_STRING)?.into_owned(),
        serial: id.primitive(ber::INTEGER)?.into_owned(),
    };
    id.end()?;
    Ok(read)
}

/// `OCSP_CERTID`
#[derive(Clone, Debug)]
pub struct CertIdRead {
    /// The OID of the hash, which is all `OCSP_id_cmp()` compares of the
    /// algorithm.
    pub algorithm: Vec<u8>,
    /// Its parameters, as DER writes them.
    pub parameters: Option<Vec<u8>>,
    pub name_hash: Vec<u8>,
    pub key_hash: Vec<u8>,
    pub serial: Vec<u8>,
}

impl CertIdRead {
    /// `i2d_OCSP_CERTID()`
    pub fn encode(&self) -> Vec<u8> {
        let mut algorithm = tlv(0x06, &self.algorithm);
        algorithm.extend(self.parameters.iter().flatten());
        tlv(
            0x30,
            &[
                tlv(0x30, &algorithm),
                tlv(0x04, &self.name_hash),
                tlv(0x04, &self.key_hash),
                tlv(0x02, &self.serial),
            ]
            .concat(),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked,
    Unknown,
}

/// `OCSP_REVOKEDINFO`
#[derive(Debug)]
pub struct Revoked {
    pub time: Vec<u8>,
    /// The content of the `ENUMERATED`.
    pub reason: Option<Vec<u8>>,
}

/// `X509_EXTENSION`
#[derive(Debug)]
pub struct Extension {
    pub oid: Vec<u8>,
    /// The byte of the `BOOLEAN`, where there is one.
    pub critical: Option<u8>,
    pub value: Vec<u8>,
}

/// `OCSP_SINGLERESP`
#[derive(Debug)]
pub struct Single {
    pub id: CertIdRead,
    pub status: Status,
    pub revoked: Option<Revoked>,
    pub this_update: Vec<u8>,
    pub next_update: Option<Vec<u8>>,
    pub extensions: Option<Vec<Extension>>,
}

/// The `responderID`.
#[derive(Debug)]
pub enum Responder {
    /// The name as it came, which OpenSSL keeps.
    Name(Vec<u8>),
    Key(Vec<u8>),
}

/// `OCSP_BASICRESP`
#[derive(Debug)]
pub struct Basic {
    pub version: Option<Vec<u8>>,
    pub responder: Responder,
    pub produced_at: Vec<u8>,
    pub singles: Vec<Single>,
    pub extensions: Option<Vec<Extension>>,
    /// The content of the `signatureAlgorithm`, as DER writes it.
    pub algorithm: Vec<u8>,
    /// The content of the signature's `BIT STRING`.
    pub signature: Vec<u8>,
    /// The certificates that come with it, as DER writes them.
    pub certificates: Vec<Vec<u8>>,
    /// What each of them signs, as it came: OpenSSL keeps that
    /// (`X509_CINF`'s cached encoding).
    pub signed: Vec<Vec<u8>>,
}

/// A value of the given tag with `content`.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn length(length: usize, out: &mut Vec<u8>) {
    if length < 128 {
        out.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

fn encode_extensions(list: &Option<Vec<Extension>>, number: u8, out: &mut Vec<u8>) {
    let Some(list) = list else {
        return;
    };
    let each: Vec<u8> = list
        .iter()
        .flat_map(|e| {
            let mut fields = tlv(0x06, &e.oid);
            if let Some(critical) = e.critical {
                fields.extend(tlv(0x01, &[critical]));
            }
            fields.extend(tlv(0x04, &e.value));
            tlv(0x30, &fields)
        })
        .collect();
    out.extend(tlv(0xa0 | number, &tlv(0x30, &each)));
}

impl Basic {
    /// `tbsResponseData` as `i2d` writes it, which the signature is over.
    pub fn signed_data(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(version) = &self.version {
            out.extend(tlv(0xa0, &tlv(0x02, version)));
        }
        match &self.responder {
            Responder::Name(name) => out.extend(tlv(0xa1, name)),
            Responder::Key(key) => out.extend(tlv(0xa2, &tlv(0x04, key))),
        }
        out.extend(tlv(0x18, &self.produced_at));
        let singles: Vec<u8> = self
            .singles
            .iter()
            .flat_map(|single| {
                let mut fields = single.id.encode();
                match (single.status, &single.revoked) {
                    (Status::Good, _) => fields.extend([0x80, 0]),
                    (Status::Unknown, _) | (Status::Revoked, None) => fields.extend([0x82, 0]),
                    (Status::Revoked, Some(revoked)) => {
                        let mut info = tlv(0x18, &revoked.time);
                        if let Some(reason) = &revoked.reason {
                            info.extend(tlv(0xa0, &tlv(0x0a, reason)));
                        }
                        fields.extend(tlv(0xa1, &info));
                    }
                }
                fields.extend(tlv(0x18, &single.this_update));
                if let Some(next) = &single.next_update {
                    fields.extend(tlv(0xa0, &tlv(0x18, next)));
                }
                encode_extensions(&single.extensions, 1, &mut fields);
                tlv(0x30, &fields)
            })
            .collect();
        out.extend(tlv(0x30, &singles));
        encode_extensions(&self.extensions, 1, &mut out);
        tlv(0x30, &out)
    }
}

/// `OCSP_BASICRESP`; trailing data is let be.
fn basic(bytes: &[u8]) -> Result<Basic> {
    let mut fields = Reader(bytes).sequence()?;
    let mut data = fields.sequence()?;
    let mut signature_algorithm = Vec::new();
    {
        let mut pair = fields.sequence()?;
        let oid = pair.primitive(ber::OID)?;
        signature_algorithm.extend(tlv(0x06, &oid));
        if !pair.is_empty() {
            anything(&pair.element()?, &mut signature_algorithm)?;
        }
        pair.end()?;
    }
    let signature = fields.primitive(ber::BIT_STRING)?.into_owned();
    let mut certificates = Vec::new();
    let mut signed = Vec::new();
    if let Some(mut explicit) = fields.explicit(0)? {
        let mut list = explicit.list(ber::SEQUENCE)?;
        explicit.end()?;
        while !list.is_empty() {
            let element = list.element()?;
            certificates.push(certificate(&element)?);
            signed.push(element.fields()?.element()?.whole.to_vec());
        }
    }
    fields.end()?;

    let mut version = None;
    if let Some(mut explicit) = data.explicit(0)? {
        version = Some(explicit.primitive(ber::INTEGER)?.into_owned());
        explicit.end()?;
    }
    let responder = responder(&mut data)?;
    let produced_at = data.primitive(ber::GENERALIZED_TIME)?.into_owned();
    let mut list = data.list(ber::SEQUENCE)?;
    let mut singles = Vec::new();
    while !list.is_empty() {
        singles.push(single(list.sequence()?)?);
    }
    let extensions = extensions(&mut data, 1)?;
    data.end()?;
    Ok(Basic {
        version,
        responder,
        produced_at,
        singles,
        extensions,
        algorithm: signature_algorithm,
        signature,
        certificates,
        signed,
    })
}

/// The content of an OID and the parameters which go with it.
type Algorithm<'a> = (Cow<'a, [u8]>, Option<Vec<u8>>);

/// `X509_ALGOR`
fn algorithm<'a>(fields: &mut Reader<'a>) -> Result<Algorithm<'a>> {
    let mut pair = fields.sequence()?;
    let oid = pair.primitive(ber::OID)?;
    let mut parameters = None;
    if !pair.is_empty() {
        let mut der = Vec::new();
        anything(&pair.element()?, &mut der)?;
        parameters = Some(der);
    }
    pair.end()?;
    Ok((oid, parameters))
}

/// The `responderID`, a `CHOICE`.
fn responder(data: &mut Reader) -> Result<Responder> {
    let choice = data.element()?;
    if choice.class != CONTEXT {
        return Err(Bad);
    }
    let mut inner = choice.fields()?;
    let responder = match choice.tag {
        1 => {
            let whole = inner.0;
            name(&mut inner)?;
            Responder::Name(whole[..whole.len() - inner.0.len()].to_vec())
        }
        2 => Responder::Key(inner.primitive(ber::OCTET_STRING)?.into_owned()),
        _ => return Err(Bad),
    };
    inner.end()?;
    Ok(responder)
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
fn extensions(fields: &mut Reader, number: u32) -> Result<Option<Vec<Extension>>> {
    let Some(mut explicit) = fields.explicit(number)? else {
        return Ok(None);
    };
    let mut list = explicit.list(ber::SEQUENCE)?;
    explicit.end()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut extension = list.sequence()?;
        let oid = extension.primitive(ber::OID)?.into_owned();
        let mut critical = None;
        if extension.starts(UNIVERSAL, ber::BOOLEAN)? {
            critical = extension.primitive(ber::BOOLEAN)?.first().copied();
        }
        let value = extension.primitive(ber::OCTET_STRING)?.into_owned();
        extension.end()?;
        out.push(Extension {
            oid,
            critical,
            value,
        });
    }
    Ok(Some(out))
}

fn single(mut fields: Reader) -> Result<Single> {
    let id_read = cert_id_of(&mut fields)?;
    let (status, revoked) = status(&fields.element()?)?;
    let this_update = fields.primitive(ber::GENERALIZED_TIME)?.into_owned();
    let mut next_update = None;
    if let Some(mut explicit) = fields.explicit(0)? {
        next_update = Some(explicit.primitive(ber::GENERALIZED_TIME)?.into_owned());
        explicit.end()?;
    }
    let extensions = extensions(&mut fields, 1)?;
    fields.end()?;
    Ok(Single {
        id: id_read,
        status,
        revoked,
        this_update,
        next_update,
        extensions,
    })
}

/// The `certStatus`, a `CHOICE` of implicitly tagged values.
fn status(value: &Element) -> Result<(Status, Option<Revoked>)> {
    if value.class != CONTEXT {
        return Err(Bad);
    }
    let empty = || value.value(ber::NULL).map(drop);
    match value.tag {
        0 => empty().map(|()| (Status::Good, None)),
        1 => {
            let mut info = value.fields()?;
            let time = info.primitive(ber::GENERALIZED_TIME)?.into_owned();
            let mut reason = None;
            if let Some(mut explicit) = info.explicit(0)? {
                reason = Some(explicit.primitive(ber::ENUMERATED)?.into_owned());
                explicit.end()?;
            }
            info.end()?;
            Ok((Status::Revoked, Some(Revoked { time, reason })))
        }
        2 => empty().map(|()| (Status::Unknown, None)),
        _ => Err(Bad),
    }
}

/// A certificate that comes with the response: it only has to be one.
fn certificate(value: &Element) -> Result<Vec<u8>> {
    let mut der = Vec::new();
    normalise(value, Place::Certificate, 0, &mut der)?;
    Certificate::parse(&der).map_err(|_| Bad)?;
    Ok(der)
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

/// A value of `ANY`. OpenSSL does not read what a `SEQUENCE`, a `SET` or a
/// value of another class in it holds.
fn anything(value: &Element, out: &mut Vec<u8>) -> Result<()> {
    value.any()?;
    normalise(value, Place::Other, 0, out).or_else(|bad| as_it_came(value, bad, out))
}

/// Keeps what could not be normalised where it may be a value of `ANY` whose
/// content is not read.
fn as_it_came(value: &Element, bad: ber::Bad, out: &mut Vec<u8>) -> Result<()> {
    if value.class == UNIVERSAL && !matches!(value.tag, ber::SEQUENCE | ber::SET) {
        return Err(bad);
    }
    out.extend_from_slice(value.whole);
    Ok(())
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
            normalise(&child, place, depth + 1, &mut pieces).or_else(|bad| {
                // Where no type has a tag of its own, one is in an `ANY`.
                if place != Place::Other || child.class == UNIVERSAL {
                    return Err(bad);
                }
                as_it_came(&child, bad, &mut pieces)
            })?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_which_cannot_be_read_are_kept() {
        // A SEQUENCE whose one value says it is longer than what is there.
        let broken = [0x30, 0x02, 0x05, 0x05];
        let value = Reader(&broken).element().unwrap();
        let mut out = Vec::new();
        anything(&value, &mut out).unwrap();
        assert_eq!(out, broken);
    }
}
