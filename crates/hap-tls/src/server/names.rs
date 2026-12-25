//! `GeneralName`s, as alternative names, distribution points and name
//! constraints hold them.
//! C (OpenSSL 3.5): v3_genn.c

use super::name;
use crate::x509::der::{self, Der, DerError, Value};

pub const OTHER_NAME: u8 = 0;
pub const EMAIL: u8 = 1;
pub const DNS: u8 = 2;
pub const DIRECTORY: u8 = 4;
pub const URI: u8 = 6;
pub const ADDRESS: u8 = 7;

/// One name of `kind`, the tag number of its choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneralName {
    pub kind: u8,
    /// Of a `directoryName` its canonical form; of an `otherName` the value
    /// with its tag; of the others the content.
    pub value: Vec<u8>,
    /// The type of an `otherName`.
    pub type_id: Vec<u8>,
}

/// The canonical form of the `Name` at the start of `bytes`.
pub fn directory(bytes: &[u8]) -> Result<Vec<u8>, DerError> {
    // Of the types a certificate's own names may have.
    crate::x509::parse_name(bytes).ok_or(DerError::OtherType)?;
    let mut sets = Der::new(bytes).enter(der::SEQUENCE)?;
    let mut out = Vec::new();
    while !sets.is_empty() {
        out.extend(set(sets.expect(der::SET)?.content)?);
    }
    Ok(out)
}

/// The canonical form of the attributes of one relative name.
pub fn set(content: &[u8]) -> Result<Vec<u8>, DerError> {
    let mut members = Der::new(content);
    let mut attributes = Vec::new();
    while !members.is_empty() {
        let mut pair = members.enter(der::SEQUENCE)?;
        let oid = pair.expect(der::OID)?.content;
        let value = pair.any()?;
        pair.end()?;
        attributes.push(name::attribute(oid, value.tag, value.content));
    }
    Ok(name::relative(attributes))
}

pub fn parse(value: Value) -> Result<GeneralName, DerError> {
    if value.tag & 0xc0 != 0x80 || value.tag & 0x1f > 8 {
        return Err(DerError::WrongTag);
    }
    let kind = value.tag & 0x1f;
    let constructed = value.tag & 0x20 != 0;
    // `otherName`, `x400Address`, `directoryName` and `ediPartyName`; the
    // strings may come in pieces.
    let piecewise = matches!(kind, EMAIL | DNS | URI | ADDRESS);
    if constructed != matches!(kind, 0 | 3 | 4 | 5) && !piecewise {
        return Err(DerError::WrongTag);
    }
    let mut type_id = Vec::new();
    let value = match kind {
        OTHER_NAME => {
            let mut fields = Der::new(value.content);
            type_id = fields.expect(der::OID)?.content.to_vec();
            let explicit = fields.expect(der::context(0))?;
            fields.end()?;
            let inner = Der::new(explicit.content).field()?;
            if inner.tag & 0x20 == 0 {
                der::primitive(inner)?;
            }
            explicit.content.to_vec()
        }
        DIRECTORY => directory(value.content)?,
        _ if piecewise => der::string(value, 5)?,
        _ => value.content.to_vec(),
    };
    Ok(GeneralName {
        kind,
        value,
        type_id,
    })
}

/// The names of the content of `GeneralNames`.
pub fn list(content: &[u8]) -> Result<Vec<GeneralName>, DerError> {
    let mut names = Der::new(content);
    let mut out = Vec::new();
    while !names.is_empty() {
        out.push(parse(names.any()?)?);
    }
    Ok(out)
}
