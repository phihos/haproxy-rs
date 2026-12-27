//! Diffie-Hellman parameters as OpenSSL's decoder takes them, of a certificate
//! file or of `ssl-dh-param-file`. C: ssl_sock.c, ssl_sock_get_dh_from_bio()

use crate::pem::Reader;
use crate::x509::der::{Der, INTEGER, SEQUENCE, primitive};

/// A header longer than this is that of an encrypted block, which -c has no
/// pass phrase for.
const PLAIN_HEADER: usize = 10;

/// The parameters of a finite field: big-endian, without leading zeros.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameters {
    pub p: Vec<u8>,
    pub g: Vec<u8>,
    /// Of the private value, in bits; 0 where the file says none.
    pub length: u32,
}

fn trimmed(number: &[u8]) -> Vec<u8> {
    let start = number.iter().position(|&b| b != 0).unwrap_or(number.len());
    number[start..].to_vec()
}

/// `DHparams`: the prime, the generator and perhaps the length of the private
/// value. Whatever follows the sequence is not looked at.
pub(crate) fn decode(der: &[u8]) -> Option<Parameters> {
    let mut fields = Der::new(der).enter(SEQUENCE).ok()?;
    // The two numbers are big numbers to OpenSSL, which takes their bytes as
    // they are.
    let mut number = || {
        let field = fields.field().ok()?;
        (field.tag == INTEGER).then_some(field.content)
    };
    let (p, g) = (number()?, number()?);
    let mut length = 0;
    if !fields.is_empty() {
        let field = fields.expect(INTEGER).ok()?;
        let content = field.content;
        (content.len() <= 4).then_some(())?;
        primitive(field).ok()?;
        for &byte in content {
            length = length << 8 | u32::from(byte);
        }
    }
    fields.end().ok()?;
    Some(Parameters {
        p: trimmed(p),
        g: trimmed(g),
        length,
    })
}

/// The first `DH PARAMETERS` block of the file that can be read.
pub fn parameters(file: &[u8]) -> Option<Parameters> {
    let mut reader = Reader::new(file);
    while !reader.at_end() {
        if let Ok(block) = reader.next_block()
            && block.name == b"DH PARAMETERS"
            && block.header.len() <= PLAIN_HEADER
            && let Some(found) = decode(&block.data)
        {
            return Some(found);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_with_padding_are_taken() {
        let der = [0x30, 0x07, 0x02, 0x02, 0x00, 0x05, 0x02, 0x01, 0x02];
        let found = decode(&der).expect("parameters");
        assert_eq!((found.p, found.g), (vec![5], vec![2]));
    }
}
