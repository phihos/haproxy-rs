//! The file of `ssl-dh-param-file`: what OpenSSL's decoder makes a DH key of.
//! rustls has no finite-field Diffie-Hellman, so the parameters are only
//! looked for. C: ssl_sock.c, ssl_sock_get_dh_from_bio()

use crate::pem::Reader;
use crate::x509::der::{Der, INTEGER, SEQUENCE, primitive};

/// A header longer than this is that of an encrypted block, which -c has no
/// pass phrase for.
const PLAIN_HEADER: usize = 10;

/// `DHparams`: the prime, the generator and perhaps the length of the private
/// value. Whatever follows the sequence is not looked at.
fn parameters(der: &[u8]) -> bool {
    let read = || {
        let mut fields = Der::new(der).enter(SEQUENCE).ok()?;
        for _ in 0..2 {
            primitive(fields.expect(INTEGER).ok()?).ok()?;
        }
        if !fields.is_empty() {
            let length = fields.expect(INTEGER).ok()?;
            let fits = length.content.len() <= 4;
            primitive(length).ok()?;
            fits.then_some(())?;
        }
        fields.end().ok()
    };
    read().is_some()
}

/// Whether some `DH PARAMETERS` block of the file can be read. Blocks that
/// cannot are passed over.
pub fn loadable(file: &[u8]) -> bool {
    let mut reader = Reader::new(file);
    while !reader.at_end() {
        if let Ok(block) = reader.next_block()
            && block.name == b"DH PARAMETERS"
            && block.header.len() <= PLAIN_HEADER
            && parameters(&block.data)
        {
            return true;
        }
    }
    false
}
