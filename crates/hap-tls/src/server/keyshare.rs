//! What OpenSSL says of a client's key share, or of the point of its
//! `ClientKeyExchange`, which the exchange has refused. rustls only says that
//! it did.
//! C: ssl_sock.c: ssl_sock_handshake(), `ERR_peek_error()`

use rustls::crypto::SupportedKxGroup;

use crate::hello;

const LENGTH: &str = "error:0A00009F:SSL routines::length mismatch";
const BAD_SHARE: &str = "error:0A00006C:SSL routines::bad key share";
const BAD_POINT: &str = "error:0A000132:SSL routines::bad ecpoint";
const KEY: &str = "error:1C80009E:Provider routines::invalid key";
const DERIVATION: &str = "error:1C8000A4:Provider routines::failed during derivation";
const TOO_SMALL: &str = "error:08000064:elliptic curve routines::buffer too small";
const ENCODING: &str = "error:08000066:elliptic curve routines::invalid encoding";
const NOT_ON_CURVE: &str = "error:0800006B:elliptic curve routines::point is not on curve";

const SECP256R1: u16 = 23;
const SECP384R1: u16 = 24;
const SECP521R1: u16 = 25;
const X25519: u16 = 29;

/// The primes of the fields of P-256, P-384 and P-521.
const P256: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];
const P384: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];
const P521: [u8; 66] = {
    let mut p = [0xff; 66];
    p[0] = 1;
    p
};

fn prime(curve: u16) -> Option<&'static [u8]> {
    match curve {
        SECP256R1 => Some(&P256),
        SECP384R1 => Some(&P384),
        SECP521R1 => Some(&P521),
        _ => None,
    }
}

/// Why a point of `curve`, which was refused, is none.
fn point(curve: u16, share: &[u8]) -> &'static str {
    let Some(prime) = prime(curve) else {
        return ENCODING;
    };
    let size = prime.len();
    let coordinates = share.get(1..).filter(|c| c.len() == 2 * size);
    let Some(coordinates) = coordinates.filter(|_| share.first() == Some(&4)) else {
        return ENCODING;
    };
    let (x, y) = coordinates.split_at(size);
    if x >= prime || y >= prime {
        ENCODING
    } else {
        NOT_ON_CURVE
    }
}

/// Whether `group` takes `share`.
fn takes(groups: &[&'static dyn SupportedKxGroup], number: u16, share: &[u8]) -> bool {
    groups
        .iter()
        .find(|g| u16::from(g.name()) == number)
        .is_none_or(|g| g.start_and_complete(share).is_ok())
}

/// A share of TLS 1.3 for the group `number`.
fn share_of(
    all: &[&'static dyn SupportedKxGroup],
    number: u16,
    share: &[u8],
) -> Option<&'static str> {
    // The curve of a hybrid group, the bytes of its value and of the KEM's,
    // and which comes first.
    let (curve, public, kem, curve_first) = match number {
        X25519 => {
            return Some(if share.len() == 32 {
                DERIVATION
            } else {
                BAD_POINT
            });
        }
        SECP256R1 | SECP384R1 | SECP521R1 => {
            return Some(match share.first() {
                Some(4) => point(number, share),
                _ => BAD_POINT,
            });
        }
        0x0200..=0x0202 => return Some(KEY),
        0x11eb => (SECP256R1, 65, 1184, true),
        0x11ed => (SECP384R1, 97, 1568, true),
        0x11ec => (X25519, 32, 1184, false),
        _ => return None,
    };
    if share.len() != public + kem {
        return Some(KEY);
    }
    let value = if curve_first {
        &share[..public]
    } else {
        &share[kem..]
    };
    Some(match takes(all, curve, value) {
        true => KEY,
        false if curve == X25519 => DERIVATION,
        false => point(curve, value),
    })
}

/// The point of a `ClientKeyExchange` of TLS 1.2 on the curve `number`.
fn exchange_of(number: u16, value: &[u8]) -> Option<&'static str> {
    Some(match number {
        X25519 if value.len() != 32 => BAD_SHARE,
        X25519 => DERIVATION,
        _ if value.is_empty() => TOO_SMALL,
        _ => point(number, value),
    })
}

/// The reason for the handshake of which `received` came from the client and
/// `sent` went to it, on a line which exchanges keys with `offered`.
pub fn reason(
    received: &[u8],
    sent: &[u8],
    offered: &[&'static dyn SupportedKxGroup],
) -> Option<&'static str> {
    if let Some(value) = hello::exchanged(received) {
        return exchange_of(hello::exchange_group(sent)?, &value);
    }
    let client = hello::client_hello(received)?;
    // OpenSSL reads every share's length before it looks for one.
    if hello::shares(&client).any(|(_, share)| share.is_empty()) {
        return Some(LENGTH);
    }
    let (number, share) = offered.iter().find_map(|group| {
        let number = u16::from(group.name());
        hello::shares(&client).find(|&(of, _)| of == number)
    })?;
    share_of(&crate::crypto::provider().kx_groups, number, share)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn points_which_are_none() {
        let mut off = vec![4; 65];
        assert_eq!(point(SECP256R1, &off), NOT_ON_CURVE);
        off[1..33].fill(0xff);
        assert_eq!(point(SECP256R1, &off), ENCODING);
        assert_eq!(point(SECP256R1, &off[..64]), ENCODING);
        assert_eq!(exchange_of(SECP384R1, &[]), Some(TOO_SMALL));
        assert_eq!(exchange_of(X25519, &[0; 31]), Some(BAD_SHARE));
    }

    #[test]
    fn shares_which_are_refused() {
        let all = &crate::crypto::provider().kx_groups;
        assert_eq!(share_of(all, X25519, &[0; 31]), Some(BAD_POINT));
        assert_eq!(share_of(all, X25519, &[0; 32]), Some(DERIVATION));
        assert_eq!(share_of(all, SECP521R1, &[2; 67]), Some(BAD_POINT));
        assert_eq!(share_of(all, 0x11ec, &[0; 1216]), Some(DERIVATION));
        assert_eq!(share_of(all, 0x11eb, &[0; 1249]), Some(ENCODING));
        assert_eq!(share_of(all, 0x0201, &[0; 3]), Some(KEY));
    }
}
