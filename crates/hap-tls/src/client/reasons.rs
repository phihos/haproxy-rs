//! What OpenSSL says of a flight of a server which rustls cannot take: rustls
//! tells less of a message than OpenSSL does, so the message is looked at.
//! C (OpenSSL 3.5): statem_clnt.c, extensions.c: tls_collect_extensions(),
//! extensions_clnt.c, rec_layer_s3.c

use rustls::{Error, InvalidMessage, PeerMisbehaved};

use crate::algorithms::{self, support::DHE_SUITES};

/// `ERR_GET_REASON()` and its text.
pub(super) type Said = (u32, &'static str);

const UNEXPECTED_MESSAGE: Said = (0xf4, "unexpected message");
const LENGTH_MISMATCH: Said = (0x9f, "length mismatch");
const BAD_EXTENSION: Said = (0x6e, "bad extension");
const BAD_LENGTH: Said = (0x10f, "bad length");
const UNSOLICITED: Said = (0xd9, "unsolicited extension");
const RENEGOTIATION: Said = (0x150, "renegotiation encoding err");
const NOT_RENEGOTIATING: Said = (0x152, "unsafe legacy renegotiation disabled");

const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;

/// The first handshake messages of `received`, which are in clear.
fn messages(received: &[u8]) -> Vec<u8> {
    let mut messages = Vec::new();
    let mut rest = received;
    while let [kind, _, _, high, low, tail @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        let body = &tail[..length.min(tail.len())];
        if *kind != HANDSHAKE {
            break;
        }
        messages.extend_from_slice(body);
        rest = &tail[body.len()..];
    }
    messages
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> Result<&'a [u8], Said> {
    let (taken, left) = rest.split_at_checked(count).ok_or(LENGTH_MISMATCH)?;
    *rest = left;
    Ok(taken)
}

fn number(bytes: &[u8]) -> usize {
    bytes.iter().fold(0, |n, &b| n << 8 | usize::from(b))
}

/// The reason when the group of a DHE suite is smaller than `level` takes
/// (`tls_process_ske_dhe()`); rustls only says that it does not know it.
pub(super) fn small_group(received: &[u8], level: u8) -> Option<Said> {
    let messages = messages(received);
    let mut rest = messages.as_slice();
    let mut dhe = false;
    while let [kind, a, b, c, tail @ ..] = rest {
        let (body, next) = tail.split_at_checked(number(&[*a, *b, *c]))?;
        rest = next;
        if *kind == 2 {
            let at = 35 + usize::from(*body.get(34)?);
            let suite = u16::try_from(number(body.get(at..at + 2)?)).ok()?;
            dhe = DHE_SUITES.contains(&suite);
        } else if *kind == 12 && dhe {
            let mut body = body;
            let length = number(take(&mut body, 2).ok()?);
            let prime = take(&mut body, length).ok()?;
            let prime = &prime[prime.iter().position(|&b| b != 0)?..];
            let bits = prime.len() * 8 - prime[0].leading_zeros() as usize;
            let least = [0, 1024, 2048, 3072, 7680, 15360];
            let small = bits < least[usize::from(level).min(5)];
            return small.then_some((0x18a, "dh key too small"));
        }
    }
    None
}

/// The first thing wrong with a ServerHello (`tls_process_server_hello()`).
fn server_hello(mut body: &[u8]) -> Result<(), Said> {
    let version = number(take(&mut body, 2)?);
    take(&mut body, 32)?;
    let session = number(take(&mut body, 1)?);
    if session > 32 {
        return Err((0x12c, "ssl3 session id too long"));
    }
    take(&mut body, session + 3)?;
    if version == 0x0304 {
        return Err(BAD_EXTENSION);
    }
    let mut renegotiation = false;
    let mut versions = false;
    if !body.is_empty() {
        let length = number(take(&mut body, 2)?);
        if length != body.len() {
            return Err(BAD_LENGTH);
        }
    }
    let mut seen = Vec::new();
    while !body.is_empty() {
        let head = take(&mut body, 4).map_err(|_| BAD_EXTENSION)?;
        let kind = number(&head[..2]);
        let data = take(&mut body, number(&head[2..])).map_err(|_| BAD_EXTENSION)?;
        if seen.contains(&kind) {
            return Err(BAD_EXTENSION);
        }
        seen.push(kind);
        match kind {
            // server_name has no content in an answer.
            0 if !data.is_empty() => return Err(BAD_EXTENSION),
            0xff01 if data != [0] => return Err(RENEGOTIATION),
            0xff01 => renegotiation = true,
            43 if data.len() != 2 => return Err(LENGTH_MISMATCH),
            43 => versions = true,
            // A key share is a group and a key of the length it says.
            51 if data.len() > 2
                && (data.len() < 4 || number(&data[2..4]) != data.len() - 4 || data.len() == 4) =>
            {
                return Err(LENGTH_MISMATCH);
            }
            _ => {}
        }
    }
    if !renegotiation && !versions {
        return Err(NOT_RENEGOTIATING);
    }
    Ok(())
}

/// The first thing wrong with a Certificate of TLS 1.2
/// (`tls_process_server_certificate()`).
fn certificate(mut body: &[u8]) -> Result<(), Said> {
    let length = number(take(&mut body, 3)?);
    if length != body.len() || length == 0 {
        return Err(LENGTH_MISMATCH);
    }
    while !body.is_empty() {
        let length = number(take(&mut body, 3)?);
        take(&mut body, length).map_err(|_| (0x87, "cert length mismatch"))?;
    }
    Ok(())
}

/// Of a message which rustls cannot decode.
fn undecoded(received: &[u8]) -> Said {
    if received.first() == Some(&ALERT) {
        return (0xcd, "invalid alert");
    }
    let messages = messages(received);
    let mut rest = messages.as_slice();
    let mut first = true;
    while let [kind, a, b, c, tail @ ..] = rest {
        if first && *kind != 2 {
            return UNEXPECTED_MESSAGE;
        }
        first = false;
        let Some((body, after)) = tail.split_at_checked(number(&[*a, *b, *c])) else {
            break;
        };
        let found = match kind {
            2 => server_hello(body).err(),
            11 => certificate(body).err(),
            _ => None,
        };
        if let Some(found) = found {
            return found;
        }
        rest = after;
    }
    LENGTH_MISMATCH
}

/// A suite the server chose without it having been offered.
fn unoffered_suite(received: &[u8]) -> Said {
    let messages = messages(received);
    let suite = messages
        .get(4 + 34..)
        .and_then(|rest| rest.split_first())
        .and_then(|(&session, rest)| rest.get(usize::from(session)..)?.get(..2))
        .map(|s| u16::from_be_bytes([s[0], s[1]]));
    let known = algorithms::ciphers(b"ALL:COMPLEMENTOFALL:@SECLEVEL=0")
        .is_some_and(|all| all.iter().any(|c| Some(c.id) == suite));
    if known || matches!(suite, Some(0x1301..=0x1305)) {
        (0x105, "wrong cipher returned")
    } else {
        (0xf8, "unknown cipher returned")
    }
}

/// `None` where OpenSSL says nothing, or nothing that can be told here.
pub(super) fn of(error: &Error, received: &[u8]) -> Option<Said> {
    Some(match error {
        Error::InappropriateMessage { .. } => UNEXPECTED_MESSAGE,
        // OpenSSL passes over a HelloRequest.
        Error::InappropriateHandshakeMessage { got_type, .. }
            if *got_type != rustls::HandshakeType::HelloRequest =>
        {
            UNEXPECTED_MESSAGE
        }
        Error::InvalidMessage(invalid) => match invalid {
            InvalidMessage::HandshakePayloadTooLarge => (0x98, "excessive message size"),
            InvalidMessage::InvalidContentType => UNEXPECTED_MESSAGE,
            InvalidMessage::InvalidCcs => (0x67, "bad change cipher spec"),
            InvalidMessage::DuplicateExtension(_) => BAD_EXTENSION,
            InvalidMessage::IllegalEmptyList(_) => UNSOLICITED,
            InvalidMessage::InvalidEmptyPayload if received.first() == Some(&HANDSHAKE) => {
                return None;
            }
            InvalidMessage::MissingData(_)
            | InvalidMessage::TrailingData(_)
            | InvalidMessage::MessageTooShort
            | InvalidMessage::IllegalEmptyValue
            | InvalidMessage::MissingKeyExchange
            | InvalidMessage::InvalidEmptyPayload => undecoded(received),
            _ => return None,
        },
        Error::PeerMisbehaved(wrong) => match wrong {
            PeerMisbehaved::UnsolicitedServerHelloExtension => UNSOLICITED,
            PeerMisbehaved::SelectedUnofferedCompression => (0x157, "compression disabled"),
            PeerMisbehaved::SelectedUnofferedCipherSuite => unoffered_suite(received),
            PeerMisbehaved::SelectedUnusableCipherSuiteForVersion => {
                // A legacy version of TLS 1.3 is no version at all.
                match messages(received).get(4..6) {
                    Some([3, 4]) => BAD_EXTENSION,
                    _ => (0x105, "wrong cipher returned"),
                }
            }
            PeerMisbehaved::SelectedTls12UsingTls13VersionExtension => {
                (0x74, "bad protocol version number")
            }
            PeerMisbehaved::MissingKeyShare => (0x65, "no suitable key share"),
            PeerMisbehaved::WrongGroupForKeyShare => (0x6c, "bad key share"),
            PeerMisbehaved::InvalidKeyShare => (0x132, "bad ecpoint"),
            PeerMisbehaved::IllegalHelloRetryRequestWithNoChanges => {
                (0xd6, "no change following hrr")
            }
            _ => return None,
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::HandshakeType;

    #[test]
    fn a_broken_hello_is_named_as_openssl_names_it() {
        // Three bytes of a ServerHello's four.
        let short = [22, 3, 3, 0, 4, 2, 0, 0, 0];
        let error = Error::InvalidMessage(InvalidMessage::MissingData("ProtocolVersion"));
        assert_eq!(of(&error, &short), Some(LENGTH_MISMATCH));
        let alert = [21, 3, 3, 0, 1, 2];
        assert_eq!(of(&error, &alert), Some((0xcd, "invalid alert")));
        let wrong = Error::InappropriateHandshakeMessage {
            expect_types: Vec::new(),
            got_type: HandshakeType::Finished,
        };
        assert_eq!(of(&wrong, &short), Some(UNEXPECTED_MESSAGE));
    }
}
