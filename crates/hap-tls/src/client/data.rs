//! What is known of one connection to a server, for the fetches and the logs:
//! from rustls once the handshake has completed, and else from the plaintext
//! messages that went over the wire.
//! C: ssl_sample.c, which asks OpenSSL's `SSL` object; ssl_sock.c:
//! ssl_sock_handshake()

use std::sync::Arc;

use graviola::hashing::{Hash, Sha256};
use rustls::{AlertDescription, Error, HandshakeKind, PeerIncompatible};

use super::Connect;
use super::sessions::Known;
use crate::connection::{ConnectionData, random_id};
use crate::hello::{self, ServerHello};
use crate::server::Keys;
use crate::x509::Certificate;

const TLS13: u16 = 0x0304;

/// What was seen of a handshake.
#[derive(Clone, Copy, Default)]
pub struct Handshake<'a> {
    /// The bytes sent and received while it lasted.
    pub sent: &'a [u8],
    pub received: &'a [u8],
    /// Once it has completed.
    pub connection: Option<&'a rustls::CommonState>,
    pub keys: Option<&'a Keys>,
    /// `tune.ssl.keylog`
    pub keylog: bool,
}

/// Why a handshake failed, as far as OpenSSL would name it: its number for
/// the reason, without the library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Alert(u8),
    VerifyFailed,
    WrongVersionNumber,
    DataLengthTooLong,
    UnsupportedProtocol,
    /// What OpenSSL cannot write a ClientHello without.
    NoCiphers,
    NoGroups,
    NoSignatures,
    NoKeyShare,
    /// One of those a message which cannot be taken gets, with its text.
    Said(u32, &'static str),
}

impl Reason {
    /// `None` where OpenSSL queues nothing, or nothing that can be told.
    /// `received` is what the server has sent.
    pub fn of(error: &Error, received: &[u8], level: u8) -> Option<Reason> {
        if let Error::PeerMisbehaved(rustls::PeerMisbehaved::SelectedUnofferedKxGroup) = error
            && let Some((number, text)) = super::reasons::small_group(received, level)
        {
            return Some(Reason::Said(number, text));
        }
        // A record starts with its type and a version of major 3.
        if received.len() >= 3 && received[1] != 3 {
            return Some(Reason::WrongVersionNumber);
        }
        // An alert of a level there is not.
        if let Error::AlertReceived(_) = error
            && let [21, _, _, _, _, level, ..] = received
            && !matches!(level, 1 | 2)
        {
            return Some(Reason::Said(0xf6, "unknown alert type"));
        }
        Some(match error {
            Error::AlertReceived(alert) => Reason::Alert(u8::from(*alert)),
            Error::InvalidCertificate(_) => Reason::VerifyFailed,
            Error::InvalidMessage(rustls::InvalidMessage::MessageTooLarge) => {
                Reason::DataLengthTooLong
            }
            Error::PeerIncompatible(
                PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
                | PeerIncompatible::ServerDoesNotSupportTls12Or13,
            ) => Reason::UnsupportedProtocol,
            _ => {
                let (number, text) = super::reasons::of(error, received)?;
                Reason::Said(number, text)
            }
        })
    }

    /// `ERR_GET_REASON()`
    pub fn number(self) -> u32 {
        match self {
            Reason::Alert(alert) => 1000 + u32::from(alert),
            Reason::VerifyFailed => 0x86,
            Reason::WrongVersionNumber => 0x10b,
            Reason::DataLengthTooLong => 0x92,
            Reason::UnsupportedProtocol => 0x102,
            Reason::NoCiphers => 0xb5,
            Reason::NoGroups => 0x127,
            Reason::NoSignatures => 0x76,
            Reason::NoKeyShare => 0x65,
            Reason::Said(number, _) => number,
        }
    }

    /// The alert it was, if it was one of the peer.
    pub fn alert(self) -> Option<AlertDescription> {
        match self {
            Reason::Alert(alert) => Some(AlertDescription::from(alert)),
            _ => None,
        }
    }
}

/// The identifier of a session of TLS 1.2: with a ticket OpenSSL makes it of
/// that, else it is the server's.
fn session_id(received: &[u8], hello: Option<&ServerHello>) -> Vec<u8> {
    match hello::session_ticket(received) {
        Some(ticket) => Sha256::hash(&ticket).as_ref().to_vec(),
        None => hello.map(|h| h.session_id.clone()).unwrap_or_default(),
    }
}

fn parsed(der: &[u8]) -> Option<Arc<Certificate>> {
    Certificate::parse(der).ok().map(Arc::new)
}

impl Connect {
    /// What `ssl_bc_*` and `ssl_s_*` are answered from.
    pub fn data(&self, seen: Handshake<'_>) -> ConnectionData {
        let offered = hello::client_hello(seen.sent);
        let offered = offered.as_deref();
        let answer = hello::server_hello(seen.received);
        let tls13 = match &answer {
            Some(answer) => answer.version == TLS13,
            // Before the ClientHello, the highest version there is.
            None if offered.is_none() => !self.no_tls13,
            None => offered.is_some_and(|h| {
                hello::capture(h, usize::from(u16::MAX))
                    .is_some_and(|c| c.supported_versions.chunks_exact(2).any(|v| v == [3, 4]))
            }),
        };
        let mut data = ConnectionData {
            established: seen.connection.is_some(),
            version: if tls13 { "TLSv1.3" } else { "TLSv1.2" },
            server_name: self.made.sni.clone(),
            client_random: offered.and_then(hello::client_random),
            server_random: answer.as_ref().map(|a| a.random),
            secrets: seen
                .keys
                .filter(|_| seen.keylog)
                .map(Keys::secrets)
                .unwrap_or_default(),
            master_secret: seen.keys.and_then(Keys::master),
            ..ConnectionData::default()
        };
        let Some(connection) = seen.connection else {
            // Before TLS 1.3 the suite and the certificate are the session's
            // once the keys are about to change.
            let agreed = tls13 || hello::changed_cipher(seen.sent);
            if let Some(answer) = answer {
                // `SSL_session_reused()` says so from the ServerHello on.
                data.resumed = answer.psk;
                data.suite = answer.suite.filter(|_| agreed);
                data.alpn = answer.alpn;
            }
            if !tls13 && agreed {
                data.peer = hello::certificates(seen.received)
                    .first()
                    .and_then(|der| parsed(der));
            }
            return data;
        };
        data.suite = connection
            .negotiated_cipher_suite()
            .map(|s| u16::from(s.suite()));
        data.group = connection
            .negotiated_key_exchange_group()
            .map(|g| u16::from(g.name()));
        data.alpn = connection.alpn_protocol().map(<[u8]>::to_vec);
        data.resumed = connection.handshake_kind() == Some(HandshakeKind::Resumed);
        data.unique_id = seen.keys.zip(data.suite).and_then(|(keys, suite)| {
            let handshake = crate::finished::Handshake {
                from_client: seen.sent,
                from_server: seen.received,
                suite,
                resumed: data.resumed,
            };
            keys.unique_id(&handshake, false)
        });
        let chain = connection.peer_certificates().unwrap_or_default();
        data.peer = chain.first().and_then(|der| parsed(der));
        // A resumed session has the certificate without the chain.
        if !data.resumed {
            data.peer_chain = chain.iter().map(|der| der.to_vec()).collect();
        }
        if tls13 {
            // OpenSSL makes one of the ticket the server sends afterwards.
            data.session_id = random_id();
            return data;
        }
        // A session which is resumed without a new ticket stays what it was,
        // which rustls does not say.
        let mut known = if data.resumed {
            self.offered.clone()
        } else {
            Known::default()
        };
        if !data.resumed || hello::session_ticket(seen.received).is_some() {
            known.id = session_id(seen.received, answer.as_ref());
        }
        known.group = data.group.or(known.group);
        data.group = known.group;
        data.session_id = known.id.clone();
        self.made.sessions.know(known);
        data
    }
}
