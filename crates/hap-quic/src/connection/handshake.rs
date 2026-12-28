//! The TLS side: CRYPTO data to and from rustls, the keys and the transport
//! parameters (`quic_ssl.c`, `ssl_clienthello.c`,
//! `quic_transport_params_store()`).

use super::Note;
use std::cell::Cell;
use std::rc::Rc;

use hap_tls::quic::{OneRtt, initial_keys};
use rustls::quic::{KeyChange, Space as TlsSpace};
use rustls::{CipherSuite, CommonState};

use super::space::{Control, Frm, Sent};
use super::{Connection, Event, Host, State, Streams, Tls};
use crate::error::ConnectionError;
use crate::recovery::Space;
use crate::transport_params::{Expected, ParameterError, TransportParameters};
use crate::{Side, Version};

const UNEXPECTED_MESSAGE: u8 = 10;
const HANDSHAKE_FAILURE: u8 = 40;
const ILLEGAL_PARAMETER: u8 = 47;
const INTERNAL_ERROR_ALERT: u8 = 80;
const MISSING_EXTENSION: u8 = 109;
const UNRECOGNIZED_NAME: u8 = 112;
const NO_APPLICATION_PROTOCOL: u8 = 120;

/// The longest ClientHello that is collected.
const HELLO_LIMIT: usize = 0xffff;

use super::watch::Failure;

impl<S: Streams, H: Host> Connection<S, H> {
    fn alert(&mut self, alert: u8) {
        self.close(ConnectionError::tls(alert));
        self.tell(super::watch::Note::AlertSet);
    }

    /// Gives TLS what has arrived in order and takes what it has to send
    /// (`qc_ssl_provide_all_quic_data()`, `qc_ssl_do_hanshake()`).
    pub(super) fn pump_tls(&mut self) {
        for space in Space::ALL {
            if self.immediate_close {
                return;
            }
            let data = self.spaces[space as usize].crypto_rx.take();
            if data.is_empty() {
                continue;
            }
            self.feed(space, &data);
        }
        self.take_tls_output();
        self.check_complete();
    }

    fn feed(&mut self, space: Space, data: &[u8]) {
        let tls_space = match space {
            Space::Initial => TlsSpace::Initial,
            Space::Handshake => TlsSpace::Handshake,
            Space::Application => TlsSpace::ApplicationData,
        };
        if self.side == Side::Client && space == Space::Initial {
            self.host.client_initial(false, data);
        }
        let failed = match &mut self.tls {
            Tls::Hello(hello) => {
                // A server has no other keys before the ClientHello.
                hello.extend_from_slice(data);
                self.client_hello();
                return;
            }
            Tls::Server(tls, _) => tls
                .read_hs_in_space(data, tls_space)
                .is_err()
                .then(|| tls.alert()),
            Tls::Client(tls) => match tls.read_hs_in_space(data, tls_space) {
                Ok(()) => None,
                Err(error) => {
                    self.tls_error = Some(error);
                    Some(tls.alert())
                }
            },
            Tls::Done => return,
        };
        if let Some(alert) = failed {
            self.take_tls_output();
            let alert = alert.map_or(INTERNAL_ERROR_ALERT, u8::from);
            // That no protocol is shared is found by a callback of C's own.
            if alert != NO_APPLICATION_PROTOCOL {
                self.tell(Note::TlsAlert {
                    alert,
                    state: self.state,
                });
            }
            self.alert(alert);
        }
    }

    /// A server has collected CRYPTO data: once the ClientHello is whole, the
    /// transport parameters are read, the version chosen and the TLS
    /// connection made.
    fn client_hello(&mut self) {
        let Tls::Hello(received) = &self.tls else {
            return;
        };
        let Some(&[kind, a, b, c]) = received.first_chunk() else {
            return;
        };
        let length = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
        if kind != 1 {
            self.alert(UNEXPECTED_MESSAGE);
            return;
        }
        if length > HELLO_LIMIT {
            self.alert(ILLEGAL_PARAMETER);
            return;
        }
        if received.len() < 4 + length {
            return;
        }
        let Tls::Hello(received) = std::mem::replace(&mut self.tls, Tls::Done) else {
            return;
        };
        let extension = if self.original_version == Version::Draft29 {
            0xffa5
        } else {
            0x39
        };
        let message = received.get(..4 + length).unwrap_or_default();
        let Some(data) = hello_extension(message, extension) else {
            self.alert(MISSING_EXTENSION);
            return;
        };
        let expected = Expected {
            source_cid: &self.dcid,
            retry_source_cid: None,
            early: None,
        };
        // A mismatch of the source ID is found last (C keeps what it decoded).
        let peer = match TransportParameters::from_peer(data, Side::Client, expected) {
            Ok(peer) => peer,
            Err(ParameterError::Malformed) => {
                self.tell(Note::Failed(Failure::ParametersMalformed));
                self.alert(UNRECOGNIZED_NAME);
                return;
            }
            Err(ParameterError::Close(error)) => {
                self.tell(Note::Failed(Failure::ParametersInvalid));
                self.close(error);
                return;
            }
        };
        if let Some(version) = peer.negotiated_version
            && version != self.original_version
        {
            self.negotiated_version = Some(version);
            self.negotiated_initial = Some(initial_keys(version.tls(), &self.odcid, self.side));
        }
        self.store_peer(peer, true);
        let version = self.version();
        let Some(params) = self.local_params.encode(Side::Server, Some(version)) else {
            self.alert(INTERNAL_ERROR_ALERT);
            return;
        };
        match self.host.accept_tls(message, version, params) {
            Ok(tls) => {
                self.tls = Tls::Server(Box::new(tls.connection), tls.refuse_aes128);
                self.feed(Space::Initial, &received);
                if let Tls::Server(tls, _) = &self.tls {
                    self.early = tls.zero_rtt_keys();
                }
            }
            Err(alert) => self.alert(alert),
        }
    }

    /// `for_streams`: the limits of the peer are those of the streams from
    /// now on.
    fn store_peer(&mut self, peer: TransportParameters, for_streams: bool) {
        if peer.max_ack_delay != 0 {
            self.recovery.path.max_ack_delay =
                u32::try_from(peer.max_ack_delay).unwrap_or(u32::MAX);
        }
        self.idle.max = u32::try_from(self.local_params.idle_timeout(&peer)).unwrap_or(u32::MAX);
        if for_streams {
            self.streams.peer_parameters(&peer);
        }
        self.tell(super::watch::Note::PeerParameters(&peer));
        self.peer_params = peer;
    }

    fn tls_common(&self) -> Option<&CommonState> {
        match &self.tls {
            Tls::Server(tls, _) => Some(tls),
            Tls::Client(tls) => Some(tls),
            Tls::Hello(_) | Tls::Done => None,
        }
    }

    fn take_tls_output(&mut self) {
        loop {
            let mut out = Vec::new();
            let change = match &mut self.tls {
                Tls::Server(tls, _) => tls.write_hs(&mut out),
                Tls::Client(tls) => tls.write_hs(&mut out),
                Tls::Hello(_) | Tls::Done => return,
            };
            let wrote = !out.is_empty();
            // C: ha_quic_add_handshake_data(): once closing, nothing is kept.
            if wrote && self.side == Side::Server && self.tls_space == Space::Initial {
                self.host.server_hello(&out);
            }
            if wrote && self.side == Side::Client && self.tls_space == Space::Initial {
                self.host.client_initial(true, &out);
            }
            if wrote && !self.immediate_close {
                self.crypto_out(self.tls_space, &out);
            }
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.handshake = Some(keys);
                    self.tls_space = Space::Handshake;
                    self.check_suite();
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.one_rtt = Some(OneRtt::new(keys, next));
                    self.tls_space = Space::Application;
                    if self.side == Side::Client {
                        // RFC 9001 4.9.3
                        self.early = None;
                        self.server_parameters();
                    }
                }
                None if !wrote => return,
                None => {}
            }
        }
    }

    fn check_suite(&mut self) {
        let Tls::Server(tls, true) = &self.tls else {
            return;
        };
        if tls
            .negotiated_cipher_suite()
            .is_some_and(|s| s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256)
        {
            self.alert(HANDSHAKE_FAILURE);
        }
    }

    /// Queues CRYPTO data of TLS, joining the frame still waiting
    /// (`qc_ssl_crypto_data_cpy()`).
    fn crypto_out(&mut self, space: Space, data: &[u8]) {
        let s = &mut self.spaces[space as usize];
        if s.discarded {
            return;
        }
        let offset = s.crypto_tx.len() as u64;
        s.crypto_tx.extend_from_slice(data);
        let waiting = s.queue.iter_mut().find_map(|f| match f {
            Sent::Control(Frm {
                what: Control::Crypto { length, .. },
                ..
            }) => Some(length),
            _ => None,
        });
        match waiting {
            Some(length) => *length += data.len(),
            None => s.queue.push_back(Sent::Control(Frm {
                what: Control::Crypto {
                    offset,
                    length: data.len(),
                },
                losses: 0,
                acked: Rc::new(Cell::new(false)),
            })),
        }
    }

    /// A client has the keys of 1-RTT packets: the server's transport
    /// parameters are read.
    fn server_parameters(&mut self) {
        let Tls::Client(tls) = &self.tls else {
            return;
        };
        let Some(data) = tls.quic_transport_parameters() else {
            self.alert(HANDSHAKE_FAILURE);
            return;
        };
        let retried = (!self.retry_token.is_empty()).then_some(&self.odcid[..]);
        // A server which has taken 0-RTT data may lower no limit of it.
        let early = self.early_params.take();
        let expected = Expected {
            source_cid: &self.dcid,
            retry_source_cid: retried,
            early: early.as_ref().filter(|_| tls.is_early_data_accepted()),
        };
        match TransportParameters::from_peer(data, Side::Server, expected) {
            // Streams which began with what was remembered stay with it,
            // whatever the server allows now. C: qcc_init() reads the
            // limits once.
            Ok(peer) => self.store_peer(peer, early.is_none()),
            Err(ParameterError::Malformed) => {
                self.tell(Note::Failed(Failure::ParametersMalformed));
                self.alert(HANDSHAKE_FAILURE);
            }
            Err(ParameterError::Close(error)) => {
                self.tell(Note::Failed(Failure::ParametersInvalid));
                self.quiet_close =
                    early.is_some() && tls.is_early_data_accepted() && !self.immediate_close;
                self.close(error);
            }
        }
    }

    fn check_complete(&mut self) {
        if self.state >= State::Complete || self.immediate_close || self.one_rtt.is_none() {
            return;
        }
        let Some(tls) = self.tls_common() else {
            return;
        };
        if tls.is_handshaking() {
            return;
        }
        if tls.alpn_protocol().is_none() {
            self.tell(Note::Failed(Failure::NoAlpn));
            self.alert(NO_APPLICATION_PROTOCOL);
            return;
        }
        self.recovery.path.complete = true;
        if self.side == Side::Server {
            self.state = State::Confirmed;
            self.recovery.path.confirmed = true;
        } else {
            self.state = State::Complete;
        }
        if self.early.is_none() {
            self.drop_pending_early();
        }
        self.tell(Note::State(self.state));
        self.events.push_back(Event::Complete);
        self.queue_post_handshake();
    }
}

/// The data of the extension `wanted` of a ClientHello message.
fn hello_extension(message: &[u8], wanted: u16) -> Option<&[u8]> {
    fn skip<'a>(data: &mut &'a [u8], length_bytes: usize) -> Option<&'a [u8]> {
        let (length, rest) = data.split_at_checked(length_bytes)?;
        let length = length.iter().fold(0, |n, &b| (n << 8) | usize::from(b));
        let (value, rest) = rest.split_at_checked(length)?;
        *data = rest;
        Some(value)
    }
    // The handshake header, the version and the random.
    let mut data = message.get(4 + 2 + 32..)?;
    skip(&mut data, 1)?;
    skip(&mut data, 2)?;
    skip(&mut data, 1)?;
    let mut extensions = skip(&mut data, 2)?;
    while let Some((id, rest)) = extensions.split_first_chunk::<2>() {
        extensions = rest;
        let value = skip(&mut extensions, 2)?;
        if u16::from_be_bytes(*id) == wanted {
            return Some(value);
        }
    }
    None
}
