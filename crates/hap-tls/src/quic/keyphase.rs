//! The keys of 1-RTT packets and their updates (RFC 9001 6), as C switches
//! them in `qc_pkt_decrypt()` and `qc_check_aead_confidentiality_limit()`.

use std::mem;

use rustls::Error;
use rustls::quic::{HeaderProtectionKey, Keys, PacketKey, PacketKeySet, Secrets, Tag};

/// Why a 1-RTT packet was not opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OpenError {
    /// It does not authenticate. C counts these for the integrity limit of the
    /// connection, those of the other packet number spaces included.
    #[error("packet does not authenticate")]
    Unauthenticated,
    /// It asks for the keys of the previous phase and there was none. C drops
    /// it without counting it.
    #[error("no keys of the previous key phase")]
    NoPreviousKeys,
}

/// The confidentiality limit is reached and no key update is possible: C closes
/// with `AEAD_LIMIT_REACHED`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("AEAD confidentiality limit reached")]
pub struct LimitReached;

/// The keys of the application data packet number space. Packet numbers must
/// rise from one [`seal`](Self::seal) to the next.
pub struct OneRtt {
    header_local: Box<dyn HeaderProtectionKey>,
    header_remote: Box<dyn HeaderProtectionKey>,
    local: Box<dyn PacketKey>,
    remote: Box<dyn PacketKey>,
    previous_remote: Option<Box<dyn PacketKey>>,
    next: PacketKeySet,
    secrets: Secrets,
    phase: bool,
    /// We updated and the peer has not sent with the new keys yet.
    unanswered: bool,
    /// The lowest packet number received in this phase.
    received_from: u64,
    /// The lowest packet number to be sent with the keys of this phase.
    sent_from: u64,
    /// Packets sealed with the keys of this phase.
    sealed: u64,
    /// The packet number after the last one sealed.
    next_packet_number: u64,
}

impl OneRtt {
    /// Takes what rustls gives in `KeyChange::OneRtt`.
    pub fn new(keys: Keys, mut secrets: Secrets) -> Self {
        let next = secrets.next_packet_keys();
        Self {
            header_local: keys.local.header,
            header_remote: keys.remote.header,
            local: keys.local.packet,
            remote: keys.remote.packet,
            previous_remote: None,
            next,
            secrets,
            phase: false,
            unanswered: false,
            received_from: 0,
            sent_from: 0,
            sealed: 0,
            next_packet_number: 0,
        }
    }

    /// Protects the headers of the packets we send.
    pub fn header_local(&self) -> &dyn HeaderProtectionKey {
        &*self.header_local
    }

    /// Unprotects the headers of the packets we receive.
    pub fn header_remote(&self) -> &dyn HeaderProtectionKey {
        &*self.header_remote
    }

    /// The Key Phase bit of the packets we send.
    pub fn phase(&self) -> bool {
        self.phase
    }

    /// An update of ours whatever the limit says, as peers start them.
    #[cfg(test)]
    pub(super) fn force_update(&mut self) {
        self.update();
        self.unanswered = true;
    }

    #[cfg(test)]
    pub(super) fn set_sealed(&mut self, sealed: u64) {
        self.sealed = sealed;
    }

    /// The failures to authenticate that a connection may see with this AEAD.
    pub fn integrity_limit(&self) -> u64 {
        self.remote.integrity_limit()
    }

    fn update(&mut self) {
        let next = self.secrets.next_packet_keys();
        let current = mem::replace(&mut self.next, next);
        self.local = current.local;
        self.previous_remote = Some(mem::replace(&mut self.remote, current.remote));
        self.phase = !self.phase;
        self.sealed = 0;
        self.sent_from = self.next_packet_number;
    }

    /// Opens a packet whose header protection is removed. `phase` is its Key
    /// Phase bit, `largest` the largest packet number received before it in
    /// this space. A packet which starts a new phase and authenticates moves
    /// both directions on. `payload` ends with the tag and is zeroed when the
    /// packet does not authenticate; the result is the plain text.
    pub fn open<'a>(
        &mut self,
        phase: bool,
        packet_number: u64,
        largest: Option<u64>,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], OpenError> {
        let mut next = false;
        let mut previous = false;
        if phase != self.phase {
            if self.unanswered || packet_number < self.received_from {
                previous = true;
            } else {
                next = largest.is_none_or(|largest| packet_number > largest);
            }
        }
        let key = if previous {
            self.previous_remote
                .as_deref()
                .ok_or(OpenError::NoPreviousKeys)?
        } else if next {
            &*self.next.remote
        } else {
            &*self.remote
        };
        let text = key
            .decrypt_in_place(packet_number, header, payload)
            .map_err(|_| OpenError::Unauthenticated)?;
        if next {
            self.update();
            self.received_from = packet_number;
        } else if !previous && self.unanswered {
            // The peer has moved to the new phase.
            self.unanswered = false;
            self.received_from = packet_number;
        }
        Ok(text)
    }

    /// Seals a packet, whose header has the bit of [`phase`](Self::phase), and
    /// gives its tag.
    pub fn seal(
        &mut self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, Error> {
        let tag = self
            .local
            .encrypt_in_place(packet_number, header, payload)?;
        self.sealed += 1;
        self.next_packet_number = packet_number + 1;
        Ok(tag)
    }

    /// To call before packets are built: starts a key update once seven eighths
    /// of the confidentiality limit are used, if the handshake is `confirmed`
    /// and `largest_acked`, the largest of our packet numbers that the peer
    /// acknowledged, belongs to this phase.
    pub fn check_limit(
        &mut self,
        confirmed: bool,
        largest_acked: Option<u64>,
    ) -> Result<(), LimitReached> {
        let limit = self.local.confidentiality_limit();
        if limit == u64::MAX || self.sealed < limit - (limit >> 3) {
            return Ok(());
        }
        let exhausted = self.sealed + 1 >= limit;
        let can_update = !exhausted
            && confirmed
            && !self.unanswered
            && largest_acked.is_some_and(|acked| self.sent_from <= acked);
        if can_update {
            self.update();
            self.unanswered = true;
        } else if exhausted {
            return Err(LimitReached);
        }
        Ok(())
    }

    /// Whether one more packet may be built. The last one of the limit is kept
    /// for the CONNECTION_CLOSE frame, which `closing` asks for
    /// (`quic_tls_tx_allowed()`).
    pub fn may_seal(&self, closing: bool) -> bool {
        let limit = self.local.confidentiality_limit();
        limit == u64::MAX || self.sealed < limit - u64::from(!closing)
    }
}
