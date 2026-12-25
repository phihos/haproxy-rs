//! The limit of RFC 9000 8.1: a server sends at most three times what it has
//! received until the client's address is validated. A Handshake packet or a
//! valid token validates it; a backend connection has no limit.

/// The byte counts of one connection (`qc->bytes`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Amplification {
    pub received: u64,
    pub prepared: u64,
    pub validated: bool,
}

impl Amplification {
    /// A datagram which belongs to the connection, its whole length.
    pub fn receive(&mut self, datagram: usize) {
        self.received = self.received.saturating_add(datagram as u64);
    }

    /// A packet has been built.
    pub fn prepare(&mut self, packet: usize) {
        self.prepared = self.prepared.saturating_add(packet as u64);
    }

    /// The bytes that may still be built, `None` if there is no limit
    /// (`quic_may_send_bytes()`).
    pub fn may_send(&self) -> Option<u64> {
        (!self.validated).then(|| {
            self.received
                .saturating_mul(3)
                .saturating_sub(self.prepared)
        })
    }

    /// Nothing may be sent until the peer sends more.
    pub fn is_blocked(&self) -> bool {
        self.may_send() == Some(0)
    }
}
