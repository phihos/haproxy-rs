//! The state of one packet number space, besides what [`crate::recovery`]
//! keeps.

use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::ack::AckRanges;

use super::crypto::CryptoRx;

/// The frames the connection itself sends again when they are lost. Those of
/// the streams are the streams' records.
#[derive(Clone, Debug)]
pub enum Control {
    Crypto { offset: u64, length: usize },
    HandshakeDone,
    NewToken,
    NewConnectionId(u64),
}

/// A frame to send or sent.
#[derive(Clone, Debug)]
pub struct Frm {
    pub what: Control,
    /// How often it was lost.
    pub losses: u32,
    /// Shared with the copies made for probes: acknowledged in one of them.
    pub acked: Rc<Cell<bool>>,
}

/// A frame of a packet.
#[derive(Clone, Debug)]
pub enum Sent<R> {
    Control(Frm),
    Stream(R),
    /// A probe without frames.
    Ping,
}

/// What a sent packet carried: the record of [`crate::recovery::Recovery`].
#[derive(Debug)]
pub struct Carried<R> {
    pub frames: Vec<Sent<R>>,
    /// Copies of older frames: they are not sent again when this is lost.
    pub probe: bool,
}

#[derive(Debug)]
pub struct PnSpace<R> {
    /// What to acknowledge.
    pub ranges: AckRanges,
    pub largest: Option<u64>,
    /// When the packet of `largest` arrived.
    pub largest_at: u32,
    /// `largest` has risen since the ACK delay was computed.
    pub new_largest: bool,
    pub ack_delay: u64,
    pub ack_required: bool,
    /// Ack-eliciting packets since the last ACK.
    pub eliciting: u32,
    /// The packets without ack-eliciting frames whose records are held.
    pub ack_only: u32,
    pub crypto_rx: CryptoRx,
    /// All TLS has written here.
    pub crypto_tx: Vec<u8>,
    /// The frames waiting to be sent.
    pub queue: VecDeque<Sent<R>>,
    pub discarded: bool,
}

impl<R> Default for PnSpace<R> {
    fn default() -> Self {
        Self {
            ranges: AckRanges::default(),
            largest: None,
            largest_at: 0,
            new_largest: false,
            ack_delay: 0,
            ack_required: false,
            eliciting: 0,
            ack_only: 0,
            crypto_rx: CryptoRx::default(),
            crypto_tx: Vec::new(),
            queue: VecDeque::new(),
            discarded: false,
        }
    }
}
