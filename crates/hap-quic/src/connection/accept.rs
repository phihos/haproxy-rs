//! What becomes of a datagram whose first packet names no connection
//! (`quic_rx_pkt_retrieve_conn()`, `send_version_negotiation()`,
//! `send_retry()`, `send_stateless_reset()`).
//!
//! The caller has looked the Destination Connection ID up in its table, and
//! for Initial and 0-RTT packets [`Cid::derive`] of it too.

use std::net::SocketAddr;

use hap_core::freq::FreqCtr;

use crate::cid::{LENGTH, MIN_ORIGINAL_LENGTH};
use crate::packet::{Discard, PacketType, Packets, Receiver, datagram_dcid};
use crate::token::{self, Validation};
use crate::{Cid, ClusterSecret, Side, Version, stateless};

/// The settings of the listener.
#[derive(Clone, Copy, Debug)]
pub struct Listener {
    /// `quic-force-retry`
    pub force_retry: bool,
    /// `tune.quic.fe.sec.retry-threshold`
    pub retry_threshold: u32,
    /// Half the backlog: the most connections in handshake, and the most
    /// waiting to be accepted.
    pub max_queued: u32,
    /// `tune.quic.fe.sec.stateless-reset-rate` divided by the threads, rounded
    /// up; 0 for no limit.
    pub reset_rate: u32,
}

/// How busy the listener is.
#[derive(Clone, Copy, Debug, Default)]
pub struct Load {
    pub handshakes: u32,
    pub unaccepted: u32,
    /// Connections of the frontend whose peer address is not validated.
    pub half_open: u32,
}

/// The verdict of the `quic-initial` rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Accept,
    Drop,
    SendRetry,
    /// Take the connection and close it with CONNECTION_REFUSED.
    Reject,
}

/// What [`new_connection`](Decision::Connect) is made from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Initial {
    pub version: Version,
    pub dcid: Cid,
    pub scid: Cid,
    /// The original ID, from a Retry token.
    pub retry_original: Option<Cid>,
    /// A token validated the address.
    pub validated: bool,
    /// Close it with CONNECTION_REFUSED right away.
    pub refuse: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    Drop,
    /// Answer with this datagram: Version Negotiation, Retry or stateless
    /// reset.
    Send(Vec<u8>),
    /// Make a connection and give it the datagram.
    Connect(Initial),
}

/// Decides about `datagram` of `client`. `random` fills its argument with
/// random bytes, `wall` is the time of the tokens in seconds.
#[allow(clippy::too_many_arguments)]
pub fn accept(
    datagram: &[u8],
    client: SocketAddr,
    listener: &Listener,
    load: Load,
    secret: &ClusterSecret,
    rules: impl FnOnce(&Initial) -> Verdict,
    resets: &mut FreqCtr,
    now_ms: u32,
    wall: u32,
    random: &mut dyn FnMut(&mut [u8]),
) -> Decision {
    let Some(dcid) = datagram_dcid(datagram) else {
        return Decision::Drop;
    };
    let receiver = Receiver {
        side: Side::Server,
        early_data: true,
    };
    let Some((_, first)) = Packets::new(datagram, dcid, receiver).next() else {
        return Decision::Drop;
    };
    let header = match first {
        Ok(header) => header,
        Err(Discard::UnknownVersion { dcid, scid }) => {
            let mut bits = [0];
            random(&mut bits);
            return Decision::Send(stateless::version_negotiation(bits[0], &dcid, &scid));
        }
        Err(_) => return Decision::Drop,
    };
    if header.packet_type != PacketType::Initial {
        return reset(
            header.bytes.len(),
            &header.dcid,
            listener,
            secret,
            resets,
            now_ms,
            random,
        );
    }
    let Some(version) = header.version else {
        return Decision::Drop;
    };
    if header.dcid.len() < MIN_ORIGINAL_LENGTH
        || load.handshakes >= listener.max_queued
        || load.unaccepted >= listener.max_queued
    {
        return Decision::Drop;
    }

    let mut initial = Initial {
        version,
        dcid: header.dcid,
        scid: header.scid,
        retry_original: None,
        validated: false,
        refuse: false,
    };
    if !header.token.is_empty() {
        match token::validate(secret, header.token, version, &header.scid, client, wall) {
            Validation::Retry(original) => initial.retry_original = Some(original),
            Validation::New => {}
            Validation::SendRetry => return retry(secret, &initial, client, wall, random),
            Validation::Drop => return Decision::Drop,
        }
        initial.validated = true;
    }
    let verdict = rules(&initial);
    match verdict {
        Verdict::Drop => return Decision::Drop,
        Verdict::Reject => initial.refuse = true,
        Verdict::Accept | Verdict::SendRetry => {}
    }
    if !initial.validated
        && !initial.refuse
        && (listener.force_retry
            || load.half_open >= listener.retry_threshold
            || verdict == Verdict::SendRetry)
    {
        return retry(secret, &initial, client, wall, random);
    }
    Decision::Connect(initial)
}

fn retry(
    secret: &ClusterSecret,
    initial: &Initial,
    client: SocketAddr,
    wall: u32,
    random: &mut dyn FnMut(&mut [u8]),
) -> Decision {
    let mut new_scid = [0; LENGTH];
    let mut unused_bits = [0];
    let mut salt = [0; 16];
    random(&mut new_scid);
    random(&mut unused_bits);
    random(&mut salt);
    let packet = stateless::Retry {
        version: initial.version,
        dcid: &initial.dcid,
        scid: &initial.scid,
        client,
        now: wall,
        new_scid,
        unused_bits: unused_bits[0],
        salt,
    };
    stateless::retry(secret, &packet).map_or(Decision::Drop, Decision::Send)
}

fn reset(
    received: usize,
    dcid: &Cid,
    listener: &Listener,
    secret: &ClusterSecret,
    resets: &mut FreqCtr,
    now_ms: u32,
    random: &mut dyn FnMut(&mut [u8]),
) -> Decision {
    if listener.reset_rate != 0 && resets.remain(now_ms, 1000, listener.reset_rate, 0) == 0 {
        return Decision::Drop;
    }
    let mut bytes = [0; 26];
    random(&mut bytes);
    let Some(packet) = stateless::stateless_reset(secret, received, dcid, &bytes) else {
        return Decision::Drop;
    };
    if listener.reset_rate != 0 {
        resets.update(now_ms, 1000, 1);
    }
    Decision::Send(packet)
}
