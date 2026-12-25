//! Transport parameters (RFC 9000 18, RFC 9368, `quic_tp.c`): reading those of
//! the peer with C's checks and errors, writing ours.

mod local;
#[cfg(test)]
mod tests;

pub use local::{LocalSettings, stream_rx_bufsize};

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use crate::error::{ConnectionError, PROTOCOL_VIOLATION, TRANSPORT_PARAMETER_ERROR};
use crate::{Cid, Side, Version, varint};

pub const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
pub const MAX_IDLE_TIMEOUT: u64 = 0x01;
pub const STATELESS_RESET_TOKEN: u64 = 0x02;
pub const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
pub const INITIAL_MAX_DATA: u64 = 0x04;
pub const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
pub const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
pub const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
pub const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
pub const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
pub const ACK_DELAY_EXPONENT: u64 = 0x0a;
pub const MAX_ACK_DELAY: u64 = 0x0b;
pub const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
pub const PREFERRED_ADDRESS: u64 = 0x0d;
pub const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
pub const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
pub const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
pub const VERSION_INFORMATION: u64 = 0x11;

/// The most bytes of encoded parameters C sends (`QUIC_TP_MAX_ENCLEN`).
pub const MAX_ENCODED: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreferredAddress {
    pub v4: SocketAddrV4,
    pub v6: SocketAddrV6,
    pub cid: Cid,
    pub reset_token: [u8; 16],
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TransportParameters {
    pub max_idle_timeout: u64,
    pub max_udp_payload_size: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub ack_delay_exponent: u64,
    pub max_ack_delay: u64,
    pub active_connection_id_limit: u64,
    pub disable_active_migration: bool,
    pub stateless_reset_token: Option<[u8; 16]>,
    pub preferred_address: Option<PreferredAddress>,
    pub original_destination_connection_id: Option<Cid>,
    /// Empty when absent: C does not tell the two apart.
    pub retry_source_connection_id: Cid,
    pub initial_source_connection_id: Option<Cid>,
    /// The chosen version of `version_information` as sent.
    pub chosen_version: u32,
    /// What `version_information` makes the connection use: for a server, the
    /// client's chosen version; for a client's parameters, the first of its
    /// other versions that we know.
    pub negotiated_version: Option<Version>,
}

/// The peer's parameters do not end the connection the same way in every case.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ParameterError {
    /// They are cut or a value has the wrong length: C fails the TLS
    /// handshake.
    #[error("malformed transport parameters")]
    Malformed,
    /// Close the connection with this error.
    #[error("connection error {}", .0.code)]
    Close(ConnectionError),
}

/// What the connection knows, to compare the peer's parameters with.
#[derive(Clone, Copy, Debug)]
pub struct Expected<'a> {
    /// The Source Connection ID of the peer's first Initial packet.
    pub source_cid: &'a [u8],
    /// Backend: the Source Connection ID of the Retry packet, if there was one.
    pub retry_source_cid: Option<&'a [u8]>,
    /// Backend with accepted 0-RTT data: the parameters it was sent with.
    pub early: Option<&'a TransportParameters>,
}

impl TransportParameters {
    /// The values of those the peer does not send
    /// (`quic_dflt_transport_params`).
    pub fn defaults() -> Self {
        Self {
            max_udp_payload_size: 65527,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            active_connection_id_limit: 2,
            ..Self::default()
        }
    }

    /// `quic_transport_params_decode()`: of the parameters in `data`, sent by
    /// the side `from`. The last of repeated ones counts, unknown ones are
    /// skipped. `None` when the data is malformed. [`check`](Self::check) is
    /// not included.
    pub fn decode(data: &[u8], from: Side) -> Option<Self> {
        Self::decode_into(Self::defaults(), data, from)
    }

    pub(crate) fn decode_into(mut params: Self, mut data: &[u8], from: Side) -> Option<Self> {
        while !data.is_empty() {
            let id = varint::get(&mut data)?;
            let value = varint::get_bytes(&mut data)?;
            params.decode_one(id, value, from)?;
        }
        Some(params)
    }

    fn decode_one(&mut self, id: u64, value: &[u8], from: Side) -> Option<()> {
        // An integer fills its parameter exactly.
        let integer = || {
            let mut data = value;
            varint::get(&mut data).filter(|_| data.is_empty())
        };
        match id {
            ORIGINAL_DESTINATION_CONNECTION_ID => {
                self.original_destination_connection_id = Some(Cid::new(value)?);
            }
            INITIAL_SOURCE_CONNECTION_ID => {
                self.initial_source_connection_id = Some(Cid::new(value)?);
            }
            RETRY_SOURCE_CONNECTION_ID => self.retry_source_connection_id = Cid::new(value)?,
            STATELESS_RESET_TOKEN => self.stateless_reset_token = Some(value.try_into().ok()?),
            PREFERRED_ADDRESS => self.preferred_address = Some(preferred_address(value)?),
            MAX_IDLE_TIMEOUT => self.max_idle_timeout = integer()?,
            MAX_UDP_PAYLOAD_SIZE => self.max_udp_payload_size = integer()?,
            INITIAL_MAX_DATA => self.initial_max_data = integer()?,
            INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                self.initial_max_stream_data_bidi_local = integer()?;
            }
            INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                self.initial_max_stream_data_bidi_remote = integer()?;
            }
            INITIAL_MAX_STREAM_DATA_UNI => self.initial_max_stream_data_uni = integer()?,
            INITIAL_MAX_STREAMS_BIDI => self.initial_max_streams_bidi = integer()?,
            INITIAL_MAX_STREAMS_UNI => self.initial_max_streams_uni = integer()?,
            ACK_DELAY_EXPONENT => self.ack_delay_exponent = integer()?,
            MAX_ACK_DELAY => self.max_ack_delay = integer()?,
            ACTIVE_CONNECTION_ID_LIMIT => self.active_connection_id_limit = integer()?,
            DISABLE_ACTIVE_MIGRATION => {
                if !value.is_empty() {
                    return None;
                }
                self.disable_active_migration = true;
            }
            VERSION_INFORMATION => self.version_information(value, from)?,
            _ => {}
        }
        Some(())
    }

    /// `quic_transport_param_dec_version_info()`
    fn version_information(&mut self, value: &[u8], from: Side) -> Option<()> {
        let (versions, []) = value.as_chunks::<4>() else {
            return None;
        };
        let (&chosen, others) = versions.split_first()?;
        self.chosen_version = u32::from_be_bytes(chosen);
        if self.chosen_version == 0 || others.contains(&[0; 4]) {
            return None;
        }
        if from == Side::Server {
            self.negotiated_version = Some(Version::from_wire(self.chosen_version)?);
        } else if self.negotiated_version.is_none() {
            self.negotiated_version = others
                .iter()
                .find_map(|&v| Version::from_wire(u32::from_be_bytes(v)));
        }
        Some(())
    }

    /// `quic_transport_params_check()`: whether the parameters of the side
    /// `from` are valid; if not, the error is TRANSPORT_PARAMETER_ERROR.
    pub fn check(&self, from: Side) -> bool {
        if self.initial_source_connection_id.is_none() {
            return false;
        }
        let server_only = self.original_destination_connection_id.is_some()
            || !self.retry_source_connection_id.is_empty()
            || self.stateless_reset_token.is_some()
            || self.preferred_address.is_some();
        match from {
            Side::Server if self.original_destination_connection_id.is_none() => return false,
            Side::Client if server_only => return false,
            _ => {}
        }
        self.max_udp_payload_size >= 1200
            && self.ack_delay_exponent <= 20
            && self.max_ack_delay < 1 << 14
            && self.active_connection_id_limit >= 2
    }

    /// Whether the limits are no lower than those 0-RTT data was sent with.
    fn keeps_early(&self, early: &Self) -> bool {
        early.active_connection_id_limit <= self.active_connection_id_limit
            && early.initial_max_data <= self.initial_max_data
            && early.initial_max_stream_data_bidi_local <= self.initial_max_stream_data_bidi_local
            && early.initial_max_stream_data_bidi_remote <= self.initial_max_stream_data_bidi_remote
            && early.initial_max_stream_data_uni <= self.initial_max_stream_data_uni
            && early.initial_max_streams_bidi <= self.initial_max_streams_bidi
            && early.initial_max_streams_uni <= self.initial_max_streams_uni
    }

    /// The parameters of the peer, decoded and checked in the order of
    /// `quic_transport_params_store()`.
    pub fn from_peer(
        data: &[u8],
        from: Side,
        expected: Expected<'_>,
    ) -> Result<Self, ParameterError> {
        let close = |code| ParameterError::Close(ConnectionError::transport(code));
        let params = Self::decode(data, from).ok_or(ParameterError::Malformed)?;
        if !params.check(from) {
            return Err(close(TRANSPORT_PARAMETER_ERROR));
        }
        if expected
            .early
            .is_some_and(|early| !params.keeps_early(early))
        {
            return Err(close(PROTOCOL_VIOLATION));
        }
        if from == Side::Server
            && let Some(retry) = expected.retry_source_cid
            && (params.retry_source_connection_id.is_empty()
                || *params.retry_source_connection_id != *retry)
        {
            return Err(close(TRANSPORT_PARAMETER_ERROR));
        }
        if params.initial_source_connection_id.as_deref() != Some(expected.source_cid) {
            return Err(close(TRANSPORT_PARAMETER_ERROR));
        }
        Ok(params)
    }

    /// The idle timeout of a connection with our parameters and the peer's, 0
    /// for none.
    pub fn idle_timeout(&self, peer: &Self) -> u64 {
        let (ours, theirs) = (self.max_idle_timeout, peer.max_idle_timeout);
        if ours != 0 && theirs != 0 {
            ours.min(theirs)
        } else {
            ours.max(theirs)
        }
    }

    /// `quic_transport_params_encode()`: our parameters as the side `from`
    /// sends them, with `version_information` if `chosen` is given. `None` if
    /// they need more than [`MAX_ENCODED`] bytes. C never sends a preferred
    /// address.
    pub fn encode(&self, from: Side, chosen: Option<Version>) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(MAX_ENCODED);
        let bytes = |out: &mut Vec<u8>, id, value: &[u8]| {
            varint::put(out, id);
            varint::put_bytes(out, value);
        };
        if from == Side::Server {
            let original = self.original_destination_connection_id.unwrap_or_default();
            bytes(&mut out, ORIGINAL_DESTINATION_CONNECTION_ID, &original);
            if !self.retry_source_connection_id.is_empty() {
                let retry = &self.retry_source_connection_id;
                bytes(&mut out, RETRY_SOURCE_CONNECTION_ID, retry);
            }
            if let Some(token) = &self.stateless_reset_token {
                bytes(&mut out, STATELESS_RESET_TOKEN, token);
            }
        }
        let source = self.initial_source_connection_id.unwrap_or_default();
        bytes(&mut out, INITIAL_SOURCE_CONNECTION_ID, &source);
        // Each is sent if it differs from what its absence means.
        for (id, value, absent) in [
            (MAX_IDLE_TIMEOUT, self.max_idle_timeout, 0),
            (MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size, 65527),
            (INITIAL_MAX_DATA, self.initial_max_data, 0),
            (
                INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                self.initial_max_stream_data_bidi_local,
                0,
            ),
            (
                INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                self.initial_max_stream_data_bidi_remote,
                0,
            ),
            (
                INITIAL_MAX_STREAM_DATA_UNI,
                self.initial_max_stream_data_uni,
                0,
            ),
            (INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi, 0),
            (INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni, 0),
            (ACK_DELAY_EXPONENT, self.ack_delay_exponent, 3),
            (MAX_ACK_DELAY, self.max_ack_delay, 25),
        ] {
            if value != absent {
                varint::put(&mut out, id);
                varint::put(&mut out, varint::size(value.min(varint::MAX)) as u64);
                varint::put(&mut out, value);
            }
        }
        if self.disable_active_migration {
            bytes(&mut out, DISABLE_ACTIVE_MIGRATION, &[]);
        }
        let limit = self.active_connection_id_limit;
        if limit != 0 && limit != 2 {
            varint::put(&mut out, ACTIVE_CONNECTION_ID_LIMIT);
            varint::put(&mut out, varint::size(limit.min(varint::MAX)) as u64);
            varint::put(&mut out, limit);
        }
        if let Some(chosen) = chosen {
            // A client lists what it can switch to, its own first choice first.
            let others = match from {
                Side::Server => Version::ALL,
                Side::Client => [Version::V1, Version::V2, Version::Draft29],
            };
            let versions: Vec<u8> = std::iter::once(chosen)
                .chain(others)
                .flat_map(|v| v.wire().to_be_bytes())
                .collect();
            bytes(&mut out, VERSION_INFORMATION, &versions);
        }
        (out.len() <= MAX_ENCODED).then_some(out)
    }

    /// The body of a QX_TRANSPORT_PARAMETERS frame: the flow control limits.
    pub(crate) fn encode_qx(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, value) in [
            (MAX_IDLE_TIMEOUT, self.max_idle_timeout),
            (INITIAL_MAX_DATA, self.initial_max_data),
            (
                INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                self.initial_max_stream_data_bidi_local,
            ),
            (
                INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                self.initial_max_stream_data_bidi_remote,
            ),
            (
                INITIAL_MAX_STREAM_DATA_UNI,
                self.initial_max_stream_data_uni,
            ),
            (INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi),
            (INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni),
        ] {
            varint::put(&mut out, id);
            varint::put(&mut out, varint::size(value.min(varint::MAX)) as u64);
            varint::put(&mut out, value);
        }
        out
    }
}

/// `quic_transport_param_dec_pref_addr()`
fn preferred_address(mut value: &[u8]) -> Option<PreferredAddress> {
    fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
        let (bytes, rest) = data.split_first_chunk::<N>()?;
        *data = rest;
        Some(*bytes)
    }
    let v4_address = Ipv4Addr::from(take::<4>(&mut value)?);
    let v4_port = u16::from_be_bytes(take(&mut value)?);
    let v6_address = Ipv6Addr::from(take::<16>(&mut value)?);
    let v6_port = u16::from_be_bytes(take(&mut value)?);
    let [length] = take::<1>(&mut value)?;
    let (cid, rest) = value.split_at_checked(usize::from(length))?;
    let reset_token = rest.try_into().ok()?;
    Some(PreferredAddress {
        v4: SocketAddrV4::new(v4_address, v4_port),
        v6: SocketAddrV6::new(v6_address, v6_port, 0, 0),
        cid: Cid::new(cid)?,
        reset_token,
    })
}
