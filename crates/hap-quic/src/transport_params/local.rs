//! Our own parameters, from `tune.quic.*` and `tune.bufsize`
//! (`quic_transport_params_init()`, `qc_lstnr_params_init()`).

use super::TransportParameters;
use crate::{Cid, Side};

/// What `tune.quic.fe.*` or `tune.quic.be.*` and `tune.bufsize` give.
#[derive(Clone, Copy, Debug)]
pub struct LocalSettings {
    pub bufsize: u32,
    /// `max-idle-timeout`, milliseconds.
    pub max_idle_timeout: u32,
    /// `stream.max-concurrent`
    pub max_concurrent_streams: u32,
    /// `stream.max-total`, frontend only; 0 is no limit.
    pub max_total_streams: u32,
    /// `stream.rxbuf`, 0 if not set.
    pub stream_rxbuf: u32,
    /// `stream.data-ratio`, percent.
    pub data_ratio: u32,
}

/// The data of one stream that fits a receive buffer
/// (`qcm_stream_rx_bufsz()`).
pub fn stream_rx_bufsize(bufsize: u32) -> u64 {
    u64::from(bufsize.saturating_sub(4))
}

impl TransportParameters {
    /// What the side `side` advertises, without the connection IDs and the
    /// reset token of a connection.
    pub fn local(settings: &LocalSettings, side: Side) -> Self {
        let buffer = stream_rx_bufsize(settings.bufsize).max(1);
        let server = side == Side::Server;
        let mut bidi = u64::from(settings.max_concurrent_streams);
        if server && settings.max_total_streams != 0 {
            bidi = bidi.min(u64::from(settings.max_total_streams));
        }
        let max_data = match settings.stream_rxbuf {
            0 => bidi.saturating_mul(buffer),
            size => u64::from(size),
        };
        let stream_data = (max_data.saturating_mul(u64::from(settings.data_ratio)) / 100)
            .div_ceil(buffer)
            .saturating_mul(buffer);
        let mut params = Self {
            max_udp_payload_size: 2048,
            max_idle_timeout: u64::from(settings.max_idle_timeout),
            initial_max_streams_bidi: if server { bidi } else { 0 },
            // What HTTP/3 needs.
            initial_max_streams_uni: 3,
            initial_max_data: max_data,
            initial_max_stream_data_uni: buffer,
            active_connection_id_limit: 8,
            ..Self::defaults()
        };
        if server {
            params.initial_max_stream_data_bidi_remote = stream_data;
            params.initial_max_stream_data_bidi_local = buffer;
            params.disable_active_migration = true;
        } else {
            params.initial_max_stream_data_bidi_remote = buffer;
            params.initial_max_stream_data_bidi_local = stream_data;
        }
        params
    }

    /// The parameters of a frontend connection (`qc_lstnr_params_init()`):
    /// `destination` and `source` are the IDs of the client's Initial packet,
    /// `original` the ID its Retry token names, if it had one.
    pub fn for_frontend(
        &self,
        reset_token: [u8; 16],
        destination: Cid,
        source: Cid,
        original: Option<Cid>,
    ) -> Self {
        let mut params = self.clone();
        params.stateless_reset_token = Some(reset_token);
        match original {
            Some(original) => {
                params.original_destination_connection_id = Some(original);
                params.retry_source_connection_id = destination;
            }
            None => params.original_destination_connection_id = Some(destination),
        }
        params.initial_source_connection_id = Some(source);
        params
    }

    /// The parameters of a backend connection (`qc_srv_params_init()`).
    pub fn for_backend(&self, source: Cid) -> Self {
        let mut params = self.clone();
        params.initial_source_connection_id = Some(source);
        params
    }
}
