//! What the proxies count of QUIC and HTTP/3, for the `quic` and `h3` columns of `show stat`.
//! C: quic_stats.c, h3_stats.c, quic_conn.c: quic_conn_prx_cntrs_update()

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

use hap_quic::connection::{Connection, Counters, Host, State, Streams};
use hap_quic::streams::Mux;

/// The places of the `quic` columns.
pub(super) mod column {
    pub const RXBUF_FULL: usize = 0;
    pub const DROPPED_PACKET: usize = 1;
    pub const DROPPED_BUFFER: usize = 2;
    pub const DROPPED_PARSING: usize = 3;
    pub const SENDTO_ERR_UNKNOWN: usize = 6;
    pub const SENT_PACKET: usize = 7;
    pub const LOST_PACKET: usize = 8;
    pub const TOO_SHORT_DATAGRAM: usize = 9;
    pub const RETRY_SENT: usize = 10;
    pub const RETRY_VALIDATED: usize = 11;
    pub const RETRY_ERROR: usize = 12;
    pub const HALF_OPEN: usize = 13;
    pub const HANDSHAKE_FAIL: usize = 14;
    pub const STATELESS_RESET: usize = 15;
    /// The transport errors, from `NO_ERROR` on in the order of their codes.
    pub const ERRORS: usize = 17;
    pub const CRYPTO_ERROR: usize = 34;
    pub const UNKNOWN_ERROR: usize = 35;
    pub const DATA_BLOCKED: usize = 36;
    pub const STREAM_DATA_BLOCKED: usize = 37;
    pub const STREAMS_BLOCKED_BIDI: usize = 38;
    pub const STREAMS_BLOCKED_UNI: usize = 39;
    pub const GAP_LIMIT: usize = 40;
    pub const COUNT: usize = 41;
}

/// What one side of a proxy has counted.
#[derive(Debug)]
pub(crate) struct Totals {
    /// Connections whose peer's address is not proven (`half_open_conn`).
    pub(super) half_open: AtomicU32,
    pub(super) h3: hap_http::h3::Counters,
    quic: [AtomicU64; column::COUNT],
}

impl Default for Totals {
    fn default() -> Totals {
        Totals {
            half_open: AtomicU32::new(0),
            h3: hap_http::h3::Counters::default(),
            quic: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl Totals {
    pub(super) fn add(&self, at: usize, value: u64) {
        if value != 0
            && let Some(counter) = self.quic.get(at)
        {
            counter.fetch_add(value, Relaxed);
        }
    }

    /// The `quic` columns.
    pub(crate) fn quic(&self) -> [u64; column::COUNT] {
        let mut values: [u64; column::COUNT] =
            std::array::from_fn(|at| self.quic.get(at).map_or(0, |c| c.load(Relaxed)));
        if let Some(value) = values.get_mut(column::HALF_OPEN) {
            // A count which was cleared under a connection is below zero.
            *value = self.half_open.load(Relaxed) as i32 as u64;
        }
        values
    }

    /// The `h3` columns.
    pub(crate) fn h3(&self) -> impl Iterator<Item = u64> {
        self.h3.values().into_iter()
    }

    /// `clear counters`, which empties the gauge as well.
    pub(super) fn clear(&self) {
        self.h3.clear();
        for counter in &self.quic {
            counter.store(0, Relaxed);
        }
        self.half_open.store(0, Relaxed);
    }

    /// The code of a CONNECTION_CLOSE of the transport which the peer sent
    /// (`quic_stats_transp_err_count_inc()`), taken as an `int`.
    pub(super) fn peer_error(&self, code: u64) {
        let code = code as u32 as i32;
        let at = match code {
            0..=0x10 => column::ERRORS + code as usize,
            0x100..=0x1ff => column::CRYPTO_ERROR,
            _ => column::UNKNOWN_ERROR,
        };
        self.add(at, 1);
    }
}

/// What one connection adds to its proxy: most of it when it goes.
pub(super) struct Account {
    pub(super) totals: Arc<Totals>,
    counters: Counters,
    lost: u64,
    gap_limit: u64,
    /// Where the frames refused for their gap are counted.
    gaps: Arc<Totals>,
    failed: bool,
    /// The proxy has the figures already.
    added: bool,
}

impl Account {
    pub(super) fn new(totals: Arc<Totals>) -> Account {
        Account {
            gaps: totals.clone(),
            totals,
            counters: Counters::default(),
            lost: 0,
            gap_limit: 0,
            failed: false,
            added: false,
        }
    }

    /// Counts the frames refused for their gap in `totals`: for a connection
    /// to a server C puts them with the frontend's figures of the proxy, of
    /// which a `backend` shows none.
    pub(super) fn gaps_to(mut self, totals: Arc<Totals>) -> Account {
        self.gaps = totals;
        self
    }

    /// A send which failed for no reason C knows to pass over.
    pub(super) fn send_failed(&self) {
        self.totals.add(column::SENDTO_ERR_UNKNOWN, 1);
    }

    /// Looks at what `quic` has counted.
    pub(super) fn update<H: Host>(&mut self, quic: &mut Connection<Mux, H>)
    where
        Mux: Streams,
    {
        self.counters = quic.counters();
        self.lost = quic.recovery().lost_packets();
        let gap_limit = quic.streams_ref().gap_limit();
        self.gaps
            .add(column::GAP_LIMIT, gap_limit.saturating_sub(self.gap_limit));
        self.gap_limit = gap_limit;
        if !self.failed && quic.tls_error().is_some() && quic.state() < State::Complete {
            self.failed = true;
            self.totals.add(column::HANDSHAKE_FAIL, 1);
        }
    }
}

impl Account {
    /// Gives the proxy the figures of the connection, once: C does as the
    /// connection is released, which is before its closing period
    /// (`quic_conn_prx_cntrs_update()`).
    pub(super) fn settle(&mut self) {
        if std::mem::replace(&mut self.added, true) {
            return;
        }
        let c = self.counters;
        for (at, value) in [
            (column::DROPPED_PACKET, c.dropped_packets),
            (column::DROPPED_BUFFER, c.dropped_buffer),
            (column::DROPPED_PARSING, c.dropped_parsing),
            (column::SENT_PACKET, c.sent_packets),
            (column::LOST_PACKET, self.lost),
            (column::DATA_BLOCKED, c.data_blocked),
            (column::STREAM_DATA_BLOCKED, c.stream_data_blocked),
            (column::STREAMS_BLOCKED_BIDI, c.streams_blocked_bidi),
            (column::STREAMS_BLOCKED_UNI, c.streams_blocked_uni),
        ] {
            self.totals.add(at, value);
        }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.settle();
    }
}
