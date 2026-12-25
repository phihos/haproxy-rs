//! `tune.streams-elasticity`: how many streams a connection gets depends on
//! how many the other connections have (`conn_calc_max_streams()`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::transport_params::TransportParameters;

/// The numbers of the process.
#[derive(Clone, Copy, Debug)]
pub struct Load {
    /// `global.hardmaxconn`
    pub hard_max_connections: u32,
    /// `actconn`
    pub connections: u32,
}

#[derive(Clone)]
pub struct Elasticity {
    /// The percentage, at least 100.
    pub percent: u32,
    pub thread_groups: u32,
    /// The streams beyond the first of the connections of this thread group
    /// (`tg_ctx->committed_extra_streams`), shared with the other protocols.
    pub committed: Arc<AtomicU32>,
    pub load: Arc<dyn Fn() -> Load + Send + Sync>,
}

impl std::fmt::Debug for Elasticity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Elasticity")
            .field("percent", &self.percent)
            .field("committed", &self.committed)
            .finish_non_exhaustive()
    }
}

impl Elasticity {
    /// The streams a new connection may have, of `desired` wanted.
    pub fn max_streams(&self, desired: u32) -> u32 {
        if self.percent == 100 || desired <= 1 {
            return 1;
        }
        let load = (self.load)();
        let current = load.connections.wrapping_sub(1) as i32;
        let left = (load.hard_max_connections as i32).wrapping_sub(current);
        if left <= 0 {
            return 1;
        }
        let extra =
            (u64::from(load.hard_max_connections) * u64::from(self.percent - 100) / 100) as u32;
        let now = self
            .committed
            .load(Ordering::Relaxed)
            .wrapping_mul(self.thread_groups);
        if now >= extra {
            return 1;
        }
        let each = (extra - now).wrapping_add(left as u32 - 1) / left as u32;
        let average = (u64::from(extra - now) * u64::from(desired - 1) / u64::from(extra)) as u32;
        1 + each.max(average)
    }

    /// Lowers `initial_max_streams_bidi` of the parameters of a new frontend
    /// connection (`qc_lstnr_params_init()`). Not to be done on a `bind` line
    /// with `allow-0rtt`.
    pub fn cap(&self, local: &mut TransportParameters) {
        let desired = u32::try_from(local.initial_max_streams_bidi).unwrap_or(u32::MAX);
        local.initial_max_streams_bidi = local
            .initial_max_streams_bidi
            .min(u64::from(self.max_streams(desired)));
    }

    /// Streams are counted in 32 bits, as in C.
    pub(super) fn commit(&self, streams: u64) {
        self.committed.fetch_add(streams as u32, Ordering::Relaxed);
    }

    pub(super) fn release(&self, streams: u64) {
        self.committed.fetch_sub(streams as u32, Ordering::Relaxed);
    }
}
