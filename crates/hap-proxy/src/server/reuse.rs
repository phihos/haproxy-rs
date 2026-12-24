//! `http-reuse`: which connection a request gets and where it goes after.
//! C: backend.c: be_reuse_connection, connect_server

use std::sync::Arc;

use hap_config::proxy::connections::RetryOn;
use hap_config::proxy::persistence::Reuse;
use hap_net::Transport;

use super::idle::{self, Key, Lease, Place, Private, Wanted};
use crate::runtime::{Shared, ThreadInfo};

/// The request a connection is wanted for.
#[derive(Debug, Clone, Copy)]
pub struct Demand<'a> {
    pub place: Place,
    pub key: &'a Key,
    pub thread: ThreadInfo,
    /// The first of its client's connection, which cannot be sent again by the
    /// client if a connection turns out to be closed.
    pub first: bool,
}

/// A connection that serves already: the session's own, else a shared one as
/// far as `http-reuse` allows.
pub async fn acquire(
    shared: &Arc<Shared>,
    private: &mut Private,
    demand: Demand<'_>,
) -> Option<(Transport, Lease)> {
    let found = match private.take(demand.place, demand.key).await {
        Some(found) => Some(found),
        None => shared_one(shared, demand).await,
    };
    idle::relieve(shared, demand.place, demand.thread);
    found
}

async fn shared_one(shared: &Arc<Shared>, demand: Demand<'_>) -> Option<(Transport, Lease)> {
    let Demand {
        place,
        key,
        thread,
        first,
    } = demand;
    let proxy = &shared.proxies[place.backend];
    let settings = &proxy.servers[place.server].settings;
    let reuse = proxy.persistence.reuse;
    let counts = idle::pool(shared, place).counts();
    if reuse == Reuse::Never || settings.pool_max_conn == 0 || counts.shared() == 0 {
        return None;
    }
    let low = settings.pool_low_conn;
    let take = |wanted| idle::take(shared, place, low, key, wanted, thread);
    // Whatever goes wrong can be tried again.
    let retried = proxy
        .connections
        .retry_on
        .contains(RetryOn::CONN_FAILED | RetryOn::DISCONNECTED | RetryOn::TIMEOUT);
    if !first || retried {
        return take(Wanted::Any).await;
    }
    if reuse == Reuse::Safe {
        return None;
    }
    let mut found = None;
    if counts.safe > 0 {
        found = take(Wanted::Safe).await;
    }
    if found.is_none() && reuse == Reuse::Always && counts.idle > 0 {
        found = take(Wanted::Any).await;
    }
    found
}

/// Puts away a connection whose exchange is over. `most` is the frontend's
/// `max-session-srv-conns`.
pub fn release(
    shared: &Arc<Shared>,
    private: &mut Private,
    thread: ThreadInfo,
    most: i32,
    transport: Transport,
    lease: Lease,
) {
    if lease.private {
        private.keep(shared, thread, most, transport, lease);
    } else {
        idle::keep(shared, thread, transport, lease);
    }
}
