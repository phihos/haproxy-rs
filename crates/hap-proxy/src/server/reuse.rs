//! `http-reuse`: which connection a request gets and where it goes after.
//! C: backend.c: be_reuse_connection, connect_server

use std::sync::Arc;

use hap_config::proxy::connections::RetryOn;
use hap_config::proxy::persistence::Reuse;
use hap_core::addr::Address;
use hap_net::Transport;

use super::idle::{self, Key, Lease, Place, Private, Taken, Wanted};
use crate::runtime::{Shared, ThreadInfo};
use crate::server::handle::Handle;
use crate::server::mux;

/// The request a connection is wanted for.
#[derive(Debug, Clone, Copy)]
pub struct Demand<'a> {
    pub place: Place,
    pub key: &'a Key,
    pub thread: ThreadInfo,
    /// The first of its client's connection, which cannot be sent again by the
    /// client if a connection turns out to be closed.
    pub first: bool,
    /// It did not come straight out of a look at the sockets, so one which the
    /// server has closed meanwhile may not have been heard of: a stream of
    /// HTTP/2 whose connection did not have to wait for it, one of HTTP/3, or a
    /// health check. C looks in each round of its loop.
    pub unlooked: bool,
}

/// Whether the connection can be used: one which the server has closed is
/// dropped here, where the system has to be asked for it.
fn still_open(taken: &mut Taken, unlooked: bool) -> bool {
    match taken {
        Taken::Single(transport, _) if unlooked => transport.is_quiet_now(),
        _ => true,
    }
}

/// A connection which serves already.
pub enum Found {
    Single(Transport, Box<Lease>),
    /// A stream of one which speaks HTTP/2.
    Stream(Box<Handle>),
}

/// The session's own connection, else a shared one as far as `http-reuse`
/// allows.
pub async fn acquire(
    shared: &Arc<Shared>,
    private: &mut Private,
    demand: Demand<'_>,
) -> Option<Found> {
    let found = match own(shared, private, demand).await {
        Some(found) => Some(found),
        None => shared_one(shared, Some(private), demand).await,
    };
    idle::relieve(shared, demand.place, demand.thread);
    found
}

/// A stream of a connection with room which the session has to itself.
async fn own(shared: &Arc<Shared>, private: &mut Private, demand: Demand<'_>) -> Option<Found> {
    if let Some(server) = private.multiplexed(demand.place, demand.key) {
        return server.attach(demand.thread).map(stream);
    }
    let taken = loop {
        let mut taken = private.take(demand.place, demand.key).await?;
        if still_open(&mut taken, demand.unlooked) {
            break taken;
        }
    };
    match taken {
        Taken::Single(transport, lease) => Some(Found::Single(transport, lease)),
        Taken::Live(server) => {
            server.give_to(private);
            server.attach(demand.thread).map(stream)
        }
        Taken::Multiplexed(parked) => {
            let server = (*parked).resume(shared)?;
            server.give_to(private);
            server.attach(demand.thread).map(stream)
        }
        // A session keeps none to an agent.
        Taken::Offloaded(_) => None,
    }
}

fn stream(handle: Handle) -> Found {
    Found::Stream(Box::new(handle))
}

/// What a health check takes, which is what the first request of a session
/// without a connection of its own would. The connection becomes nobody's and
/// is put on no list while the check has it (`tcpcheck_eval_connect`, which
/// calls `be_reuse_connection` alone).
pub async fn for_check(shared: &Arc<Shared>, demand: Demand<'_>) -> Option<Found> {
    shared_one(shared, None, demand).await
}

/// A shared connection; `private` is the session's which asks, if it keeps and
/// lists what it takes.
async fn shared_one(
    shared: &Arc<Shared>,
    private: Option<&mut Private>,
    demand: Demand<'_>,
) -> Option<Found> {
    let Demand {
        place,
        key,
        thread,
        first,
        unlooked,
    } = demand;
    let proxy = &shared.proxies[place.backend];
    let settings = &proxy.servers[place.server].settings;
    // Nothing but reuse reaches a server of reverse HTTP (`be_reuse_mode`).
    let reuse = if key.address == Address::Rhttp {
        Reuse::Always
    } else {
        proxy.persistence.reuse
    };
    if reuse == Reuse::Never {
        return None;
    }
    if let Some(server) = mux::available(place, key) {
        return server.attach(thread).map(stream);
    }
    let counts = idle::pool(shared, place).counts();
    if settings.pool_max_conn == 0 || counts.shared() == 0 {
        return None;
    }
    let low = settings.pool_low_conn;
    let take = |wanted| idle::take(shared, place, low, key, wanted, thread);
    // Whatever goes wrong can be tried again.
    let retried = proxy
        .connections
        .retry_on
        .contains(RetryOn::CONN_FAILED | RetryOn::DISCONNECTED | RetryOn::TIMEOUT);
    let taken = loop {
        let mut taken = if !first || retried {
            take(Wanted::Any).await
        } else if reuse == Reuse::Safe {
            None
        } else {
            let mut found = None;
            if counts.safe > 0 {
                found = take(Wanted::Safe).await;
            }
            if found.is_none() && reuse == Reuse::Always && counts.idle > 0 {
                found = take(Wanted::Any).await;
            }
            found
        };
        // One which is found closed has left the lists: ask for another.
        if taken
            .as_mut()
            .is_none_or(|taken| still_open(taken, unlooked))
        {
            break taken;
        }
    };
    match taken? {
        Taken::Single(transport, lease) => Some(Found::Single(transport, lease)),
        taken => {
            let server = match taken {
                Taken::Live(server) => server,
                Taken::Multiplexed(parked) => (*parked).resume(shared)?,
                Taken::Single(..) | Taken::Offloaded(_) => return None,
            };
            // Where one stream may hold back the others, `safe` keeps it to
            // the session which takes it.
            match private {
                Some(private) if reuse == Reuse::Safe => server.give_to(private),
                Some(_) => server.make_available(),
                None => {}
            }
            server.attach(thread).map(stream)
        }
    }
}

/// Puts away a connection whose exchange is over. `most` is the frontend's
/// `max-session-srv-conns`.
pub fn release(
    shared: &Arc<Shared>,
    private: &mut Private,
    thread: ThreadInfo,
    most: i32,
    transport: Transport,
    lease: Box<Lease>,
) -> idle::Refused {
    if lease.private {
        private.keep(shared, thread, most, transport, lease)
    } else {
        idle::keep(shared, thread, transport, lease)
    }
}
