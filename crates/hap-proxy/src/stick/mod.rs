//! Stick tables as the proxy uses them: the tables of the configuration, what
//! streams and sessions track in them, the actions of the rule sets and the
//! `stick` rules.
//! C: stick_table.c, stream.h, session.h, stream.c: process_sticking_rules,
//! process_store_rules

mod actions;
mod counters;
mod rules;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::runtime::timer::sleep;
use hap_config::proxy::Proxy;
use hap_config::proxy::stick::StickTable;
use hap_core::freq::tick;
use hap_stick::Table;
use tokio::sync::Notify;
use tokio::task::{spawn_local, yield_now};

pub(crate) use actions::Source;
pub(crate) use counters::Slots;
pub(crate) use rules::{Stores, request as request_rules, response as response_rules};

use crate::runtime::counters::Clock;
use crate::runtime::{Shared, Status};

/// The tick tables and their rates count in (`now_ms`).
pub(crate) fn now(clock: Clock) -> u32 {
    clock.now() as u32
}

/// The stick tables of all proxies.
pub(crate) struct Tables {
    by_proxy: Vec<Option<Arc<Table>>>,
    /// Those the `peers` sections declare, by name `<section>/<table>`.
    of_peers: Vec<Arc<Table>>,
    /// The file and line of the proxy declared last before each of them.
    of_peers_places: Vec<Option<(Vec<u8>, u32)>>,
    /// The first proxy whose table has each name (`stktable_find_by_name`).
    named: BTreeMap<Vec<u8>, usize>,
    /// `tune.stick-counters`, 0 without a table to track anything in.
    counters: usize,
}

impl Tables {
    pub fn new(
        proxies: &hap_core::slots::Slots<Proxy>,
        of_peers: &[StickTable],
        places: &[Option<(Vec<u8>, u32)>],
        counters: u32,
        bufsize: u32,
    ) -> Tables {
        let mut named = BTreeMap::new();
        let by_proxy: Vec<_> = proxies
            .iter()
            .enumerate()
            .map(|(at, proxy)| {
                let table = proxy.table.as_ref().filter(|_| !proxy.disabled)?;
                named.entry(table.name.clone()).or_insert(at);
                Some(Table::new(table.settings(bufsize)))
            })
            .collect();
        let of_peers: Vec<_> = of_peers
            .iter()
            .map(|table| Table::new(table.settings(bufsize)))
            .collect();
        let none = named.is_empty() && of_peers.is_empty();
        let counters = if none { 0 } else { counters };
        Tables {
            by_proxy,
            of_peers,
            of_peers_places: places.to_vec(),
            named,
            counters: counters as usize,
        }
    }

    pub fn named(&self, name: &[u8]) -> Option<&Arc<Table>> {
        match self.named.get(name) {
            Some(&at) => self.by_proxy.get(at)?.as_ref(),
            None => self.of_peers.iter().find(|t| t.settings().name == name),
        }
    }

    /// The tables of `peers` sections declared after the proxy which begins
    /// at `place` and before the next one, the newest first.
    pub fn of_peers_after<'a>(
        &'a self,
        place: Option<(&'a [u8], u32)>,
    ) -> impl Iterator<Item = &'a Arc<Table>> {
        let places = self.of_peers_places.iter().map(|p| p.as_ref());
        let tables = self.of_peers.iter().zip(places).rev();
        tables.filter_map(move |(table, at)| {
            (at.map(|(file, line)| (&file[..], *line)) == place).then_some(table)
        })
    }

    /// The slots of one session or stream.
    pub fn slots(&self) -> Slots {
        Slots::new(self.counters)
    }

    /// Removes expired entries for as long as the process runs
    /// (`process_tables_expire`).
    pub fn start_expiry(&self, clock: Clock) {
        for table in self.by_proxy.iter().flatten().chain(&self.of_peers) {
            if table.settings().expire != 0 {
                spawn_local(expire(table.clone(), clock));
            }
        }
    }
}

/// Sees to it that a soft stop empties the tables of the proxies it stops.
pub(crate) fn start_purge(shared: &Arc<Shared>) {
    for (proxy, table) in shared.tables.by_proxy.iter().enumerate() {
        if let Some(table) = table {
            spawn_local(purge(shared.clone(), proxy, table.clone()));
        }
    }
}

/// Once the soft stop has stopped the proxy, or `shutdown frontend` has during
/// its `grace`, and no `peers` section holds its
/// table for the new process, the entries nobody holds are dropped, those
/// held once they are released, looking every second. Once the table is empty
/// it is left alone, also if a stream which goes on fills it again, and a
/// table which is empty at the stop is never looked at.
/// C: proxy.c: manage_proxy
async fn purge(shared: Arc<Shared>, proxy: usize, table: Arc<Table>) {
    let mut changes = shared.state.subscribe();
    // Whether `shutdown frontend` has stopped it before the process was
    // told to stop, which C is not told twice.
    let mut stopped_before = false;
    loop {
        let stopped = shared.states[proxy].status() == Status::Stopped;
        if !shared.stopping() {
            stopped_before = stopped;
        } else if stopped && !stopped_before {
            // `shutdown frontend` during `grace` wakes it at once.
            break;
        }
        if shared.stops_proxies() {
            if stopped {
                return;
            }
            break;
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
    // The first look comes before the sections learn of the stop.
    if table.used() != 0 && shared.peers.shares(&table) {
        sleep(Duration::from_secs(1)).await;
    }
    while table.used() != 0 {
        if !shared.peers.holds(&table) {
            let mut runs = 0_u32;
            while table.trash_oldest(now(shared.clock)) != 0 {
                runs = runs.wrapping_add(1);
                if runs.is_multiple_of(16) {
                    yield_now().await;
                }
            }
            if table.used() == 0 {
                return;
            }
        }
        sleep(Duration::from_secs(1)).await;
    }
}

/// Has glibc sort the small blocks freed so far into its free lists. It keeps
/// them aside until a big one is asked for, and after a million removed entries
/// that one request takes tens of milliseconds. C's entries are in pools.
fn sort_freed() {
    std::hint::black_box(Vec::<u8>::with_capacity(4096));
}

async fn expire(table: Arc<Table>, clock: Clock) {
    let sooner = Arc::new(Notify::new());
    let notify = sooner.clone();
    table.when_sooner(move || notify.notify_one());
    loop {
        let at = now(clock);
        let Some(mut run) = table.expiry(at) else {
            return;
        };
        let next = loop {
            let done = run.step();
            sort_freed();
            if let Some(next) = done {
                break next;
            }
            yield_now().await;
        };
        if tick::is_before(at, next) {
            tokio::select! {
                () = sleep(Duration::from_millis(next.wrapping_sub(at).into())) => {}
                () = sooner.notified() => {}
            }
        } else {
            yield_now().await;
        }
    }
}
