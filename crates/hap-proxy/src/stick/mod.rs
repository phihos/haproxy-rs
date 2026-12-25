//! Stick tables as the proxy uses them: the tables of the configuration, what
//! streams and sessions track in them, the actions of the rule sets and the
//! `stick` rules.
//! C: stick_table.c, stream.h, session.h, stream.c: process_sticking_rules,
//! process_store_rules

mod actions;
mod counters;
mod rules;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hap_config::proxy::Proxy;
use hap_config::proxy::stick::StickTable;
use hap_core::freq::tick;
use hap_stick::Table;
use tokio::task::{spawn_local, yield_now};
use tokio::time::sleep;

pub(crate) use actions::Source;
pub(crate) use counters::Slots;
pub(crate) use rules::{Stores, request as request_rules, response as response_rules};

use crate::runtime::counters::Clock;

/// The tick tables and their rates count in (`now_ms`).
pub(crate) fn now(clock: Clock) -> u32 {
    clock.now() as u32
}

/// The stick tables of all proxies.
pub(crate) struct Tables {
    by_proxy: Vec<Option<Arc<Table>>>,
    /// Those the `peers` sections declare, by name `<section>/<table>`.
    of_peers: Vec<Arc<Table>>,
    /// The first proxy whose table has each name (`stktable_find_by_name`).
    named: HashMap<Vec<u8>, usize>,
    /// `tune.stick-counters`, 0 without a table to track anything in.
    counters: usize,
}

impl Tables {
    pub fn new(
        proxies: &hap_core::slots::Slots<Proxy>,
        of_peers: &[StickTable],
        counters: u32,
        bufsize: u32,
    ) -> Tables {
        let mut named = HashMap::new();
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

async fn expire(table: Arc<Table>, clock: Clock) {
    loop {
        let at = now(clock);
        let Some(next) = table.expire(at) else {
            return;
        };
        if tick::is_before(at, next) {
            sleep(Duration::from_millis(next.wrapping_sub(at).into())).await;
        } else {
            yield_now().await;
        }
    }
}
