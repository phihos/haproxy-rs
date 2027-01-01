//! `stick match`, `store-request`, `on` and `store-response`: the server a key
//! is kept for.
//! C: stream.c: process_sticking_rules, sticking_rule_find_target,
//! process_store_rules

use std::net::IpAddr;
use std::sync::Arc;

use hap_config::proxy::stick::{StickKind, StickRule};
use hap_sample::table::key_of;
use hap_sample::{Context, Sample, opt};
use hap_stick::{DataType, EntryRef, Key, NewEntry, ServerKeyType, Table};
use smallvec::SmallVec;

use super::now;
use crate::persistence::stream::{assign, reachable};
use crate::stream::Stream;

/// The most entries a stream may have to store (`s->store`).
const STORES: usize = 8;

/// The entries in which the server of the stream is to be stored once it has
/// answered. Their tables count them from the moment they are noted; what is
/// not stored is given back when the stream is dropped (`stream_free`).
#[derive(Default)]
pub(crate) struct Stores(SmallVec<[NewEntry; 1]>);

impl Stores {
    /// Whether an entry from `first` on is for `table`.
    fn has(&self, table: &Arc<Table>, first: usize) -> bool {
        let entries = self.0.get(first..).unwrap_or_default();
        entries.iter().any(|new| Arc::ptr_eq(new.table(), table))
    }

    /// Notes a new entry of `key`, if the stream has a place left and the
    /// table has room.
    fn push(&mut self, table: &Arc<Table>, key: &Key, now: u32) {
        if self.0.len() < STORES
            && let Some(new) = table.new_entry(key, now)
        {
            self.0.push(new);
        }
    }
}

/// The table of `rule` and the key it gives for the stream, if its condition
/// holds.
fn look(
    stream: &mut Stream<'_>,
    rule: &StickRule,
    table: &Arc<Table>,
    direction: u32,
) -> Option<Key<'static>> {
    let options = direction | opt::FINAL;
    if let Some(condition) = &rule.condition
        && condition.holds(options, stream as &mut dyn Context) != Some(true)
    {
        return None;
    }
    let mut sample = Sample::new(options);
    if !rule.key.process(&mut sample, stream) {
        return None;
    }
    key_of(table, &mut sample.data).map(Key::into_owned)
}

fn table_of(stream: &Stream<'_>, rule: &StickRule) -> Option<Arc<Table>> {
    let name = rule.table.as_deref();
    let name = name.unwrap_or(&stream.shared.proxies[stream.backend].name);
    stream.shared.tables.named(name).cloned()
}

/// The server's address as `srvkey addr` keeps it (`sa2str`).
fn address_key(stream: &Stream<'_>, server: usize) -> Option<Vec<u8>> {
    use hap_core::addr::Address;
    let settings = stream.shared.states[stream.backend].servers[server].settings();
    let ip = match &settings.address {
        Address::V4(ip) => IpAddr::V4(*ip),
        Address::V6(ip) => IpAddr::V6(*ip),
        Address::Unix(path) => return Some(path.clone()),
        Address::Abns(name) | Address::Abnsz(name) => {
            let name = name.split(|&c| c == 0).next().unwrap_or_default();
            return Some([b"abns@", name].concat());
        }
        Address::Sockpair(fd) => return Some(format!("sockpair@{fd}").into_bytes()),
        _ => return None,
    };
    let ip = hap_core::ip::format_ip(ip);
    let port = settings.port;
    if !settings.map_ports {
        return Some(format!("{ip}:{port}").into_bytes());
    }
    // An offset to the client's port keeps its sign.
    let configured = &stream.shared.proxies[stream.backend].servers[server].address;
    let offset = if configured.port as u16 == port {
        configured.port
    } else {
        i32::from(port)
    };
    Some(format!("{ip}:{offset:+}").into_bytes())
}

/// The server the entry names, by its key and else by its id.
fn stored_server(stream: &Stream<'_>, entry: &EntryRef) -> Option<usize> {
    let proxy = &stream.shared.proxies[stream.backend];
    let by_key = entry.table().settings().server_key;
    let (key, id) = {
        let values = entry.values();
        let key = values.server_key_shared().cloned();
        (key, values.sint(DataType::ServerId, 0).unwrap_or(0))
    };
    let named = key.and_then(|key| match by_key {
        ServerKeyType::Name => proxy
            .servers
            .live()
            .find(|(_, s)| *s.name == *key)
            .map(|(at, _)| at),
        ServerKeyType::Address => (0..proxy.servers.len())
            .filter(|&server| !proxy.servers.is_removed(server))
            .find(|&server| address_key(stream, server).is_some_and(|a| *a == *key)),
    });
    named.or_else(|| {
        let id = u32::try_from(id).ok().filter(|&id| id != 0)?;
        proxy
            .servers
            .live()
            .find(|(_, s)| s.id == id)
            .map(|(at, _)| at)
    })
}

/// The rules which look at the request.
pub(crate) fn request(stream: &mut Stream<'_>) {
    let shared = stream.shared;
    for rule in &shared.proxies[stream.backend].stick_rules {
        let stores = matches!(rule.kind, StickKind::Store | StickKind::MatchAndStore);
        let matches = matches!(rule.kind, StickKind::Match | StickKind::MatchAndStore);
        let Some(table) = table_of(stream, rule) else {
            continue;
        };
        if stores && stream.stores.has(&table, 0) {
            continue;
        }
        let Some(key) = look(stream, rule, &table, opt::DIR_REQ) else {
            continue;
        };
        if matches && let Some(entry) = table.lookup(&key) {
            if !stream.persist.assigned
                && let Some(server) = stored_server(stream, &entry)
                && reachable(stream, server)
            {
                assign(stream, server);
            }
            entry.touch(now(shared.clock));
        }
        if stores {
            stream.stores.push(&table, &key, now(shared.clock));
        }
    }
}

/// `store-response`, and then everything noted is stored with the server which
/// has answered.
pub(crate) fn response(stream: &mut Stream<'_>) {
    let shared = stream.shared;
    let backend = &shared.proxies[stream.backend];
    let asked = stream.stores.0.len();
    for rule in &backend.store_response_rules {
        let Some(table) = table_of(stream, rule) else {
            continue;
        };
        // They do not override what the request has noted, only each other.
        if stream.stores.has(&table, asked) {
            continue;
        }
        if let Some(key) = look(stream, rule, &table, opt::DIR_RES) {
            stream.stores.push(&table, &key, now(shared.clock));
        }
    }
    let stores = std::mem::take(&mut stream.stores);
    let server = stream.server.filter(|_| stream.service_name.is_none());
    let Some(server) = server.filter(|&s| !backend.servers[s].settings.non_stick) else {
        return;
    };
    // Formatting the server's address is not worth it for nothing to store.
    if stores.0.is_empty() {
        return;
    }
    let id = backend.servers[server].id;
    let by_name: &[u8] = &backend.servers[server].name;
    // Writing the address out is left to a table which asks for it.
    let mut by_address = None;
    let now = now(shared.clock);
    for new in stores.0 {
        let entry = new.store();
        let settings = entry.table().settings();
        let server_key = match settings.server_key {
            ServerKeyType::Name => Some(by_name),
            ServerKeyType::Address => by_address
                .get_or_insert_with(|| address_key(stream, server))
                .as_deref(),
        };
        {
            let mut values = entry.values_mut();
            values.set_sint(DataType::ServerId, 0, id as i32);
            // A key which is stored again is the one which is there mostly:
            // C finds it in its dictionary.
            if let Some(server_key) = server_key
                && entry.table().stores(DataType::ServerKey)
                && values.server_key() != Some(server_key)
            {
                values.set_server_key(Some(server_key.into()));
            }
        }
        entry.touch(now);
    }
}
