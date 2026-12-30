//! `peers` sections at work: stick tables kept alike on several instances.
//! One task per section ([`sync`]) connects to the peers and keeps their
//! states; one per connection ([`session`]) speaks the protocol, teaching
//! ([`teach`]) and learning ([`learn`]).
//!
//! All that changes of a section is behind one lock, which is never held
//! while anything is read or written.
//! C: peers.c, peers-t.h

mod dict;
mod learn;
mod session;
mod show;
mod sync;
mod teach;
mod turn;
pub(crate) mod wire;

use hap_net::ConnectOptions;

use crate::server::connect;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use hap_config::bind::BindLine;
use hap_config::global::Global;
use hap_config::proxy::stick::StickTable;
use hap_config::proxy::{Proxy, Server};
use hap_config::sections::peers::{PeersSection, PeersSections};
use hap_core::addr::Address;
use hap_core::hash::xxh64;
use hap_core::slots::Slots;
use hap_net::Transport;
use hap_stick::Table;
use hap_tls::client::Client;
use parking_lot::Mutex;
use tokio::sync::Notify;

pub(crate) use show::Show;
pub(crate) use sync::{hold, start, unlisten};

use crate::runtime::Shared;
use crate::server::tls::Clients;
use crate::stick::Tables;
use crate::trace::peers::{Of, event};
use dict::Dictionary;

/// `peers->flags`
pub(super) mod resync {
    /// What has to be learnt from the local peer has been.
    pub const LOCAL_FINISHED: u32 = 0x1;
    /// And from a remote one.
    pub const REMOTE_FINISHED: u32 = 0x2;
    /// A peer has been given the lesson.
    pub const ASSIGNED: u32 = 0x4;
    pub const LOCAL_TIMEOUT: u32 = 0x0010_0000;
    pub const REMOTE_TIMEOUT: u32 = 0x0020_0000;
    pub const LOCAL_ABORT: u32 = 0x0040_0000;
    pub const REMOTE_ABORT: u32 = 0x0080_0000;
    pub const LOCAL_DONE: u32 = 0x0100_0000;
    pub const REMOTE_DONE: u32 = 0x0200_0000;
    pub const LOCAL_PARTIAL: u32 = 0x0400_0000;
    pub const REMOTE_PARTIAL: u32 = 0x0800_0000;
    pub const LOCAL_ASSIGNED: u32 = 0x1000_0000;
    pub const REMOTE_ASSIGNED: u32 = 0x2000_0000;

    pub const STATE: u32 = LOCAL_FINISHED | REMOTE_FINISHED;
    pub const FROM_LOCAL: u32 = 0;
    pub const FROM_REMOTE: u32 = LOCAL_FINISHED;
    pub const FINISHED: u32 = STATE;
}

/// `peer->flags`
pub(crate) mod flag {
    pub const TEACH_PROCESS: u32 = 0x1;
    pub const TEACH_FINISHED: u32 = 0x2;
    pub const LOCAL_TEACH_COMPLETE: u32 = 0x4;
    pub const LEARN_NOT_UP_TO_DATE: u32 = 0x8;
    pub const WAIT_SYNC_ACK: u32 = 0x10;
    pub const ALIVE: u32 = 0x20;
    pub const HEARTBEAT: u32 = 0x40;
    pub const DOWNGRADE: u32 = 0x80;
    pub const RESYNC_REQUESTED: u32 = 0x0010_0000;

    pub const TEACH: u32 = TEACH_PROCESS | TEACH_FINISHED;
}

/// `enum peer_app_state`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppState {
    #[default]
    Stopped,
    Starting,
    Running,
    Stopping,
}

/// `enum peer_learn_state`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LearnState {
    #[default]
    NotAssigned,
    Assigned,
    Processing,
    Finished,
}

/// A table which the peers of a section share.
pub(super) struct SharedTable {
    pub table: Arc<Table>,
    /// Its name in messages, without that of a `peers` section.
    pub name: Vec<u8>,
    /// What shards are made with.
    pub seed: u64,
    pub write_to: Option<Arc<Table>>,
    pub receive_only: bool,
}

/// What does not change of a peer.
pub(super) struct PeerConfig {
    pub name: Vec<u8>,
    pub local: bool,
    pub address: Address,
    pub port: u16,
    pub shard: i32,
    /// TLS to it, and the name to ask for.
    pub tls: Option<(Arc<Client>, Option<Vec<u8>>)>,
    /// What its `server` line asks of a connection, but for the limit on
    /// descriptors.
    pub options: ConnectOptions,
    /// `usesrc` asks for an address nobody gives: it is never connected to.
    pub no_address: bool,
}

/// What one peer knows of one table (`struct shared_table`).
#[derive(Debug, Clone)]
pub(crate) struct TableState {
    /// Which of the section's tables.
    pub at: usize,
    pub local_id: i32,
    pub remote_id: i32,
    pub flags: u32,
    pub remote_data: u64,
    pub remote_elements: [u32; hap_stick::DataType::ALL.len()],
    pub last_acked: u32,
    pub last_pushed: u32,
    pub last_get: u32,
    pub teaching_origin: u32,
    pub update: u32,
}

/// The connection which serves a peer (`peer->appctx`).
pub(super) struct SessionRef {
    pub id: u64,
    pub notify: Arc<Notify>,
    /// The peer made it (`appctx_is_back()`).
    pub accepted: bool,
    /// The handshake is over (`PEER_SESS_ST_WAITMSG`).
    pub connected: bool,
    /// Its applet has run: until then it cannot be shut down
    /// (`PEER_SESS_ST_CONNECT`).
    pub started: bool,
    /// Its applet has ended it and waits for its stream (`PEER_SESS_ST_END`).
    pub ended: bool,
    /// What `show peers` says of its stream,
    pub stream_state: &'static str,
    /// how often it has run,
    pub turns: u32,
    /// and, of an accepted one, where from and to it goes and whether with
    /// TLS.
    pub addresses: Option<(String, String)>,
    pub tls: bool,
}

/// What changes of a peer (`struct peer`).
pub(crate) struct Peer {
    pub app_state: AppState,
    pub learn_state: LearnState,
    pub flags: u32,
    pub status: i32,
    /// Ticks, 0 for never.
    pub reconnect: u32,
    pub heartbeat: u32,
    pub confirm: u32,
    pub last_handshake: u32,
    pub rx_heartbeats: u32,
    pub tx_heartbeats: u32,
    pub no_heartbeats: u32,
    pub new_connections: u32,
    pub protocol_errors: u32,
    pub collisions: u32,
    pub session: Option<SessionRef>,
    /// The last registered first.
    pub tables: Vec<TableState>,
    pub remote_table: Option<usize>,
    pub last_local_table: Option<usize>,
    pub stop_local_table: Option<usize>,
    pub dictionary: Dictionary,
}

pub(super) struct State {
    pub flags: u32,
    /// A tick, 0 before the first run.
    pub resync_timeout: u32,
    /// How often the section's task has run.
    pub runs: u32,
    /// One per [`PeerConfig`], in the same order.
    pub peers: Vec<Peer>,
}

/// What the process counts of all sections.
#[derive(Debug, Default)]
pub(crate) struct Counts {
    /// Connections made or being made (`active_peers`).
    pub active: AtomicU32,
    /// Those past the handshake (`connected_peers`).
    pub connected: AtomicU32,
    /// Those this process has made, which `show info` counts among its jobs
    /// (those accepted are counted as connections).
    pub outgoing: AtomicU32,
    /// Streams still connecting. Each holds a stopping process until it has
    /// connected or given up, also when its session is over, and is not
    /// counted among the jobs a second time.
    pub connecting: AtomicU32,
}

/// One `peers` section.
pub(crate) struct Section {
    pub(crate) name: Vec<u8>,
    /// Its listening line.
    pub(crate) binds: Vec<BindLine>,
    /// Ours, as the configuration says it.
    pub(super) local_name: Vec<u8>,
    /// The last declared first, as C keeps them.
    pub(super) peers: Vec<PeerConfig>,
    /// The local one.
    pub(super) local: usize,
    pub(super) shards: i32,
    /// In the order of their registration.
    pub(super) tables: Vec<SharedTable>,
    pub(super) state: Mutex<State>,
    /// A soft stop waits for this section.
    pub(super) holds: AtomicBool,
    /// The stopping process needs the tables no more (`refcnt`).
    pub(super) released: AtomicBool,
    /// `PR_FL_PAUSED` of its frontend.
    pub(crate) paused: AtomicBool,
    /// Wakes the task of the section.
    pub(super) wake: Arc<Notify>,
    /// Connections accepted now.
    pub(crate) connections: Arc<AtomicU32>,
    /// What the section's frontend allows.
    pub(crate) max_connections: u32,
    /// `tune.peers.max-updates-at-once`
    pub(super) max_updates: u32,
    /// The processes a `-sf` or `-st` replaces (`nb_oldpids`).
    pub(super) old_processes: usize,
    pub(super) counts: Arc<Counts>,
    ids: AtomicU64,
}

/// The sections of the process.
#[derive(Default)]
pub(crate) struct Peers {
    pub sections: Vec<Arc<Section>>,
    pub counts: Arc<Counts>,
    /// Where the TLS of the `server` lines is kept.
    clients: Clients,
}

/// TLS to each peer of a section which has it, by name.
type Secured = Vec<(Vec<u8>, Arc<Client>, Option<Vec<u8>>)>;

impl Peers {
    /// Whether a section still needs `table` to teach the process which
    /// replaces this one (`refcnt`).
    pub(crate) fn holds(&self, table: &Arc<Table>) -> bool {
        self.of(table)
            .any(|section| !section.released.load(Ordering::Acquire))
    }

    /// Whether any section has `table`.
    pub(crate) fn shares(&self, table: &Arc<Table>) -> bool {
        self.of(table).next().is_some()
    }

    fn of<'a>(&'a self, table: &'a Arc<Table>) -> impl Iterator<Item = &'a Arc<Section>> {
        let has = |s: &&Arc<Section>| s.tables.iter().any(|t| Arc::ptr_eq(&t.table, table));
        self.sections.iter().filter(has)
    }

    pub(crate) fn new(
        global: &Global,
        proxies: &Slots<Proxy>,
        sections: &PeersSections,
        tables: &Tables,
        old_processes: usize,
    ) -> Peers {
        let proxies: Vec<&Proxy> = proxies.iter().collect();
        let mut peers = Peers::default();
        for (at, config) in sections.list.iter().enumerate() {
            let mut secured = Secured::new();
            let frontend = config.frontend.as_deref();
            for (number, server) in frontend.iter().flat_map(|f| &f.servers).enumerate() {
                if server.settings.ssl.enabled != 1 {
                    continue;
                }
                let Some(frontend) = frontend else {
                    continue;
                };
                let key = (at, number);
                let store = &global.tls.store;
                // What cannot be connected to is not.
                if peers
                    .clients
                    .add(global, frontend, key, server, store)
                    .is_err()
                {
                    continue;
                }
                if let Some(client) = peers.clients.of_traffic(at, number) {
                    let name = crate::log::forward::server_name(server);
                    secured.push((server.name.to_vec(), client, name));
                }
            }
            let section = Section::new(
                config,
                &secured,
                global,
                &proxies,
                &sections.tables,
                tables,
                old_processes,
                peers.counts.clone(),
            );
            peers.sections.push(section);
        }
        peers
    }
}

/// Serves a connection made to the `bind` line of a section.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    section: usize,
    bind: usize,
    mut transport: Transport,
) {
    let Some(found) = shared.peers.sections.get(section).cloned() else {
        return;
    };
    let line = &found.binds[bind];
    // Its TLS is kept after that of the `log-forward` sections.
    let at = shared.logs.forward_sections.len() + section;
    let limit = Some(std::time::Duration::from_secs(5));
    if !crate::log::receive::handshakes(&shared, line, at, bind, &mut transport, limit).await {
        return;
    }
    let tls = line.tls.enabled;
    session::accepted(shared, found.clone(), transport, tls).await;
}

/// The tables of the section `name`, in the order C registers them: those of
/// the `peers` sections, the last declared first, then those of the proxies.
fn shared_tables(
    name: &[u8],
    proxies: &[&Proxy],
    own: &[StickTable],
    tables: &Tables,
) -> Vec<SharedTable> {
    let prefix = [name, b"/"].concat();
    let of_sections = own
        .iter()
        .rev()
        .filter_map(|table| Some((table, table.name.strip_prefix(&prefix[..])?.to_vec())));
    let of_proxies = proxies
        .iter()
        .filter(|proxy| !proxy.disabled)
        .filter_map(|proxy| proxy.table.as_ref())
        .filter(|table| table.peers.as_deref() == Some(name))
        .map(|table| (table, table.name.clone()));
    of_sections
        .chain(of_proxies)
        .filter_map(|(config, nid)| {
            let table = tables.named(&config.name)?.clone();
            Some(SharedTable {
                table,
                name: nid,
                seed: xxh64(&config.name, 0),
                write_to: config
                    .write_to
                    .as_deref()
                    .and_then(|to| tables.named(to))
                    .cloned(),
                receive_only: config.receive_only,
            })
        })
        .collect()
}

fn server_address(server: &Server) -> Address {
    match server.resolved {
        Some(std::net::IpAddr::V4(ip)) => Address::V4(ip),
        Some(std::net::IpAddr::V6(ip)) => Address::V6(ip),
        None => server.address.address.clone(),
    }
}

impl Peers {
    /// What tells the shard of a key of `table`: the seed of its name and the
    /// number of shards of its section.
    pub(crate) fn sharding(&self, table: &Arc<Table>) -> Sharding {
        let mut tables = self.sections.iter().flat_map(|section| {
            let shards = section.shards;
            section.tables.iter().map(move |t| (t, shards))
        });
        match tables.find(|(t, _)| Arc::ptr_eq(&t.table, table)) {
            Some((t, shards)) => Sharding {
                seed: t.seed,
                shards,
            },
            None => Sharding::default(),
        }
    }
}

/// How the keys of a table are spread over shards.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Sharding {
    seed: u64,
    shards: i32,
}

impl Sharding {
    /// The shard of `key`, from 1, or 0 without shards.
    pub(crate) fn of(self, key: &[u8]) -> i32 {
        teach::shard_of(self.seed, self.shards, key)
    }
}

impl Section {
    /// The name of the local peer, which its frontend has.
    pub(crate) fn local_name(&self) -> &[u8] {
        &self.local_name
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        config: &PeersSection,
        secured: &Secured,
        global: &Global,
        proxies: &[&Proxy],
        own: &[StickTable],
        tables: &Tables,
        old_processes: usize,
        counts: Arc<Counts>,
    ) -> Arc<Section> {
        let local_name = &global.local_peer;
        let max_updates = global.tune.peers_max_updates_at_once;
        let servers = config.frontend.as_ref().map(|f| &f.servers);
        let peers: Vec<PeerConfig> = config
            .peers
            .iter()
            .rev()
            .map(|peer| {
                let server = servers.and_then(|s| s.iter().find(|s| *s.name == peer.name));
                let (address, port) = match server {
                    Some(server) if !peer.local => {
                        (server_address(server), server.address.port as u16)
                    }
                    _ => peer
                        .address
                        .as_ref()
                        .map_or((Address::V4(std::net::Ipv4Addr::UNSPECIFIED), 0), |a| {
                            (a.address.clone(), a.port as u16)
                        }),
                };
                let shard = peer.server.as_ref().map_or(0, |s| s.shard);
                let mut no_address = false;
                let options = server.map_or_else(ConnectOptions::default, |s| {
                    let ports = connect::port_range(&s.settings);
                    let ports = ports.as_ref();
                    let source = connect::clientless_source(None, &s.settings, ports);
                    no_address = source.is_err();
                    ConnectOptions {
                        source: source.ok().flatten(),
                        // A peer is reached as a server is (`connect_server`).
                        socks4: s.settings.socks4_proxy(),
                        ..connect::options(global, None, None, &s.address, &s.settings, ports)
                    }
                });
                PeerConfig {
                    options,
                    no_address,
                    name: peer.name.clone(),
                    local: peer.local,
                    address,
                    port,
                    // That of the local peer is ignored.
                    shard: if peer.local || shard > config.shards {
                        0
                    } else {
                        shard
                    },
                    tls: secured
                        .iter()
                        .find(|(name, ..)| *name == peer.name)
                        .map(|(_, client, sni)| (client.clone(), sni.clone())),
                }
            })
            .collect();
        let local = peers.iter().position(|p| p.local).unwrap_or(0);
        let shared = shared_tables(&config.name, proxies, own, tables);
        let wake = Arc::new(Notify::new());
        for shared in &shared {
            let wake = wake.clone();
            shared.table.share(Box::new(move || wake.notify_one()));
        }
        let states = peers.iter().map(|_| Peer::new(shared.len())).collect();
        let max_connections = 3 * peers.len() as u32;
        Arc::new(Section {
            name: config.name.clone(),
            binds: config.bind.iter().cloned().collect(),
            local_name: local_name.clone(),
            local,
            peers,
            shards: config.shards,
            tables: shared,
            state: Mutex::new(State {
                flags: 0,
                resync_timeout: 0,
                runs: 0,
                peers: states,
            }),
            wake,
            holds: AtomicBool::new(false),
            released: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            connections: Arc::default(),
            max_connections,
            max_updates,
            old_processes,
            counts,
            ids: AtomicU64::new(1),
        })
    }

    pub(super) fn next_id(&self) -> u64 {
        self.ids.fetch_add(1, Ordering::Relaxed)
    }

    /// The session of the peer at `at` is over (`__peer_session_deinit`).
    pub(super) fn deinit(&self, shared: &Shared, at: usize, peer: &mut Peer, flags: u32) {
        let Some(session) = peer.session.take() else {
            return;
        };
        if !session.accepted {
            self.counts.outgoing.fetch_sub(1, Ordering::Relaxed);
        }
        if session.connected {
            self.counts.connected.fetch_sub(1, Ordering::Relaxed);
        }
        self.counts.active.fetch_sub(1, Ordering::Relaxed);
        peer.dictionary.flush();
        (
            peer.remote_table,
            peer.last_local_table,
            peer.stop_local_table,
        ) = (None, None, None);
        // Table definitions count for the session only.
        for table in &mut peer.tables {
            table.remote_id = 0;
            table.remote_data = 0;
        }
        peer.flags &= !(flag::TEACH | flag::ALIVE);
        peer.flags |= flag::WAIT_SYNC_ACK;
        peer.app_state = AppState::Stopping;
        Of::peer(shared, self, at, peer, flags).state(
            event::END,
            "src/peers.c:1168",
            "peer session stopping",
        );
        self.wake.notify_one();
    }

    /// Ends the session of a peer from outside
    /// (`peer_session_forceshutdown`).
    pub(super) fn shut_down(&self, shared: &Shared, at: usize, peer: &mut Peer, flags: u32) {
        // C: peer_session_forceshutdown: one still to connect goes on, and
        // one which takes its place leaves it counted.
        if let Some(session) = &peer.session
            && session.started
        {
            session.notify.notify_one();
            let of = Of::peer(shared, self, at, peer, flags);
            of.state(
                event::SHUT | event::END,
                "src/peers.c:3516",
                "peer session shutdown",
            );
            self.deinit(shared, at, peer, flags);
        }
    }
}

impl Peer {
    fn new(tables: usize) -> Peer {
        Peer {
            app_state: AppState::default(),
            learn_state: LearnState::default(),
            flags: 0,
            status: 0,
            reconnect: 0,
            heartbeat: 0,
            confirm: 0,
            last_handshake: 0,
            rx_heartbeats: 0,
            tx_heartbeats: 0,
            no_heartbeats: 0,
            new_connections: 0,
            protocol_errors: 0,
            collisions: 0,
            session: None,
            tables: (0..tables)
                .rev()
                .map(|at| TableState {
                    at,
                    local_id: at as i32 + 1,
                    remote_id: 0,
                    flags: 0,
                    remote_data: 0,
                    remote_elements: [0; hap_stick::DataType::ALL.len()],
                    last_acked: 0,
                    last_pushed: 0,
                    last_get: 0,
                    teaching_origin: 0,
                    update: 0,
                })
                .collect(),
            remote_table: None,
            last_local_table: None,
            stop_local_table: None,
            dictionary: Dictionary::new(),
        }
    }
}
