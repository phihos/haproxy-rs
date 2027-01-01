//! Choosing a server of a backend. One balancer per backend; which structure it
//! keeps depends on the algorithm, as C's `lb_*.c` do.
//! C: backend.c: assign_server

mod chash;
mod fwlc;
mod fwrr;
pub(crate) mod info;
mod key;
mod map;
mod request;

pub(crate) use request::Request;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

use hap_config::proxy::Server;
use hap_config::proxy::connections::HashAffinity;
use hap_config::proxy::options::Flags;
use hap_config::proxy::{Balance, Mode, Proxy};
use hap_sample::SmpType;
use hap_sample::expr::Expr;
use parking_lot::{Mutex, RwLock};

use chash::{Chash, Identity};
use fwlc::Fwlc;
use fwrr::Fwrr;
use key::{Hasher, UriOptions};
use map::Map;

use crate::runtime::random;
use crate::server::queue::Load;

/// Whether the algorithm chooses by something in the request, so that the same
/// request reaches the same server (`BE_LB_KIND_HI`).
pub fn hashes(balance: &Balance) -> bool {
    matches!(
        balance,
        Balance::Source
            | Balance::Uri { .. }
            | Balance::UrlParam(_)
            | Balance::Hash(_)
            | Balance::Header { .. }
            | Balance::RdpCookie(_)
    )
}

/// What a hashing algorithm hashes.
#[derive(Debug)]
enum Source {
    Address,
    Uri(UriOptions),
    Parameter(Vec<u8>),
    Header {
        name: Vec<u8>,
        domain_only: bool,
    },
    RdpCookie(Vec<u8>),
    Expression(Expr),
    /// `log-hash` of a `mode log` backend: the hash of the message, which
    /// [`Balancer::pick_log`] is given. A stream has no message: it takes
    /// the whole expression, whose `str(dummy)` stands for one.
    Log(Expr),
}

#[derive(Debug)]
enum Algorithm {
    /// The fast weighted round robin trees, of the active and of the backup
    /// servers, one pair per thread group.
    RoundRobin(Vec<Mutex<[Fwrr; 2]>>),
    /// `balance random`, or no `balance` at all, over the consistent ring.
    Random {
        draws: u32,
    },
    StaticRr,
    First,
    LeastConn,
    Sticky,
    Hash(Source),
}

/// What the choice is looked up in. The round robin trees are apart, each
/// behind its own lock.
#[derive(Debug)]
enum Lookup {
    Trees,
    /// The usable servers by number within the backend, active and backup.
    First([BTreeSet<(u32, usize)>; 2]),
    LeastConn(Mutex<Fwlc>),
    Map(Map),
    Ring(Chash),
    /// The server all streams go to.
    Sticky(Option<usize>),
}

#[derive(Debug, Clone, Copy)]
struct Member {
    /// The effective weight, 0 for a server that may not be chosen.
    weight: u32,
    backup: bool,
    id: u32,
    /// `cumulative_weight`, which only counts what was usable at the start.
    before: u32,
    /// The effective weight it last had (`cur_eweight`), which `sticky` has
    /// apart from the configured one.
    current: u32,
    /// It left in its slowstart, so it still shows that part.
    kept: bool,
}

#[derive(Debug)]
struct Members {
    all: Vec<Member>,
    lookup: Lookup,
    /// How many members have a weight and what these add up to, active and
    /// backup, kept as weights change so that no change walks all of them.
    usable: [(u32, u32); 2],
    /// The backup servers among those, of which the first may serve alone.
    usable_backups: BTreeSet<usize>,
    /// Usable servers, active and backup (`srv_act`, `srv_bck`).
    active: u32,
    backups: u32,
    /// The only backup that serves, without `option allbackups` (`fbck`).
    first_backup: Option<usize>,
    /// Of the servers in use (`tot_weight`, `tot_used`).
    weight: u32,
    used: u32,
    /// The weights as `sticky` adds them up, of the active and the backup
    /// servers (`tot_wact`, `tot_wbck`).
    sticky: Option<[u32; 2]>,
}

/// Where the choice is made.
#[derive(Debug, Clone, Copy)]
enum Class {
    Active,
    /// The first backup server alone.
    One(usize),
    Backups,
}

impl Members {
    /// The member `server` counts with its weight, which was `old` before.
    fn count(&mut self, server: usize, old: u32) {
        let member = self.all[server];
        let (servers, sum) = &mut self.usable[usize::from(member.backup)];
        *sum = sum.wrapping_sub(old).wrapping_add(member.weight);
        *servers = *servers + u32::from(member.weight != 0) - u32::from(old != 0);
        if member.backup {
            if member.weight == 0 {
                self.usable_backups.remove(&server);
            } else {
                self.usable_backups.insert(server);
            }
        }
    }

    /// `recount_servers` and `update_backend_weight`, from what [`Self::count`]
    /// has added up. `sticky` does not count anew but keeps sums and its first
    /// backup of the start.
    fn recount(&mut self, all_backups: bool) {
        let [mut active, mut backups] = self.usable;
        let first = self.usable_backups.first();
        let first = first.map(|&server| (server, self.all[server].weight));
        let mut first = first.filter(|_| !all_backups);
        if let Some(sums) = self.sticky {
            first = self
                .first_backup
                .map(|server| (server, self.all[server].current));
            (active.1, backups.1) = (sums[0], sums[1]);
        }
        self.first_backup = first.map(|(server, _)| server);
        (self.active, self.backups) = (active.0, backups.0);
        (self.used, self.weight) = match first {
            _ if active.0 != 0 => active,
            Some((_, weight)) => (1, weight),
            None => backups,
        };
    }

    fn class(&self) -> Option<Class> {
        if self.active != 0 {
            Some(Class::Active)
        } else if let Some(server) = self.first_backup {
            Some(Class::One(server))
        } else {
            (self.backups != 0).then_some(Class::Backups)
        }
    }

    /// The first server of the class in use, in the order of the list
    /// (`recalc_server_ss`).
    fn first_of_class(&self) -> Option<usize> {
        let backup = self.active == 0;
        self.all
            .iter()
            .position(|m| m.weight != 0 && m.backup == backup)
    }

    /// Rebuilds the table of a map-based algorithm.
    fn rebuild_map(&mut self) {
        let backup = self.active == 0;
        if let Lookup::Map(map) = &mut self.lookup
            && self.used != 0
        {
            let servers: Vec<(u32, bool)> = self.all.iter().map(|m| (m.weight, m.backup)).collect();
            map.rebuild(&servers, backup, self.weight);
        }
    }
}

/// What the ring knows a server by.
fn identity(server: &Server) -> Identity {
    Identity {
        id: server.id,
        hash_key: server.settings.hash_key,
        guid: server.settings.guid.as_deref().map(Into::into),
        address: server.resolved.or_else(|| server.address.address.ip()),
        port: server.address.port as u16,
    }
}

/// The state of load balancing in one backend.
#[derive(Debug)]
pub struct Balancer {
    members: RwLock<Members>,
    /// Who has a slot of each server and who waits for one.
    load: Load,
    /// `hash-preserve-affinity`
    affinity: HashAffinity,
    algorithm: Algorithm,
    hasher: Hasher,
    /// `hash-balance-factor`, 0 for none.
    balance_factor: u32,
    all_backups: bool,
    /// What the configured weights are divided by (`wmult`) or multiplied by
    /// (`wdiv`).
    divisor: u32,
    scale: u32,
}

/// `BE_WEIGHT_SCALE`
const SCALE: u32 = 16;

/// `srv_act`, `srv_bck`, `tot_weight` and `fbck`
#[derive(Debug, Clone, Copy)]
pub struct StickyTotals {
    pub active: u32,
    pub backups: u32,
    pub weight: u32,
    pub first_backup: Option<usize>,
}

impl Balancer {
    pub fn new(proxy: &Proxy, groups: usize) -> Balancer {
        let consistent = proxy.hashing.kind.is_some_and(|kind| kind.consistent);
        let hash = |source| Algorithm::Hash(source);
        let algorithm = match &proxy.balance {
            &Balance::Random { draws } => Algorithm::Random { draws },
            Balance::RoundRobin => Algorithm::RoundRobin(Vec::new()),
            Balance::StaticRr => Algorithm::StaticRr,
            Balance::First => Algorithm::First,
            Balance::LeastConn => Algorithm::LeastConn,
            Balance::Sticky => Algorithm::Sticky,
            Balance::Source => hash(Source::Address),
            &Balance::Uri {
                whole,
                path_only,
                len,
                depth,
            } => hash(Source::Uri(UriOptions {
                whole,
                path_only,
                len,
                depth,
            })),
            Balance::UrlParam(name) => hash(Source::Parameter(name.clone())),
            Balance::Header { name, domain_only } => hash(Source::Header {
                name: name.clone(),
                domain_only: *domain_only,
            }),
            Balance::RdpCookie(name) => hash(Source::RdpCookie(name.clone())),
            // The expression is there unless the configuration was refused.
            Balance::Hash(_) => proxy
                .balance_expr
                .clone()
                .map_or(Algorithm::Random { draws: 0 }, |e| {
                    hash(Source::Expression(e))
                }),
            Balance::LogHash(_) if proxy.mode == Mode::Log => proxy
                .balance_expr
                .clone()
                .map_or(Algorithm::RoundRobin(Vec::new()), |e| hash(Source::Log(e))),
            // The configuration has fallen back to round robin.
            Balance::LogHash(_) => Algorithm::RoundRobin(Vec::new()),
        };
        // Map-based algorithms keep their tables small (`init_server_map`),
        // and `sticky` does not know weights.
        let mapped = matches!(algorithm, Algorithm::StaticRr)
            || matches!(algorithm, Algorithm::Hash(_)) && !consistent;
        let sticky = matches!(algorithm, Algorithm::Sticky);
        let divisor = if mapped {
            map::divisor(proxy.servers.iter().map(|s| u32::from(s.settings.weight)))
        } else {
            1
        };
        let scale = if mapped || sticky { 1 } else { SCALE };
        let mut members = Members {
            all: Vec::with_capacity(proxy.servers.len()),
            lookup: Lookup::Trees,
            usable: [(0, 0); 2],
            usable_backups: BTreeSet::new(),
            active: 0,
            backups: 0,
            first_backup: None,
            weight: 0,
            used: 0,
            sticky: None,
        };
        let mut before = [0u32; 2];
        for server in &proxy.servers {
            let settings = &server.settings;
            let serves = !settings.disabled && !server.unresolved;
            let weight = match u32::from(settings.weight) {
                _ if !serves => 0,
                _ if sticky => 1,
                weight => (weight * scale).div_ceil(divisor),
            };
            let class = &mut before[usize::from(settings.backup)];
            members.all.push(Member {
                weight,
                backup: settings.backup,
                id: server.id,
                before: if weight != 0 { *class } else { 0 },
                current: if sticky { 1 } else { weight },
                kept: false,
            });
            *class = class.wrapping_add(weight);
        }
        let all_backups = proxy.options.on.contains(Flags::ALLBACKUPS);
        for server in 0..members.all.len() {
            members.count(server, 0);
        }
        members.recount(all_backups);
        if sticky {
            // From here on the sums are only added to and taken from.
            let sum = |backup| {
                let class = members.all.iter().filter(|m| m.backup == backup);
                class.map(|m| m.weight).sum()
            };
            members.sticky = Some([sum(false), sum(true)]);
        }

        let mut algorithm = algorithm;
        let ring = consistent && matches!(algorithm, Algorithm::Hash(_))
            || matches!(algorithm, Algorithm::Random { .. });
        members.lookup = match &mut algorithm {
            _ if ring => Lookup::Ring(Chash::new(proxy.servers.iter().zip(&members.all).map(
                |(server, member)| {
                    let configured = u32::from(server.settings.weight) * SCALE;
                    (identity(server), member.backup, configured, member.weight)
                },
            ))),
            Algorithm::RoundRobin(trees) => {
                let of = |backup| -> Vec<u32> {
                    members
                        .all
                        .iter()
                        .map(|m| if m.backup == backup { m.weight } else { 0 })
                        .collect()
                };
                let (active, backup) = (of(false), of(true));
                *trees = (0..groups.max(1))
                    .map(|group| Mutex::new([Fwrr::new(&active, group), Fwrr::new(&backup, group)]))
                    .collect();
                Lookup::Trees
            }
            Algorithm::First => {
                let mut sets = [BTreeSet::new(), BTreeSet::new()];
                for (server, m) in members.all.iter().enumerate() {
                    if m.weight != 0 {
                        sets[usize::from(m.backup)].insert((m.id, server));
                    }
                }
                Lookup::First(sets)
            }
            Algorithm::LeastConn => Lookup::LeastConn(Mutex::new(Fwlc::new(
                members.all.iter().map(|m| (m.backup, m.weight)),
                &mut random,
            ))),
            Algorithm::Sticky => Lookup::Sticky(members.first_of_class()),
            Algorithm::StaticRr | Algorithm::Hash(_) | Algorithm::Random { .. } => {
                Lookup::Map(Map::default())
            }
        };
        members.rebuild_map();

        Balancer {
            members: RwLock::new(members),
            load: Load::new(&proxy.servers, proxy.connections.full_conn),
            affinity: proxy.connections.hash_affinity,
            algorithm,
            hasher: Hasher::new(proxy.hashing.kind),
            balance_factor: proxy.hashing.balance_factor,
            all_backups,
            divisor,
            scale,
        }
    }

    /// A server added at run time becomes the next one. It is in
    /// maintenance and may not be chosen before [`Balancer::update`] says so.
    /// Only for the algorithms which take any weight.
    pub fn add(&self, server: &Server) {
        self.load.add(server);
        let mut members = self.members.write();
        let members = &mut *members;
        let backup = server.settings.backup;
        members.all.push(Member {
            weight: 0,
            backup,
            id: server.id,
            before: 0,
            // `add server` computes the weight (`server_recalc_eweight`):
            // `sticky` shows it, not the one of the start.
            current: match self.algorithm {
                Algorithm::Sticky => server.settings.weight.into(),
                _ => 0,
            },
            kept: false,
        });
        match &mut members.lookup {
            Lookup::Ring(ring) => {
                let configured = u32::from(server.settings.weight) * SCALE;
                ring.push(identity(server), backup, configured);
            }
            Lookup::LeastConn(tree) => tree.get_mut().push(backup),
            Lookup::Trees => {
                if let Algorithm::RoundRobin(groups) = &self.algorithm {
                    for group in groups {
                        for tree in group.lock().iter_mut() {
                            tree.push();
                        }
                    }
                }
            }
            Lookup::First(_) | Lookup::Map(_) | Lookup::Sticky(_) => {}
        }
    }

    /// Whether servers may be given any weight, not only none and their own
    /// (`BE_LB_PROP_DYN`): a table is not rebuilt for new ones.
    pub fn takes_any_weight(&self) -> bool {
        !matches!(self.members.read().lookup, Lookup::Map(_))
    }

    /// Whether a server in its slowstart gets a part of its weight. `sticky`
    /// takes any weight but its effective weights are not in sixteenths, so
    /// the first step of a slowstart is the whole.
    /// C: server_recalc_eweight with a `wdiv` of 1
    pub fn warms_in_parts(&self) -> bool {
        self.takes_any_weight() && !matches!(self.algorithm, Algorithm::Sticky)
    }

    /// The server at `server` may now be chosen with `weight`, or not at all.
    /// Whether it is a backup never changes.
    pub fn update(&self, server: usize, weight: Option<u16>) {
        let new = weight.map_or(0, |w| (u32::from(w) * self.scale).div_ceil(self.divisor));
        self.set_effective(server, new, weight.is_some());
    }

    /// The server may be chosen with `part` of a weight, in sixteenths: what
    /// its slowstart has given it. For the algorithms which take any weight.
    pub fn update_part(&self, server: usize, part: u32) {
        let new = part
            .saturating_mul(self.scale)
            .div_ceil(SCALE * self.divisor);
        self.set_effective(server, new, true);
    }

    fn set_effective(&self, server: usize, new: u32, usable: bool) {
        let mut members = self.members.write();
        let members = &mut *members;
        let member = &mut members.all[server];
        if usable {
            member.current = new;
            member.kept = false;
        }
        let (old, backup, id) = (member.weight, member.backup, member.id);
        if old == new {
            return;
        }
        member.weight = new;
        // C: ss_set_server_status_up and _down, which leave the sums alone
        // when a server that serves gets another weight.
        if let Some(sums) = &mut members.sticky {
            let sum = &mut sums[usize::from(backup)];
            if old == 0 {
                *sum = sum.wrapping_add(new);
            } else if new == 0 {
                *sum = sum.wrapping_sub(old);
            }
        }
        members.count(server, old);
        members.recount(self.all_backups);
        let class = usize::from(backup);
        match &mut members.lookup {
            Lookup::Trees => {
                if let Algorithm::RoundRobin(groups) = &self.algorithm {
                    for group in groups {
                        group.lock()[class].set_weight(server, new);
                    }
                }
            }
            Lookup::First(sets) => {
                if new == 0 {
                    sets[class].remove(&(id, server));
                } else {
                    sets[class].insert((id, server));
                }
            }
            Lookup::LeastConn(tree) => {
                let inflight = self.served(server).wrapping_add(self.load.queued(server));
                tree.get_mut().set_weight(server, new, inflight, random());
            }
            Lookup::Ring(ring) => ring.set_weight(server, new),
            Lookup::Map(_) => members.rebuild_map(),
            // C: ss_set_server_status_up and _down
            &mut Lookup::Sticky(current) => {
                let better = current.is_none_or(|at| members.all[at].backup && !backup) && old == 0;
                if better && new != 0 {
                    members.lookup = Lookup::Sticky(Some(server));
                } else if new == 0 && current == Some(server) {
                    members.lookup = Lookup::Sticky(members.first_of_class());
                }
            }
        }
    }

    /// The server has a new address, which `hash-key` may go by.
    pub fn set_address(&self, server: usize, address: Option<IpAddr>, port: u16) {
        if let Lookup::Ring(ring) = &mut self.members.write().lookup {
            ring.set_address(server, address, port);
        }
    }

    /// [`Balancer::pick_avoiding`] with nothing to avoid.
    #[cfg(test)]
    pub fn pick(&self, group: usize, request: &mut dyn Request) -> Option<usize> {
        self.pick_avoiding(group, request, None)
    }

    /// The server for the next message of a `mode log` backend: `hashed` is
    /// that of `log-hash`, over the message.
    /// C: __do_send_log_backend
    pub fn pick_log(&self, group: usize, hashed: Option<u32>) -> Option<usize> {
        let members = self.members.read();
        // `ss_get_server` does not look at the weight of the backend, whose
        // sums under `sticky` may come to nothing with a server in use.
        if members.weight == 0 && !matches!(self.algorithm, Algorithm::Sticky) {
            return None;
        }
        match (&self.algorithm, &members.lookup) {
            // One point on the ring, however many draws `random` names.
            (Algorithm::Random { .. }, Lookup::Ring(ring)) => {
                self.on_ring(&members, ring, random(), None)
            }
            (Algorithm::Hash(Source::Log(_)), Lookup::Map(map)) => map.by_hash(hashed?),
            (Algorithm::Sticky, &Lookup::Sticky(server)) => server,
            (Algorithm::RoundRobin(groups), _) => match members.class()? {
                Class::One(server) => Some(server),
                class => {
                    let backup = matches!(class, Class::Backups);
                    let mut trees = groups[group % groups.len()].lock();
                    trees[usize::from(backup)].next(None, |server| self.load.has_room(server))
                }
            },
            _ => None,
        }
    }

    /// The hash of `hash-type`.
    pub fn hash(&self, key: &[u8]) -> u32 {
        self.hasher.hash(key)
    }

    /// The server for the next stream of a thread of `group`, `None` if
    /// there is none to choose or all of them are full. `avoid` is taken only
    /// if no other is at hand.
    pub fn pick_avoiding(
        &self,
        group: usize,
        request: &mut dyn Request,
        avoid: Option<usize>,
    ) -> Option<usize> {
        // The hash is taken before the lock: fetching it may be long.
        let hashed = match &self.algorithm {
            Algorithm::Hash(source) => {
                let (weight, used) = {
                    let members = self.members.read();
                    (members.weight, members.used)
                };
                if weight == 0 {
                    return None;
                }
                self.hash_of(source, used == 1, request)
            }
            _ => None,
        };
        let members = self.members.read();
        // `tot_weight`
        if members.weight == 0 {
            return None;
        }
        // With streams waiting for any server these know that all are full
        // (`assign_server`).
        let waiting = self.load.backend_queued();
        if waiting != 0
            && self.load.total_served() != 0
            && waiting != self.load.streams.load(Ordering::Relaxed)
            && matches!(
                self.algorithm,
                Algorithm::First | Algorithm::RoundRobin(_) | Algorithm::StaticRr
            )
        {
            return None;
        }
        let has_room = |server| self.load.has_room(server);
        match &self.algorithm {
            Algorithm::Random { draws } => self.draw(&members, *draws, request, avoid),
            Algorithm::Hash(_) => match &members.lookup {
                Lookup::Ring(ring) => hashed
                    .and_then(|hash| self.on_ring(&members, ring, hash, avoid))
                    .or_else(|| match members.class()? {
                        Class::One(server) => Some(server),
                        class => ring.next(matches!(class, Class::Backups), avoid, has_room),
                    }),
                // The table has the backup servers in it.
                Lookup::Map(map) => hashed
                    .and_then(|hash| map.by_hash(hash))
                    .or_else(|| map.round_robin(avoid, has_room)),
                _ => None,
            },
            _ => match (&members.lookup, members.class()?) {
                (Lookup::Map(map), _) => map.round_robin(avoid, has_room),
                (&Lookup::Sticky(server), _) => server,
                (_, Class::One(server)) => Some(server),
                (Lookup::Trees, class) => {
                    let Algorithm::RoundRobin(groups) = &self.algorithm else {
                        return None;
                    };
                    let backup = matches!(class, Class::Backups);
                    groups[group % groups.len()].lock()[usize::from(backup)].next(avoid, has_room)
                }
                (Lookup::First(sets), class) => {
                    let set = &sets[usize::from(matches!(class, Class::Backups))];
                    let mut free = set
                        .iter()
                        .map(|&(_, server)| server)
                        .filter(|&s| has_room(s));
                    let first = free.next()?;
                    Some(match avoid {
                        Some(avoid) if avoid == first => free.next().unwrap_or(first),
                        _ => first,
                    })
                }
                (Lookup::LeastConn(tree), class) => {
                    // Its queue may fill up too (`maxqueue`).
                    let may = |server| {
                        self.load.max_conn(server) == 0
                            || self
                                .load
                                .served(server)
                                .wrapping_add(self.load.queued(server))
                                < self
                                    .load
                                    .dynamic_max(server)
                                    .wrapping_add(self.load.max_queue(server))
                    };
                    let backup = matches!(class, Class::Backups);
                    tree.lock().next(backup, request.random(), avoid, may)
                }
                (Lookup::Ring(_), _) => None,
            },
        }
    }

    /// The hash of what `source` names in the request, or `None` where the
    /// request has none. `alone`: there is one server to choose from, which
    /// `url_param` does not care about.
    fn hash_of(&self, source: &Source, alone: bool, request: &mut dyn Request) -> Option<u32> {
        let hasher = self.hasher;
        // With one server left there is nothing to hash, but the request
        // must still have what would be hashed, except for a header or an
        // expression.
        let hash = |key: &[u8]| if alone { 0 } else { hasher.hash(key) };
        match source {
            Source::Address => {
                let address = request.source()?;
                Some(if alone { 0 } else { hasher.source(address) })
            }
            Source::Uri(options) => request
                .target()
                .map(|(target, _)| hash(key::uri_part(target, options))),
            Source::Parameter(name) => {
                let (target, post) = request.target()?;
                if let Some(value) = key::url_parameter(target, name) {
                    return Some(hasher.hash(value));
                }
                // A form sends its parameters in the body.
                if !post {
                    return None;
                }
                let body = request.body();
                key::body_parameter(&body, name).map(|value| hasher.hash(value))
            }
            Source::Header { name, domain_only } => {
                // With one server left the header is not looked at.
                if alone {
                    return Some(0);
                }
                let value = request.header(name).filter(|value| !value.is_empty())?;
                Some(hasher.hash(if *domain_only {
                    key::domain(value)
                } else {
                    value
                }))
            }
            Source::RdpCookie(name) => {
                let value = request.rdp_cookie(name).filter(|value| !value.is_empty())?;
                Some(hash(&value))
            }
            Source::Expression(expression) | Source::Log(expression) => {
                if alone {
                    return Some(0);
                }
                let kind = match hasher.function {
                    // `none` reads the key as a number.
                    hap_config::proxy::balance::HashFunction::None => SmpType::Str,
                    _ => SmpType::Bin,
                };
                request
                    .sample(expression, kind)
                    .map(|value| hasher.hash(&value))
            }
        }
    }

    /// The server nearest to `hash`, but not `avoid` or one that has its share
    /// of `hash-balance-factor` if another is at hand.
    fn on_ring(
        &self,
        members: &Members,
        ring: &Chash,
        hash: u32,
        avoid: Option<usize>,
    ) -> Option<usize> {
        let rejected = |server| {
            avoid == Some(server)
                || !self.has_share(members, server)
                || self.gives_up_affinity(server)
        };
        match members.class()? {
            Class::Active => ring.lookup(false, members.active, hash, rejected),
            Class::One(server) => Some(server),
            Class::Backups => ring.lookup(true, members.backups, hash, rejected),
        }
    }

    /// Whether a hashed request is to go elsewhere than to this server.
    fn gives_up_affinity(&self, server: usize) -> bool {
        let load = &self.load;
        if load.max_conn(server) == 0 {
            return false;
        }
        match self.affinity {
            HashAffinity::Always => false,
            HashAffinity::MaxConn => load.served(server) >= load.dynamic_max(server),
            HashAffinity::MaxQueue => {
                load.max_queue(server) != 0
                    && load.served(server).wrapping_add(load.queued(server))
                        >= load
                            .dynamic_max(server)
                            .wrapping_add(load.max_queue(server))
            }
        }
    }

    /// Whether the server has less than its share of the streams, which
    /// `hash-balance-factor` gives by weight. C: chash_server_is_eligible
    fn has_share(&self, members: &Members, server: usize) -> bool {
        if self.balance_factor == 0 {
            return true;
        }
        let total = self.load.total_served();
        // C's unsigned arithmetic.
        let slots = total
            .wrapping_add(1)
            .wrapping_mul(self.balance_factor)
            .wrapping_add(99)
            / 100;
        let (per_weight, rest) = (slots / members.weight, slots % members.weight);
        let member = &members.all[server];
        let upto = |weight: u32| weight.wrapping_mul(rest) / members.weight;
        let slots = member
            .weight
            .wrapping_mul(per_weight)
            .wrapping_add(upto(member.before.wrapping_add(member.weight)))
            .wrapping_sub(upto(member.before));
        self.served(server) < slots.max(1)
    }

    /// `draws` servers drawn by weight, and the least loaded of them.
    /// C: get_server_rnd
    fn draw(
        &self,
        members: &Members,
        draws: u32,
        request: &mut dyn Request,
        avoid: Option<usize>,
    ) -> Option<usize> {
        let Lookup::Ring(ring) = &members.lookup else {
            return None;
        };
        let mut chosen: Option<usize> = None;
        // Without a `balance` line `draws` is 0, which draws once.
        for _ in 0..draws.max(1) {
            let previous = chosen;
            let skip = avoid.or(previous);
            let Some(mut current) = self.on_ring(members, ring, request.random(), skip) else {
                break;
            };
            if let Some(previous) = previous
                && previous != current
            {
                let weight = |server: usize| u64::from(members.all[server].weight);
                // C widens its `int`, sign and all.
                let load = |server| i64::from(self.served(server) as i32) as u64;
                let here = load(current).wrapping_mul(weight(previous));
                let there = load(previous).wrapping_mul(weight(current));
                if here > there {
                    current = previous;
                } else if here == there {
                    // The same load: the one asked less often by its weight.
                    let here = request.session_rate(current) * weight(previous);
                    let there = request.session_rate(previous) * weight(current);
                    if there < here {
                        current = previous;
                    }
                }
            }
            chosen = Some(current);
        }
        // One that is full sends the stream to the backend's queue.
        chosen.filter(|&s| {
            self.load.queued(s) == 0
                && (self.load.max_conn(s) == 0 || self.load.served(s) < self.load.dynamic_max(s))
        })
    }

    /// How many streams have a slot of `server`.
    pub fn served(&self, server: usize) -> u32 {
        self.load.served(server)
    }

    pub fn load(&self) -> &Load {
        &self.load
    }

    /// The active servers which may be chosen (`srv_act`).
    pub fn active_servers(&self) -> u32 {
        self.members.read().active
    }

    /// The usable active and backup servers (`srv_act`, `srv_bck`), without a
    /// look at each server.
    pub fn counts(&self) -> (u32, u32) {
        let members = self.members.read();
        (members.active, members.backups)
    }

    /// How many servers the backend can choose from (`be_usable_srv`).
    pub fn usable(&self) -> u32 {
        let members = self.members.read();
        match members.class() {
            Some(Class::Active) => members.active,
            Some(Class::One(_)) => 1,
            _ => members.backups,
        }
    }

    /// Whether the backup `server` is one which looks at the backend's queue
    /// once no active server is left: all of them with `option allbackups`,
    /// the first one without. C: srv_dequeue_to_backups
    pub fn backup_takes_queue(&self, server: usize) -> bool {
        self.all_backups || self.members.read().first_backup == Some(server)
    }

    /// Whether `server` is one a backup of which no stream reaches now.
    pub fn is_spare(&self, server: usize) -> bool {
        let members = self.members.read();
        let member = &members.all[server];
        member.backup
            && (members.active != 0 || members.first_backup.is_some_and(|first| first != server))
    }

    /// The weight `server` has for `srv_weight` and `show stat`, whose own is
    /// `weight`.
    pub fn weight(&self, server: usize, weight: u16) -> u16 {
        if let Some(part) = self.warming_part(server) {
            return part.div_ceil(SCALE) as u16;
        }
        {
            let members = self.members.read();
            let member = &members.all[server];
            if member.kept {
                return (member.current * self.divisor).div_ceil(self.scale) as u16;
            }
        }
        match self.algorithm {
            // All servers start with 1 under `sticky`.
            Algorithm::Sticky => self.members.read().all[server].current as u16,
            _ => weight,
        }
    }

    /// The part a server which is out of use has kept.
    pub fn kept_part(&self, server: usize) -> Option<u32> {
        let members = self.members.read();
        let member = &members.all[server];
        member
            .kept
            .then(|| member.current * self.divisor * SCALE / self.scale)
    }

    /// The server is, or stays, out of use while in its slowstart. C keeps
    /// the part of that moment (`cur_eweight`): the one it had, or `starts`
    /// where it starts to warm while out of use.
    pub fn keep_part(&self, server: usize, starts: Option<u32>) {
        if !self.warms_in_parts() {
            return;
        }
        let warming = self.load.is_warming(server);
        if !warming && starts.is_none() {
            return;
        }
        let mut members = self.members.write();
        let member = &mut members.all[server];
        if let (false, Some(part)) = (warming, starts) {
            member.current = part
                .saturating_mul(self.scale)
                .div_ceil(SCALE * self.divisor);
        }
        member.kept = true;
    }

    /// The effective weight of a server in its slowstart, in sixteenths
    /// (`cur_eweight`).
    pub fn warming_part(&self, server: usize) -> Option<u32> {
        (self.warms_in_parts() && self.load.is_warming(server))
            .then(|| self.members.read().all[server].current * self.divisor * SCALE / self.scale)
    }

    /// A command has given `server` this weight, which it has from now on even
    /// while it may not be chosen.
    pub fn reweighed(&self, server: usize, weight: u16) {
        self.members.write().all[server].kept = false;
        if matches!(self.algorithm, Algorithm::Sticky) {
            let mut members = self.members.write();
            members.all[server].current = weight.into();
            members.recount(self.all_backups);
        }
    }

    /// The weight of the servers in use in the units of the configuration,
    /// rounded up, as `send-state` tells it. It is kept as weights change,
    /// so asking does not walk the servers.
    /// C: httpchk_build_status_header
    pub fn total_weight(&self) -> i32 {
        let weight = self.members.read().weight.wrapping_mul(self.divisor) as i32;
        let scale = self.scale as i32;
        weight.wrapping_add(scale - 1) / scale
    }

    /// Whether the weights of the servers in use add up to nothing
    /// (`!tot_weight`), which under `sticky` they also may with one in use.
    pub fn weightless(&self) -> bool {
        self.members.read().weight == 0
    }

    /// Under `sticky`, whose sums are its own, what the backend counts.
    pub fn sticky_totals(&self) -> Option<StickyTotals> {
        matches!(self.algorithm, Algorithm::Sticky).then(|| {
            let members = self.members.read();
            StickyTotals {
                active: members.active,
                backups: members.backups,
                weight: members.weight,
                first_backup: members.first_backup,
            }
        })
    }

    /// Gives a slot of `server` to a stream.
    pub(crate) fn take(&self, server: usize) {
        self.load.take(server);
        self.load_changed(server);
    }

    /// The slot of a stream which only redirects.
    pub(crate) fn take_uncounted(&self, server: usize) {
        self.load.take_uncounted(server);
        self.load_changed(server);
    }

    /// Takes the slot back.
    pub(crate) fn give_back(&self, server: usize) {
        self.load.give_back(server);
        self.load_changed(server);
    }

    /// Counts a stream on `server` until the guard goes.
    #[cfg(test)]
    pub fn serve(&self, server: usize) -> Served<'_> {
        self.take(server);
        Served {
            balancer: self,
            server,
        }
    }

    /// `server_take_conn` and `server_drop_conn`: the server's load or its
    /// queue has changed.
    pub(crate) fn load_changed(&self, server: usize) {
        if !matches!(self.algorithm, Algorithm::LeastConn) {
            return;
        }
        if let Lookup::LeastConn(tree) = &self.members.read().lookup {
            let mut tree = tree.lock();
            // Read under the lock, so that the last to move a server sees all.
            let inflight = self.served(server).wrapping_add(self.load.queued(server));
            tree.reposition(server, inflight, random());
        }
    }
}

#[cfg(test)]
pub struct Served<'a> {
    balancer: &'a Balancer,
    server: usize,
}

#[cfg(test)]
impl Drop for Served<'_> {
    fn drop(&mut self) {
        self.balancer.give_back(self.server);
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
