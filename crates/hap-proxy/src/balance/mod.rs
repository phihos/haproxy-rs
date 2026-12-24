//! Choosing a server of a backend. One balancer per backend; fast weighted
//! round robin keeps a tree per thread group, as C does.
//! C: backend.c: assign_server, lb_fwrr.c

mod fwrr;
mod map;

use std::sync::atomic::{AtomicU32, Ordering};

use hap_config::proxy::{Balance, Proxy, Server};
use parking_lot::{Mutex, RwLock};

use fwrr::Fwrr;
use map::{Map, UriOptions};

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

/// Servers that may be chosen: in service, with a weight.
fn usable(server: &Server) -> bool {
    !server.settings.disabled && !server.unresolved && server.settings.weight != 0
}

enum Algorithm {
    RoundRobin(Vec<Mutex<Fwrr>>),
    Random,
    /// `balance uri`, by the table of [`Members::map`].
    Uri(UriOptions),
}

/// The servers that may be chosen.
struct Members {
    /// The weight of each server, 0 for one that may not be chosen, and
    /// whether it is a backup.
    all: Vec<(u32, bool)>,
    /// Those of the first class, by their position in the backend.
    active: Vec<(usize, u32)>,
    /// Only the first backup server serves (no `option allbackups`).
    backup: Option<usize>,
    /// The table of a map-based algorithm and what its weights are divided by.
    map: Option<(Map, u32)>,
}

impl Members {
    fn new(all: Vec<(u32, bool)>, divisor: Option<u32>) -> Members {
        let mut members = Members {
            all,
            active: Vec::new(),
            backup: None,
            map: divisor.map(|divisor| (Map::default(), divisor)),
        };
        members.sort_out();
        members
    }

    fn sort_out(&mut self) {
        if let Some((map, divisor)) = &mut self.map {
            *map = Map::new(&self.all, *divisor);
        }
        self.active.clear();
        self.backup = None;
        for (server, &(weight, backup)) in self.all.iter().enumerate() {
            if weight == 0 {
            } else if !backup {
                self.active.push((server, weight));
            } else if self.backup.is_none() {
                self.backup = Some(server);
            }
        }
    }
}

/// The state of load balancing in one backend.
pub struct Balancer {
    members: RwLock<Members>,
    /// Streams each server has now.
    served: Vec<AtomicU32>,
    algorithm: Algorithm,
}

impl Balancer {
    pub fn new(proxy: &Proxy, groups: usize) -> Balancer {
        // C: init_server_map, over the configured weights of all servers.
        let divisor = matches!(proxy.balance, Balance::Uri { .. })
            .then(|| map::divisor(proxy.servers.iter().map(|s| u32::from(s.settings.weight))));
        let members = Members::new(
            proxy
                .servers
                .iter()
                .map(|s| {
                    let weight = if usable(s) { s.settings.weight } else { 0 };
                    (u32::from(weight), s.settings.backup)
                })
                .collect(),
            divisor,
        );
        let algorithm = match proxy.balance {
            Balance::Uri {
                whole,
                path_only,
                len,
                depth,
            } => Algorithm::Uri(UriOptions {
                whole,
                path_only,
                len,
                depth,
            }),
            Balance::Random { .. } => Algorithm::Random,
            Balance::RoundRobin => {
                let weights: Vec<u32> = members
                    .all
                    .iter()
                    .map(|&(weight, backup)| if backup { 0 } else { weight })
                    .collect();
                Algorithm::RoundRobin(
                    (0..groups.max(1))
                        .map(|group| Mutex::new(Fwrr::new(&weights, group)))
                        .collect(),
                )
            }
            // A start refuses the algorithms that are not served.
            _ => Algorithm::Random,
        };
        Balancer {
            members: RwLock::new(members),
            served: proxy.servers.iter().map(|_| AtomicU32::new(0)).collect(),
            algorithm,
        }
    }

    /// The server at `server` may now be chosen with `weight`, or not at all.
    pub fn update(&self, server: usize, weight: Option<u16>, backup: bool) {
        let weight = u32::from(weight.unwrap_or(0));
        let mut members = self.members.write();
        members.all[server] = (weight, backup);
        members.sort_out();
        if let Algorithm::RoundRobin(groups) = &self.algorithm
            && !backup
        {
            for group in groups {
                group.lock().set_weight(server, weight);
            }
        }
    }

    /// The server for the next stream of a thread of `group`, whose request
    /// is for `uri`, given random numbers by `random`.
    pub fn pick(&self, group: usize, uri: &[u8], random: &mut dyn FnMut() -> u32) -> Option<usize> {
        let members = self.members.read();
        // The table has the backup too.
        if let (Algorithm::Uri(options), Some((map, _))) = (&self.algorithm, &members.map) {
            return map.by_uri(uri, options);
        }
        if members.active.is_empty() {
            return members.backup;
        }
        match &self.algorithm {
            Algorithm::RoundRobin(groups) => groups[group % groups.len()].lock().next(),
            Algorithm::Random => Some(self.draw(&members.active, random)),
            // Answered above.
            Algorithm::Uri(_) => None,
        }
    }

    /// Two draws by weight, and the less loaded of them.
    fn draw(&self, active: &[(usize, u32)], random: &mut dyn FnMut() -> u32) -> usize {
        let total: u32 = active.iter().map(|&(_, w)| w).sum();
        let mut draw = || {
            let mut at = random() % total.max(1);
            for &(server, weight) in active {
                if at < weight {
                    return (server, u64::from(weight));
                }
                at -= weight;
            }
            (active[0].0, u64::from(active[0].1))
        };
        let (first, first_weight) = draw();
        let (second, second_weight) = draw();
        let load = |server: usize| u64::from(self.served[server].load(Ordering::Relaxed));
        if load(second) * first_weight > load(first) * second_weight {
            first
        } else {
            second
        }
    }

    /// How many streams `server` has now.
    pub fn served(&self, server: usize) -> u32 {
        self.served[server].load(Ordering::Relaxed)
    }

    /// Counts a stream on `server` until the guard goes.
    pub fn serve(&self, server: usize) -> Served<'_> {
        self.served[server].fetch_add(1, Ordering::Relaxed);
        Served(&self.served[server])
    }
}

pub struct Served<'a>(&'a AtomicU32);

impl Drop for Served<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
