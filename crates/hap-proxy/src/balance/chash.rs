//! Consistent hashing: every server has as many places on a ring of 32 bit keys
//! as its weight says, and a hash goes to the server with the nearest place.
//! `balance random` draws from the same ring. The trees of `lb_chash.c` are
//! ordered maps whose equal keys keep their insertion order.
//! C: lb_chash.c

use std::collections::BTreeMap;
use std::net::IpAddr;

use hap_config::proxy::HashKey;
use hap_core::hash::{full_hash, xxh32};
use parking_lot::Mutex;

/// A place on the ring: the key, and the order among equal keys.
type Place = (u32, u64);

/// The two rings.
const ACTIVE: usize = 0;
const BACKUP: usize = 1;

/// `SRV_EWGHT_RANGE`
const WEIGHT_RANGE: u32 = 4096;

/// What the places of a server are computed from.
#[derive(Debug, Clone)]
pub(super) struct Identity {
    pub id: u32,
    pub hash_key: HashKey,
    pub guid: Option<std::sync::Arc<[u8]>>,
    pub address: Option<IpAddr>,
    pub port: u16,
}

impl Identity {
    /// The number the keys of the server's places are made from
    /// (`chash_compute_server_key`).
    fn key(&self) -> u32 {
        let by_id = self.id.wrapping_mul(WEIGHT_RANGE);
        match self.hash_key {
            HashKey::Id => by_id,
            HashKey::Guid => self.guid.as_ref().map_or(by_id, |guid| xxh32(guid, 0)),
            HashKey::Id32 => full_hash(self.id.to_be()),
            HashKey::Address | HashKey::AddressPort => {
                let seed = match self.hash_key {
                    HashKey::AddressPort => full_hash(u32::from(self.port)),
                    _ => 0,
                };
                match self.address {
                    Some(IpAddr::V4(ip)) => {
                        full_hash(seed.wrapping_add(u32::from_ne_bytes(ip.octets())))
                    }
                    Some(IpAddr::V6(ip)) => xxh32(&ip.octets(), seed),
                    None => by_id,
                }
            }
        }
    }
}

#[derive(Debug)]
struct Member {
    identity: Identity,
    ring: usize,
    server_key: u32,
    /// The order number of each place that is on the ring, by its number.
    places: Vec<u64>,
    /// How many places it has had (`lb_nodes_tot`).
    total: u32,
}

impl Member {
    fn place(&self, number: usize) -> Place {
        let key = full_hash(self.server_key.wrapping_add(number as u32));
        (key, self.places[number])
    }
}

#[derive(Debug)]
pub(super) struct Chash {
    rings: [BTreeMap<Place, u32>; 2],
    members: Vec<Member>,
    sequence: u64,
    /// Where the round robin over the ring stands.
    last: Mutex<Option<(usize, Place)>>,
}

/// The place after `at`, wrapping around; `None` if it is the only one.
fn following(ring: &BTreeMap<Place, u32>, at: Place) -> Option<Place> {
    ring.range((
        std::ops::Bound::Excluded(at),
        std::ops::Bound::Unbounded::<Place>,
    ))
    .next()
    .or_else(|| ring.iter().next())
    .map(|(&place, _)| place)
    .filter(|&place| place != at)
}

impl Chash {
    /// `servers` has each server's identity, whether it is a backup, its
    /// configured weight and the weight it starts with, in order.
    pub fn new(servers: impl IntoIterator<Item = (Identity, bool, u32, u32)>) -> Chash {
        let mut chash = Chash {
            rings: [BTreeMap::new(), BTreeMap::new()],
            members: Vec::new(),
            sequence: 0,
            last: Mutex::new(None),
        };
        for (identity, backup, configured, weight) in servers {
            let server = chash.members.len();
            chash.members.push(Member {
                server_key: identity.key(),
                identity,
                ring: if backup { BACKUP } else { ACTIVE },
                places: Vec::new(),
                total: configured,
            });
            chash.set_weight(server, weight);
        }
        chash
    }

    /// A server added at run time, which has no place on the ring yet.
    pub fn push(&mut self, identity: Identity, backup: bool, configured: u32) {
        self.members.push(Member {
            server_key: identity.key(),
            identity,
            ring: if backup { BACKUP } else { ACTIVE },
            places: Vec::new(),
            total: configured,
        });
    }

    /// Takes the places from `keep` on off the ring.
    fn remove(&mut self, server: usize, keep: usize) {
        let member = &mut self.members[server];
        let ring = &mut self.rings[member.ring];
        let last = self.last.get_mut();
        while member.places.len() > keep {
            let place = member.place(member.places.len() - 1);
            if *last == Some((member.ring, place)) {
                *last = following(ring, place).map(|next| (member.ring, next));
            }
            ring.remove(&place);
            member.places.pop();
        }
    }

    /// Puts the server on the ring `weight` times; 0 takes it off.
    /// C: chash_queue_dequeue_srv
    pub fn set_weight(&mut self, server: usize, weight: u32) {
        if weight == 0 {
            self.remove(server, 0);
            return;
        }
        let key = self.members[server].identity.key();
        if key != self.members[server].server_key {
            self.remove(server, 0);
            self.members[server].total = 0;
            self.members[server].server_key = key;
        }
        self.remove(server, weight as usize);
        // A server that grows beyond what it ever had is put anew, behind
        // the others of equal keys.
        if self.members[server].total < weight {
            self.remove(server, 0);
            self.members[server].total = weight;
        }
        let member = &mut self.members[server];
        for number in member.places.len()..weight as usize {
            self.sequence += 1;
            member.places.push(self.sequence);
            let place = member.place(number);
            self.rings[member.ring].insert(place, server as u32);
        }
    }

    /// A new address moves a server whose keys come from it.
    pub fn set_address(&mut self, server: usize, address: Option<IpAddr>, port: u16) {
        let identity = &mut self.members[server].identity;
        identity.address = address;
        identity.port = port;
        let weight = self.members[server].places.len() as u32;
        if weight != 0 {
            self.set_weight(server, weight);
        }
    }

    /// The server nearest to `hash` on the backup or the active ring, which
    /// holds `servers` servers. While `rejected` turns a server down, those
    /// after it are tried, twice as many as there are servers.
    /// C: chash_get_server_hash
    pub fn lookup(
        &self,
        backup: bool,
        servers: u32,
        hash: u32,
        rejected: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        let ring = &self.rings[usize::from(backup)];
        let (&first, &first_server) = ring.iter().next()?;
        let (mut at, mut server) = ring
            .range((hash, 0)..)
            .next()
            .map_or((first, first_server), |(&place, &server)| (place, server));
        if servers == 1 {
            return Some(server as usize);
        }
        let (&before, &before_server) = ring
            .range(..at)
            .next_back()
            .or_else(|| ring.iter().next_back())?;
        if hash.wrapping_sub(before.0) <= at.0.wrapping_sub(hash) {
            (at, server) = (before, before_server);
        }
        let mut left = u64::from(servers) * 2;
        let mut loops = 0;
        while rejected(server as usize) {
            let this = server;
            // Three places of one server in a row are not worth going on.
            let mut tries = 3;
            while server == this {
                let next = ring
                    .range((
                        std::ops::Bound::Excluded(at),
                        std::ops::Bound::Unbounded::<Place>,
                    ))
                    .next();
                let (&place, &next_server) = match next {
                    Some(next) => next,
                    None => {
                        loops += 1;
                        if loops > 1 {
                            return Some(server as usize);
                        }
                        (&first, &first_server)
                    }
                };
                (at, server) = (place, next_server);
                tries -= 1;
                if tries <= 0 {
                    return Some(server as usize);
                }
            }
            left -= 1;
            if left == 0 {
                break;
            }
        }
        Some(server as usize)
    }

    /// The server after the one this gave last, for a request with nothing to
    /// hash. C: chash_get_next_server
    ///
    /// Servers without room are walked past, `avoid` is taken only if no
    /// other has it.
    pub fn next(
        &self,
        backup: bool,
        avoid: Option<usize>,
        has_room: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        let ring = &self.rings[usize::from(backup)];
        let mut last = self.last.lock();
        let mut avoided = None;
        let mut stop = *last;
        let mut wraps = 0;
        loop {
            // The last place may be on the other ring, which is then walked to
            // its end first.
            let after = last.and_then(|(on, at)| {
                self.rings[on]
                    .range((
                        std::ops::Bound::Excluded(at),
                        std::ops::Bound::Unbounded::<Place>,
                    ))
                    .next()
                    .map(|(&place, &server)| ((on, place), server))
            });
            let (place, server) = match after {
                Some(next) => next,
                None => {
                    wraps += 1;
                    if wraps > 1 {
                        break;
                    }
                    let (&place, &server) = ring.iter().next()?;
                    ((usize::from(backup), place), server)
                }
            };
            *last = Some(place);
            let server = server as usize;
            let stop = *stop.get_or_insert(place);
            if has_room(server) {
                if avoid != Some(server) {
                    return Some(server);
                }
                avoided = Some((server, place));
            }
            if place == stop {
                break;
            }
        }
        *last = avoided.map(|(_, place)| place);
        avoided.map(|(server, _)| server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(id: u32, hash_key: HashKey) -> Identity {
        Identity {
            id,
            hash_key,
            guid: None,
            address: Some([127, 0, 0, 1].into()),
            port: 80,
        }
    }

    fn ring(weights: &[u32]) -> Chash {
        Chash::new(
            weights
                .iter()
                .enumerate()
                .map(|(at, &w)| (identity(at as u32 + 1, HashKey::Id), false, w, w)),
        )
    }

    fn places(chash: &Chash) -> Vec<(u32, u32)> {
        chash.rings[ACTIVE]
            .iter()
            .map(|(&(key, _), &server)| (key, server))
            .collect()
    }

    #[test]
    fn places_are_hashes_of_the_id() {
        let chash = ring(&[2]);
        let mut expected = [(full_hash(4096), 0), (full_hash(4097), 0)];
        expected.sort_unstable();
        assert_eq!(places(&chash), expected);
    }

    #[test]
    fn a_weight_changed_and_back_gives_the_same_ring() {
        let mut chash = ring(&[16, 32]);
        let before = places(&chash);
        for weight in [0, 5, 48, 16] {
            chash.set_weight(0, weight);
        }
        assert_eq!(places(&chash), before);
        assert_eq!(
            chash.lookup(false, 2, before[3].0, |_| false),
            Some(before[3].1 as usize)
        );
    }

    #[test]
    fn a_rejected_server_gives_way_to_the_next() {
        let chash = ring(&[16, 16]);
        for hash in [0, 1 << 20, u32::MAX] {
            let first = chash.lookup(false, 2, hash, |_| false);
            let other = chash.lookup(false, 2, hash, |s| Some(s) == first);
            assert!(other.is_some_and(|s| Some(s) != first), "{hash}");
        }
        // A server alone is taken anyway.
        assert_eq!(ring(&[16]).lookup(false, 1, 0, |_| true), Some(0));
    }

    #[test]
    fn the_round_robin_walks_the_ring() {
        let mut chash = ring(&[3, 1]);
        let order: Vec<_> = places(&chash)
            .iter()
            .map(|&(_, s)| Some(s as usize))
            .collect();
        let walked: Vec<_> = (0..4).map(|_| chash.next(false, None, |_| true)).collect();
        assert_eq!(walked, order);
        chash.set_weight(1, 0);
        assert!((0..5).all(|_| chash.next(false, None, |_| true) == Some(0)));
    }

    #[test]
    fn an_address_moves_only_servers_keyed_by_it() {
        let mut chash = Chash::new([
            (identity(1, HashKey::Id), false, 4, 4),
            (identity(2, HashKey::AddressPort), false, 4, 4),
        ]);
        let before = places(&chash);
        chash.set_address(0, None, 1);
        assert_eq!(places(&chash), before);
        chash.set_address(1, Some([10, 0, 0, 1].into()), 80);
        assert_ne!(places(&chash), before);
    }
}
