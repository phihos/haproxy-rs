//! Fast weighted least connections. Servers wait in the order of their load per
//! weight, those of equal load in one of a few queues picked at random, as
//! C's threads spread them. C: lb_fwlc.c

use std::collections::BTreeMap;

/// `FWLC_LISTS_NB`
const LISTS: u8 = 4;

/// `SRV_EWGHT_MAX`
const MAX_WEIGHT: u32 = 4096;

/// The load key, the queue among those of that key and the order within it.
type Place = (u32, u8, u64);

/// `statistical_prng_range(FWLC_LISTS_NB)`, which never draws the last one.
fn queue_of(random: u32) -> u8 {
    ((u64::from(random) * u64::from(LISTS - 1)) >> 32) as u8
}

#[derive(Debug, Default, Clone, Copy)]
struct Member {
    backup: bool,
    /// The effective weight, 0 for a server that waits nowhere.
    weight: u32,
    place: Option<Place>,
}

#[derive(Debug)]
pub(super) struct Fwlc {
    /// Active and backup servers.
    trees: [BTreeMap<Place, u32>; 2],
    members: Vec<Member>,
    sequence: u64,
}

/// `fwlc_get_key`
fn load(served: u32, weight: u32) -> u32 {
    match served {
        0 => 0,
        _ => (u64::from(served + 1) * u64::from(MAX_WEIGHT) / u64::from(weight.max(1))) as u32,
    }
}

impl Fwlc {
    /// `servers` has whether each is a backup and its effective weight.
    pub fn new(
        servers: impl IntoIterator<Item = (bool, u32)>,
        random: &mut dyn FnMut() -> u32,
    ) -> Fwlc {
        let mut fwlc = Fwlc {
            trees: [BTreeMap::new(), BTreeMap::new()],
            members: Vec::new(),
            sequence: 0,
        };
        for (backup, weight) in servers {
            let server = fwlc.members.len();
            fwlc.members.push(Member {
                backup,
                weight,
                place: None,
            });
            fwlc.queue(server, 0, random());
        }
        fwlc
    }

    fn dequeue(&mut self, server: usize) {
        let member = &mut self.members[server];
        if let Some(place) = member.place.take() {
            self.trees[usize::from(member.backup)].remove(&place);
        }
    }

    /// Puts a server that may be chosen behind those of equal load.
    fn queue(&mut self, server: usize, served: u32, random: u32) {
        let member = &mut self.members[server];
        if member.weight == 0 {
            return;
        }
        self.sequence += 1;
        let place = (load(served, member.weight), queue_of(random), self.sequence);
        member.place = Some(place);
        self.trees[usize::from(member.backup)].insert(place, server as u32);
    }

    /// The effective weight has changed; 0 takes the server out.
    pub fn set_weight(&mut self, server: usize, weight: u32, served: u32, random: u32) {
        if self.members[server].weight == weight {
            return;
        }
        self.dequeue(server);
        self.members[server].weight = weight;
        self.queue(server, served, random);
    }

    /// The server has taken or lost a stream and has `served` now. It moves
    /// only if that changes its load. C: fwlc_srv_reposition
    pub fn reposition(&mut self, server: usize, served: u32, random: u32) {
        let member = self.members[server];
        if member
            .place
            .is_some_and(|place| place.0 != load(served, member.weight))
        {
            self.dequeue(server);
            self.queue(server, served, random);
        }
    }

    /// The first of the least loaded servers: the head of the first queue
    /// with one, from a queue drawn by `random`. C: fwlc_get_next_server
    pub fn next(&self, backup: bool, random: u32) -> Option<usize> {
        let tree = &self.trees[usize::from(backup)];
        let (&(least, ..), _) = tree.iter().next()?;
        let start = queue_of(random);
        (0..LISTS)
            .map(|i| (start + i) % LISTS)
            .find_map(|queue| {
                tree.range((least, queue, 0)..=(least, queue, u64::MAX))
                    .next()
            })
            .map(|(_, &server)| server as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Draws the first queue always, which makes the order C's with one list.
    fn first() -> u32 {
        0
    }

    #[test]
    fn the_least_loaded_per_weight_is_next() {
        let mut lc = Fwlc::new([(false, 16), (false, 48)], &mut first);
        assert_eq!(lc.next(false, 0), Some(0));
        // Idle servers go first, whatever their weight.
        lc.reposition(0, 1, 0);
        assert_eq!(lc.next(false, 0), Some(1));
        lc.reposition(1, 1, 0);
        // (1+1)/3 is less than (1+1)/1.
        assert_eq!(lc.next(false, 0), Some(1));
        lc.reposition(1, 5, 0);
        assert_eq!(lc.next(false, 0), Some(0));
        lc.reposition(1, 0, 0);
        assert_eq!(lc.next(false, 0), Some(1));
    }

    #[test]
    fn weights_take_servers_in_and_out() {
        let mut lc = Fwlc::new([(false, 16), (false, 16), (true, 16)], &mut first);
        lc.set_weight(0, 0, 0, 0);
        assert_eq!(lc.next(false, 0), Some(1));
        lc.reposition(0, 3, 0);
        lc.set_weight(1, 0, 0, 0);
        assert_eq!(lc.next(false, 0), None);
        assert_eq!(lc.next(true, 0), Some(2));
        lc.set_weight(0, 32, 3, 0);
        assert_eq!(lc.next(false, 0), Some(0));
    }

    #[test]
    fn a_queue_is_drawn_among_three() {
        assert_eq!(queue_of(0), 0);
        assert_eq!(queue_of(u32::MAX / 2), 1);
        assert_eq!(queue_of(u32::MAX), 2);
        let mut lc = Fwlc::new([(false, 16), (false, 16)], &mut first);
        lc.reposition(0, 1, u32::MAX);
        lc.reposition(1, 1, 0);
        assert_eq!(lc.next(false, u32::MAX), Some(0));
        // From the queue after the last one with anything, it wraps.
        assert_eq!(lc.next(false, u32::MAX / 2), Some(0));
        assert_eq!(lc.next(false, 0), Some(1));
    }
}
