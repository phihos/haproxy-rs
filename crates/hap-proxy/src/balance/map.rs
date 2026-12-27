//! Map-based load balancing: a table with each server as often as its weight
//! says, spread out, in which a hash of the request is looked up. The same
//! request reaches the same server as long as the table stands. `static-rr`
//! walks the table.
//! C: lb_map.c: recalc_server_map, map_get_server_rr, map_get_server_hash

use parking_lot::Mutex;

/// The greatest common divisor of the configured weights, by which all of them
/// are divided so that the table stays small (`init_server_map`).
pub fn divisor(weights: impl IntoIterator<Item = u32>) -> u32 {
    let mut weights = weights.into_iter().skip_while(|&w| w == 0);
    let Some(mut divisor) = weights.next() else {
        return 1;
    };
    for mut weight in weights {
        while weight != 0 {
            (divisor, weight) = (weight, divisor % weight);
        }
    }
    divisor
}

#[derive(Debug, Default)]
pub struct Map {
    table: Vec<u32>,
    /// Where the round robin over the table stands; it stays when the table
    /// is rebuilt.
    next: Mutex<usize>,
}

impl Map {
    /// Builds the table anew. `servers` has the effective weight of each, 0 for
    /// one that may not be chosen, and whether it is a backup; `total` is the
    /// number of places, which without an active server or `allbackups` is the
    /// weight of the first backup alone, shared among all of them.
    pub fn rebuild(&mut self, servers: &[(u32, bool)], backup: bool, total: u32) {
        // C's `int`.
        let places = total as i32;
        // The servers of the class in use: number, weight and score. They are
        // taken out once, as every place of the table looks at all of them.
        let mut class: Vec<(u32, i32, i32)> = servers
            .iter()
            .enumerate()
            .filter(|&(_, &(w, is_backup))| w != 0 && is_backup == backup)
            .map(|(at, &(w, _))| (at as u32, w as i32, 0))
            .collect();
        self.table.clear();
        self.table.reserve(total as usize);
        for _ in 0..places {
            // The one server there may be takes a lone place without a score.
            if places == 1 {
                self.table.extend(class.first().map(|&(at, ..)| at));
                continue;
            }
            let mut best = None;
            let mut max = i32::MIN;
            for (number, (_, weight, score)) in class.iter_mut().enumerate() {
                *score += *weight;
                let share = (*score + places) / places;
                if share > max {
                    (best, max) = (Some(number), share);
                }
            }
            if let Some(number) = best {
                let (at, _, score) = &mut class[number];
                *score -= places;
                self.table.push(*at);
            }
        }
    }

    pub fn by_hash(&self, hash: u32) -> Option<usize> {
        let at = (hash as usize).checked_rem(self.table.len())?;
        self.table.get(at).map(|&server| server as usize)
    }

    /// The next place of the table in turn whose server `has_room`, and that
    /// of `avoid` only if no other has. C: map_get_server_rr
    pub fn round_robin(
        &self,
        avoid: Option<usize>,
        has_room: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        let mut next = self.next.lock();
        if *next >= self.table.len() {
            *next = 0;
        }
        let start = *next;
        let mut at = start;
        let mut avoided = None;
        loop {
            let server = self.table.get(at).map(|&server| server as usize)?;
            at += 1;
            if has_room(server) {
                avoided = Some((server, at));
                if avoid != Some(server) {
                    break;
                }
            }
            if at == self.table.len() {
                at = 0;
            }
            if at == start {
                break;
            }
        }
        let (server, after) = avoided?;
        *next = after;
        Some(server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(servers: &[(u32, bool)], backup: bool, total: u32) -> Map {
        let mut map = Map::default();
        map.rebuild(servers, backup, total);
        map
    }

    #[test]
    fn weights_are_spread_over_the_table() {
        assert_eq!(divisor([0, 10, 0, 5]), 5);
        assert_eq!(divisor([0, 0]), 1);
        assert_eq!(map(&[(2, false), (1, false)], false, 3).table, [0, 0, 1]);
        assert_eq!(map(&[(1, true), (1, false)], false, 1).table, [1]);
        // The places of the first backup are shared by all backups.
        assert_eq!(map(&[(2, true), (2, true)], true, 2).table, [0, 1]);
        assert!(map(&[(0, false)], false, 0).table.is_empty());
    }

    #[test]
    fn the_round_robin_keeps_its_place() {
        let mut map = map(&[(1, false), (1, false), (1, false)], false, 3);
        assert_eq!(map.round_robin(None, |_| true), Some(0));
        assert_eq!(map.round_robin(None, |_| true), Some(1));
        map.rebuild(&[(1, false), (0, false), (1, false)], false, 2);
        // Beyond the end of the shorter table it starts over.
        assert_eq!(map.round_robin(None, |_| true), Some(0));
        assert_eq!(Map::default().round_robin(None, |_| true), None);
        assert_eq!(map.round_robin(None, |s| s == 2), Some(2));
        assert_eq!(map.round_robin(Some(0), |_| true), Some(2));
        assert_eq!(map.round_robin(None, |_| false), None);
    }
}
