//! Fast weighted round robin, with C's exact order: the trees of `lb_fwrr.c`
//! are ordered maps whose equal keys keep their insertion order.

use std::collections::BTreeMap;

/// `BE_WEIGHT_SCALE`
const SCALE: u32 = 16;
/// `SRV_UWGHT_RANGE`
const USER_RANGE: u32 = 256;
/// `SRV_EWGHT_MAX`
const MAX_WEIGHT: u32 = USER_RANGE * SCALE;

type Tree = BTreeMap<(u32, u64), usize>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    None,
    Current,
    /// One of the two trees that alternate as `init` and `next`.
    Weights(usize),
}

#[derive(Debug, Clone)]
struct Server {
    weight: u32,
    /// Without a sign as in C, where the comparisons see one below zero as
    /// far ahead.
    next_position: u32,
    last_position: u32,
    remainder: u32,
    place: Place,
    key: (u32, u64),
}

#[derive(Debug)]
pub(super) struct Fwrr {
    servers: Vec<Server>,
    current: Tree,
    weights: [Tree; 2],
    /// Which of `weights` is `init`; the other is `next`.
    init: usize,
    position: u32,
    current_weight: u32,
    total_weight: u32,
    sequence: u64,
}

impl Fwrr {
    /// `weights` has the effective weight of every server, in sixteenths of a
    /// unit (`cur_eweight`), 0 for those that do not serve. Group `group` starts `group` servers further on.
    pub fn new(weights: &[u32], group: usize) -> Fwrr {
        let servers: Vec<Server> = weights
            .iter()
            .map(|&w| Server {
                weight: w,
                next_position: 0,
                last_position: 0,
                remainder: 0,
                place: Place::None,
                key: (0, 0),
            })
            .collect();
        let total = servers.iter().map(|s| s.weight).sum();
        let mut tree = Fwrr {
            servers,
            current: Tree::new(),
            weights: [Tree::new(), Tree::new()],
            init: 0,
            position: total,
            current_weight: total,
            total_weight: total,
            sequence: 0,
        };
        let count = tree.servers.len();
        let skip = group.min(count);
        for server in (skip..count).chain(0..skip) {
            if tree.servers[server].weight != 0 {
                tree.queue_by_weight(0, server);
            }
        }
        tree
    }

    /// A server added at run time, which does not serve yet.
    pub fn push(&mut self) {
        self.servers.push(Server {
            weight: 0,
            next_position: 0,
            last_position: 0,
            remainder: 0,
            place: Place::None,
            key: (0, 0),
        });
    }

    fn insert_key(&mut self, key: u32) -> (u32, u64) {
        self.sequence += 1;
        (key, self.sequence)
    }

    fn queue_by_weight(&mut self, tree: usize, server: usize) {
        let key = self.insert_key(MAX_WEIGHT - self.servers[server].weight);
        self.weights[tree].insert(key, server);
        self.servers[server].key = key;
        self.servers[server].place = Place::Weights(tree);
    }

    fn dequeue(&mut self, server: usize) {
        let key = self.servers[server].key;
        match self.servers[server].place {
            Place::Current => {
                self.current.remove(&key);
            }
            Place::Weights(tree) => {
                self.weights[tree].remove(&key);
            }
            Place::None => {}
        }
        // the place is kept: C only unlinks the node
    }

    fn queue(&mut self, server: usize) {
        let s = &self.servers[server];
        let weight = self.total_weight;
        if s.weight == 0
            || s.next_position >= self.current_weight.wrapping_mul(2)
            || s.next_position >= self.current_weight.wrapping_add(weight)
        {
            let behind = self.current_weight;
            let s = &mut self.servers[server];
            s.next_position = s.next_position.wrapping_sub(behind);
            self.queue_by_weight(1 - self.init, server);
        } else {
            let fraction = (MAX_WEIGHT + s.remainder).wrapping_sub(s.weight) / SCALE;
            let key = USER_RANGE
                .wrapping_mul(s.next_position)
                .wrapping_add(fraction);
            let key = self.insert_key(key);
            self.current.insert(key, server);
            self.servers[server].key = key;
            self.servers[server].place = Place::Current;
        }
    }

    fn first_of_group(&mut self) -> Option<usize> {
        let first = self.current.values().next().copied();
        if let Some(s) = first
            && self.servers[s].next_position <= self.position
        {
            return Some(s);
        }
        if let Some(&s) = self.weights[self.init].values().next() {
            self.servers[s].next_position = 0;
            self.servers[s].remainder = 0;
            return Some(s);
        }
        first
    }

    fn update_position(&mut self, server: usize) {
        let weight = self.total_weight;
        let position = self.position;
        let s = &mut self.servers[server];
        if s.next_position == 0 {
            s.next_position = position;
        }
        s.last_position = s.next_position;
        s.next_position = s.next_position.wrapping_add(weight / s.weight);
        s.remainder += weight % s.weight;
        if s.remainder >= s.weight {
            s.remainder -= s.weight;
            s.next_position = s.next_position.wrapping_add(1);
        }
    }

    /// The server's effective weight has changed, in sixteenths of a unit, 0
    /// when it may not be chosen: it moves
    /// in the trees as `fwrr_set_server_status_up`, `_down` and
    /// `fwrr_update_server_weight` move it.
    ///
    /// The last of these asks `srv->lb_tree` where the server is, which this
    /// algorithm never sets, so a new weight puts a server back as one that
    /// comes up.
    pub fn set_weight(&mut self, server: usize, new: u32) {
        let old = self.servers[server].weight;
        if old == new {
            return;
        }
        self.total_weight = self.total_weight - old + new;
        if new == 0 {
            self.dequeue(server);
            self.servers[server].place = Place::None;
            self.servers[server].weight = 0;
            return;
        }
        self.dequeue(server);
        // `fwrr_get_srv_init`; what it does elsewhere is overwritten here.
        if self.servers[server].place == Place::Weights(self.init) {
            self.servers[server].remainder = 0;
        }
        self.servers[server].weight = new;
        let ahead = (self.total_weight + self.current_weight).wrapping_sub(self.position);
        self.servers[server].next_position = self.position.wrapping_add(ahead / new);
        self.queue(server);
    }

    /// The next server which `has_room`, and `avoid` only if no other has.
    /// Those passed over keep their place. C: fwrr_get_next_server
    pub fn next(
        &mut self,
        avoid: Option<usize>,
        has_room: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        if self.total_weight == 0 {
            return None;
        }
        if self.current_weight == 0 {
            self.current_weight = self.total_weight;
            self.position = self.current_weight;
        }
        let mut switched = false;
        let mut avoided = None;
        let mut passed = Vec::new();
        let chosen = loop {
            let Some(server) = self.first_of_group() else {
                if switched {
                    break avoided;
                }
                switched = true;
                self.init = 1 - self.init;
                self.current_weight = self.total_weight;
                self.position = self.current_weight;
                continue;
            };
            self.update_position(server);
            self.dequeue(server);
            self.position = self.position.wrapping_add(1);
            if has_room(server) {
                if avoid != Some(server) || avoided.is_some() {
                    break Some(server);
                }
                avoided = Some(server);
            }
            passed.push(server);
        };
        if let Some(server) = chosen {
            self.queue(server);
        }
        // Last first, as C chains them.
        for &server in passed.iter().rev() {
            if chosen == Some(server) {
                continue;
            }
            if switched {
                self.queue_by_weight(self.init, server);
            } else {
                self.queue(server);
            }
        }
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tree of servers with these configured weights.
    fn tree(weights: &[u32]) -> Fwrr {
        let effective: Vec<u32> = weights.iter().map(|&w| w * SCALE).collect();
        Fwrr::new(&effective, 0)
    }

    fn sequence(weights: &[u32], n: usize) -> Vec<usize> {
        let mut tree = tree(weights);
        (0..n)
            .map(|_| tree.next(None, |_| true).expect("a server"))
            .collect()
    }

    #[test]
    fn equal_weights_take_turns() {
        assert_eq!(sequence(&[1, 1, 1, 1], 9), [0, 1, 2, 3, 0, 1, 2, 3, 0]);
    }

    #[test]
    fn heavy_servers_are_spread() {
        // The order the reference gives for weights 5, 1 and 1.
        assert_eq!(sequence(&[5, 1, 1], 7), [0, 0, 0, 1, 0, 0, 2]);
        assert_eq!(sequence(&[3, 2], 10), [0, 0, 1, 0, 1, 0, 0, 1, 0, 1]);
    }

    #[test]
    fn a_server_leaves_and_comes_back() {
        let mut tree = self::tree(&[1, 1]);
        tree.set_weight(0, 0);
        assert_eq!(
            [tree.next(None, |_| true), tree.next(None, |_| true)],
            [Some(1), Some(1)]
        );
        tree.set_weight(1, 0);
        assert_eq!(tree.next(None, |_| true), None);
        tree.set_weight(0, SCALE);
        tree.set_weight(1, 3 * SCALE);
        let picks: Vec<_> = (0..8).filter_map(|_| tree.next(None, |_| true)).collect();
        assert_eq!(picks.iter().filter(|&&s| s == 1).count(), 6);
    }

    #[test]
    fn full_servers_are_passed_over() {
        let mut tree = self::tree(&[1, 1, 1]);
        let next = |tree: &mut Fwrr, full: usize| tree.next(None, |s| s != full);
        assert_eq!(next(&mut tree, 0), Some(1));
        assert_eq!(tree.next(None, |_| false), None);
        assert_eq!(
            [next(&mut tree, 3), next(&mut tree, 3), next(&mut tree, 3)].len(),
            3
        );
        assert_eq!(tree.next(Some(0), |s| s == 0), Some(0));
        assert_ne!(tree.next(Some(0), |_| true), Some(0));
    }

    #[test]
    fn servers_without_weight_are_left_out() {
        assert_eq!(sequence(&[0, 1, 0], 3), [1, 1, 1]);
        assert_eq!(tree(&[0]).next(None, |_| true), None);
    }
}
