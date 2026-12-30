//! The packets of one number space which wait for their fate (`tx.pkts`).
//!
//! Numbers only rise, and acknowledgements take mostly the oldest, so they are
//! a queue in number order. A packet is large: a tree would move dozens of them
//! about for every one it takes out. One taken from the middle leaves its place
//! empty; the queue never begins with an empty place.

use std::collections::VecDeque;
use std::ops::RangeInclusive;

use super::SentPacket;

/// The places kept while nothing waits, so that a connection which is idle
/// holds no more than a request and its response need.
const KEPT: usize = 4;

#[derive(Debug)]
pub(super) struct SentPackets<F> {
    places: VecDeque<(u64, Option<SentPacket<F>>)>,
}

impl<F> Default for SentPackets<F> {
    fn default() -> Self {
        Self {
            places: VecDeque::new(),
        }
    }
}

impl<F> SentPackets<F> {
    pub fn is_empty(&self) -> bool {
        self.places.is_empty()
    }

    /// The first place of a number not below `pn`.
    fn at(&self, pn: u64) -> usize {
        self.places.partition_point(|&(number, _)| number < pn)
    }

    pub fn insert(&mut self, packet: SentPacket<F>) {
        let pn = packet.pn;
        if self.places.back().is_none_or(|&(last, _)| last < pn) {
            self.places.push_back((pn, Some(packet)));
            return;
        }
        let at = self.at(pn);
        match self.places.get_mut(at) {
            Some((number, place)) if *number == pn => *place = Some(packet),
            _ => self.places.insert(at, (pn, Some(packet))),
        }
    }

    pub fn get(&self, pn: u64) -> Option<&SentPacket<F>> {
        let (number, place) = self.places.get(self.at(pn))?;
        place.as_ref().filter(|_| *number == pn)
    }

    /// Oldest first.
    pub fn values(&self) -> impl Iterator<Item = &SentPacket<F>> {
        self.places.iter().filter_map(|(_, place)| place.as_ref())
    }

    /// The oldest.
    pub fn first(&self) -> Option<&SentPacket<F>> {
        self.places.front()?.1.as_ref()
    }

    pub fn pop_first(&mut self) -> Option<SentPacket<F>> {
        let packet = self.places.pop_front()?.1;
        self.trim();
        packet
    }

    /// Moves those numbered within `range` to the end of `out`, oldest first.
    pub fn take_range(
        &mut self,
        range: RangeInclusive<u64>,
        out: &mut impl Extend<SentPacket<F>>,
    ) {
        let start = self.at(*range.start());
        let mut taken = false;
        for (number, place) in self.places.range_mut(start..) {
            if *number > *range.end() {
                break;
            }
            if let Some(packet) = place.take() {
                out.extend(Some(packet));
                taken = true;
            }
        }
        if taken {
            self.trim();
        }
    }

    pub fn into_values(self) -> impl Iterator<Item = SentPacket<F>> {
        self.places.into_iter().filter_map(|(_, place)| place)
    }

    /// Drops the empty places at the front.
    fn trim(&mut self) {
        while self
            .places
            .front()
            .is_some_and(|(_, place)| place.is_none())
        {
            self.places.pop_front();
        }
        if self.places.is_empty() && self.places.capacity() > KEPT {
            self.places.shrink_to(KEPT);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn a_queue_holds_what_a_tree_holds() {
        let mut queue = SentPackets::<()>::default();
        let mut tree = BTreeMap::new();
        let mut state = 11u64;
        let mut random = move |below: u64| {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (state >> 33) % below.max(1)
        };
        let mut next = 0;
        for _ in 0..20_000 {
            match random(4) {
                0 | 1 => {
                    next += 1 + random(3);
                    queue.insert(SentPacket::new(next, 1, ()));
                    tree.insert(next, ());
                }
                2 => {
                    let from = next.saturating_sub(random(20));
                    let to = from + random(8);
                    let mut taken = Vec::new();
                    queue.take_range(from..=to, &mut taken);
                    let expected: Vec<u64> = tree.range(from..=to).map(|(&pn, ())| pn).collect();
                    assert!(taken.iter().map(|p| p.pn).eq(expected.iter().copied()));
                    for pn in &expected {
                        tree.remove(pn);
                    }
                }
                _ => {
                    let popped = queue.pop_first().map(|p| p.pn);
                    assert_eq!(popped, tree.pop_first().map(|(pn, ())| pn));
                }
            }
            assert_eq!(queue.is_empty(), tree.is_empty());
            assert!(queue.values().map(|p| p.pn).eq(tree.keys().copied()));
            assert_eq!(queue.first().map(|p| p.pn), tree.keys().next().copied());
            let asked = next.saturating_sub(random(20));
            assert_eq!(queue.get(asked).is_some(), tree.contains_key(&asked));
        }
    }
}
