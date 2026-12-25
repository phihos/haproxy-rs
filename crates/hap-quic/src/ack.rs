//! The ranges of received packet numbers which an ACK frame reports
//! (`quic_ack.c`).

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use crate::varint;

/// The most ranges that are kept (`QUIC_MAX_ACK_RANGES`).
pub const MAX_RANGES: usize = 32;

/// Disjoint ranges which do not touch, from the first packet number to the
/// last.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AckRanges(BTreeMap<u64, u64>);

impl AckRanges {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The ranges, the highest one first.
    pub fn ranges(&self) -> impl Iterator<Item = RangeInclusive<u64>> {
        self.0.iter().rev().map(|(&first, &last)| first..=last)
    }

    pub fn largest(&self) -> Option<u64> {
        self.0.last_key_value().map(|(_, &last)| last)
    }

    /// Adds the packet numbers of `new` (`quic_update_ack_ranges_list()`).
    /// When the set is full, the lowest range is forgotten.
    pub fn insert(&mut self, new: RangeInclusive<u64>) {
        let (first, last) = new.into_inner();
        let below = self.0.range(..=first).next_back();
        let start = match below {
            Some((_, &end)) if end >= last => return,
            Some((&start, &end)) if end.saturating_add(1) >= first => {
                self.0.insert(start, last);
                start
            }
            _ => {
                if self.0.len() >= MAX_RANGES {
                    self.0.pop_first();
                }
                self.0.insert(first, last);
                first
            }
        };
        // Join the ranges which the new one reaches.
        let mut end = self.0.get(&start).copied().unwrap_or(last);
        while let Some((&next, &next_end)) = self.0.range(start.saturating_add(1)..).next() {
            if end.saturating_add(1) < next {
                break;
            }
            end = end.max(next_end);
            self.0.remove(&next);
        }
        self.0.insert(start, end);
    }

    /// The peer has our ACK whose largest number was `largest`: what it
    /// reported need not be reported again (`qc_treat_ack_of_ack()`). The range
    /// with the largest number of all stays.
    pub fn forget_up_to(&mut self, largest: u64) {
        while let Some((&first, &last)) = self.0.first_key_value() {
            if first > largest {
                break;
            }
            if largest < last {
                self.0.pop_first();
                self.0.insert(largest + 1, last);
                break;
            }
            if self.0.len() == 1 {
                break;
            }
            self.0.pop_first();
        }
    }

    /// The integers of the frame after its type, `None` if there is no range.
    fn fields(&self, ack_delay: u64) -> Option<impl Iterator<Item = u64>> {
        let mut ranges = self.ranges();
        let top = ranges.next()?;
        let head = [
            *top.end(),
            ack_delay,
            self.len() as u64 - 1,
            top.end() - top.start(),
        ];
        let rest = ranges.scan(*top.start(), |above, range| {
            let gap = *above - range.end() - 2;
            *above = *range.start();
            Some([gap, range.end() - range.start()])
        });
        Some(head.into_iter().chain(rest.flatten()))
    }

    /// The length of the ACK frame, 0 if there is nothing to acknowledge.
    pub fn frame_len(&self, ack_delay: u64) -> usize {
        self.fields(ack_delay)
            .map_or(0, |f| 1 + f.map(varint::size).sum::<usize>())
    }

    /// Appends the ACK frame, if there is anything to acknowledge. `ack_delay`
    /// is the value of the field, see [`ack_delay_field`].
    pub fn write_frame(&self, ack_delay: u64, out: &mut Vec<u8>) {
        let Some(fields) = self.fields(ack_delay) else {
            return;
        };
        out.push(0x02);
        for field in fields {
            varint::put(out, field);
        }
    }
}

/// The ACK Delay field for a packet received `elapsed_ms` ago, with the peer's
/// `ack_delay_exponent` (`quic_compute_ack_delay_us()`, 32 bit milliseconds).
pub fn ack_delay_field(elapsed_ms: u32, exponent: u64) -> u64 {
    u64::from(elapsed_ms.wrapping_mul(1000))
        .checked_shr(exponent.try_into().unwrap_or(u32::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(numbers: &[u64]) -> AckRanges {
        let mut ranges = AckRanges::default();
        for &n in numbers {
            ranges.insert(n..=n);
        }
        ranges
    }

    fn list(ranges: &AckRanges) -> Vec<(u64, u64)> {
        ranges.ranges().map(|r| (*r.start(), *r.end())).collect()
    }

    #[test]
    fn ranges_join_and_the_lowest_is_dropped() {
        assert_eq!(list(&set(&[1, 3, 2, 7, 1])), [(7, 7), (1, 3)]);
        let many: Vec<u64> = (0..=MAX_RANGES as u64).map(|n| n * 2).collect();
        let ranges = set(&many);
        assert_eq!(ranges.len(), MAX_RANGES);
        assert_eq!(ranges.ranges().last(), Some(2..=2));
    }

    #[test]
    fn what_is_acknowledged_is_forgotten() {
        let mut ranges = set(&[1, 2, 3, 5, 6, 9]);
        ranges.forget_up_to(5);
        assert_eq!(list(&ranges), [(9, 9), (6, 6)]);
        ranges.forget_up_to(100);
        assert_eq!(list(&ranges), [(9, 9)]);
    }

    #[test]
    fn the_frame() {
        let ranges = set(&[0, 1, 4, 5, 6]);
        let mut frame = Vec::new();
        ranges.write_frame(9, &mut frame);
        assert_eq!(frame, [2, 6, 9, 1, 2, 1, 1]);
        assert_eq!(ranges.frame_len(9), frame.len());
        assert_eq!(AckRanges::default().frame_len(9), 0);
        assert_eq!(ack_delay_field(2, 3), 250);
    }
}
