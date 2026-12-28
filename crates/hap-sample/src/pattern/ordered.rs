//! Containers for the many small things of a large file of patterns: what a
//! map of a million lines costs is what one entry costs in each of them.

use std::collections::VecDeque;

/// The most entries of one chunk of an [`Ordered`].
const CHUNK: usize = 128;

#[derive(Debug)]
struct Chunk<V> {
    /// No entry of the chunk has a smaller id, and none of an earlier chunk a
    /// larger or equal one.
    low: u64,
    items: Vec<(u64, V)>,
}

/// Values by id, in the order of the ids. Ids are given out in order, so a
/// value is almost always appended, and the chunks stay full: a tree would
/// leave its nodes half empty.
///
/// Every chunk but a first one is given its whole room at once and keeps it,
/// so that the allocator can put a new one where an old one was: shrinking
/// them left holes which none fitted. Two neighbours together always hold more
/// than one chunk can once something was removed from either, so at most half
/// the room is empty.
#[derive(Debug)]
pub(super) struct Ordered<V> {
    chunks: VecDeque<Chunk<V>>,
    len: usize,
}

impl<V> Default for Ordered<V> {
    fn default() -> Self {
        Ordered {
            chunks: VecDeque::new(),
            len: 0,
        }
    }
}

impl<V> Ordered<V> {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// The only chunk `id` can be in.
    fn chunk_of(&self, id: u64) -> Option<usize> {
        self.chunks
            .partition_point(|chunk| chunk.low <= id)
            .checked_sub(1)
    }

    fn position(&self, id: u64) -> Option<(usize, usize)> {
        let chunk = self.chunk_of(id)?;
        let items = &self.chunks.get(chunk)?.items;
        let at = items.binary_search_by_key(&id, |item| item.0).ok()?;
        Some((chunk, at))
    }

    pub(super) fn get(&self, id: u64) -> Option<&V> {
        let (chunk, at) = self.position(id)?;
        self.chunks.get(chunk)?.items.get(at).map(|item| &item.1)
    }

    pub(super) fn get_mut(&mut self, id: u64) -> Option<&mut V> {
        let (chunk, at) = self.position(id)?;
        self.chunks
            .get_mut(chunk)?
            .items
            .get_mut(at)
            .map(|item| &mut item.1)
    }

    pub(super) fn contains(&self, id: u64) -> bool {
        self.position(id).is_some()
    }

    pub(super) fn insert(&mut self, id: u64, value: V) {
        let appends = self
            .chunks
            .back()
            .is_none_or(|last| last.items.last().is_none_or(|item| item.0 < id));
        if appends {
            self.len += 1;
            match self.chunks.back_mut() {
                Some(last) if last.items.len() < CHUNK => last.items.push((id, value)),
                Some(_) => {
                    let mut items = Vec::with_capacity(CHUNK);
                    items.push((id, value));
                    self.chunks.push_back(Chunk { low: id, items });
                }
                // Small files are many: the first chunk grows as it fills.
                // Nor is room for more chunks taken before there are more.
                None => {
                    self.chunks.reserve_exact(1);
                    self.chunks.push_back(Chunk {
                        low: id,
                        items: vec![(id, value)],
                    });
                }
            }
            return;
        }
        let at = self.chunk_of(id);
        let Some(chunk) = self.chunks.get_mut(at.unwrap_or(0)) else {
            return;
        };
        chunk.low = chunk.low.min(id);
        match chunk.items.binary_search_by_key(&id, |item| item.0) {
            Ok(found) => {
                if let Some(item) = chunk.items.get_mut(found) {
                    item.1 = value;
                }
            }
            Err(here) => {
                chunk.items.insert(here, (id, value));
                self.len += 1;
            }
        }
    }

    pub(super) fn remove(&mut self, id: u64) -> Option<V> {
        let (chunk, at) = self.position(id)?;
        let items = &mut self.chunks.get_mut(chunk)?.items;
        let (_, value) = items.remove(at);
        self.len -= 1;
        if items.is_empty() {
            self.chunks.remove(chunk);
        } else if items.len() <= CHUNK / 2 && !self.join(chunk) && chunk > 0 {
            self.join(chunk - 1);
        }
        Some(value)
    }

    /// Moves the chunk after `first` into it, if both fit into one.
    fn join(&mut self, first: usize) -> bool {
        let length = |at: usize| self.chunks.get(at).map(|chunk| chunk.items.len());
        let (Some(one), Some(other)) = (length(first), length(first + 1)) else {
            return false;
        };
        if one + other > CHUNK {
            return false;
        }
        let Some(mut next) = self.chunks.remove(first + 1) else {
            return false;
        };
        if let Some(chunk) = self.chunks.get_mut(first) {
            chunk.items.append(&mut next.items);
        }
        true
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &V)> {
        self.chunks
            .iter()
            .flat_map(|chunk| chunk.items.iter().map(|(id, value)| (*id, value)))
    }

    /// The entries from `id` on.
    pub(super) fn starting_at(&self, id: u64) -> impl Iterator<Item = (u64, &V)> {
        let first = self.chunk_of(id).unwrap_or(0);
        self.chunks
            .range(first..)
            .flat_map(|chunk| chunk.items.iter().map(|(id, value)| (*id, value)))
            .skip_while(move |&(found, _)| found < id)
    }

    pub(super) fn into_values(self) -> impl Iterator<Item = V> {
        self.chunks
            .into_iter()
            .flat_map(|chunk| chunk.items.into_iter().map(|item| item.1))
    }
}

/// The ids of the entries with one key, in order: nearly always one.
#[derive(Debug)]
pub(super) enum Ids {
    One(u64),
    // Behind a box so that the single id stays small.
    #[allow(clippy::box_collection)]
    Many(Box<Vec<u64>>),
}

impl Ids {
    pub(super) fn as_slice(&self) -> &[u64] {
        match self {
            Ids::One(id) => std::slice::from_ref(id),
            Ids::Many(ids) => ids,
        }
    }

    pub(super) fn first(&self) -> Option<u64> {
        self.as_slice().first().copied()
    }

    pub(super) fn insert(&mut self, id: u64) {
        match self {
            Ids::One(one) => {
                let one = *one;
                *self = Ids::Many(Box::new(vec![one.min(id), one.max(id)]));
            }
            Ids::Many(ids) => {
                let at = ids.partition_point(|&other| other < id);
                ids.insert(at, id);
            }
        }
    }

    /// Removes `id`, and says whether none is left.
    pub(super) fn remove(&mut self, id: u64) -> bool {
        match self {
            Ids::One(one) => *one == id,
            Ids::Many(ids) => {
                if let Ok(at) = ids.binary_search(&id) {
                    ids.remove(at);
                }
                ids.is_empty()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_order_over_chunks_and_removals() {
        let mut ordered = Ordered::default();
        for id in (0..1000u64).filter(|id| id % 3 == 0) {
            ordered.insert(id, id);
        }
        // Out of order, before and within what is there.
        ordered.insert(1, 1);
        ordered.insert(500, 500);
        for id in 0..600u64 {
            if id % 5 != 0 {
                ordered.remove(id);
            }
        }
        let expected: Vec<u64> = (0..1000u64)
            .filter(|&id| id % 3 == 0 || id == 500)
            .filter(|&id| id >= 600 || id % 5 == 0)
            .collect();
        assert_eq!(ordered.len(), expected.len());
        assert!(ordered.chunks.len() <= 2 * expected.len() / CHUNK + 1);
        assert_eq!(ordered.iter().map(|x| x.0).collect::<Vec<_>>(), expected);
        let from: Vec<u64> = ordered.starting_at(301).map(|x| x.0).collect();
        let wanted: Vec<u64> = expected.iter().copied().filter(|&id| id >= 301).collect();
        assert_eq!(from, wanted);
        assert_eq!(ordered.get(500), Some(&500));
        assert_eq!(ordered.get(501), None);
        assert_eq!(ordered.into_values().collect::<Vec<_>>(), expected);
    }
}
