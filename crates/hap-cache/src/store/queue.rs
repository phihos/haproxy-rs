//! The row of blocks nobody holds (`shctx->avail`): runs of free blocks and
//! stored rows, taken from the front. A row which is read again leaves it from
//! wherever it stands, which a list in a vector does without searching and
//! without an allocation.

/// What stands at one place of the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Segment {
    Free(u32),
    Row(u32),
}

/// A place in the queue, as long as what was put there is in it.
pub(super) type At = u32;

const NONE: At = At::MAX;

#[derive(Debug, Clone, Copy)]
struct Node {
    before: At,
    after: At,
    segment: Segment,
}

#[derive(Debug)]
pub(super) struct Queue {
    nodes: Vec<Node>,
    /// Nodes which are in no place.
    spare: Vec<At>,
    first: At,
    last: At,
}

impl Default for Queue {
    fn default() -> Queue {
        Queue {
            nodes: Vec::new(),
            spare: Vec::new(),
            first: NONE,
            last: NONE,
        }
    }
}

impl Queue {
    fn link(&mut self, before: At, after: At, segment: Segment) -> At {
        let node = Node {
            before,
            after,
            segment,
        };
        let at = match self.spare.pop() {
            Some(at) => {
                self.nodes[at as usize] = node;
                at
            }
            None => {
                self.nodes.push(node);
                (self.nodes.len() - 1) as At
            }
        };
        match self.nodes.get_mut(before as usize) {
            Some(node) => node.after = at,
            None => self.first = at,
        }
        match self.nodes.get_mut(after as usize) {
            Some(node) => node.before = at,
            None => self.last = at,
        }
        at
    }

    pub(super) fn push_back(&mut self, segment: Segment) -> At {
        self.link(self.last, NONE, segment)
    }

    /// Puts `blocks` free ones at the front, into the run which is there.
    pub(super) fn push_front_free(&mut self, blocks: u32) {
        if blocks == 0 {
            return;
        }
        if let Some(Node {
            segment: Segment::Free(free),
            ..
        }) = self.nodes.get_mut(self.first as usize)
        {
            *free += blocks;
            return;
        }
        self.link(NONE, self.first, Segment::Free(blocks));
    }

    pub(super) fn front(&self) -> Option<(At, Segment)> {
        let node = self.nodes.get(self.first as usize)?;
        Some((self.first, node.segment))
    }

    /// Takes one block of the run of free ones at `at`.
    pub(super) fn take_free(&mut self, at: At) {
        match self
            .nodes
            .get_mut(at as usize)
            .map(|node| &mut node.segment)
        {
            Some(Segment::Free(free)) if *free > 1 => *free -= 1,
            Some(_) => self.remove(at),
            None => {}
        }
    }

    pub(super) fn remove(&mut self, at: At) {
        let Some(&Node { before, after, .. }) = self.nodes.get(at as usize) else {
            return;
        };
        match self.nodes.get_mut(before as usize) {
            Some(node) => node.after = after,
            None => self.first = after,
        }
        match self.nodes.get_mut(after as usize) {
            Some(node) => node.before = before,
            None => self.last = before,
        }
        self.spare.push(at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(queue: &mut Queue) -> Vec<Segment> {
        let mut found = Vec::new();
        while let Some((at, segment)) = queue.front() {
            found.push(segment);
            queue.remove(at);
        }
        found
    }

    #[test]
    fn places_are_left_from_anywhere_and_used_again() {
        let mut queue = Queue::default();
        let places: Vec<At> = (0..4).map(|n| queue.push_back(Segment::Row(n))).collect();
        queue.remove(places[1]);
        queue.remove(places[3]);
        queue.push_back(Segment::Row(4));
        queue.push_front_free(2);
        queue.push_front_free(3);
        queue.remove(places[0]);
        assert_eq!(
            all(&mut queue),
            [Segment::Free(5), Segment::Row(2), Segment::Row(4)]
        );
        queue.push_front_free(2);
        let (at, _) = queue.front().unwrap();
        queue.take_free(at);
        assert_eq!(queue.front().unwrap().1, Segment::Free(1));
        queue.take_free(at);
        assert_eq!(queue.front(), None);
        queue.push_back(Segment::Row(5));
        assert_eq!(all(&mut queue), [Segment::Row(5)]);
    }
}
