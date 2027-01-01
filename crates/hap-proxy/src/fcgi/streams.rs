//! The requests under way on a connection, by identifier. There is one of them
//! unless the application multiplexes: the list has room for what there has
//! been, not for the eleven of a tree's node.

use super::Stream;

#[derive(Default)]
pub(super) struct Streams(
    /// In the order of the identifiers.
    Vec<(u16, Stream)>,
);

impl Streams {
    fn at(&self, id: u16) -> Option<usize> {
        self.0.binary_search_by_key(&id, |&(id, _)| id).ok()
    }

    pub(super) fn get(&self, id: u16) -> Option<&Stream> {
        self.at(id).map(|at| &self.0[at].1)
    }

    pub(super) fn get_mut(&mut self, id: u16) -> Option<&mut Stream> {
        self.at(id).map(|at| &mut self.0[at].1)
    }

    /// Identifiers are used in order: a new one belongs at the end.
    pub(super) fn add(&mut self, id: u16, stream: Stream) {
        debug_assert!(self.0.last().is_none_or(|&(last, _)| last < id));
        self.0.reserve_exact(1);
        self.0.push((id, stream));
    }

    pub(super) fn remove(&mut self, id: u16) -> Option<Stream> {
        self.at(id).map(|at| self.0.remove(at).1)
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u16, &Stream)> {
        self.0.iter().map(|(id, stream)| (*id, stream))
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Stream> {
        self.0.iter().map(|(_, stream)| stream)
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut Stream> {
        self.0.iter_mut().map(|(_, stream)| stream)
    }
}
