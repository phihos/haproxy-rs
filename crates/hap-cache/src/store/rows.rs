//! The rows of one cache by their number, which is a place in a vector. The
//! number of a row which is gone is given to a later one, as C uses its blocks
//! again; nothing keeps it, since only a row nobody holds is dropped.

use super::state::Row;

#[derive(Debug, Default)]
pub(super) struct Rows {
    slots: Vec<Option<Row>>,
    spare: Vec<u32>,
}

impl Rows {
    pub(super) fn add(&mut self, row: Row) -> u32 {
        match self.spare.pop() {
            Some(id) => {
                self.slots[id as usize] = Some(row);
                id
            }
            None => {
                self.slots.push(Some(row));
                (self.slots.len() - 1) as u32
            }
        }
    }

    pub(super) fn get(&self, id: u32) -> Option<&Row> {
        self.slots.get(id as usize)?.as_ref()
    }

    pub(super) fn get_mut(&mut self, id: u32) -> Option<&mut Row> {
        self.slots.get_mut(id as usize)?.as_mut()
    }

    pub(super) fn remove(&mut self, id: u32) -> Option<Row> {
        let row = self.slots.get_mut(id as usize)?.take();
        if row.is_some() {
            self.spare.push(id);
        }
        row
    }
}
