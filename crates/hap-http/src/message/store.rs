//! Where the blocks of a message are and what room is left. HTX keeps payloads
//! and a table of block descriptors in one buffer; how full that buffer is
//! decides whether an edit succeeds. A removed block leaves its descriptor
//! behind until the buffer is compacted, and when that happens depends on where
//! the payloads are, so their addresses are tracked although no byte is stored
//! there.
//! C: htx.c

use super::{BLOCK_OVERHEAD, Block, Full};
use std::collections::VecDeque;

/// Limit of one data block.
const MAX_BLOCK_LEN: u32 = 256 << 20;
const OVERHEAD: u32 = BLOCK_OVERHEAD as u32;
/// The descriptors a table has room for from its first block on.
const FIRST_SLOTS: usize = 8;

#[derive(Debug, Clone)]
struct Slot {
    /// `None` for the descriptor of a removed block.
    block: Option<Block>,
    addr: u32,
}

/// Appends the first `count` bytes of `pieces` to `to`, which has room for them
/// afterwards and no more than it had to grow by.
#[inline]
fn gather<'a>(to: &mut Vec<u8>, mut count: usize, pieces: impl Iterator<Item = &'a [u8]>) {
    to.reserve(count);
    for piece in pieces {
        match piece.get(..count) {
            // Most often one piece has it all.
            Some(all) => return to.extend_from_slice(all),
            None => to.extend_from_slice(piece),
        }
        count -= piece.len();
    }
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The blocks in order. Indexes count descriptors, including unused ones; the
/// first and the last descriptor are always in use.
#[derive(Debug, Clone, Default)]
pub(super) struct Store {
    slots: VecDeque<Slot>,
    /// Bytes of the buffer for payloads and descriptors.
    size: u32,
    /// Position of the first descriptor in the table.
    head: u32,
    /// Bytes of payload in use.
    data: u32,
    tail_addr: u32,
    head_addr: u32,
    end_addr: u32,
    fragmented: bool,
}

impl Store {
    pub fn new(size: usize) -> Store {
        Store {
            size: to_u32(size),
            ..Store::default()
        }
    }

    /// Empty again, with `size` bytes of room and the table's allocation kept.
    pub fn reset(&mut self, size: usize) {
        let mut slots = std::mem::take(&mut self.slots);
        if !slots.is_empty() {
            slots.clear();
        }
        *self = Store {
            slots,
            ..Store::new(size)
        };
    }

    pub fn capacity(&self) -> usize {
        self.size as usize
    }

    fn free32(&self) -> u32 {
        let meta = to_u32(self.slots.len()).saturating_mul(OVERHEAD);
        self.size.saturating_sub(self.data.saturating_add(meta))
    }

    /// Payload that fits in one new block.
    fn free_data32(&self) -> u32 {
        self.free32().saturating_sub(OVERHEAD)
    }

    pub fn free(&self) -> usize {
        self.free32() as usize
    }

    pub fn free_data(&self) -> usize {
        self.free_data32() as usize
    }

    pub fn used(&self) -> usize {
        self.capacity() - self.free()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn set_capacity(&mut self, size: usize) {
        self.size = to_u32(size);
    }

    /// Bytes of payload (`htx->data`).
    pub fn data(&self) -> usize {
        self.data as usize
    }

    /// The position of the first descriptor, of which there are `count`.
    pub fn head(&self) -> usize {
        self.head as usize
    }

    pub fn count(&self) -> usize {
        self.slots.len()
    }

    pub fn blocks(&self) -> impl DoubleEndedIterator<Item = &Block> {
        self.slots.iter().filter_map(|s| s.block.as_ref())
    }

    /// The blocks from descriptor `from` on, with their indexes.
    pub fn iter_from(&self, from: usize) -> impl Iterator<Item = (usize, &Block)> {
        self.slots
            .iter()
            .enumerate()
            .skip(from)
            .filter_map(|(i, s)| Some((i, s.block.as_ref()?)))
    }

    pub fn get(&self, at: usize) -> Option<&Block> {
        self.slots.get(at)?.block.as_ref()
    }

    /// The block, to change its content. A change of length must go through
    /// [`Store::resize`] first.
    pub fn get_mut(&mut self, at: usize) -> Option<&mut Block> {
        self.slots.get_mut(at)?.block.as_mut()
    }

    pub fn last(&self) -> Option<&Block> {
        self.slots.back()?.block.as_ref()
    }

    /// Address of the descriptor table below the entry at `index`.
    fn table_addr(&self, index: usize) -> i64 {
        let position = i64::from(self.head) + index as i64 + 1;
        i64::from(self.size) - position * i64::from(OVERHEAD)
    }

    /// Makes room for `count` descriptors beyond those there are.
    pub fn expect(&mut self, count: usize) {
        self.slots.reserve_exact(count);
    }

    /// Adds a block after the last one and returns its index.
    pub fn append(&mut self, block: Block) -> Result<usize, Full> {
        let len = to_u32(block.payload_len());
        if len == 0 || len > self.free_data32() || self.free32() < OVERHEAD {
            return Err(Full);
        }
        let addr = self.reserve(len);
        self.data += len;
        // A short head has a start line, a few fields and its end: room for those at
        // once, so that the table does not grow twice.
        if self.slots.capacity() == 0 {
            self.slots.reserve(FIRST_SLOTS);
        }
        self.slots.push_back(Slot {
            block: Some(block),
            addr,
        });
        Ok(self.slots.len() - 1)
    }

    /// Whether [`Store::append`] of `count` blocks with `total` bytes of
    /// payload, none of them empty, would put each behind the one before it
    /// without moving any: the last is the one with the least room.
    pub fn has_tailroom(&self, count: usize, total: usize) -> bool {
        let used = self.slots.len() + count;
        count > 0
            && !self.slots.is_empty()
            && self.head_addr == 0
            && self.data as usize + total + used * OVERHEAD as usize <= self.size as usize
            && i64::from(self.tail_addr) + total as i64 <= self.table_addr(used - 1)
    }

    /// Appends the blocks, of `total` bytes of payload, for which
    /// [`Store::has_tailroom`] holds.
    pub fn append_behind(&mut self, blocks: impl ExactSizeIterator<Item = Block>, total: usize) {
        let mut addr = self.tail_addr;
        self.slots.extend(blocks.map(|block| {
            let at = addr;
            addr += to_u32(block.payload_len());
            Slot {
                block: Some(block),
                addr: at,
            }
        }));
        self.tail_addr = addr;
        self.data += to_u32(total);
    }

    /// Picks the payload address of a block of `len` bytes that there is room
    /// for. C: htx_reserve_nxblk
    fn reserve(&mut self, len: u32) -> u32 {
        if self.slots.is_empty() {
            (self.head, self.head_addr, self.end_addr) = (0, 0, 0);
            self.tail_addr = len;
            return 0;
        }
        if self.table_addr(self.slots.len()) < i64::from(self.tail_addr) {
            if self.head > 0 {
                self.drop_unused();
            } else {
                return self.reserve_compacted(len);
            }
        }
        let headroom = self.end_addr - self.head_addr;
        let tailroom = if self.head_addr == 0 {
            self.table_addr(self.slots.len()) - i64::from(self.tail_addr)
        } else {
            0
        };
        if i64::from(len) <= tailroom {
            let addr = self.tail_addr;
            self.tail_addr += len;
            addr
        } else if len <= headroom {
            let addr = self.head_addr;
            self.head_addr += len;
            addr
        } else {
            self.reserve_compacted(len)
        }
    }

    fn reserve_compacted(&mut self, len: u32) -> u32 {
        self.compact(None);
        let addr = self.tail_addr;
        self.tail_addr += len;
        addr
    }

    /// Removes the unused descriptors, leaving the payloads where they are.
    /// C: htx_defrag_blks
    fn drop_unused(&mut self) {
        self.slots.retain(|s| s.block.is_some());
        self.head = 0;
    }

    /// Packs all payloads at the start, joining neighbouring data blocks, except
    /// around `target`, which gets the given length. Returns its new index.
    /// C: htx_defrag
    fn compact(&mut self, target: Option<(usize, u32)>) -> usize {
        let old = std::mem::take(&mut self.slots);
        let mut found = None;
        let mut addr = 0;
        for (i, slot) in old.into_iter().enumerate() {
            let Some(block) = slot.block else { continue };
            let is_target = target.is_some_and(|(t, _)| t == i);
            // the block that follows the target is not joined to it
            let after_target = found.is_some_and(|f| f + 1 == self.slots.len());
            let block = match (block, self.slots.back_mut().and_then(|s| s.block.as_mut())) {
                (Block::Data(more), Some(Block::Data(tail))) if !is_target && !after_target => {
                    addr += to_u32(more.len());
                    tail.extend_from_slice(&more);
                    continue;
                }
                (Block::Tunnel(more), Some(Block::Tunnel(tail))) if !is_target && !after_target => {
                    addr += to_u32(more.len());
                    tail.extend_from_slice(&more);
                    continue;
                }
                (block, _) => block,
            };
            let len = match target {
                Some((t, len)) if t == i => len,
                _ => to_u32(block.payload_len()),
            };
            if is_target {
                found = Some(self.slots.len());
            }
            self.slots.push_back(Slot {
                block: Some(block),
                addr,
            });
            addr += len;
        }
        // the lengths already include the new one of the target
        self.data = addr;
        self.tail_addr = addr;
        (self.head, self.head_addr, self.end_addr) = (0, 0, 0);
        self.fragmented = false;
        found.unwrap_or(0)
    }

    /// Makes room for the block at `at` to have `len` bytes of payload. The
    /// caller then changes the content of the block at the returned index.
    /// C: htx_prepare_blk_expansion
    pub fn resize(&mut self, at: usize, len: usize) -> Result<usize, Full> {
        let len = to_u32(len);
        let Some(slot) = self.slots.get(at) else {
            return Err(Full);
        };
        let Some(block) = &slot.block else {
            return Err(Full);
        };
        let (size, addr) = (to_u32(block.payload_len()), slot.addr);
        if len == 0 {
            return Err(Full);
        }
        let headroom = self.end_addr - self.head_addr;
        let tailroom = (self.table_addr(self.slots.len() - 1) - i64::from(self.tail_addr)).max(0);
        // where the payload goes; `None` if only compacting makes room
        let new_addr = if len <= size {
            if addr + size == self.tail_addr {
                self.tail_addr -= size - len;
            } else if addr + size == self.head_addr {
                self.head_addr -= size - len;
            }
            Some(addr)
        } else if len - size > self.free32() {
            return Err(Full);
        } else {
            let delta = len - size;
            if addr + size == self.tail_addr {
                if i64::from(delta) < tailroom {
                    self.tail_addr += delta;
                    Some(addr)
                } else if len < headroom {
                    let new = self.head_addr;
                    self.tail_addr -= size;
                    self.head_addr += len;
                    if addr == self.end_addr {
                        if self.end_addr == self.tail_addr {
                            self.tail_addr = self.head_addr;
                            (self.head_addr, self.end_addr) = (0, 0);
                        } else {
                            self.end_addr += size;
                        }
                    }
                    Some(new)
                } else {
                    None
                }
            } else if addr + size == self.head_addr {
                (delta < headroom).then(|| {
                    self.head_addr += delta;
                    addr
                })
            } else {
                let in_tailroom = self.head_addr == 0 && i64::from(len) < tailroom;
                if in_tailroom || len < headroom {
                    if addr == self.end_addr {
                        self.end_addr += size;
                    }
                    let end = if in_tailroom {
                        &mut self.tail_addr
                    } else {
                        &mut self.head_addr
                    };
                    let new = *end;
                    *end += len;
                    Some(new)
                } else {
                    None
                }
            }
        };
        let Some(new_addr) = new_addr else {
            return Ok(self.compact(Some((at, len))));
        };
        if new_addr != addr {
            self.fragmented = true;
        }
        self.slots[at].addr = new_addr;
        self.data = self.data - size + len;
        Ok(at)
    }

    /// Removes a block and hands it out, with the index of the one that followed
    /// it. C: htx_remove_blk
    pub fn remove(&mut self, at: usize) -> (Option<Block>, usize) {
        let Some(slot) = self.slots.get_mut(at) else {
            return (None, at);
        };
        let Some(block) = slot.block.take() else {
            return (None, at);
        };
        let (size, addr) = (to_u32(block.payload_len()), slot.addr);
        self.data -= size;
        let mut next = at;
        if at == 0 {
            while self.slots.front().is_some_and(|s| s.block.is_none()) {
                self.slots.pop_front();
                self.head += 1;
            }
        } else if at + 1 == self.slots.len() {
            while self.slots.back().is_some_and(|s| s.block.is_none()) {
                self.slots.pop_back();
            }
            next = self.slots.len();
        } else {
            self.fragmented = true;
        }
        if self.slots.is_empty() {
            (self.head, self.data, self.fragmented) = (0, 0, false);
            (self.tail_addr, self.head_addr, self.end_addr) = (0, 0, 0);
        } else if self.slots.len() == 1 {
            let last = self.slots[0].addr;
            self.head_addr = 0;
            self.end_addr = last;
            self.tail_addr = last + self.data;
        } else {
            if addr + size == self.tail_addr {
                self.tail_addr = addr;
            } else if addr + size == self.head_addr {
                self.head_addr = addr;
            }
            if addr == self.end_addr {
                if self.tail_addr == self.end_addr {
                    self.tail_addr = self.head_addr;
                    (self.head_addr, self.end_addr) = (0, 0);
                } else {
                    self.end_addr += size;
                }
            }
        }
        (Some(block), next)
    }

    /// Takes all the blocks out in order, each with whether none follows. It
    /// leaves what removing the first one until there is none would, without
    /// the sums of each removal. Blocks which are not asked for go too.
    pub fn drain(&mut self) -> impl Iterator<Item = (Block, bool)> + '_ {
        (self.head, self.data, self.fragmented) = (0, 0, false);
        (self.tail_addr, self.head_addr, self.end_addr) = (0, 0, 0);
        let mut slots = self.slots.drain(..);
        std::iter::from_fn(move || {
            loop {
                let slot = slots.next()?;
                if let Some(block) = slot.block {
                    // the last descriptor is always in use
                    return Some((block, slots.len() == 0));
                }
            }
        })
    }

    /// Exchanges the contents of two descriptors.
    pub fn swap(&mut self, a: usize, b: usize) {
        self.slots.swap(a, b);
    }

    /// Makes `data` a new block without copying it, or gives it back where
    /// [`Store::push_data`] would not take all of it as a block of its own.
    pub fn push_owned(&mut self, data: Vec<u8>, tunnel: bool, ended: bool) -> Result<(), Vec<u8>> {
        let joins = !ended
            && match self.last() {
                Some(Block::Data(_)) => !tunnel,
                Some(Block::Tunnel(_)) => tunnel,
                _ => false,
            };
        if joins || data.is_empty() || data.len() > self.free_data() {
            return Err(data);
        }
        let block = if tunnel {
            Block::Tunnel(data)
        } else {
            Block::Data(data)
        };
        // There is room for it.
        let _ = self.append(block);
        Ok(())
    }

    /// Adds as much of `len` bytes, which `pieces` give one after the other, as
    /// fits, to the last block if it is of the same kind and `ended` is not set.
    /// Returns the bytes taken.
    /// C: htx_add_data_type
    pub fn push_pieces<'a>(
        &mut self,
        len: usize,
        pieces: impl Iterator<Item = &'a [u8]>,
        tunnel: bool,
        ended: bool,
    ) -> usize {
        let mut take = to_u32(len).min(self.free_data32());
        if take == 0 {
            return 0;
        }
        let same = |b: Option<&Block>| match b {
            Some(Block::Data(_)) => !tunnel,
            Some(Block::Tunnel(_)) => tunnel,
            _ => false,
        };
        if !ended && same(self.last()) {
            if self.fragmented {
                self.compact(None);
            }
            if let Some(slot) = self.slots.back() {
                let size = to_u32(slot.block.as_ref().map_or(0, Block::payload_len));
                let end = slot.addr + size;
                let room = if size.saturating_add(to_u32(len)) >= MAX_BLOCK_LEN {
                    None
                } else if self.head_addr == 0 {
                    let table = self.table_addr(self.slots.len() - 1);
                    (end == self.tail_addr).then(|| (table - i64::from(end)).max(0) as u32)
                } else {
                    (end == self.head_addr).then(|| self.end_addr - self.head_addr)
                };
                if let Some(room) = room {
                    take = take.min(room);
                    if let Some(Slot {
                        block: Some(Block::Data(tail) | Block::Tunnel(tail)),
                        ..
                    }) = self.slots.back_mut()
                    {
                        gather(tail, take as usize, pieces);
                    }
                    if self.head_addr == 0 {
                        self.tail_addr += take;
                    } else {
                        self.head_addr += take;
                    }
                    self.data += take;
                    return take as usize;
                }
            }
        }
        let mut pieces = pieces;
        let first = pieces.next().unwrap_or_default();
        let bytes = match first.get(..take as usize) {
            Some(all) => all.to_vec(),
            None => {
                let mut bytes = Vec::with_capacity(take as usize);
                let pieces = std::iter::once(first).chain(pieces);
                gather(&mut bytes, take as usize, pieces);
                bytes
            }
        };
        let block = if tunnel {
            Block::Tunnel(bytes)
        } else {
            Block::Data(bytes)
        };
        match self.append(block) {
            Ok(_) => take as usize,
            Err(Full) => 0,
        }
    }
}
