//! Blocks and symbols: what every tree's encoder sends, and the accounting
//! that bounds the output.
//!
//! The encoder keeps a balance of how many bits the output is above the same
//! data sent as stored blocks. Literals are sent in a huffman block, or as a
//! stored one once they would push the balance past what such a block costs.
//! The fixed tree's balance is `debt`, offset by [`CREDIT`] bits of savings it
//! may keep, the text tree's is `text_debt`, offset by [`TEXT_CREDIT`].

use super::tables::{
    FIXED_HUFF, LEN_FH, LIT_TSAVE, TEXT_EOB, TEXT_EOB_BITS, TEXT_HDR, TEXT_HDR_BITS, TEXT_HUFF,
    TEXT_LEN,
};
use super::writer::Writer;
use super::{Phase, State, Tree};

/// Bits that leaving a fixed block for a stored one and coming back costs.
pub(super) const SWITCH_COST: u32 = 52;
/// The same for the last literals, after which nothing follows, and when no
/// block is open either.
const LAST_COST: u32 = 42;
const LAST_COST_EOB: u32 = 32;

/// The balance above the credit past which a reference must also pay for the
/// return to a huffman block.
pub(super) const MAX_DEBT: u32 = 200;
pub(super) const CREDIT: u32 = 64;

/// Bits a stored block of the text tree costs beyond its literals, when no
/// block is open.
pub(super) const TEXT_STORED_COST: i32 = 42;
/// Bits opening a text block costs.
pub(super) const TEXT_OPEN_COST: i32 = 3 + TEXT_HDR_BITS as i32;
/// Bits of the round trip from a text block to a stored one and back.
pub(super) const TEXT_SWITCH_COST: i32 = TEXT_EOB_BITS as i32 + TEXT_STORED_COST + TEXT_OPEN_COST;
pub(super) const TEXT_CREDIT: u16 = 4096;
pub(super) const TEXT_MAX_DEBT: i32 = MAX_DEBT as i32 + TEXT_CREDIT as i32;

/// Savings of the other tree above which the encoder switches to it.
pub(super) const AUTO_IN: i32 = 1280;
const AUTO_OUT: i32 = 256;

/// Literals of one stored block of an encoder that splits its literals itself.
pub(super) const LITERAL_RUN: usize = 0xffc0;

/// The most bytes of one stored block.
const STORED_MAX: usize = 65535;

/// The end of block symbol and BFINAL/BTYPE of the fixed tree.
const FIXED_EOB_BITS: u32 = 7;

/// The stream's state and the output of the current call.
pub(super) struct Emitter<'a> {
    pub(super) st: &'a mut State,
    pub(super) w: Writer<'a>,
}

/// The length code of a match in a tree: its number of bits and the code.
#[inline]
pub(super) fn len_code<const TEXT: bool>(len: usize) -> (u32, u32) {
    let code = if TEXT { TEXT_LEN[len] } else { LEN_FH[len] };
    (code >> 16, code & 0xffff)
}

/// The number of bits and the code of a literal in the text tree.
#[inline]
pub(super) fn text_literal(byte: u8) -> (u32, u32) {
    let code = u32::from(TEXT_HUFF[usize::from(byte)]);
    (code & 15, code >> 4)
}

impl Emitter<'_> {
    /// Sends a length code then a distance code, which is in the format of
    /// the distance tables.
    #[inline]
    pub(super) fn reference(&mut self, (len_bits, len_code): (u32, u32), dist: u32) {
        let (dist_bits, dist_code) = (dist & 0x1f, dist >> 5);
        // together where the writer takes them as one
        if len_bits + dist_bits <= 32 {
            self.w.put(
                len_code | (u64::from(dist_code) << len_bits) as u32,
                len_bits + dist_bits,
            );
        } else {
            self.w.put(len_code, len_bits);
            self.w.put(dist_code, dist_bits);
        }
    }

    #[inline]
    fn literal<const TEXT: bool>(&mut self, byte: u8) {
        let table = if TEXT { &TEXT_HUFF } else { &FIXED_HUFF };
        let code = u32::from(table[usize::from(byte)]);
        self.w.put(code >> 4, code & 15);
    }

    // C: send_eob
    pub(super) fn end_of_block(&mut self, tree: Tree) {
        match tree {
            Tree::Text => self.w.put(TEXT_EOB, TEXT_EOB_BITS),
            Tree::Fixed => self.w.put(0, FIXED_EOB_BITS),
        }
    }

    // C: open_huff_block, send_text_hdr
    pub(super) fn open_block(&mut self, last: bool, tree: Tree) {
        match tree {
            Tree::Fixed => self.w.put(2 + u32::from(last), 3),
            Tree::Text => {
                self.w.put(4 + u32::from(last), 3);
                // four at a time, which the writer takes as one
                let (words, rest) = TEXT_HDR.as_chunks::<4>();
                for &word in words {
                    self.w.put(u32::from_le_bytes(word), 32);
                }
                for &byte in rest {
                    self.w.put(u32::from(byte), 8);
                }
                // the whole round trip is charged when the block is opened
                let cost = TEXT_EOB_BITS + 42 + 3 + TEXT_HDR_BITS;
                self.st.text_debt = self.st.text_debt.wrapping_add(cost as u16);
            }
        }
    }

    /// Sends a non-empty run of at most 65535 literals as a stored block. With
    /// `TRACK`, the data is taken as binary for the choice of the tree.
    // C: _copy_lit_small
    fn stored_small<const TEXT: bool, const TRACK: bool>(&mut self, lit: &[u8], more: bool) {
        if TRACK && !TEXT {
            self.st.tree_save = 0;
        }
        let (eob_bits, eob_code) = match (self.st.phase, TEXT) {
            (Phase::Eob, _) => (0, 0),
            (_, true) => (TEXT_EOB_BITS, TEXT_EOB),
            (_, false) => (FIXED_EOB_BITS, 0),
        };
        // EOB, BFINAL, BTYPE=00, then pad to the byte boundary
        let pad = 0u32.wrapping_sub(3 + eob_bits + self.w.unaligned()) & 7;
        self.w.put(
            eob_code + (u32::from(!more) << eob_bits),
            3 + eob_bits + pad,
        );
        self.st.phase = if more { Phase::Eob } else { Phase::Done };
        self.w.align();
        let len = lit.len() as u16;
        self.w.bytes(&len.to_le_bytes());
        self.w.bytes(&(!len).to_le_bytes());
        self.w.bytes(lit);
    }

    /// Sends a non-empty run of literals as stored blocks of the fixed tree's
    /// encoder, or of no encoder at all.
    // C: _copy_lit
    pub(super) fn stored<const TRACK: bool>(&mut self, lit: &[u8], more: bool) {
        if lit.len() <= STORED_MAX {
            return self.stored_small::<false, TRACK>(lit, more);
        }
        if TRACK {
            self.st.tree_save = 0;
        }
        if self.st.phase != Phase::Eob {
            self.end_of_block(Tree::Fixed);
        }
        let mut chunks = lit.chunks(STORED_MAX).peekable();
        while let Some(chunk) = chunks.next() {
            let last = !more && chunks.peek().is_none();
            let pad = 5u32.wrapping_sub(self.w.unaligned()) & 7;
            self.w.put(u32::from(last), 3 + pad);
            self.w.align();
            let len = chunk.len() as u32;
            self.w
                .bytes(&((!len << 16).wrapping_add(len)).to_le_bytes());
            self.w.bytes(chunk);
        }
        self.st.phase = if more { Phase::Eob } else { Phase::Done };
    }

    /// The stored block of the text tree's literals.
    pub(super) fn stored_text(&mut self, lit: &[u8], more: bool) {
        self.stored_small::<true, false>(lit, more);
    }

    /// The stored block of the fixed tree's literals when they never exceed
    /// one block.
    pub(super) fn stored_run<const TRACK: bool>(&mut self, lit: &[u8], more: bool) {
        self.stored_small::<false, TRACK>(lit, more);
    }

    /// Sends a non-empty run of literals in a huffman block, opening one if
    /// needed. With `TRACK`, what the text tree would have saved on the fixed
    /// tree's literals is accounted.
    // C: _copy_lit_huff
    pub(super) fn huffman<const TEXT: bool, const TRACK: bool>(&mut self, lit: &[u8], more: bool) {
        let tree = if TEXT { Tree::Text } else { Tree::Fixed };
        if self.st.phase == Phase::Eob || !more {
            if self.st.phase != Phase::Eob {
                self.end_of_block(tree);
            }
            self.st.phase = if more { Phase::Block } else { Phase::Last };
            self.open_block(!more, tree);
        }
        if TRACK && !TEXT {
            let mut saved = 0i32;
            for &byte in lit {
                saved = saved.wrapping_add(i32::from(LIT_TSAVE[usize::from(byte)]));
                self.literal::<false>(byte);
            }
            self.account(saved, Tree::Fixed);
        } else {
            for &byte in lit {
                self.literal::<TEXT>(byte);
            }
        }
    }

    /// The literals of a text block, without opening it.
    pub(super) fn text_literals(&mut self, lit: &[u8]) {
        for &byte in lit {
            self.literal::<true>(byte);
        }
    }

    /// Accounts the bits that the other tree would have saved on literals sent
    /// with `tree`, and requests a switch past the threshold.
    // C: auto_account
    pub(super) fn account(&mut self, bits: i32, tree: Tree) {
        let limit = match tree {
            Tree::Text => AUTO_OUT,
            Tree::Fixed => AUTO_IN,
        };
        let mut saved = self.st.tree_save.wrapping_add(bits).max(0);
        if saved > limit {
            self.st.tree_switch = true;
            saved = 0;
        }
        self.st.tree_save = saved;
    }

    /// The last literals of a call for the fixed tree, whose balance is `bal`.
    pub(super) fn last_literals<const TRACK: bool>(&mut self, lit: &[u8], bal: u32, more: bool) {
        let cost = if more {
            SWITCH_COST
        } else if self.st.phase == Phase::Eob {
            LAST_COST_EOB
        } else {
            LAST_COST
        };
        if bal >= cost + CREDIT {
            self.stored::<TRACK>(lit, more);
        } else {
            self.huffman::<false, TRACK>(lit, more);
            self.st.debt = bal as u16;
        }
    }

    // C: debt_to_text
    pub(super) fn debt_to_text(&mut self) {
        self.st.text_debt = TEXT_CREDIT.wrapping_add(self.st.debt.saturating_sub(CREDIT as u16));
    }

    // C: debt_to_fixed
    pub(super) fn debt_to_fixed(&mut self) {
        self.st.debt = self
            .st
            .text_debt
            .saturating_sub(TEXT_CREDIT - CREDIT as u16);
    }

    /// Ends an open block, for the next one to use the other tree.
    pub(super) fn switch_tree(&mut self, tree: Tree) {
        if self.st.phase == Phase::Block {
            self.end_of_block(self.st.tree);
            self.st.phase = Phase::Eob;
        }
        self.st.tree_switch = false;
        self.st.tree_save = 0;
        self.st.tree = tree;
        match tree {
            Tree::Text => self.debt_to_text(),
            Tree::Fixed => self.debt_to_fixed(),
        }
    }

    /// Makes the fixed tree current for an encoder that only knows that one.
    // C: leave_text_tree
    pub(super) fn leave_text_tree(&mut self) {
        if self.st.tree != Tree::Fixed {
            if self.st.phase == Phase::Block {
                self.end_of_block(self.st.tree);
                self.st.phase = Phase::Eob;
            }
            self.st.tree = Tree::Fixed;
            self.debt_to_fixed();
        }
    }
}
