//! The encoder with the tree trained on web contents. It has no literal skip,
//! and charges every literal the bits it costs beyond 8.

use super::block::{
    Emitter, LITERAL_RUN, TEXT_MAX_DEBT, TEXT_OPEN_COST, TEXT_STORED_COST, TEXT_SWITCH_COST,
    len_code, text_literal,
};
use super::matcher::{MAX_MATCH, Refs, WORD, common_prefix, common_suffix, read_word};
use super::tables::{TEXT_DIST, TEXT_EOB_BITS};
use super::{Phase, Tree};

/// References that cannot pay for a block yet are recorded, not turned into
/// literals: their savings count when the block is opened.
const MAX_DEFERRED: usize = 32;

#[derive(Clone, Copy, Default)]
struct Deferred {
    code: (u32, u32),
    dist: u32,
    /// Literals since the reference before.
    lits: usize,
    len: usize,
}

struct Pending {
    /// Bytes before the current position not sent yet.
    len: usize,
    /// Bits they cost beyond 8 each, negative for text.
    excess: i32,
    refs: [Deferred; MAX_DEFERRED],
    count: usize,
    /// `len` after the last recorded reference.
    covered: usize,
}

/// What a byte costs beyond 8 bits as a literal.
#[inline]
fn excess(byte: u8) -> i32 {
    text_literal(byte).0 as i32 - 8
}

impl Emitter<'_> {
    /// Whether literals that cost `excess` bits more than 8 each must leave as
    /// a stored block.
    // C: text_lit_stored
    #[inline]
    fn text_stored(&self, excess: i32) -> bool {
        excess >= TEXT_STORED_COST
            && (self.st.phase == Phase::Eob
                || excess >= TEXT_SWITCH_COST
                || i32::from(self.st.text_debt) + excess >= TEXT_MAX_DEBT)
    }

    fn add_text_debt(&mut self, excess: i32) {
        let debt = i32::from(self.st.text_debt).wrapping_add(excess);
        self.st.text_debt = debt.max(0) as u16;
    }

    /// Sends the pending bytes `lit` in a text block, as literals but for the
    /// recorded references, opening the block if needed.
    // C: text_replay
    fn replay(&mut self, mut lit: &[u8], refs: &[Deferred], more: bool) {
        if self.st.phase == Phase::Eob {
            self.st.phase = if more { Phase::Block } else { Phase::Last };
            self.open_block(!more, Tree::Text);
        }
        for r in refs {
            let (before, after) = lit.split_at(r.lits);
            self.text_literals(before);
            self.reference(r.code, r.dist);
            lit = &after[r.len..];
        }
        self.text_literals(lit);
    }

    /// Encodes `input` from `*pos` on. Returns true when the fixed tree is to
    /// continue from `*pos`.
    // C: _slz_rfc1951_encode, the text tree's part
    pub(super) fn text(
        &mut self,
        refs: &mut Refs,
        input: &[u8],
        pos: &mut usize,
        more: bool,
    ) -> bool {
        let ilen = input.len();
        let mut at = *pos;
        let mut p = Pending {
            len: 0,
            excess: 0,
            refs: [Deferred::default(); MAX_DEFERRED],
            count: 0,
            covered: 0,
        };

        while ilen - at >= WORD {
            let word = read_word(input, at);
            let matched = refs.replace(word, at).and_then(|last| {
                let max = (ilen - at).min(MAX_MATCH) - WORD;
                let mlen =
                    WORD + common_prefix(&input[at + WORD..][..max], &input[last + WORD..][..max]);
                if self.text_stored(p.excess) && mlen < 6 {
                    return None;
                }
                let code = len_code::<true>(mlen);
                let dist = TEXT_DIST[at - last - 1];
                // the decision is for the literals and the reference together
                let bits = ((dist & 0x1f) + code.0) as i32;
                let mut cost = bits.wrapping_add(p.excess) - 8 * mlen as i32;
                let stored = self.text_stored(p.excess);
                if self.st.phase != Phase::Eob && !stored {
                    if cost > 0 && i32::from(self.st.text_debt) + cost >= TEXT_MAX_DEBT {
                        return None;
                    }
                } else {
                    // the reference (re)opens the block
                    if stored {
                        cost -= p.excess;
                    }
                    if i32::from(self.st.text_debt) + cost + TEXT_SWITCH_COST >= TEXT_MAX_DEBT {
                        if self.st.phase != Phase::Eob
                            || stored
                            || p.count >= MAX_DEFERRED
                            || p.len + mlen >= LITERAL_RUN
                            || p.len - p.covered > 0xffff
                        {
                            return None;
                        }
                        p.refs[p.count] = Deferred {
                            code,
                            dist,
                            lits: p.len - p.covered,
                            len: mlen,
                        };
                        p.count += 1;
                        p.excess = p.excess.wrapping_add(bits - 8 * mlen as i32);
                        p.len += mlen;
                        p.covered = p.len;
                        return Some((last, mlen, None));
                    }
                }
                Some((last, mlen, Some((code, dist, stored))))
            });

            let Some((last, mut mlen, send)) = matched else {
                p.len += 1;
                p.excess = p.excess.wrapping_add(excess(word as u8));
                at += 1;
                if p.len & 63 == 0 {
                    if p.len != LITERAL_RUN {
                        // binary data: the fixed tree takes it from the start
                        if p.excess >= p.len as i32 {
                            *pos = at - p.len;
                            return true;
                        }
                        continue;
                    }
                    self.stored_text(&input[at - p.len..at], true);
                    (p.len, p.excess, p.count, p.covered) = (0, 0, 0, 0);
                }
                continue;
            };

            if let Some((mut code, dist, stored)) = send {
                if p.len != p.covered && last >= 8 {
                    let max = (p.len - p.covered).min(8).min(MAX_MATCH - mlen).min(2);
                    let back = common_suffix(&input[..at], &input[..last], max);
                    if back > 0 {
                        at -= back;
                        p.len -= back;
                        mlen += back;
                        code = len_code::<true>(mlen);
                        // these literals are not sent after all
                        for &byte in &input[at..at + back] {
                            p.excess = p.excess.wrapping_sub(excess(byte));
                        }
                    }
                }

                if p.len != 0 {
                    let lit = &input[at - p.len..at];
                    if stored {
                        self.stored_text(lit, true);
                    } else {
                        if p.count != 0 {
                            self.replay(lit, &p.refs[..p.count], true);
                        } else {
                            self.huffman::<true, false>(lit, true);
                        }
                        self.add_text_debt(p.excess);
                    }
                    self.account(p.excess, Tree::Text);
                    (p.len, p.count, p.covered) = (0, 0, 0);
                }

                if self.st.phase == Phase::Eob {
                    self.st.phase = Phase::Block;
                    self.open_block(false, Tree::Text);
                }
                self.reference(code, dist);

                // the reference's savings repay the debt
                let used = u32::from(self.st.text_debt) + code.0 + (dist & 0x1f);
                self.st.text_debt = used.saturating_sub(8 * mlen as u32) as u16;
                p.excess = 0;

                if self.st.tree_switch {
                    *pos = at + mlen;
                    return true;
                }
            }

            at += mlen;
            if ilen - at < WORD {
                break;
            }
            for back in [3, 2, 1] {
                refs.insert(input, at - mlen + back);
            }
        }

        // the last 1 to 3 bytes
        for &byte in &input[at..] {
            p.len += 1;
            p.excess = p.excess.wrapping_add(excess(byte));
        }
        at = ilen;

        if p.len != 0 {
            let lit = &input[at - p.len..];
            let eob = self.st.phase == Phase::Eob;
            let open = TEXT_STORED_COST - TEXT_OPEN_COST;
            let cost = match (more, eob) {
                (true, true) => open,
                (true, false) => TEXT_SWITCH_COST,
                (false, true) => open - TEXT_EOB_BITS as i32,
                (false, false) => TEXT_STORED_COST - 10,
            };
            let reopen = if eob { TEXT_SWITCH_COST } else { 0 };
            if p.excess >= cost || i32::from(self.st.text_debt) + p.excess + reopen >= TEXT_MAX_DEBT
            {
                self.stored_text(lit, more);
            } else {
                if p.count != 0 {
                    self.replay(lit, &p.refs[..p.count], more);
                } else {
                    // an open block is kept, finish() will end the stream
                    let more = more || self.st.phase != Phase::Eob;
                    self.huffman::<true, false>(lit, more);
                }
                self.add_text_debt(p.excess);
            }
        }
        *pos = at;
        false
    }
}
