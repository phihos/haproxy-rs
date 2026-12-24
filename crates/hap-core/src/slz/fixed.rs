//! The encoder with the fixed huffman tree of RFC 1951.

use super::block::{CREDIT, Emitter, MAX_DEBT, SWITCH_COST, len_code};
use super::matcher::{MAX_MATCH, Refs, WORD, common_prefix, common_suffix, read_word};
use super::tables::{DIST_TSAVE, FH_DIST, LEN_TSAVE};
use super::{Phase, Tree};

/// Matches are only grown backwards when their source starts that far.
const BACKWARD_FROM: usize = 8;

impl Emitter<'_> {
    /// Encodes `input` from `*pos` on. `LEVEL` sets the literal skip and the
    /// debt accounting, `BACK` is how far a match may grow backwards, and
    /// `AUTO` whether the text tree may be chosen. Returns true when the text
    /// tree is to continue from `*pos`.
    // C: _slz_rfc1951_encode, the fixed tree's part
    pub(super) fn fixed<const LEVEL: u8, const BACK: usize, const AUTO: bool>(
        &mut self,
        refs: &mut Refs,
        input: &[u8],
        pos: &mut usize,
        more: bool,
    ) -> bool {
        let ilen = input.len();
        let mut at = *pos;
        // literals before `at` not sent yet
        let mut plit = 0usize;
        let mut bal = u32::from(self.st.debt);

        while ilen - at >= WORD {
            let word = read_word(input, at);
            let matched = refs.replace(word, at).and_then(|last| {
                let rem = ilen - at;
                let max = rem.min(MAX_MATCH) - WORD;
                let mlen =
                    WORD + common_prefix(&input[at + WORD..][..max], &input[last + WORD..][..max]);
                // a short match is not worth splitting a stored block
                if bal >= SWITCH_COST + CREDIT && mlen < 6 {
                    return None;
                }
                let code = len_code::<false>(mlen);
                let dist = FH_DIST[at - last - 1];
                // in stored mode the reference also pays for the return
                if bal >= MAX_DEBT + CREDIT
                    && (dist & 0x1f) + code.0 + SWITCH_COST > 8 * mlen as u32
                {
                    return None;
                }
                Some((last, mlen, code, dist))
            });

            let Some((last, mut mlen, mut code, dist)) = matched else {
                plit += 1;
                if LEVEL >= 3 {
                    bal += u32::from(word as u8 >= 144);
                }
                at += 1;
                // Incompressible data: take what follows as literals without
                // looking, further and further. `bal` is raised so that they
                // can only leave as a stored block.
                if LEVEL <= 2 && plit & 63 == 0 {
                    let rem = ilen - at;
                    let mut skip = (plit - 64).min(8128).min(rem);
                    if LEVEL == 2 && skip >= 64 {
                        let chunks = skip / 64;
                        let from = at;
                        skip %= 64;
                        if !refs.probe_skipped(input, &mut at, chunks) {
                            skip = 0;
                        }
                        plit += at - from;
                    }
                    at += skip;
                    plit += skip;
                    bal = bal.wrapping_add(MAX_DEBT + CREDIT);
                } else if LEVEL == 3 && plit & 2047 == 0 {
                    let rem = ilen - at;
                    let mut skip = (2 * (plit & !2047) - 4096).min(28672).min(rem);
                    if skip >= 64 {
                        let chunks = skip / 64;
                        let from = at;
                        skip %= 64;
                        if !refs.probe_skipped(input, &mut at, chunks) {
                            skip = 0;
                        }
                        plit += at - from;
                    }
                    at += skip;
                    plit += skip;
                    bal = bal.wrapping_add(MAX_DEBT + CREDIT);
                }
                continue;
            };

            // Pending literals may match too, after a hash collision.
            if BACK > 0 && plit != 0 && last >= BACKWARD_FROM {
                let max = plit.min(8).min(MAX_MATCH - mlen).min(BACK);
                let back = common_suffix(&input[..at], &input[..last], max);
                if back > 0 {
                    at -= back;
                    plit -= back;
                    mlen += back;
                    code = len_code::<false>(mlen);
                }
            }

            if plit != 0 {
                let lit = &input[at - plit..at];
                if bal >= SWITCH_COST + CREDIT {
                    self.stored::<AUTO>(lit, true);
                    bal = u32::from(self.st.debt);
                } else {
                    if LEVEL <= 2 {
                        // as if all of them took 9 bits
                        bal += plit as u32;
                    }
                    self.huffman::<false, AUTO>(lit, true);
                }
                plit = 0;
            }

            if self.st.phase == Phase::Eob {
                self.st.phase = Phase::Block;
                self.open_block(false, Tree::Fixed);
                bal = u32::from(self.st.debt) + SWITCH_COST;
            }
            self.reference(code, dist);

            if AUTO && LEVEL >= 2 {
                let slot = ((dist >> 5) & 31) as usize;
                self.account(
                    i32::from(LEN_TSAVE[mlen]) + i32::from(DIST_TSAVE[slot]),
                    Tree::Fixed,
                );
            }

            let used = bal + code.0 + (dist & 0x1f);
            bal = used.saturating_sub(8 * mlen as u32);
            self.st.debt = bal as u16;

            at += mlen;
            if AUTO && self.st.tree_switch {
                *pos = at;
                return true;
            }
            if ilen - at < WORD {
                break;
            }
            for back in [3, 2, 1] {
                refs.insert(input, at - mlen + back);
            }
        }

        // the last 1 to 3 bytes
        let rem = ilen - at;
        plit += rem;
        bal += input[at..]
            .iter()
            .map(|&b| u32::from(b >= 144))
            .sum::<u32>();
        at = ilen;
        if plit != 0 {
            self.last_literals::<AUTO>(&input[at - plit..], bal, more);
        }
        *pos = at;
        false
    }
}
