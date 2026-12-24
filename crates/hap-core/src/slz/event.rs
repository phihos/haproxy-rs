//! The encoder of streams of small events flushed one at a time. It keeps the
//! last bytes of the stream and a table of their words between the calls, and
//! only uses the fixed tree.

use super::block::{CREDIT, Emitter, LITERAL_RUN, MAX_DEBT, SWITCH_COST, len_code};
use super::matcher::{MAX_MATCH, WINDOW, WORD, common_prefix, common_suffix, hash, read_word};
use super::tables::FH_DIST;
use super::{Phase, Tree};

/// Size of the history, a power of 2.
const HIST: usize = 2048;
const HASH_BITS: u32 = 9;
/// Step between the positions of a match that are indexed.
const STEP: usize = 8;

/// The history of an event stream.
// C: struct slz_ring
pub(super) struct Ring {
    /// The low 16 bits of a position and a 16-bit tag of its word.
    refs: [u32; 1 << HASH_BITS],
    hist: [u8; HIST],
    /// Where the next byte goes in `hist`.
    head: usize,
    /// Bytes of history.
    len: usize,
    /// The stream position where the history ends.
    end: u32,
}

impl Ring {
    pub(super) fn new() -> Box<Self> {
        Box::new(Self {
            refs: [0; 1 << HASH_BITS],
            hist: [0; HIST],
            head: 0,
            len: 0,
            end: 0,
        })
    }

    #[inline]
    fn entry(pos: u32, word: u32) -> u32 {
        u32::from(pos as u16) | (Self::tag(word) << 16)
    }

    #[inline]
    fn tag(word: u32) -> u32 {
        (word ^ (word >> 16)) & 0xffff
    }

    #[inline]
    fn insert(&mut self, pos: u32, word: u32) {
        self.refs[hash::<HASH_BITS>(word)] = Self::entry(pos, word);
    }

    /// Indexes the last positions of the history, whose words needed bytes of
    /// the new input.
    fn index_tail(&mut self, hlen: usize, start: usize, base: u32, input: &[u8]) {
        for k in [3, 2, 1] {
            if hlen < k || input.len() < WORD - k {
                continue;
            }
            let mut word = [0; WORD];
            for (j, byte) in word.iter_mut().enumerate() {
                *byte = if j < k {
                    self.hist[(start + hlen - k + j) % HIST]
                } else {
                    input[j - k]
                };
            }
            self.insert(base.wrapping_sub(k as u32), u32::from_le_bytes(word));
        }
    }

    fn append(&mut self, input: &[u8], hlen: usize, end: u32) {
        if input.len() >= HIST {
            self.hist.copy_from_slice(&input[input.len() - HIST..]);
            self.head = 0;
            self.len = HIST;
        } else {
            let (first, second) = input.split_at(input.len().min(HIST - self.head));
            self.hist[self.head..][..first.len()].copy_from_slice(first);
            self.hist[..second.len()].copy_from_slice(second);
            self.head = (self.head + input.len()) % HIST;
            self.len = (hlen + input.len()).min(HIST);
        }
        self.end = end;
    }
}

/// The source of a candidate match, `offset` bytes after the oldest one of
/// the history: the bytes matching `input[pos..]`, at most `max`, and the
/// contiguous bytes before the source.
fn source<'a>(
    hist: &'a [u8; HIST],
    start: usize,
    hlen: usize,
    offset: usize,
    input: &'a [u8],
    pos: usize,
    max: usize,
) -> (usize, &'a [u8]) {
    let target = &input[pos..pos + max];
    if offset >= hlen {
        let from = offset - hlen;
        let len = common_prefix(target, &input[from..][..max]);
        return (len, &input[..from]);
    }
    // the source may run to the end of the ring, go on at its start, and
    // then into the input
    let at = (start + offset) % HIST;
    let mut left = hlen - offset;
    let before = &hist[at - offset.min(at)..at];
    let mut len = 0;
    let wrap = HIST - at;
    let mut from = at;
    if left > wrap {
        len = common_prefix(&target[..wrap.min(max)], &hist[at..][..wrap.min(max)]);
        if len != wrap || len >= max {
            return (len, before);
        }
        left -= wrap;
        from = 0;
    }
    let want = max - len;
    let first = want.min(left);
    let more = common_prefix(&target[len..][..first], &hist[from..][..first]);
    len += more;
    if more == left && want > left {
        let rest = want - left;
        len += common_prefix(&target[len..][..rest], &input[..rest]);
    }
    (len, before)
}

impl Emitter<'_> {
    // C: _slz_rfc1951_ev_encode
    pub(super) fn events(&mut self, ring: &mut Ring, input: &[u8], stream_pos: u32, more: bool) {
        let ilen = input.len();
        // the history is lost if data was passed without the ring
        let hlen = if ring.end == stream_pos { ring.len } else { 0 };
        let start = (ring.head + HIST - hlen) % HIST;
        let base = stream_pos;
        let oldest = base.wrapping_sub(hlen as u32);
        let mut pos = 0;
        let mut plit = 0;

        self.leave_text_tree();
        self.st.tree_switch = false;
        ring.index_tail(hlen, start, base, input);
        let mut bal = u32::from(self.st.debt);

        while ilen - pos >= WORD {
            let word = read_word(input, pos);
            let cur = base.wrapping_add(pos as u32);
            let slot = &mut ring.refs[hash::<HASH_BITS>(word)];
            let entry = *slot;
            *slot = Ring::entry(cur, word);

            let matched = (entry >> 16 == Ring::tag(word))
                .then_some(())
                .and_then(|()| {
                    // the most recent position with these 16 low bits
                    let back = u32::from((cur as u16).wrapping_sub(entry as u16));
                    let offset = cur.wrapping_sub(back).wrapping_sub(oldest) as usize;
                    if offset >= hlen + pos {
                        return None;
                    }
                    let dist = hlen + pos - offset;
                    if dist > WINDOW {
                        return None;
                    }
                    let max = (ilen - pos).min(MAX_MATCH);
                    let (mlen, before) = source(&ring.hist, start, hlen, offset, input, pos, max);
                    // this also checks the word
                    if mlen < WORD || (bal >= SWITCH_COST + CREDIT && mlen < 6) {
                        return None;
                    }
                    let code = len_code::<false>(mlen);
                    let dist = FH_DIST[dist - 1];
                    if bal >= MAX_DEBT + CREDIT
                        && (dist & 0x1f) + code.0 + SWITCH_COST > 8 * mlen as u32
                    {
                        return None;
                    }
                    Some((mlen, before, code, dist))
                });

            let Some((mut mlen, before, mut code, dist)) = matched else {
                bal += u32::from(word as u8 >= 144);
                plit += 1;
                pos += 1;
                if plit == LITERAL_RUN {
                    self.stored_run::<false>(&input[pos - plit..pos], true);
                    plit = 0;
                    bal = u32::from(self.st.debt) + MAX_DEBT + CREDIT;
                }
                continue;
            };

            if plit != 0 {
                let max = plit.min(8).min(MAX_MATCH - mlen).min(before.len());
                let back = common_suffix(&input[..pos], before, max);
                if back > 0 {
                    pos -= back;
                    plit -= back;
                    mlen += back;
                    code = len_code::<false>(mlen);
                }
            }

            if plit != 0 {
                let lit = &input[pos - plit..pos];
                if bal >= SWITCH_COST + CREDIT {
                    self.stored::<false>(lit, true);
                    bal = u32::from(self.st.debt);
                } else {
                    self.huffman::<false, false>(lit, true);
                }
                plit = 0;
            }

            if self.st.phase == Phase::Eob {
                self.st.phase = Phase::Block;
                self.open_block(false, Tree::Fixed);
                bal = u32::from(self.st.debt) + SWITCH_COST;
            }
            self.reference(code, dist);
            let used = bal + code.0 + (dist & 0x1f);
            bal = used.saturating_sub(8 * mlen as u32);
            self.st.debt = bal as u16;

            pos += mlen;

            // also at the end of the input, for the next calls; the words
            // that are not complete yet are indexed by the next one
            let end = pos.min(ilen.saturating_sub(WORD - 1));
            for i in (pos - mlen + 1..end).step_by(STEP) {
                ring.insert(base.wrapping_add(i as u32), read_word(input, i));
            }
        }

        let tail = &input[pos..];
        plit += tail.len();
        bal += tail.iter().map(|&b| u32::from(b >= 144)).sum::<u32>();
        if plit != 0 {
            self.last_literals::<false>(&input[ilen - plit..], bal, more);
        }
        ring.append(input, hlen, base.wrapping_add(ilen as u32));
    }
}
