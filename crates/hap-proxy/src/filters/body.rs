//! The body of one direction which is in front of the filters: the data, and the trailers behind it. Positions
//! are bytes as HTX counts them, so that a trailer field is as long as its name and value.

use hap_http::message::{BLOCK_OVERHEAD, Block, Full, Message};

#[derive(Debug, Default)]
pub(crate) struct Body {
    data: Vec<u8>,
    /// Where another data block starts in it, which a chunked message shows. Text put behind the data gets
    /// a block of its own (`htx_add_last_data`).
    cuts: Vec<usize>,
    trailers: Vec<Block>,
    /// Nothing more comes (`HTX_FL_EOM`).
    pub ended: bool,
    /// What was passed on stopped within the trailer fields, where C's HTTP/1 multiplexer fails on them:
    /// it takes all of the section or none (`h1_make_trailers`).
    pub torn: bool,
    /// The trailer section went out before all of it was passed on: the end of the message is then not
    /// told, as in C.
    pub unending: bool,
    /// The bytes by which C has then written more than the filters had passed on: they see that much once
    /// more, with nothing behind it.
    pub lost: usize,
    /// A filter has removed all there was of a message which had ended: C's buffer keeps a block of one
    /// byte then to carry the end, which the byte counts see. C: htx_set_eom
    pub emptied: bool,
    /// The data which is passed on next goes on in the block of what was passed on before: a write which
    /// takes both shows one block then, and two otherwise.
    pub resumes: bool,
}

fn size(block: &Block) -> usize {
    block.size() - BLOCK_OVERHEAD
}

impl Body {
    pub fn len(&self) -> usize {
        self.data.len() + self.trailers.iter().map(size).sum::<usize>() + self.lost
    }

    pub fn push_data(&mut self, data: Vec<u8>) {
        if self.data.is_empty() {
            self.data = data;
        } else if !data.is_empty() {
            // What comes while some is held stays a block of its own, as in C's channel.
            self.cuts.push(self.data.len());
            self.data.extend_from_slice(&data);
        }
    }

    pub fn push_trailer(&mut self, block: Block) {
        self.trailers.push(block);
    }

    /// The data between the positions `from` and `to`.
    pub fn data(&self, from: usize, to: usize) -> &[u8] {
        let from = from.min(self.data.len());
        &self.data[from..to.clamp(from, self.data.len())]
    }

    pub fn data_len(&self) -> usize {
        self.data.len()
    }

    /// Replaces the data between `from` and `to`, which lie in one block, by `with`. The block stays one of its
    /// own, and goes if nothing is left of it. C: htx_replace_blk_value, htx_remove_blk
    pub fn replace(&mut self, from: usize, to: usize, with: &[u8]) {
        for cut in &mut self.cuts {
            if *cut >= to {
                *cut = *cut + with.len() - (to - from);
            }
        }
        self.data.splice(from..to, with.iter().copied());
        let len = self.data.len();
        self.cuts.retain(|&cut| cut > 0 && cut < len);
        self.cuts.dedup();
    }

    /// What a filter does to the data between `from` and `to` which only reads it: C's blocks are
    /// one where it replaced them by what they held (`htx_replace_blk_value`). The same as
    /// [`Body::splice`] with the data which is there, without moving it.
    pub fn handed_back(&mut self, from: usize, to: usize) {
        let to = to.min(self.data.len());
        if from < to {
            self.cuts.retain(|&cut| cut <= from || cut > to);
        }
    }

    /// Replaces the data between `from` and `to`, or puts `insert` behind it if `from` is not inside it.
    pub fn splice(&mut self, from: usize, to: usize, insert: &[u8]) {
        let len = self.data.len();
        let from = from.min(len);
        let to = to.clamp(from, len);
        if from == len && len > 0 && !insert.is_empty() {
            self.cuts.push(len);
        }
        self.cuts.retain(|&cut| cut <= from || cut > to);
        for cut in &mut self.cuts {
            if *cut > to {
                *cut = *cut + insert.len() - (to - from);
            }
        }
        self.data.splice(from..to, insert.iter().copied());
        // Put where there is nothing, it is a block of its own.
        self.resumes &= !(len == 0 && !insert.is_empty());
    }

    /// The data between the positions `from` and `to`, block by block.
    pub fn blocks(&self, from: usize, to: usize) -> impl Iterator<Item = &[u8]> {
        let ends = self.cuts.iter().copied().chain([self.data.len()]);
        let mut start = 0;
        ends.filter_map(move |end| {
            let block = (from.max(start), to.min(end));
            start = end;
            (block.0 < block.1).then(|| &self.data[block.0..block.1])
        })
    }

    /// The trailer blocks which start at or behind the position `from` and before `to`.
    pub fn trailers(&self, from: usize, to: usize) -> impl Iterator<Item = &Block> {
        let mut at = self.data.len();
        self.trailers.iter().filter(move |block| {
            let start = at;
            at += size(block);
            start >= from && start < to
        })
    }

    /// Moves what is before the position `upto` into `out`, and says how much that was. A trailer block
    /// goes once all of it is passed. `waiting` counts what was passed before and is part of the same
    /// write (see [`super::sends::Sends`]). A `multiplexed` peer is sent the whole trailer section with
    /// the first of it, whatever the count: C: h2s_make_trailers, h3_resp_trailers_send
    pub fn forward(
        &mut self,
        upto: usize,
        (waiting, multiplexed): (usize, bool),
        out: &mut Message,
    ) -> Result<usize, Full> {
        if self.data.is_empty() && self.trailers.is_empty() {
            let gone = upto.min(self.lost);
            self.lost -= gone;
            // A multiplexed peer has the whole section, which a write meets with all of it passed on.
            self.unending &= !multiplexed || self.lost > 0;
            return Ok(gone);
        }
        let mut gone = upto.min(self.data.len());
        if gone > 0 {
            let rest = self.data.split_off(gone);
            let mut data = std::mem::replace(&mut self.data, rest);
            let mut taken = 0;
            for &cut in self.cuts.iter().filter(|&&cut| cut < gone) {
                let rest = data.split_off(cut - taken);
                out.push(Block::Data(std::mem::replace(&mut data, rest)))?;
                taken = cut;
            }
            out.push(Block::Data(data))?;
            self.resumes = !self.cuts.contains(&gone);
            self.cuts.retain(|&cut| cut > gone);
            for cut in &mut self.cuts {
                *cut -= gone;
            }
        }
        if !self.data.is_empty() {
            return Ok(gone);
        }
        // Nothing of the trailer section has been passed.
        if upto == gone {
            return Ok(gone);
        }
        // C's HTTP/1 multiplexer counts the whole of what it was given to write against the fields, the data
        // in front of them included, and takes the end of the section with the last one which fits.
        // C: h1_snd_buf, h1_make_trailers
        let mut left = upto + waiting;
        let mut whole = 0;
        for block in &self.trailers {
            if !multiplexed && matches!(block, Block::Trailer(_)) {
                let Some(rest) = left.checked_sub(size(block)) else {
                    break;
                };
                left = rest;
            }
            gone += size(block);
            whole += 1;
        }
        let end = self.trailers[..whole].last();
        self.unending = matches!(end, Some(Block::EndOfTrailers)) && gone > upto;
        if self.unending {
            self.lost = gone - upto;
        }
        for block in self.trailers.drain(..whole) {
            out.push(block)?;
        }
        self.torn = !self.trailers.is_empty();
        Ok(gone)
    }
}

#[cfg(test)]
mod tests {
    use hap_http::message::Field;

    use super::*;

    fn body() -> Body {
        let mut body = Body::default();
        body.push_data(b"hello".to_vec());
        body.push_trailer(Block::Trailer(Field {
            name: b"x".into(),
            value: b"1".into(),
        }));
        body.push_trailer(Block::EndOfTrailers);
        body
    }

    fn sent(out: &Message) -> Vec<Block> {
        out.blocks().cloned().collect()
    }

    #[test]
    fn the_data_of_the_same_write_counts_for_the_trailer_fields() {
        // The field is 2 bytes: what is passed of it does not matter where the data before it was as long.
        for upto in [6, 7, 8] {
            let mut body = body();
            let mut out = Message::new(100);
            assert!(body.forward(upto, (0, false), &mut out).is_ok());
            assert!(!body.torn && body.len() == body.lost, "{upto}");
            assert_eq!(sent(&out).len(), 3, "{upto}");
        }
    }

    #[test]
    fn a_field_which_a_write_is_too_short_for_is_torn() {
        let mut torn = body();
        assert!(torn.forward(5, (0, false), &mut Message::new(100)).is_ok());
        assert!(!torn.torn);
        assert!(torn.forward(1, (0, false), &mut Message::new(100)).is_ok());
        assert!(torn.torn);
        // The rest of the field, passed later, mends it.
        assert!(torn.forward(2, (0, false), &mut Message::new(100)).is_ok());
        assert!(!torn.torn && torn.len() == torn.lost);
    }

    #[test]
    fn a_section_which_goes_out_early_is_not_told_as_the_end() {
        // All of the data and two bytes of the field: the whole section goes.
        let mut body = body();
        assert_eq!(body.forward(7, (0, false), &mut Message::new(100)), Ok(8));
        assert!(body.unending);
        // What was written past what was passed is seen once more.
        assert_eq!(body.len(), 1);
        assert_eq!(body.forward(3, (0, false), &mut Message::new(100)), Ok(1));
        assert_eq!(body.len(), 0);
        let mut body = self::body();
        assert_eq!(body.forward(8, (0, false), &mut Message::new(100)), Ok(8));
        assert!(!body.unending);
    }

    #[test]
    fn a_multiplexed_peer_is_sent_the_whole_section_with_the_first_of_it() {
        let mut body = body();
        assert_eq!(body.forward(6, (0, true), &mut Message::new(100)), Ok(8));
        assert!(body.unending && !body.torn);
    }

    #[test]
    fn forwards_a_prefix() {
        let mut body = body();
        assert_eq!(body.len(), 8);
        let mut out = Message::new(1000);
        assert_eq!(body.forward(2, (0, false), &mut out), Ok(2));
        assert_eq!(sent(&out), [Block::Data(b"he".to_vec())]);
        assert_eq!(body.data(0, 10), b"llo");
        // A write which is as long as the fields takes them.
        let mut out = Message::new(1000);
        assert_eq!(body.forward(4, (0, false), &mut out), Ok(6));
        assert_eq!(body.len(), body.lost);
    }

    #[test]
    fn text_behind_the_data_is_a_block_of_its_own() {
        let mut body = Body::default();
        body.push_data(b"abc".to_vec());
        body.splice(3, 3, b"end");
        body.splice(0, 0, b"<");
        let mut out = Message::new(1000);
        assert_eq!(body.forward(6, (0, false), &mut out), Ok(6));
        assert_eq!(
            sent(&out),
            [Block::Data(b"<abc".to_vec()), Block::Data(b"en".to_vec())]
        );
        assert_eq!(body.data(0, 100), b"d");
    }

    #[test]
    fn what_stops_within_a_block_is_resumed() {
        let mut body = Body::default();
        body.push_data(b"abcd".to_vec());
        body.splice(4, 4, b"ef");
        let mut out = Message::new(1000);
        assert_eq!(body.forward(2, (0, false), &mut out), Ok(2));
        assert!(body.resumes);
        assert_eq!(body.forward(2, (0, false), &mut out), Ok(2));
        assert!(!body.resumes);
        assert_eq!(body.forward(2, (0, false), &mut out), Ok(2));
        body.splice(0, 0, b"g");
        assert!(!body.resumes);
    }

    #[test]
    fn walks_blocks() {
        let mut body = body();
        body.splice(5, 5, b"!!");
        let blocks: Vec<&[u8]> = body.blocks(1, 100).collect();
        assert_eq!(blocks, [&b"ello"[..], b"!!"]);
    }

    #[test]
    fn a_replaced_block_stays_one() {
        let mut body = Body::default();
        body.push_data(b"abc".to_vec());
        body.push_data(b"de".to_vec());
        body.push_data(b"f".to_vec());
        let blocks =
            |body: &Body| -> Vec<Vec<u8>> { body.blocks(0, 100).map(<[u8]>::to_vec).collect() };
        body.replace(0, 3, b"ABCD");
        assert_eq!(blocks(&body), [&b"ABCD"[..], b"de", b"f"]);
        body.replace(4, 6, b"");
        assert_eq!(blocks(&body), [&b"ABCD"[..], b"f"]);
        body.replace(1, 4, b"x");
        assert_eq!(blocks(&body), [&b"Ax"[..], b"f"]);
        body.replace(2, 3, b"");
        body.replace(0, 2, b"");
        assert!(blocks(&body).is_empty());
    }

    #[test]
    fn splices_data_only() {
        let mut body = body();
        body.splice(5, 5, b"!");
        assert_eq!(body.data(0, 100), b"hello!");
        body.splice(0, 2, b"HE");
        body.splice(20, 30, b"?");
        assert_eq!(body.data(0, 100), b"HEllo!?");
        assert_eq!(body.trailers(0, 100).count(), 2);
        assert_eq!(body.trailers(0, 7).count(), 0);
    }

    #[test]
    fn reading_leaves_the_blocks_which_replacing_by_the_same_does() {
        for (from, to) in [(0, 6), (0, 2), (1, 4), (2, 3), (3, 6), (2, 2)] {
            let mut read = Body::default();
            let mut replaced = Body::default();
            for body in [&mut read, &mut replaced] {
                body.push_data(b"ab".to_vec());
                body.push_data(b"cd".to_vec());
                body.push_data(b"ef".to_vec());
            }
            read.handed_back(from, to);
            if from < to {
                let same = replaced.data(from, to).to_vec();
                replaced.splice(from, to, &same);
            }
            let blocks = |b: &Body| b.blocks(0, 6).map(<[u8]>::to_vec).collect::<Vec<_>>();
            assert_eq!(blocks(&read), blocks(&replaced), "{from} {to}");
        }
    }
}
