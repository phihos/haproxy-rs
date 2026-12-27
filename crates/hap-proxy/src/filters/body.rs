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
}

fn size(block: &Block) -> usize {
    block.size() - BLOCK_OVERHEAD
}

impl Body {
    pub fn len(&self) -> usize {
        self.data.len() + self.trailers.iter().map(size).sum::<usize>()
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
    /// goes once all of it is passed.
    pub fn forward(&mut self, upto: usize, out: &mut Message) -> Result<usize, Full> {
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
            self.cuts.retain(|&cut| cut > gone);
            for cut in &mut self.cuts {
                *cut -= gone;
            }
        }
        if !self.data.is_empty() {
            return Ok(gone);
        }
        let mut left = upto - gone;
        let mut whole = 0;
        for block in &self.trailers {
            let Some(rest) = left.checked_sub(size(block)) else {
                break;
            };
            left = rest;
            gone += size(block);
            whole += 1;
        }
        for block in self.trailers.drain(..whole) {
            out.push(block)?;
        }
        if !self.trailers.iter().any(|b| matches!(b, Block::Trailer(_))) {
            self.torn = false;
        } else if whole > 0 || left > 0 {
            self.torn = true;
        }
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
            name: b"x".to_vec(),
            value: b"1".to_vec(),
        }));
        body.push_trailer(Block::EndOfTrailers);
        body
    }

    fn sent(out: &Message) -> Vec<Block> {
        out.blocks().cloned().collect()
    }

    #[test]
    fn a_prefix_which_ends_within_the_trailer_fields_is_torn() {
        for (upto, torn) in [(5, false), (6, true), (7, false)] {
            let mut body = body();
            assert!(body.forward(upto, &mut Message::new(100)).is_ok());
            assert_eq!(body.torn, torn, "{upto}");
        }
        // The rest of the field, passed later, mends it.
        let mut torn = body();
        assert!(torn.forward(6, &mut Message::new(100)).is_ok());
        assert!(torn.forward(2, &mut Message::new(100)).is_ok());
        assert!(!torn.torn);
    }

    #[test]
    fn forwards_a_prefix() {
        let mut body = body();
        assert_eq!(body.len(), 8);
        let mut out = Message::new(1000);
        assert_eq!(body.forward(2, &mut out), Ok(2));
        assert_eq!(sent(&out), [Block::Data(b"he".to_vec())]);
        assert_eq!(body.data(0, 10), b"llo");
        // Part of a trailer field stays until the rest of it is passed.
        let mut out = Message::new(1000);
        assert_eq!(body.forward(4, &mut out), Ok(3));
        assert_eq!(body.len(), 3);
    }

    #[test]
    fn text_behind_the_data_is_a_block_of_its_own() {
        let mut body = Body::default();
        body.push_data(b"abc".to_vec());
        body.splice(3, 3, b"end");
        body.splice(0, 0, b"<");
        let mut out = Message::new(1000);
        assert_eq!(body.forward(6, &mut out), Ok(6));
        assert_eq!(
            sent(&out),
            [Block::Data(b"<abc".to_vec()), Block::Data(b"en".to_vec())]
        );
        assert_eq!(body.data(0, 100), b"d");
    }

    #[test]
    fn walks_blocks() {
        let mut body = body();
        body.splice(5, 5, b"!!");
        let blocks: Vec<&[u8]> = body.blocks(1, 100).collect();
        assert_eq!(blocks, [&b"ello"[..], b"!!"]);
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
}
