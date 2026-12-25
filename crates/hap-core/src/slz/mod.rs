//! SLZ, the stateless deflate compressor behind `compression algo`: raw
//! deflate (RFC 1951), zlib (RFC 1950) and gzip (RFC 1952), with exactly the
//! bytes of libslz 1.4 as HAProxy builds it on 64-bit little-endian machines.
//!
//! Levels: 0 stores; 1 uses the fixed huffman tree; from 2 on the encoder
//! chooses between that tree and one trained on web contents, and searches
//! harder at 3 and at 4 and above. A call only refers to its own input, unless
//! the stream is one of events, which keeps a short history.
//!
//! Every call appends to the output, at most the input's length plus
//! [`max_overhead`], plus the header on the first call. Calls take any split
//! of the data. `flush` makes all of it decodable, `finish` ends the stream.

mod block;
pub(crate) mod checksum;
mod event;
mod fixed;
mod matcher;
mod tables;
#[cfg(test)]
mod tests;
mod text;
mod writer;

use block::{CREDIT, Emitter, TEXT_CREDIT};
use matcher::Refs;
use writer::Writer;

/// The container of the deflate data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// RFC 1952, `gzip`.
    Gzip,
    /// RFC 1950, HAProxy's `deflate`.
    Zlib,
    /// RFC 1951, HAProxy's `raw-deflate`.
    Deflate,
}

/// A hint about the data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    Generic,
    /// Mostly text: levels 1 and 2 work as level 3 and start with the text
    /// tree.
    Text,
    /// Small events flushed one at a time (SSE, logs).
    Event,
}

/// The highest level a stream takes.
pub const MAX_LEVEL: u8 = 15;

const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0x04, 0x03];
const ZLIB_HEADER: [u8; 2] = [0x78, 0x01];

/// How much longer than `len` input bytes the output of one call to
/// [`Stream::encode`] can be, the header not included.
// C: SLZ_MAX_OVERHEAD
pub const fn max_overhead(len: usize) -> usize {
    5 * len.div_ceil(65535) + 2 + 5 + 40
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The header is not sent yet.
    Init,
    /// Between two blocks.
    Eob,
    /// Inside a huffman block.
    Block,
    /// Inside the last huffman block.
    Last,
    /// The last block is complete.
    Done,
    /// The trailer is sent.
    End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tree {
    Fixed,
    Text,
}

/// What the encoders carry from one call to the next.
struct State {
    phase: Phase,
    /// The tree of the current block.
    tree: Tree,
    debt: u16,
    text_debt: u16,
    /// Bits the other tree would have saved.
    tree_save: i32,
    /// Whether to change the tree at the next opportunity.
    tree_switch: bool,
}

/// One compressed stream.
pub struct Stream {
    state: State,
    format: Format,
    level: u8,
    content_type: ContentType,
    ring: Option<Box<event::Ring>>,
    /// The CRC-32 of gzip or the Adler-32 of zlib.
    checksum: u32,
    /// Input length, modulo 2^32.
    length: u32,
    /// The bits of an unfinished byte, and their number.
    pending: (u8, u32),
}

impl Stream {
    /// A new stream. Levels above [`MAX_LEVEL`] are taken as that.
    // C: slz_rfc1951_init, slz_rfc1952_init, slz_rfc1950_init
    pub fn new(format: Format, level: u8) -> Self {
        let level = level.min(MAX_LEVEL);
        let (phase, checksum) = match format {
            Format::Gzip => (Phase::Init, 0),
            Format::Zlib => (Phase::Init, 1),
            Format::Deflate => (Phase::Eob, 0),
        };
        Self {
            state: State {
                phase,
                tree: if level >= 2 { Tree::Text } else { Tree::Fixed },
                debt: CREDIT as u16,
                text_debt: TEXT_CREDIT,
                tree_save: 0,
                tree_switch: false,
            },
            format,
            level,
            content_type: ContentType::Generic,
            ring: None,
            checksum,
            length: 0,
            pending: (0, 0),
        }
    }

    /// Changes the level between two calls, as HAProxy does under load.
    pub fn set_level(&mut self, level: u8) {
        self.level = level.min(MAX_LEVEL);
    }

    /// Sets the hint about the data. Returns false, changing nothing, once a
    /// block is open.
    // C: slz_set_content_type
    pub fn set_content_type(&mut self, content_type: ContentType) -> bool {
        if matches!(self.state.phase, Phase::Block | Phase::Last) {
            return false;
        }
        self.content_type = content_type;
        let text = self.level >= 2 || (self.level > 0 && content_type == ContentType::Text);
        self.state.tree = if text { Tree::Text } else { Tree::Fixed };
        true
    }

    /// Gives the stream the history that [`ContentType::Event`] needs, about
    /// 4 kB. Without it that hint changes nothing.
    pub fn keep_history(&mut self) {
        self.ring = Some(event::Ring::new());
    }

    /// Compresses `input`, appending to `out`. `more` says that data follows;
    /// HAProxy always says so and ends the stream with `finish`.
    // C: slz_rfc1951_encode, slz_rfc1952_encode, slz_rfc1950_encode
    pub fn encode(&mut self, input: &[u8], out: &mut Vec<u8>, more: bool) {
        out.reserve(input.len() + max_overhead(input.len()) + GZIP_HEADER.len());
        self.header(out);
        match self.format {
            Format::Gzip => self.checksum = checksum::crc32(self.checksum, input),
            Format::Zlib => self.checksum = checksum::adler32(self.checksum, input),
            Format::Deflate => {}
        }

        let level = match self.content_type {
            ContentType::Text if self.level > 0 => self.level.max(3),
            _ => self.level,
        };
        let mut e = Emitter {
            st: &mut self.state,
            w: Writer::new(out, self.pending.0, self.pending.1),
        };
        match (&mut self.ring, self.content_type) {
            (Some(ring), ContentType::Event) if level > 0 => {
                e.events(ring, input, self.length, more);
            }
            _ => match level {
                0 => {
                    e.leave_text_tree();
                    if !input.is_empty() {
                        e.stored::<false>(input, more);
                    }
                }
                1 => {
                    e.leave_text_tree();
                    e.fixed::<1, 1, false>(&mut Refs::new(), input, &mut 0, more);
                }
                2 => e.automatic::<1, 1>(input, more),
                3 => e.automatic::<2, 1>(input, more),
                _ => e.automatic::<3, 8>(input, more),
            },
        }
        e.w.drain();
        self.pending = e.w.rest();
        self.length = self.length.wrapping_add(input.len() as u32);
    }

    /// Makes everything passed so far decodable from the output, with as few
    /// bits as possible: up to 7 of them may stay queued.
    // C: slz_rfc1951_flush and its gzip and zlib forms
    pub fn flush(&mut self, out: &mut Vec<u8>) {
        self.header(out);
        let mut e = Emitter {
            st: &mut self.state,
            w: Writer::new(out, self.pending.0, self.pending.1),
        };
        if e.w.unaligned() != 0 {
            match e.st.phase {
                Phase::Block => {
                    e.end_of_block(e.st.tree);
                    e.st.phase = Phase::Eob;
                }
                Phase::Last => {
                    e.end_of_block(e.st.tree);
                    e.st.phase = Phase::Done;
                    e.w.align();
                }
                Phase::Done | Phase::End => e.w.align(),
                Phase::Init | Phase::Eob => {
                    // an empty fixed block, the cheapest one
                    e.open_block(false, Tree::Fixed);
                    e.end_of_block(Tree::Fixed);
                }
            }
        }
        e.w.drain();
        self.pending = e.w.rest();
    }

    /// Ends the stream: the last block and the trailer of the format.
    // C: slz_rfc1951_finish and its gzip and zlib forms
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.header(out);
        let mut e = Emitter {
            st: &mut self.state,
            w: Writer::new(out, self.pending.0, self.pending.1),
        };
        if matches!(e.st.phase, Phase::Block | Phase::Last) {
            e.st.phase = if e.st.phase == Phase::Last {
                Phase::Done
            } else {
                Phase::Eob
            };
            e.end_of_block(e.st.tree);
        }
        if e.st.phase != Phase::Done {
            e.open_block(true, Tree::Fixed);
            e.end_of_block(Tree::Fixed);
            e.st.phase = Phase::Done;
        }
        e.w.align();
        self.pending = e.w.rest();

        match self.format {
            Format::Gzip => {
                out.extend_from_slice(&self.checksum.to_le_bytes());
                out.extend_from_slice(&self.length.to_le_bytes());
                self.state.phase = Phase::End;
            }
            Format::Zlib => {
                out.extend_from_slice(&self.checksum.to_be_bytes());
                self.state.phase = Phase::End;
            }
            Format::Deflate => {}
        }
    }

    fn header(&mut self, out: &mut Vec<u8>) {
        if self.state.phase == Phase::Init {
            match self.format {
                Format::Gzip => out.extend_from_slice(&GZIP_HEADER),
                Format::Zlib => out.extend_from_slice(&ZLIB_HEADER),
                Format::Deflate => {}
            }
            self.state.phase = Phase::Eob;
        }
    }
}

impl Emitter<'_> {
    /// Encodes with the tree chosen on the fly.
    fn automatic<const LEVEL: u8, const BACK: usize>(&mut self, input: &[u8], more: bool) {
        let refs = &mut Refs::new();
        // only the savings of this call may pay for its text blocks
        self.st.text_debt = self.st.text_debt.max(TEXT_CREDIT);
        if self.st.tree_switch {
            // requested by the last literals of the call before
            if self.st.phase == Phase::Block {
                self.end_of_block(self.st.tree);
                self.st.phase = Phase::Eob;
            }
            if self.st.phase == Phase::Eob {
                let other = match self.st.tree {
                    Tree::Fixed => Tree::Text,
                    Tree::Text => Tree::Fixed,
                };
                self.switch_tree(other);
            }
            self.st.tree_switch = false;
            self.st.tree_save = 0;
        }

        let mut pos = 0;
        loop {
            let switch = match self.st.tree {
                Tree::Fixed => self.fixed::<LEVEL, BACK, true>(refs, input, &mut pos, more),
                Tree::Text => self.text(refs, input, &mut pos, more),
            };
            if !switch {
                break;
            }
            self.switch_tree(match self.st.tree {
                Tree::Fixed => Tree::Text,
                Tree::Text => Tree::Fixed,
            });
        }
    }
}
