//! Message bodies: by length, chunked or until close.
//! C: h1_htx.c: h1_parse_msg_data, h1_parse_msg_chunks; h1.h:
//! h1_parse_chunk_size, h1_parse_chunk_ext, h1_skip_chunk_crlf
//!
//! C parses runs of complete chunks with a faster function and everything else
//! with a general one. They differ in the position they report for an error and in
//! what fits in the output, and both differences are kept here.

use super::state::{MsgFlags, State};
use crate::chars::{is_ctl, is_spht, is_token};
use crate::message::{BLOCK_OVERHEAD, Message};

/// Progress through a body.
#[derive(Debug, Clone, Copy)]
pub(super) struct Body {
    pub state: State,
    /// Bytes left of the content length or of the chunk.
    pub curr_len: u64,
    /// All body bytes announced or seen.
    pub body_len: u64,
    /// The size line being read, at the front of the input.
    pub line: LineScan,
}

/// A chunk framing error at `position` in the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BadChunk {
    pub position: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum SizeLine {
    NeedMore,
    /// `size` is `None` when the size itself overflowed.
    Invalid {
        at: usize,
        size: Option<u64>,
    },
    Complete {
        size: u64,
        len: usize,
    },
}

/// The part of a size line `1*HEXDIG *( BWS ";" BWS name [ BWS "=" BWS value ] )
/// CRLF` the next byte belongs to.
#[derive(Debug, Clone, Copy, Default)]
enum Part {
    #[default]
    Size,
    /// Between extensions, after blanks or not. They may only precede a `;`.
    Between {
        blanks: bool,
    },
    NameStart,
    Name,
    AfterName,
    ValueStart,
    Token,
    Quoted,
    Escaped,
    Lf,
}

/// A size line read so far, so that one arriving in pieces is read once.
/// C: h1_parse_chunk_size, h1_parse_chunk_ext
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct LineScan {
    part: Part,
    at: usize,
    size: u64,
}

impl LineScan {
    /// Goes on reading `line`, which starts with what was read before.
    fn read(&mut self, line: &[u8]) -> SizeLine {
        use Part::{
            AfterName, Between, Escaped, Lf, Name, NameStart, Quoted, Size, Token, ValueStart,
        };
        const END: Part = Between { blanks: false };
        while let Some(&c) = line.get(self.at) {
            let control = is_ctl(c) && !is_spht(c);
            let next = match self.part {
                Size => match char::from(c).to_digit(16) {
                    Some(digit) => {
                        self.size = (self.size << 4) + u64::from(digit);
                        // 2^52 - 1 at most, for peers that use floats
                        if self.size & 0x00F0_0000_0000_0000 != 0 {
                            return SizeLine::Invalid {
                                at: self.at,
                                size: None,
                            };
                        }
                        Some(Size)
                    }
                    // the byte belongs to what follows the size
                    None if self.at > 0 => {
                        self.part = END;
                        continue;
                    }
                    None => None,
                },
                Between { blanks } => match c {
                    b'\r' if !blanks => Some(Lf),
                    b';' => Some(NameStart),
                    b' ' | b'\t' => Some(Between { blanks: true }),
                    _ => None,
                },
                NameStart if is_spht(c) => Some(NameStart),
                NameStart => is_token(c).then_some(Name),
                Name if is_token(c) => Some(Name),
                Name | AfterName if is_spht(c) => Some(AfterName),
                Name | AfterName if c == b'=' => Some(ValueStart),
                Name | AfterName => {
                    self.part = Between {
                        blanks: matches!(self.part, AfterName),
                    };
                    continue;
                }
                ValueStart if is_spht(c) => Some(ValueStart),
                ValueStart if c == b'"' => Some(Quoted),
                ValueStart => is_token(c).then_some(Token),
                Token if is_token(c) => Some(Token),
                Token => {
                    self.part = END;
                    continue;
                }
                Quoted | Escaped if control => None,
                Quoted if c == b'"' => Some(END),
                Quoted if c == b'\\' => Some(Escaped),
                Quoted | Escaped => Some(Quoted),
                Lf if c == b'\n' => {
                    return SizeLine::Complete {
                        size: self.size,
                        len: self.at + 1,
                    };
                }
                Lf => None,
            };
            let Some(next) = next else {
                return SizeLine::Invalid {
                    at: self.at,
                    size: Some(self.size),
                };
            };
            self.part = next;
            self.at += 1;
        }
        SizeLine::NeedMore
    }
}

impl Body {
    /// Moves up to `max` bytes of `data` into a data block, counting the block.
    /// C: h1_copy_msg_data
    fn copy(data: &[u8], out: &mut Message, max: &mut usize, tunnel: bool) -> usize {
        if *max <= BLOCK_OVERHEAD {
            return 0;
        }
        let count = data.len().min(*max - BLOCK_OVERHEAD);
        let used = out.used();
        let copied = out.push_data(&data[..count], tunnel);
        // Less is used than before where the message was packed to make room: that is room again.
        *max = max.saturating_add(used).saturating_sub(out.used());
        copied
    }

    /// Consumes what it can of `input` into `out`, which may grow by `max` bytes.
    /// Returns the number of bytes consumed.
    pub fn parse(
        &mut self,
        flags: MsgFlags,
        input: &[u8],
        out: &mut Message,
        mut max: usize,
    ) -> Result<usize, BadChunk> {
        if input.is_empty() {
            return Ok(0);
        }
        if flags.has(MsgFlags::CLEN) {
            let len = input
                .len()
                .min(usize::try_from(self.curr_len).unwrap_or(usize::MAX));
            let copied = Self::copy(&input[..len], out, &mut max, false);
            self.curr_len -= copied as u64;
            if self.curr_len == 0 {
                self.state = State::Done;
                out.set_eom();
            }
            Ok(copied)
        } else if flags.has(MsgFlags::CHNK) {
            self.parse_chunks(input, out, max)
        } else if flags.has(MsgFlags::XFER_LEN) {
            self.state = State::Done;
            out.set_eom();
            Ok(0)
        } else {
            let copied = Self::copy(input, out, &mut max, self.state == State::Tunnel);
            self.body_len += copied as u64;
            Ok(copied)
        }
    }

    fn parse_chunks(
        &mut self,
        input: &[u8],
        out: &mut Message,
        mut max: usize,
    ) -> Result<usize, BadChunk> {
        let mut at = 0;
        // room left in the current run of the fast path of C, if one is on
        let mut run: Option<u64> = None;
        while at < input.len() {
            match self.state {
                State::ChunkSize => {
                    let free = out.free().saturating_sub(BLOCK_OVERHEAD);
                    if run.is_none() && max > BLOCK_OVERHEAD && free > 0 {
                        // a new block is paid for even if nothing ends up in it
                        if !out.ends_with_data() {
                            max -= BLOCK_OVERHEAD;
                        }
                        run = Some(max.min(free) as u64);
                    }
                    let mut line = std::mem::take(&mut self.line);
                    match line.read(&input[at..]) {
                        SizeLine::NeedMore => {
                            self.line = line;
                            break;
                        }
                        SizeLine::Invalid { at: fault, size } => {
                            let precise = run.is_some_and(|room| size.is_none_or(|s| s <= room));
                            return Err(BadChunk {
                                position: at + if precise { fault } else { 0 },
                            });
                        }
                        SizeLine::Complete { size, len } => {
                            at += len;
                            if size == 0 {
                                self.curr_len = 0;
                                self.state = State::Trailers;
                                break;
                            }
                            self.curr_len = size;
                            self.body_len += size;
                            self.state = State::Data;
                            // a chunk that is complete and fits is taken whole
                            match run {
                                Some(room)
                                    if size <= room && (input.len() - at) as u64 >= size + 2 =>
                                {
                                    let end = at + size as usize;
                                    out.push_data(&input[at..end], false);
                                    max -= size as usize;
                                    run = Some(room - size);
                                    self.curr_len = 0;
                                    self.state = State::ChunkCrlf;
                                    if input[end] != b'\r' {
                                        return Err(BadChunk { position: end });
                                    }
                                    if input[end + 1] != b'\n' {
                                        return Err(BadChunk { position: end + 1 });
                                    }
                                    at = end + 2;
                                    self.state = State::ChunkSize;
                                }
                                _ => run = None,
                            }
                        }
                    }
                }
                State::Data => {
                    let left = usize::try_from(self.curr_len).unwrap_or(usize::MAX);
                    let len = left.min(input.len() - at);
                    let copied = Self::copy(&input[at..at + len], out, &mut max, false);
                    at += copied;
                    self.curr_len -= copied as u64;
                    if self.curr_len > 0 {
                        break;
                    }
                    self.state = State::ChunkCrlf;
                }
                State::ChunkCrlf => {
                    if input[at] != b'\r' {
                        return Err(BadChunk { position: at });
                    }
                    match input.get(at + 1) {
                        None => break,
                        Some(b'\n') => {}
                        Some(_) => return Err(BadChunk { position: at }),
                    }
                    at += 2;
                    self.state = State::ChunkSize;
                }
                _ => break,
            }
        }
        Ok(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Block, Field};

    fn line(s: &str) -> SizeLine {
        LineScan::default().read(s.as_bytes())
    }

    #[test]
    fn size_lines() {
        assert_eq!(line("1A\r\n"), SizeLine::Complete { size: 26, len: 4 });
        for good in [
            "1;a\r\n",
            "1 ;a\r\n",
            "1; a = b\r\n",
            "1;a=\"x \\\" y\";b\r\n",
            "1;a;b=c ;d\r\n",
            "000000000000000000001\r\n",
        ] {
            assert!(
                matches!(line(good), SizeLine::Complete { size: 1, .. }),
                "{good:?}"
            );
            for cut in 0..good.len() {
                let mut scan = LineScan::default();
                let part = scan.read(&good.as_bytes()[..cut]);
                assert_eq!(part, SizeLine::NeedMore, "{good:?} {cut}");
                assert_eq!(scan.read(good.as_bytes()), line(good), "{good:?} {cut}");
            }
        }
        for bad in [
            "\r\n",
            "g\r\n",
            "1 \r\n",
            "1;\r\n",
            "1;a \r\n",
            "1;a=\r\n",
            "1;a= \r\n",
            "1;a=\"x\r\n",
            "1;a=(\r\n",
            "1\n",
            "1;a\n",
            "1\rx",
            "1x\r\n",
            "10000000000000\r\n",
        ] {
            assert!(matches!(line(bad), SizeLine::Invalid { .. }), "{bad:?}");
        }
        assert!(matches!(
            line("fffffffffffff\r\n"),
            SizeLine::Complete { .. }
        ));
    }

    /// A header taken out of the middle leaves a hole, which goes as soon as data is added to
    /// data: the message is smaller after it, and what may be added is more.
    #[test]
    fn data_packs_a_message_with_a_hole() {
        let mut out = Message::new(16336);
        for name in ["a", "expect", "b"] {
            let field = Field {
                name: name.into(),
                value: (&[b'v'; 40]).into(),
            };
            out.push(Block::Header(field)).expect("room");
        }
        out.push_data(b"xy", false);
        let mut hole = out.find_header(b"expect", None, true).expect("the header");
        out.remove_header_value(&mut hole);
        let mut max = 1000;
        assert_eq!(Body::copy(b"abc", &mut out, &mut max, false), 3);
        assert_eq!(max, 1000 - 3 + BLOCK_OVERHEAD);
    }
}
