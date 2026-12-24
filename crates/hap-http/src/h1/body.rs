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

/// The outcome of the extensions of a size line: the position of the final CR or
/// of the faulty byte.
#[derive(Debug, PartialEq, Eq)]
enum Ext {
    NeedMore,
    Cr(usize),
    Invalid(usize),
}

/// `*( BWS ";" BWS name [ BWS "=" BWS value ] )`, followed by CR.
/// C: h1_parse_chunk_ext
fn parse_extensions(line: &[u8], mut at: usize) -> Ext {
    let mut quote = false;
    let mut bws = false;
    macro_rules! peek {
        () => {
            match line.get(at) {
                Some(&c) => c,
                None => return Ext::NeedMore,
            }
        };
    }
    macro_rules! skip_while {
        ($pred:expr) => {{
            let mut any = false;
            while $pred(peek!()) {
                any = true;
                at += 1;
            }
            any
        }};
    }
    loop {
        match peek!() {
            b'\r' if bws || quote => return Ext::Invalid(at),
            b'\r' => return Ext::Cr(at),
            b';' => {
                at += 1;
                skip_while!(is_spht);
                if !skip_while!(is_token) {
                    return Ext::Invalid(at);
                }
                bws = skip_while!(is_spht);
                if peek!() != b'=' {
                    continue;
                }
                at += 1;
                skip_while!(is_spht);
                bws = false;
                if is_token(peek!()) {
                    skip_while!(is_token);
                    continue;
                }
                if peek!() != b'"' {
                    return Ext::Invalid(at);
                }
                at += 1;
                quote = true;
                let mut backslash = false;
                loop {
                    let c = peek!();
                    if is_ctl(c) && !is_spht(c) {
                        break;
                    }
                    if backslash {
                        backslash = false;
                    } else if c == b'"' {
                        quote = false;
                        at += 1;
                        peek!();
                        break;
                    } else if c == b'\\' {
                        backslash = true;
                    }
                    at += 1;
                }
            }
            c if is_spht(c) => {
                bws = true;
                skip_while!(is_spht);
            }
            _ => return Ext::Invalid(at),
        }
    }
}

/// `1*HEXDIG [ extensions ] CRLF`, at most 13 significant hex digits.
fn parse_size_line(line: &[u8]) -> SizeLine {
    let mut size: u64 = 0;
    let mut at = 0;
    loop {
        let Some(&c) = line.get(at) else {
            return SizeLine::NeedMore;
        };
        let Some(digit) = char::from(c).to_digit(16) else {
            break;
        };
        size = (size << 4) + u64::from(digit);
        // 2^52 - 1 at most, for peers that use floats
        if size & 0x00F0_0000_0000_0000 != 0 {
            return SizeLine::Invalid { at, size: None };
        }
        at += 1;
    }
    let invalid = |at| SizeLine::Invalid {
        at,
        size: Some(size),
    };
    if at == 0 {
        return invalid(0);
    }
    if line[at] != b'\r' {
        match parse_extensions(line, at) {
            Ext::NeedMore => return SizeLine::NeedMore,
            Ext::Invalid(at) => return invalid(at),
            Ext::Cr(cr) => at = cr,
        }
    }
    match line.get(at + 1) {
        None => SizeLine::NeedMore,
        Some(b'\n') => SizeLine::Complete { size, len: at + 2 },
        Some(_) => invalid(at + 1),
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
        *max = max.saturating_sub(out.used() - used);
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
                    match parse_size_line(&input[at..]) {
                        SizeLine::NeedMore => break,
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

    fn line(s: &str) -> SizeLine {
        parse_size_line(s.as_bytes())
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
                assert_eq!(line(&good[..cut]), SizeLine::NeedMore, "{good:?} {cut}");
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
}
