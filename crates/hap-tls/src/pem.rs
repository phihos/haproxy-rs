//! PEM as OpenSSL 3.5 reads it: which lines count, what is skipped, and which
//! of its error strings a broken file gives, since C prints them.
//! C (OpenSSL): pem_lib.c: PEM_read_bio_ex(), get_name(),
//! get_header_and_data(), encode.c: EVP_DecodeUpdate()

use std::fmt;
use std::io::{self, Read};

/// `LINESIZE - 1`: a longer line is read in pieces.
const PIECE: usize = 254;

/// The largest file taken. C has no limit, but it also only keeps the objects,
/// not the text; a CRL of this size does not exist.
pub const FILE_LIMIT: usize = 128 << 20;

/// Why no block could be had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PemError {
    NoStartLine,
    BadEndLine,
    BadBase64,
    /// OpenSSL fails without queueing an error: an empty block, a header that
    /// is never closed, an overlong line after a header.
    Silent,
}

impl PemError {
    /// `ERR_reason_error_string()`.
    pub fn reason(self) -> &'static str {
        match self {
            Self::NoStartLine => "no start line",
            Self::BadEndLine => "bad end line",
            Self::BadBase64 => "bad base64 decode",
            Self::Silent => "(null)",
        }
    }
}

/// One `-----BEGIN name-----` block.
#[derive(Clone, PartialEq, Eq)]
pub struct Block {
    pub name: Vec<u8>,
    /// The RFC 1421 header lines, each with its newline.
    pub header: Vec<u8>,
    pub data: Vec<u8>,
}

impl Block {
    /// What OpenSSL says of the header of a block that needs no pass phrase,
    /// such as a certificate. An encrypted one would prompt, and -c has no
    /// terminal for that.
    pub fn header_error(&self) -> Option<&'static str> {
        match cipher_info(&self.header) {
            Ok(None) => None,
            Ok(Some(_)) => Some("bad password read"),
            Err(why) => Some(why),
        }
    }
}

/// The ciphers of `DEK-Info` and their IV lengths, as far as OpenSSL's usual
/// names go.
fn iv_length(name: &[u8]) -> Option<usize> {
    let name = name.to_ascii_uppercase();
    let name = std::str::from_utf8(&name).ok()?;
    let (family, mode) = name.split_once('-').unwrap_or((name, ""));
    Some(match (family, mode) {
        ("AES128" | "AES192" | "AES256" | "CAMELLIA128" | "CAMELLIA192" | "CAMELLIA256", "") => 16,
        ("AES" | "CAMELLIA" | "ARIA", _) => match mode.split_once('-')?.1 {
            "ECB" => 0,
            _ => 16,
        },
        ("DES3" | "DES" | "BF" | "CAST" | "RC2", "") => 8,
        ("DES" | "BF" | "CAST5" | "RC2" | "IDEA", _) => {
            if mode.ends_with("ECB") || matches!(mode, "EDE" | "EDE3") {
                0
            } else {
                8
            }
        }
        _ => return None,
    })
}

/// An encryption as a header says it: the cipher and its IV.
pub type CipherInfo<'a> = (&'a [u8], Vec<u8>);

/// `PEM_get_EVP_CIPHER_INFO()`: nothing for a block without header. A header
/// that stops OpenSSL without a word gives `PEM lib`.
pub fn cipher_info(header: &[u8]) -> Result<Option<CipherInfo<'_>>, &'static str> {
    let skip = |text: &[u8], set: &[u8]| text.iter().take_while(|&c| set.contains(c)).count();
    if header.is_empty() || header.starts_with(b"\n") {
        return Ok(None);
    }
    let rest = header.strip_prefix(b"Proc-Type:").ok_or("not proc type")?;
    let rest = &rest[skip(rest, b" \t")..];
    let rest = rest.strip_prefix(b"4,").ok_or("PEM lib")?;
    let rest = &rest[skip(rest, b" \t")..];
    let rest = rest
        .strip_prefix(b"ENCRYPTED")
        .filter(|r| r.first().is_some_and(|c| b" \t\r\n".contains(c)))
        .ok_or("not encrypted")?;
    let rest = &rest[skip(rest, b" \t\r")..];
    let rest = rest.strip_prefix(b"\n").ok_or("short header")?;
    let rest = rest.strip_prefix(b"DEK-Info:").ok_or("not dek info")?;
    let rest = &rest[skip(rest, b" \t")..];
    let end = rest
        .iter()
        .position(|c| b" \t,".contains(c))
        .unwrap_or(rest.len());
    let (name, rest) = rest.split_at(end);
    // The name is a C string, which a newline is part of.
    let length = iv_length(name).ok_or("unsupported encryption")?;
    let mut rest = &rest[skip(rest, b" \t")..];
    if length > 0 {
        rest = rest.strip_prefix(b",").ok_or("missing dek iv")?;
    } else if rest.starts_with(b",") {
        return Err("unexpected dek iv");
    }
    let digit = |c: Option<&u8>| {
        c.and_then(|&c| (c as char).to_digit(16))
            .ok_or("bad iv chars")
    };
    let iv = (0..length)
        .map(|i| Ok((digit(rest.get(2 * i))? << 4 | digit(rest.get(2 * i + 1))?) as u8))
        .collect::<Result<_, &'static str>>()?;
    Ok(Some((name, iv)))
}

/// The content of a block may be a private key: it is never printed.
impl fmt::Debug for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Block")
            .field("name", &String::from_utf8_lossy(&self.name))
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// Reads a whole file, up to [`FILE_LIMIT`]. A run of NUL bytes ends it: C
/// reads lines, and a line that starts with a NUL ends its reading, so that
/// `/dev/zero` is an empty file. A read error ends it too, as `fgets()` does.
pub fn read_file(mut source: impl Read) -> io::Result<Vec<u8>> {
    let mut content = Vec::new();
    let mut chunk = vec![0; 64 << 10];
    loop {
        let n = match source.read(&mut chunk) {
            Ok(0) => return Ok(content),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Ok(content),
        };
        let got = &chunk[..n];
        content.extend_from_slice(got);
        if n == chunk.len() && got.iter().all(|&b| b == 0) {
            return Ok(content);
        }
        if content.len() > FILE_LIMIT {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
    }
}

/// Reads the blocks of a file one after the other. A new reader is what
/// `BIO_reset()` gives C.
#[derive(Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(content: &'a [u8]) -> Self {
        Self { rest: content }
    }

    pub fn at_end(&self) -> bool {
        self.rest.is_empty()
    }

    /// `BIO_gets()` of a file: `fgets()` and `strlen()`.
    fn gets(&mut self) -> Option<&'a [u8]> {
        let window = &self.rest[..self.rest.len().min(PIECE)];
        let len = window
            .iter()
            .position(|&b| b == b'\n')
            .map_or(window.len(), |at| at + 1);
        let (line, rest) = self.rest.split_at(len);
        self.rest = rest;
        let line = &line[..line.iter().position(|&b| b == 0).unwrap_or(line.len())];
        (!line.is_empty()).then_some(line)
    }

    /// The next block.
    pub fn next_block(&mut self) -> Result<Block, PemError> {
        let name = self.name()?;
        let (header, body) = self.header_and_data(&name)?;
        if body.is_empty() {
            return Err(PemError::Silent);
        }
        let data = decode(&body).ok_or(PemError::BadBase64)?;
        // OpenSSL cannot make a copy of nothing.
        if data.is_empty() {
            return Err(PemError::Silent);
        }
        Ok(Block { name, header, data })
    }

    fn name(&mut self) -> Result<Vec<u8>, PemError> {
        let mut first = true;
        loop {
            let mut line = self.gets().ok_or(PemError::NoStartLine)?;
            if first && line.len() > 3 && line.starts_with(b"\xef\xbb\xbf") {
                line = &line[3..];
            }
            first = false;
            let line = trim_end(line);
            if let Some(name) = line
                .strip_prefix(b"-----BEGIN ")
                .and_then(|l| l.strip_suffix(b"-----"))
            {
                return Ok(name.to_vec());
            }
        }
    }

    fn header_and_data(&mut self, name: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PemError> {
        #[derive(PartialEq)]
        enum State {
            Undecided,
            Header,
            Body,
        }
        let mut state = State::Undecided;
        let (mut header, mut data) = (Vec::new(), Vec::new());
        let (mut partial, mut end) = (false, false);
        loop {
            let raw = self.gets().ok_or(PemError::BadEndLine)?;
            let was_partial = partial;
            partial = raw.len() == PIECE && raw[PIECE - 1] != b'\n';
            if state == State::Undecided && raw.contains(&b':') {
                state = State::Header;
            }
            let line = trim_end(raw);
            if line.is_empty() {
                if !was_partial {
                    if state == State::Body {
                        return Err(PemError::BadEndLine);
                    }
                    state = State::Body;
                }
                continue;
            }
            if let Some(tail) = line.strip_prefix(b"-----END ") {
                if !tail
                    .strip_prefix(name)
                    .is_some_and(|t| t.starts_with(b"-----") && t.len() == 5)
                {
                    return Err(PemError::BadEndLine);
                }
                // Without a blank line there is no header.
                if state == State::Undecided {
                    data = std::mem::take(&mut header);
                }
                return Ok((header, data));
            }
            if end {
                return Err(PemError::BadEndLine);
            }
            let into = if state == State::Body {
                &mut data
            } else {
                &mut header
            };
            into.extend_from_slice(line);
            into.push(b'\n');
            if state == State::Body {
                // 64 characters and the newline.
                if line.len() > 64 {
                    return Err(PemError::Silent);
                }
                end = line.len() < 64;
            }
        }
    }
}

/// `sanitize_line()` of the lenient mode: everything up to a space goes from
/// the end, and so do bytes above 127, which C sees as negative.
fn trim_end(line: &[u8]) -> &[u8] {
    let len = line
        .iter()
        .rposition(|&b| b > b' ' && b < 128)
        .map_or(0, |at| at + 1);
    &line[..len]
}

fn value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        b'=' => Some(0),
        _ => None,
    }
}

/// One group of up to 64 characters, `evp_decodeblock_int()`. `padding` is
/// counted from the group itself when not known.
fn decode_group(mut group: &[u8], padding: Option<usize>, out: &mut Vec<u8>) -> Option<usize> {
    while let [b' ' | b'\t', rest @ ..] = group {
        group = rest;
    }
    while group.len() > 3 && value(group[group.len() - 1]).is_none() {
        group = &group[..group.len() - 1];
    }
    if !group.len().is_multiple_of(4) {
        return None;
    }
    if group.is_empty() {
        return Some(0);
    }
    let start = out.len();
    let mut last = [0; 4];
    for quad in group.chunks_exact(4) {
        let mut word = 0u32;
        for &c in quad {
            word = word << 6 | u32::from(value(c)?);
        }
        out.extend_from_slice(&word.to_be_bytes()[1..]);
        last.copy_from_slice(quad);
    }
    let padding = padding.unwrap_or_else(|| last[2..].iter().filter(|&&c| c == b'=').count());
    if padding > 2 {
        return None;
    }
    out.truncate(out.len() - padding);
    Some(out.len() - start)
}

/// `EVP_DecodeUpdate()` and `EVP_DecodeFinal()` over the body of a block.
pub fn decode(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len() / 4 * 3);
    let mut group = Vec::with_capacity(64);
    let mut padding = 0;
    let mut dash = false;
    for &c in body {
        let skipped = matches!(c, b' ' | b'\t' | b'\n' | b'\r');
        if !skipped && c != b'-' && value(c).is_none() {
            return None;
        }
        if c == b'=' {
            padding += 1;
        } else if padding > 0 && value(c).is_some() {
            return None;
        }
        if padding > 2 {
            return None;
        }
        // A dash ends the input.
        if c == b'-' {
            dash = true;
            break;
        }
        if !skipped {
            group.push(c);
        }
        if group.len() == 64 {
            let n = decode_group(&group, Some(padding), &mut out)?;
            if n == 0 && padding > 0 {
                return None;
            }
            group.clear();
        }
    }
    if !group.is_empty() {
        if group.len().is_multiple_of(4) {
            let n = decode_group(&group, Some(padding), &mut out)?;
            if n == 0 && padding > 0 {
                return None;
            }
            group.clear();
        } else if dash {
            return None;
        }
    }
    if !group.is_empty() {
        decode_group(&group, None, &mut out)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first(text: &[u8]) -> Result<Vec<u8>, PemError> {
        Reader::new(text).next_block().map(|b| b.data)
    }

    #[test]
    fn blocks() {
        let ok = b"junk\n-----BEGIN A-----  \r\naGVsbG8=\n-----END A-----\n";
        assert_eq!(first(ok), Ok(b"hello".to_vec()));
        let bom = b"\xef\xbb\xbf-----BEGIN A-----\naGVsbG8=\n-----END A-----";
        assert_eq!(first(bom), Ok(b"hello".to_vec()));
        let header = b"-----BEGIN A-----\nProc-Type: 4\n\naGVsbG8=\n-----END A-----\n";
        let block = Reader::new(header).next_block().expect("a block");
        assert_eq!(block.header, b"Proc-Type: 4\n");
        assert_eq!(block.data, b"hello");
    }

    #[test]
    fn errors() {
        use PemError::*;
        for (text, error) in [
            (&b""[..], NoStartLine),
            (b"-----BEGIN A\n", NoStartLine),
            (b"-----BEGIN A-----\naGVsbG8=\n", BadEndLine),
            (
                b"-----BEGIN A-----\naGVsbG8=\n-----END B-----\n",
                BadEndLine,
            ),
            (b"-----BEGIN A-----\n-----END A-----\n", Silent),
            (b"-----BEGIN A-----\nX: y\n-----END A-----\n", Silent),
            (b"-----BEGIN A-----\n!!\n-----END A-----\n", BadBase64),
            (b"-----BEGIN A-----\naGVsbG8\n-----END A-----\n", BadBase64),
            (
                b"-----BEGIN A-----\n\naaaa\n\n-----END A-----\n",
                BadEndLine,
            ),
            (
                b"-----BEGIN A-----\n\naa\naaaa\n-----END A-----\n",
                BadEndLine,
            ),
        ] {
            assert_eq!(first(text), Err(error), "{}", text.escape_ascii());
        }
    }

    #[test]
    fn endless_input() {
        let zeros = read_file(io::repeat(0)).expect("an end");
        assert_eq!(first(&zeros), Err(PemError::NoStartLine));
        let large = read_file(io::repeat(b'a')).expect_err("too large");
        assert_eq!(large.kind(), io::ErrorKind::FileTooLarge);
    }
}
