//! Runs a case the way the connection layer of C would and prints the result as
//! text. The expected outputs in `tests/data` come from the C parser.
//!
//! A case is one line: `Q|R lenient hardening violations H|C|0 maxhdr bufsize
//! maxrewrite splits hex-input`, numbers in hex for the two masks. `splits` is
//! `-` or the comma-separated lengths at which the input arrives.

use hap_http::h1::{Hardening, Options, Parser, Violations, serialize};
use hap_http::message::{BUFFER_HEADER_SIZE, Block, Message};
use hap_http::method::Method;
use std::fmt::Write;

#[derive(Clone)]
pub struct Case {
    pub response: bool,
    pub lenient: bool,
    pub hardening: u32,
    pub violations: u32,
    pub method: char,
    pub max_headers: usize,
    pub buffer_size: usize,
    pub max_rewrite: usize,
    pub splits: Vec<usize>,
    pub input: Vec<u8>,
}

impl Case {
    pub fn read(line: &str) -> Option<Case> {
        let mut words = line.split_ascii_whitespace();
        let mut next = || words.next();
        let response = next()? == "R";
        let lenient = next()? == "1";
        let hardening = u32::from_str_radix(next()?, 16).ok()?;
        let violations = u32::from_str_radix(next()?, 16).ok()?;
        let method = next()?.chars().next()?;
        let max_headers = next()?.parse().ok()?;
        let buffer_size = next()?.parse().ok()?;
        let max_rewrite = next()?.parse().ok()?;
        let splits = match next()? {
            "-" => Vec::new(),
            s => s.split(',').filter_map(|n| n.parse().ok()).collect(),
        };
        let input = unpack(next()?)?;
        Some(Case {
            response,
            lenient,
            hardening,
            violations,
            method,
            max_headers,
            buffer_size,
            max_rewrite,
            splits,
            input,
        })
    }

    pub fn parser(&self) -> Parser {
        let options = Options {
            accept: if self.lenient {
                Violations(self.violations)
            } else {
                Violations::NONE
            },
            hardening: Hardening(self.hardening),
            max_headers: self.max_headers,
            buffer_size: self.buffer_size,
            ..Options::default()
        };
        if self.response {
            let method = match self.method {
                'H' => Method::Head,
                'C' => Method::Connect,
                _ => Method::Get,
            };
            Parser::response(options, method, None)
        } else {
            Parser::request(options)
        }
    }
}

/// Reads hex, `+`-joined, with runs written as `xx*count`; `-` is nothing.
pub fn unpack(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    if text == "-" {
        return Some(out);
    }
    for part in text.split('+') {
        if let Some((byte, count)) = part.split_once('*') {
            let byte = u8::from_str_radix(byte, 16).ok()?;
            out.resize(out.len() + count.parse::<usize>().ok()?, byte);
        } else {
            for i in 0..part.len() / 2 {
                out.push(u8::from_str_radix(part.get(2 * i..2 * i + 2)?, 16).ok()?);
            }
        }
    }
    Some(out)
}

fn hex(out: &mut String, bytes: &[u8]) {
    out.push(' ');
    if bytes.is_empty() {
        out.push('-');
    }
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

#[derive(Default)]
struct Dump {
    out: String,
    data: Vec<u8>,
}

impl Dump {
    fn line(&mut self, word: &str, parts: &[&[u8]]) {
        self.flush();
        self.out.push_str(word);
        for p in parts {
            hex(&mut self.out, p);
        }
        self.out.push('\n');
    }

    fn flush(&mut self) {
        if !self.data.is_empty() {
            self.out.push_str("data");
            hex(&mut self.out, &std::mem::take(&mut self.data));
            self.out.push('\n');
        }
    }

    fn message(&mut self, msg: &Message) {
        let count = msg.blocks().count();
        for (i, block) in msg.blocks().enumerate() {
            match block {
                Block::Request(l) => {
                    let method = l.method as u8;
                    let word = format!("rq {:08x} {method}", l.flags.0);
                    self.line(&word, &[&l.name, &l.uri, &l.version]);
                }
                Block::Response(l) => {
                    let word = format!("rs {:08x} {}", l.flags.0, l.status);
                    self.line(&word, &[&l.version, &l.code, &l.reason]);
                }
                Block::Header(f) => self.line("hdr", &[&f.name, &f.value]),
                Block::Trailer(f) => self.line("tlr", &[&f.name, &f.value]),
                Block::EndOfHeaders => self.line("eoh", &[]),
                Block::EndOfTrailers => self.line("eot", &[]),
                Block::Data(d) | Block::Tunnel(d) => self.data.extend_from_slice(d),
            }
            // the end of message goes with the last block
            if msg.eom() && i + 1 == count {
                self.line("eom", &[]);
            }
        }
    }
}

/// The dump of a case. `split` overrides its own split points.
pub fn run(case: &Case, split: Option<&[usize]>) -> String {
    let splits = split.unwrap_or(&case.splits);
    let mut parser = case.parser();
    let mut dump = Dump::default();
    let mut buffer: Vec<u8> = Vec::new();
    let mut fed = 0;
    let mut cuts = splits.iter().copied();
    let mut error = None;
    loop {
        let next = cuts
            .next()
            .unwrap_or(case.input.len())
            .min(case.input.len());
        let last = next == case.input.len();
        loop {
            let add = next
                .saturating_sub(fed)
                .min(case.buffer_size - buffer.len());
            buffer.extend_from_slice(&case.input[fed..fed + add]);
            fed += add;
            let capacity = case.buffer_size - BUFFER_HEADER_SIZE;
            let mut msg = Message::new(capacity);
            let consumed = match parser.parse(&mut buffer, &mut msg, capacity - case.max_rewrite) {
                Ok(parsed) => {
                    if let Some(c) = parsed.capture {
                        dump.flush();
                        let _ = writeln!(dump.out, "cap {} {}", c.position, c.state.name());
                    }
                    dump.message(&msg);
                    if splits.is_empty() && !msg.is_empty() {
                        let mut wire = Vec::new();
                        serialize::message(&msg, None, &mut wire);
                        dump.line("out", &[&wire]);
                    }
                    parsed.consumed
                }
                Err(e) => {
                    error = Some(e);
                    break;
                }
            };
            buffer.drain(..consumed);
            if consumed == 0 || (buffer.is_empty() && fed >= next) || parser.is_done() {
                break;
            }
        }
        if last || error.is_some() {
            break;
        }
    }
    dump.flush();
    let (found, fixed) = parser.hardening_report();
    let _ = writeln!(dump.out, "hrd {:x} {:x}", found.0, fixed.0);
    match error {
        Some(e) => {
            let _ = writeln!(
                dump.out,
                "err {} {} {}",
                e.at.position,
                e.at.state.name(),
                e.status
            );
        }
        None => {
            let _ = writeln!(
                dump.out,
                "end {} {:08x} {} {}",
                parser.state().name(),
                parser.flags().0,
                parser.curr_len(),
                parser.body_len()
            );
            let _ = writeln!(dump.out, "fed {fed} rest {}", buffer.len());
        }
    }
    dump.out
}
