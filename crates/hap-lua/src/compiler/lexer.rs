//! Tokens, with the error texts of `llex.c`.

use std::sync::Arc;

use super::CompileError;
use crate::number::{is_space, str_to_number};
use crate::value::Value;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Token {
    /// A one-character symbol, or any byte that starts nothing else.
    Char(u8),
    And,
    Break,
    Do,
    Else,
    ElseIf,
    End,
    False,
    For,
    Function,
    Goto,
    If,
    In,
    Local,
    Nil,
    Not,
    Or,
    Repeat,
    Return,
    Then,
    True,
    Until,
    While,
    IDiv,
    Concat,
    Dots,
    Eq,
    Ge,
    Le,
    Ne,
    Shl,
    Shr,
    DbColon,
    Eof,
    Float(f64),
    Int(i64),
    Name(Arc<[u8]>),
    Str(Arc<[u8]>),
}

const RESERVED: [(&str, Token); 22] = [
    ("and", Token::And),
    ("break", Token::Break),
    ("do", Token::Do),
    ("else", Token::Else),
    ("elseif", Token::ElseIf),
    ("end", Token::End),
    ("false", Token::False),
    ("for", Token::For),
    ("function", Token::Function),
    ("goto", Token::Goto),
    ("if", Token::If),
    ("in", Token::In),
    ("local", Token::Local),
    ("nil", Token::Nil),
    ("not", Token::Not),
    ("or", Token::Or),
    ("repeat", Token::Repeat),
    ("return", Token::Return),
    ("then", Token::Then),
    ("true", Token::True),
    ("until", Token::Until),
    ("while", Token::While),
];

impl Token {
    fn spelling(&self) -> &'static str {
        match self {
            Token::IDiv => "//",
            Token::Concat => "..",
            Token::Dots => "...",
            Token::Eq => "==",
            Token::Ge => ">=",
            Token::Le => "<=",
            Token::Ne => "~=",
            Token::Shl => "<<",
            Token::Shr => ">>",
            Token::DbColon => "::",
            Token::Eof => "<eof>",
            Token::Float(_) => "<number>",
            Token::Int(_) => "<integer>",
            Token::Name(_) => "<name>",
            Token::Str(_) => "<string>",
            other => RESERVED
                .iter()
                .find(|(_, t)| t == other)
                .map_or("?", |(s, _)| s),
        }
    }

    /// The token as `luaX_token2str` names it.
    pub fn describe(&self) -> String {
        match self {
            Token::Char(c) if (0x20..0x7f).contains(c) => format!("'{}'", *c as char),
            Token::Char(c) => format!("'<\\{c}>'"),
            Token::Eof | Token::Float(_) | Token::Int(_) | Token::Name(_) | Token::Str(_) => {
                self.spelling().to_string()
            }
            _ => format!("'{}'", self.spelling()),
        }
    }
}

fn is_alpha(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

pub(crate) struct Lexer<'a> {
    input: &'a [u8],
    pos: usize,
    pub line: u32,
    /// Raw text of the token read last, shown after "near".
    buffer: Vec<u8>,
    chunk: String,
}

type Lexed<T> = Result<T, CompileError>;

impl<'a> Lexer<'a> {
    pub fn new(input: &'a [u8], chunk: String) -> Lexer<'a> {
        Lexer {
            input,
            pos: 0,
            line: 1,
            buffer: Vec::new(),
            chunk,
        }
    }

    fn current(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn is(&self, c: u8) -> bool {
        self.current() == Some(c)
    }

    fn bump(&mut self) {
        self.pos += 1;
    }

    fn save(&mut self) {
        if let Some(c) = self.current() {
            self.buffer.push(c);
        }
        self.bump();
    }

    fn accept(&mut self, c: u8) -> bool {
        let found = self.is(c);
        if found {
            self.bump();
        }
        found
    }

    /// `message` with the chunk name and line, without "near".
    pub fn locate(&self, message: &str) -> CompileError {
        CompileError::new(format!("{}:{}: {message}", self.chunk, self.line).into_bytes())
    }

    /// `message` followed by "near" the given token.
    pub fn error_near(&self, message: &str, token: &Token) -> CompileError {
        let mut text = self.locate(message).message;
        // C takes a NUL byte for "no token".
        if *token == Token::Char(0) {
            return CompileError::new(text);
        }
        text.extend_from_slice(b" near ");
        match token {
            Token::Name(_) | Token::Str(_) | Token::Float(_) | Token::Int(_) => {
                let end = self.buffer.iter().position(|&c| c == 0);
                text.push(b'\'');
                text.extend_from_slice(&self.buffer[..end.unwrap_or(self.buffer.len())]);
                text.push(b'\'');
            }
            other => text.extend_from_slice(other.describe().as_bytes()),
        }
        CompileError::new(text)
    }

    fn newline(&mut self) -> Lexed<()> {
        let first = self.current();
        self.bump();
        if matches!(self.current(), Some(b'\n' | b'\r')) && self.current() != first {
            self.bump();
        }
        if self.line >= i32::MAX as u32 - 1 {
            return Err(self.error_near("chunk has too many lines", &Token::Eof));
        }
        self.line += 1;
        Ok(())
    }

    /// Reads `[=*[` or `]=*]` up to the last bracket. The number of `=` plus 2, 1 for a lone bracket, 0 when unfinished.
    fn skip_sep(&mut self) -> usize {
        let bracket = self.current();
        self.save();
        let mut count = 0;
        while self.is(b'=') {
            self.save();
            count += 1;
        }
        if self.current() == bracket {
            count + 2
        } else if count == 0 {
            1
        } else {
            0
        }
    }

    fn long_string(&mut self, comment: bool, sep: usize) -> Lexed<()> {
        let start = self.line;
        self.save();
        if matches!(self.current(), Some(b'\n' | b'\r')) {
            self.newline()?;
        }
        loop {
            match self.current() {
                None => {
                    let what = if comment { "comment" } else { "string" };
                    let message = format!("unfinished long {what} (starting at line {start})");
                    return Err(self.error_near(&message, &Token::Eof));
                }
                Some(b']') => {
                    if self.skip_sep() == sep {
                        self.save();
                        return Ok(());
                    }
                }
                Some(b'\n' | b'\r') => {
                    self.buffer.push(b'\n');
                    self.newline()?;
                    if comment {
                        self.buffer.clear();
                    }
                }
                Some(_) => {
                    if comment {
                        self.bump();
                    } else {
                        self.save();
                    }
                }
            }
        }
    }

    fn numeral(&mut self) -> Lexed<Token> {
        let mut exponent: &[u8] = b"Ee";
        let first = self.current();
        self.save();
        if first == Some(b'0') && matches!(self.current(), Some(b'x' | b'X')) {
            self.save();
            exponent = b"Pp";
        }
        while let Some(c) = self.current() {
            if exponent.contains(&c) {
                self.save();
                if matches!(self.current(), Some(b'-' | b'+')) {
                    self.save();
                }
            } else if c.is_ascii_hexdigit() || c == b'.' {
                self.save();
            } else {
                break;
            }
        }
        // A numeral touching a letter is malformed.
        if self.current().is_some_and(is_alpha) {
            self.save();
        }
        match str_to_number(&self.buffer) {
            Some(Value::Int(i)) => Ok(Token::Int(i)),
            Some(Value::Float(f)) => Ok(Token::Float(f)),
            _ => Err(self.error_near("malformed number", &Token::Float(0.0))),
        }
    }

    /// Fails unless `ok`, showing the current character as part of the string.
    fn escape_check(&mut self, ok: bool, message: &str) -> Lexed<()> {
        if ok {
            return Ok(());
        }
        if self.current().is_some() {
            self.save();
        }
        Err(self.error_near(message, &Token::Str(Arc::from(&b""[..]))))
    }

    fn hex_digit(&mut self) -> Lexed<u32> {
        self.save();
        let digit = self.current().and_then(|c| (c as char).to_digit(16));
        self.escape_check(digit.is_some(), "hexadecimal digit expected")?;
        Ok(digit.unwrap_or(0))
    }

    fn utf8_escape(&mut self) -> Lexed<()> {
        let mut saved = 4;
        self.save();
        self.escape_check(self.is(b'{'), "missing '{'")?;
        let mut r = self.hex_digit()?;
        loop {
            self.save();
            let Some(d) = self.current().and_then(|c| (c as char).to_digit(16)) else {
                break;
            };
            saved += 1;
            self.escape_check(r <= (0x7fff_ffff >> 4), "UTF-8 value too large")?;
            r = (r << 4) + d;
        }
        self.escape_check(self.is(b'}'), "missing '}'")?;
        self.bump();
        self.buffer.truncate(self.buffer.len() - saved);
        encode_utf8(r, &mut self.buffer);
        Ok(())
    }

    fn escape(&mut self) -> Lexed<()> {
        self.save();
        let simple = |c| match c {
            b'a' => Some(7),
            b'b' => Some(8),
            b'f' => Some(12),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            b'v' => Some(11),
            b'\\' | b'"' | b'\'' => Some(c),
            _ => None,
        };
        let replacement = match self.current() {
            None => return Ok(()),
            Some(c) if simple(c).is_some() => {
                self.bump();
                simple(c).unwrap_or(c)
            }
            Some(b'x') => {
                let high = self.hex_digit()?;
                let low = self.hex_digit()?;
                self.bump();
                self.buffer.truncate(self.buffer.len() - 2);
                (high * 16 + low) as u8
            }
            Some(b'u') => return self.utf8_escape(),
            Some(b'\n' | b'\r') => {
                self.newline()?;
                b'\n'
            }
            Some(b'z') => {
                self.buffer.pop();
                self.bump();
                while let Some(c) = self.current().filter(|&c| is_space(c)) {
                    if c == b'\n' || c == b'\r' {
                        self.newline()?;
                    } else {
                        self.bump();
                    }
                }
                return Ok(());
            }
            Some(c) => {
                self.escape_check(c.is_ascii_digit(), "invalid escape sequence")?;
                let mut r = 0u32;
                let mut n = 0;
                while n < 3 {
                    let Some(d) = self.current().filter(u8::is_ascii_digit) else {
                        break;
                    };
                    r = 10 * r + u32::from(d - b'0');
                    self.save();
                    n += 1;
                }
                self.escape_check(r <= 255, "decimal escape too large")?;
                self.buffer.truncate(self.buffer.len() - n);
                r as u8
            }
        };
        self.buffer.pop();
        self.buffer.push(replacement);
        Ok(())
    }

    fn short_string(&mut self, delimiter: u8) -> Lexed<Token> {
        self.save();
        while !self.is(delimiter) {
            match self.current() {
                None => return Err(self.error_near("unfinished string", &Token::Eof)),
                Some(b'\n' | b'\r') => {
                    let token = Token::Str(Arc::from(&b""[..]));
                    return Err(self.error_near("unfinished string", &token));
                }
                Some(b'\\') => self.escape()?,
                Some(_) => self.save(),
            }
        }
        self.save();
        let content = &self.buffer[1..self.buffer.len() - 1];
        Ok(Token::Str(Arc::from(content)))
    }

    pub fn next_token(&mut self) -> Lexed<Token> {
        self.buffer.clear();
        loop {
            let Some(c) = self.current() else {
                return Ok(Token::Eof);
            };
            return Ok(match c {
                b'\n' | b'\r' => {
                    self.newline()?;
                    continue;
                }
                b' ' | 0x0c | b'\t' | 0x0b => {
                    self.bump();
                    continue;
                }
                b'-' => {
                    self.bump();
                    if !self.accept(b'-') {
                        return Ok(Token::Char(b'-'));
                    }
                    if self.is(b'[') {
                        let sep = self.skip_sep();
                        self.buffer.clear();
                        if sep >= 2 {
                            self.long_string(true, sep)?;
                            self.buffer.clear();
                            continue;
                        }
                    }
                    while !matches!(self.current(), None | Some(b'\n' | b'\r')) {
                        self.bump();
                    }
                    continue;
                }
                b'[' => {
                    let sep = self.skip_sep();
                    if sep >= 2 {
                        self.long_string(false, sep)?;
                        let content = &self.buffer[sep..self.buffer.len() - sep];
                        Token::Str(Arc::from(content))
                    } else if sep == 0 {
                        let token = Token::Str(Arc::from(&b""[..]));
                        return Err(self.error_near("invalid long string delimiter", &token));
                    } else {
                        Token::Char(b'[')
                    }
                }
                b'=' | b'<' | b'>' | b'/' | b'~' | b':' => {
                    self.bump();
                    match (c, self.current()) {
                        (b'=', Some(b'=')) => self.consume(Token::Eq),
                        (b'<', Some(b'=')) => self.consume(Token::Le),
                        (b'<', Some(b'<')) => self.consume(Token::Shl),
                        (b'>', Some(b'=')) => self.consume(Token::Ge),
                        (b'>', Some(b'>')) => self.consume(Token::Shr),
                        (b'/', Some(b'/')) => self.consume(Token::IDiv),
                        (b'~', Some(b'=')) => self.consume(Token::Ne),
                        (b':', Some(b':')) => self.consume(Token::DbColon),
                        _ => Token::Char(c),
                    }
                }
                b'"' | b'\'' => return self.short_string(c),
                b'.' => {
                    self.save();
                    if self.accept(b'.') {
                        if self.accept(b'.') {
                            Token::Dots
                        } else {
                            Token::Concat
                        }
                    } else if !self.current().is_some_and(|c| c.is_ascii_digit()) {
                        Token::Char(b'.')
                    } else {
                        return self.numeral();
                    }
                }
                b'0'..=b'9' => return self.numeral(),
                c if is_alpha(c) => {
                    while self.current().is_some_and(is_alnum) {
                        self.save();
                    }
                    RESERVED
                        .iter()
                        .find(|(s, _)| s.as_bytes() == self.buffer)
                        .map_or_else(
                            || Token::Name(Arc::from(&self.buffer[..])),
                            |(_, t)| t.clone(),
                        )
                }
                c => {
                    self.bump();
                    Token::Char(c)
                }
            });
        }
    }

    fn consume(&mut self, token: Token) -> Token {
        self.bump();
        token
    }
}

/// UTF-8, extended to 6 bytes for values up to 31 bits (`luaO_utf8esc`).
fn encode_utf8(mut x: u32, out: &mut Vec<u8>) {
    if x < 0x80 {
        out.push(x as u8);
        return;
    }
    let mut tail = Vec::new();
    let mut first_max = 0x3f;
    while x > first_max {
        tail.push(0x80 | (x & 0x3f) as u8);
        x >>= 6;
        first_max >>= 1;
    }
    out.push(((!first_max << 1) | x) as u8);
    out.extend(tail.iter().rev());
}
