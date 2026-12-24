//! Splits a configuration line or condition into words, handling quotes,
//! escapes, comments and environment variables (C's `parse_line()`).

use hap_core::number::is_space;

use crate::text::c_str;

/// Most words of one line (`MAX_LINE_ARGS`).
pub const MAX_WORDS: usize = 64;

bitflags::bitflags! {
    /// Which parts of the syntax are recognized.
    #[derive(Debug, Clone, Copy)]
    pub struct Syntax: u32 {
        /// `#` ends the line.
        const COMMENTS = 1;
        const BACKSLASH = 2;
        const SINGLE_QUOTES = 4;
        const DOUBLE_QUOTES = 8;
        /// `$` starts a variable; inside double quotes only, if those exist.
        const VARIABLES = 16;
        /// `${NAME[*]}` expands to one word per space-separated part.
        const WORD_EXPANSION = 32;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct Errors: u32 {
        /// The output is longer than allowed; `Parsed::out_len` says how long.
        const TOO_LARGE = 1;
        const TOO_MANY_WORDS = 2;
        const UNMATCHED_QUOTE = 4;
        const UNMATCHED_BRACE = 8;
        const BAD_HEX = 16;
        const BAD_VARIABLE_NAME = 32;
        const BAD_EXPANSION = 128;
    }
}

/// The result of one parse.
#[derive(Debug)]
pub struct Parsed {
    pub errors: Errors,
    /// Offset in the input of the first error, or else of the first empty word.
    pub error_at: Option<usize>,
    /// Bytes the words take, terminators included.
    pub out_len: usize,
    /// Number of words, which may exceed `MAX_WORDS`.
    pub count: usize,
    /// Where each of the first `MAX_WORDS` words starts in the output.
    pub starts: Vec<usize>,
}

impl Parsed {
    /// Word `i` of the output buffer, empty past the last one.
    pub fn word<'a>(&self, out: &'a [u8], i: usize) -> &'a [u8] {
        if i >= self.count.min(MAX_WORDS) {
            return &[];
        }
        match self.starts.get(i) {
            Some(&start) => c_str(out.get(start..).unwrap_or_default()),
            None => &[],
        }
    }
}

/// Looks up a variable by name; `Err` for a name that cannot exist.
pub type Lookup<'a> = dyn Fn(&[u8]) -> Result<Option<Vec<u8>>, InvalidVariable> + 'a;

#[derive(Debug)]
pub struct InvalidVariable;

/// The buffers. Without a separate output the line is rewritten in place, so
/// what is written can change what is still to be read, as in C.
struct Buffers<'a> {
    line: &'a mut Vec<u8>,
    out: Option<&'a mut Vec<u8>>,
}

impl Buffers<'_> {
    /// Input byte `i`, NUL past the end.
    fn at(&self, i: usize) -> u8 {
        self.line.get(i).copied().unwrap_or(0)
    }

    fn set_input(&mut self, i: usize, c: u8) {
        if let Some(slot) = self.line.get_mut(i) {
            *slot = c;
        }
    }

    fn write(&mut self, pos: usize, c: u8) {
        let buf = match &mut self.out {
            Some(out) => &mut **out,
            None => &mut *self.line,
        };
        if pos >= buf.len() {
            buf.resize(pos + 1, 0);
        }
        buf[pos] = c;
    }
}

/// Where a variable's value is read from.
enum Value {
    Owned(Vec<u8>),
    /// A default value, which is part of the line.
    Input(usize),
}

struct Lexer<'a> {
    buffers: Buffers<'a>,
    max_out: usize,
    out_pos: usize,
    errors: Errors,
    count: usize,
    starts: Vec<usize>,
    word_start: usize,
    in_word: bool,
    was_in_word: bool,
    /// Set by an opening quote until something is written.
    empty_quote: bool,
    /// Input offset where the current word began.
    began: usize,
    first_empty: Option<usize>,
    unknown_variable: Option<usize>,
}

impl Lexer<'_> {
    fn emit(&mut self, c: u8) {
        if self.out_pos >= self.max_out {
            self.errors |= Errors::TOO_LARGE;
        }
        if self.errors.is_empty() {
            self.buffers.write(self.out_pos, c);
        }
        self.out_pos += 1;
        self.empty_quote = false;
    }

    /// Records the start or the end of a word after `in_word` may have changed.
    /// `at` is the input offset responsible.
    fn track_word(&mut self, at: usize, empty_at: impl Fn(&Self) -> usize) {
        if !self.was_in_word && self.in_word {
            self.began = at;
            if self.count < MAX_WORDS {
                self.starts.truncate(self.count);
                self.starts.push(self.word_start);
            } else {
                self.errors |= Errors::TOO_MANY_WORDS;
            }
        }
        if self.was_in_word && !self.in_word {
            self.end_word(empty_at(self));
        }
    }

    fn end_word(&mut self, empty_at: usize) {
        if self.first_empty.is_none() && self.out_pos == self.word_start {
            self.first_empty = Some(empty_at);
        }
        self.emit(0);
        self.count += 1;
    }

    /// The position to report if the word that just ended is empty.
    fn empty_position(&self) -> usize {
        self.unknown_variable.unwrap_or(self.began)
    }
}

/// Splits `line`, up to its end, a NUL, CR or LF, into words. The words are
/// written to `out`, or over the line itself when `out` is `None`. At most
/// `max_out` bytes are written. `variable` looks up a variable by name.
///
/// The line may be modified: a `${NAME-default}` terminates the default in it.
pub fn parse_line(
    line: &mut Vec<u8>,
    out: Option<&mut Vec<u8>>,
    max_out: usize,
    syntax: Syntax,
    variable: &Lookup<'_>,
) -> Parsed {
    let mut lex = Lexer {
        buffers: Buffers { line, out },
        max_out,
        out_pos: 0,
        errors: Errors::empty(),
        count: 0,
        starts: Vec::new(),
        word_start: 0,
        in_word: false,
        was_in_word: false,
        empty_quote: false,
        began: 0,
        first_empty: None,
        unknown_variable: None,
    };
    let error_at = lex.run(syntax, variable);

    if lex.count == 0 {
        lex.emit(0);
    }
    let error_at = if lex.errors.is_empty() {
        lex.first_empty
    } else {
        error_at
    };
    Parsed {
        errors: lex.errors,
        error_at,
        out_len: lex.out_pos,
        count: lex.count,
        starts: lex.starts,
    }
}

impl Lexer<'_> {
    /// Returns the offset of the error that stopped the parse, if any.
    fn run(&mut self, syntax: Syntax, variable: &Lookup<'_>) -> Option<usize> {
        let (mut single, mut double) = (false, false);
        let mut quote = None;
        let mut pos = 0;
        loop {
            self.was_in_word = self.in_word;
            let started = pos;
            let c = self.buffers.at(pos);
            if c >= b'-' && c != b'\\' && c < 0x80 {
                self.in_word = true;
                self.emit(c);
                pos += 1;
            } else if matches!(c, 0 | b'\n' | b'\r')
                || (c == b'#' && syntax.contains(Syntax::COMMENTS) && !single && !double)
            {
                break;
            } else if c == b'"' && !single && syntax.contains(Syntax::DOUBLE_QUOTES) {
                if double {
                    self.in_word |= self.empty_quote;
                    double = false;
                    quote = None;
                } else {
                    double = true;
                    quote = Some(pos);
                    self.empty_quote = true;
                }
                pos += 1;
            } else if c == b'\'' && !double && syntax.contains(Syntax::SINGLE_QUOTES) {
                if single {
                    self.in_word |= self.empty_quote;
                    single = false;
                    quote = None;
                } else {
                    single = true;
                    quote = Some(pos);
                    self.empty_quote = true;
                }
                pos += 1;
            } else if c == b'\\' && !single && syntax.contains(Syntax::BACKSLASH) {
                self.in_word = true;
                let next = self.buffers.at(pos + 1);
                let mut send = c;
                match next {
                    b' ' | b'\\' => {
                        send = next;
                        pos += 1;
                    }
                    b't' | b'n' | b'r' => {
                        send = match next {
                            b't' => b'\t',
                            b'n' => b'\n',
                            _ => b'\r',
                        };
                        pos += 1;
                    }
                    b'#' | b'\'' | b'"' | b'$' => {
                        let special = match next {
                            b'#' => syntax.contains(Syntax::COMMENTS),
                            b'\'' => syntax.contains(Syntax::SINGLE_QUOTES),
                            b'"' => syntax.contains(Syntax::DOUBLE_QUOTES),
                            _ => syntax.contains(Syntax::VARIABLES) && double,
                        };
                        if special {
                            pos += 1;
                        }
                        send = self.buffers.at(pos);
                    }
                    b'x' => {
                        let digit = |i| char::from(self.buffers.at(i)).to_digit(16);
                        let (Some(high), Some(low)) = (digit(pos + 2), digit(pos + 3)) else {
                            self.errors |= Errors::BAD_HEX;
                            return Some(pos);
                        };
                        send = (high * 16 + low) as u8;
                        pos += 3;
                    }
                    _ => {}
                }
                pos += 1;
                self.emit(send);
            } else if is_space(c) && !single && !double {
                self.in_word = false;
                while is_space(self.buffers.at(pos)) {
                    pos += 1;
                }
            } else if c == b'$'
                && syntax.contains(Syntax::VARIABLES)
                && (double || !syntax.contains(Syntax::DOUBLE_QUOTES))
            {
                match self.variable(pos + 1, started, syntax, variable) {
                    Ok(next) => pos = next,
                    Err(at) => return Some(at),
                }
            } else {
                self.in_word = true;
                self.emit(c);
                pos += 1;
            }

            let in_word = self.in_word;
            self.track_word(started, Self::empty_position);
            if self.was_in_word && !in_word {
                self.word_start = self.out_pos;
            }
        }

        if self.in_word {
            self.end_word(self.empty_position());
            self.word_start = self.out_pos;
        }
        if let Some(quote) = quote {
            self.errors |= Errors::UNMATCHED_QUOTE;
            return Some(quote);
        }
        None
    }

    /// Expands the variable whose name starts at `pos`, after the `$`. Returns
    /// where parsing goes on, or the errors position.
    fn variable(
        &mut self,
        mut pos: usize,
        started: usize,
        syntax: Syntax,
        variable: &Lookup<'_>,
    ) -> Result<usize, usize> {
        let mut brace = None;
        if self.buffers.at(pos) == b'{' {
            brace = Some(pos);
            pos += 1;
        }
        let first = self.buffers.at(pos);
        if !first.is_ascii_alphabetic() && first != b'_' && first != b'.' {
            self.errors |= Errors::BAD_VARIABLE_NAME;
            return Err(pos);
        }
        let name_start = pos;
        if first == b'.' {
            pos += 1;
        }
        while self.buffers.at(pos).is_ascii_alphanumeric() || self.buffers.at(pos) == b'_' {
            pos += 1;
        }
        let name: Vec<u8> = (name_start..pos).map(|i| self.buffers.at(i)).collect();
        let Ok(found) = variable(&name) else {
            // C leaves the line terminated after the name, and shows it so.
            self.buffers.set_input(pos, 0);
            self.errors |= Errors::BAD_VARIABLE_NAME;
            return Err(name_start);
        };
        let mut value = found.map(Value::Owned);

        let mut expand = false;
        if self.buffers.at(pos) == b'['
            && brace.is_some()
            && syntax.contains(Syntax::WORD_EXPANSION)
        {
            if self.buffers.at(pos + 1) != b'*' || self.buffers.at(pos + 2) != b']' {
                self.errors |= Errors::BAD_EXPANSION;
                return Err(pos);
            }
            expand = true;
            pos += 3;
        }

        if let Some(brace) = brace {
            if self.buffers.at(pos) == b'-' {
                if value.is_none() {
                    value = Some(Value::Input(pos + 1));
                }
                while !matches!(self.buffers.at(pos), 0 | b'}') {
                    pos += 1;
                }
                if self.buffers.at(pos) == 0 {
                    self.errors |= Errors::UNMATCHED_BRACE;
                    return Err(brace);
                }
                self.buffers.set_input(pos, 0);
                self.unknown_variable = None;
            } else if self.buffers.at(pos) != b'}' {
                self.errors |= Errors::UNMATCHED_BRACE;
                return Err(brace);
            }
            pos += 1;
        }

        if expand {
            // An empty array removes the quotes around it too.
            self.empty_quote = false;
        }
        let Some(value) = value else {
            if !expand {
                // An unknown variable still makes a word.
                self.in_word = true;
                self.unknown_variable.get_or_insert(name_start);
            }
            return Ok(pos);
        };

        self.unknown_variable = None;
        let mut i = 0;
        loop {
            let c = match &value {
                Value::Owned(v) => v.get(i).copied().unwrap_or(0),
                Value::Input(start) => self.buffers.at(start + i),
            };
            if c == 0 {
                break;
            }
            let next = |v: &Value, i: usize, lexer: &Self| match v {
                Value::Owned(v) => v.get(i).copied().unwrap_or(0),
                Value::Input(start) => lexer.buffers.at(start + i),
            };
            if expand && is_space(c) {
                self.in_word = false;
                i += 1;
                while is_space(next(&value, i, self)) {
                    i += 1;
                }
            } else {
                self.in_word = true;
                self.emit(c);
                i += 1;
            }
            self.track_word(started, |lexer| lexer.began);
            self.was_in_word = self.in_word;
            self.word_start = self.out_pos;
        }
        Ok(pos)
    }
}

/// Rewrites the line (up to its first NUL) so that it can be shown with a
/// caret under byte `pos`, within `width` columns, and returns the column.
/// Unprintable bytes become `?`, long lines are cut around `pos`.
pub fn sanitize_for_printing(line: &mut Vec<u8>, pos: usize, width: usize) -> usize {
    let mut read = 0;
    let mut write = 0;
    let mut shift = 0;
    let mut end = width;
    if pos >= width {
        shift = pos - width / 2;
        read = shift + 3;
        end = width - 3;
        line.resize(line.len().max(3), 0);
        line[..3].copy_from_slice(b"...");
        write = 3;
    }
    while write < end {
        let c = line.get(read).copied().unwrap_or(0);
        if c == 0 {
            break;
        }
        let shown = match c {
            c if is_space(c) => b' ',
            c @ 0x20..=0x7e => c,
            _ => b'?',
        };
        if write >= line.len() {
            line.resize(write + 1, 0);
        }
        line[write] = shown;
        write += 1;
        read += 1;
    }
    line.resize(line.len().max(write + 4), 0);
    if end < width {
        line[write..write + 3].copy_from_slice(b"...");
        write += 3;
    }
    line[write] = 0;
    pos - shift
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &[u8]) -> Result<Option<Vec<u8>>, InvalidVariable> {
        Ok(match name {
            b"ONE" => Some(b"a b  c".to_vec()),
            b"EMPTY" => Some(Vec::new()),
            _ => None,
        })
    }

    fn lex(line: &str) -> (Parsed, Vec<String>) {
        let mut line = line.as_bytes().to_vec();
        let mut out = Vec::new();
        let parsed = parse_line(&mut line, Some(&mut out), 1024, Syntax::all(), &env);
        let words = (0..parsed.count.min(MAX_WORDS))
            .map(|i| String::from_utf8_lossy(parsed.word(&out, i)).into_owned())
            .collect();
        (parsed, words)
    }

    fn words(line: &str) -> Vec<String> {
        let (parsed, words) = lex(line);
        assert_eq!(parsed.errors, Errors::empty(), "{line}");
        words
    }

    fn error(line: &str) -> (Errors, usize) {
        let (parsed, _) = lex(line);
        (parsed.errors, parsed.error_at.unwrap())
    }

    #[test]
    fn quotes_escapes_comments() {
        assert_eq!(words("  a\t\"b c\" 'd \"e' # f"), ["a", "b c", "d \"e"]);
        assert_eq!(
            words(r#"a\ b\#c \x41\t\q "\$ONE" '\n'"#),
            ["a b#c", "A\t\\q", "$ONE", "\\n"]
        );
        assert_eq!(words("a\"b\"'c'd"), ["abcd"]);
        assert_eq!(words(""), Vec::<String>::new());
        assert_eq!(words("\"\" x"), ["", "x"]);
        assert_eq!(words("é $ONE"), ["é", "$ONE"]);
    }

    #[test]
    fn variables() {
        assert_eq!(words("\"$ONE\""), ["a b  c"]);
        assert_eq!(words("\"<${ONE[*]}>\""), ["<a", "b", "c>"]);
        assert_eq!(words("\"${NOPE-d e}\" \"${ONE-x}\""), ["d e", "a b  c"]);
        assert_eq!(words("\"${NOPE[*]}\" z"), ["z"]);
        assert_eq!(words("\"${EMPTY[*]}\" z"), ["z"]);
        assert_eq!(words("\"$NOPE\" z"), ["", "z"]);
    }

    #[test]
    fn positions_of_empty_words() {
        let (parsed, _) = lex("a \"$NOPE\"");
        assert_eq!(parsed.error_at, Some(4));
        let (parsed, _) = lex("a \"\" b");
        assert_eq!(parsed.error_at, Some(3));
        let (parsed, _) = lex("a b");
        assert_eq!(parsed.error_at, None);
    }

    #[test]
    fn errors() {
        assert_eq!(error("a \"b"), (Errors::UNMATCHED_QUOTE, 2));
        assert_eq!(error("a 'b"), (Errors::UNMATCHED_QUOTE, 2));
        assert_eq!(words("a ${x"), ["a", "${x"]);
        assert_eq!(error("\"${x\""), (Errors::UNMATCHED_BRACE, 2));
        assert_eq!(error("\"${1}\""), (Errors::BAD_VARIABLE_NAME, 3));
        assert_eq!(error("\"${x[y]}\""), (Errors::BAD_EXPANSION, 4));
        assert_eq!(error(r"a \x4"), (Errors::BAD_HEX, 2));
    }

    #[test]
    fn limits() {
        let line = "a ".repeat(65);
        let (parsed, words) = lex(&line);
        assert_eq!(parsed.errors, Errors::TOO_MANY_WORDS);
        assert_eq!((parsed.count, words.len()), (65, 64));
        let mut line = b"abcdef".to_vec();
        let mut out = Vec::new();
        let parsed = parse_line(&mut line, Some(&mut out), 3, Syntax::all(), &env);
        assert_eq!(parsed.errors, Errors::TOO_LARGE);
        assert_eq!(parsed.out_len, 7);
    }

    #[test]
    fn in_place_expansion_overwrites_the_input() {
        let syntax = Syntax::all() - Syntax::COMMENTS;
        let mut line = b"x(\"$ONE\",y)".to_vec();
        let len = line.len();
        let parsed = parse_line(&mut line, None, len + 1, syntax, &env);
        assert!(parsed.errors.contains(Errors::UNMATCHED_QUOTE));
    }

    #[test]
    fn sanitizing() {
        let mut line = b"a\tb\x01c".to_vec();
        assert_eq!(sanitize_for_printing(&mut line, 2, 80), 2);
        assert_eq!(c_str(&line), b"a b?c");
        let mut long = [vec![b'a'; 100], b"X".to_vec(), vec![b'b'; 100]].concat();
        let column = sanitize_for_printing(&mut long, 100, 80);
        assert_eq!(column, 40);
        let shown = c_str(&long);
        assert_eq!((shown.len(), shown[column]), (80, b'X'));
        assert!(shown.starts_with(b"...") && shown.ends_with(b"..."));
    }
}
