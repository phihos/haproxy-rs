//! Cutting what a client sends into command lines and payloads, as bytes
//! arrive. C: cli.c: cli_parse_cmdline, cli_process_cmdline

/// The longest end pattern of a payload (`MAX_PAYLOAD_PATTERN_SIZE`).
const MAX_PATTERN: usize = 64;

/// The most words a command has (`MAX_CLI_ARGS`).
pub const MAX_ARGS: usize = 64;

const TOO_BIG_COMMAND: &str = "The command line is too big for the buffer size. Please change \
     'tune.bufsize' in the configuration to use a bigger command.\n";
const TOO_BIG_PAYLOAD: &str = "The payload is too big. Please change \
     'tune.cli.max-payload-size' in the configuration to use a bigger payload.\n";

/// A complete command line with its payload, if it has one.
#[derive(Debug, PartialEq, Eq)]
pub struct Line {
    /// The commands, each ended by a NUL.
    commands: Vec<u8>,
    payload: Option<Vec<u8>>,
}

impl Line {
    /// The commands in order. The payload goes to the last one.
    pub fn commands(&self) -> impl Iterator<Item = Command<'_>> {
        let count = self.commands.iter().filter(|&&c| c == 0).count();
        self.commands
            .split(|&c| c == 0)
            .take(count)
            .enumerate()
            .map(move |(at, text)| {
                let last = at + 1 == count;
                Command {
                    text,
                    payload: self.payload.as_deref().filter(|_| last),
                    last,
                }
            })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Command<'a> {
    pub text: &'a [u8],
    pub payload: Option<&'a [u8]>,
    /// Nothing else of the line follows (`APPCTX_CLI_ST1_LASTCMD`).
    pub last: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Nothing complete yet.
    More,
    Line(Line),
    /// The connection is told this and closed.
    Error(&'static str),
}

#[derive(Debug)]
struct Payload {
    /// Where the pattern starts in the command line, which ends there.
    at: usize,
    pattern: Vec<u8>,
    data: Vec<u8>,
    /// The room of the payload's buffer.
    size: usize,
    /// Where an incomplete line starts in `data`.
    partial: Option<usize>,
}

/// The state of reading one connection's commands.
#[derive(Debug)]
pub struct Input {
    /// `tune.bufsize`
    bufsize: usize,
    /// `tune.cli.max-payload-size`, 0 for none bigger than the buffer.
    max_payload: usize,
    line: Vec<u8>,
    payload: Option<Payload>,
}

/// The length of the first piece of `data` that an unescaped `\n` or `;` ends,
/// delimiter included, if it is at most `room` (`b_getdelim`).
fn delimited(data: &[u8], room: usize) -> Option<usize> {
    let mut escaped = false;
    for (at, &c) in data.iter().take(room).enumerate() {
        if escaped || c == b'\\' {
            escaped = !escaped;
        } else if c == b'\n' || c == b';' {
            return Some(at + 1);
        }
    }
    None
}

/// Takes the first `len` bytes of `input`.
fn take<'a>(input: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (taken, rest) = input.split_at(len);
    *input = rest;
    taken
}

impl Input {
    pub fn new(bufsize: usize, max_payload: usize) -> Input {
        Input {
            bufsize,
            max_payload,
            line: Vec::new(),
            payload: None,
        }
    }

    /// Whether a payload is being read (`APPCTX_CLI_ST1_PAYLOAD`).
    pub fn in_payload(&self) -> bool {
        self.payload.is_some()
    }

    /// Takes from the front of `input` what makes up the next command line.
    /// The caller keeps at most `tune.bufsize` bytes there, and drops what
    /// is taken when it likes: moving the rest up for every line costs more
    /// than the line.
    pub fn parse(&mut self, input: &mut &[u8]) -> Parsed {
        while !input.is_empty() {
            let parsed = if self.payload.is_some() {
                self.payload_line(input)
            } else {
                self.command_segment(input)
            };
            if let Some(parsed) = parsed {
                return parsed;
            }
        }
        Parsed::More
    }

    fn command_segment(&mut self, input: &mut &[u8]) -> Option<Parsed> {
        let room = self.bufsize.saturating_sub(self.line.len());
        let Some(len) = delimited(input, room) else {
            if room == 0 || input.len() > room - 1 {
                return Some(Parsed::Error(TOO_BIG_COMMAND));
            }
            return Some(Parsed::More);
        };
        let start = self.line.len();
        self.line.extend_from_slice(take(input, len));
        // The delimiter becomes a NUL.
        let end = self.line.len() - 1;
        let delimiter = std::mem::replace(&mut self.line[end], 0);
        if delimiter == b';' {
            return None;
        }
        let blanks = self.line[start..end]
            .iter()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        let from = start + blanks;
        let mut to = end;
        if to > from && self.line[to - 1] == b'\r' {
            to -= 1;
            self.line[to] = 0;
        }
        if to == from {
            return Some(self.complete());
        }
        // Whether the line ends by `<<` and a pattern.
        let last = self.line[from + 1..to]
            .iter()
            .rposition(|&c| c == b' ' || c == b'\t')
            .map_or(from, |at| from + 1 + at + 1);
        let word = &self.line[last..];
        let word = &word[..word.iter().position(|&c| c == 0).unwrap_or(word.len())];
        let Some(pattern) = word.strip_prefix(b"<<") else {
            return Some(self.complete());
        };
        if last == from {
            return Some(Parsed::Error(
                "The payload cannot be passed without command.\n",
            ));
        }
        if pattern.len() > MAX_PATTERN {
            return Some(self.complete());
        }
        let pattern = pattern.to_vec();
        // The last command ends before the pattern.
        self.line[last] = 0;
        self.payload = Some(Payload {
            at: last,
            pattern,
            data: Vec::new(),
            size: self.bufsize.saturating_sub(self.line.len()),
            partial: None,
        });
        None
    }

    fn payload_line(&mut self, input: &mut &[u8]) -> Option<Parsed> {
        let payload = self.payload.as_mut()?;
        loop {
            let room = payload.size.saturating_sub(payload.data.len());
            // One byte of the room is for C's NUL.
            let found = input
                .iter()
                .take(room.saturating_sub(1))
                .position(|&c| c == b'\n');
            if let Some(at) = found {
                let start = payload.data.len();
                payload.data.extend_from_slice(take(input, at + 1));
                let start = payload.partial.take().unwrap_or(start);
                let line = &payload.data[start..payload.data.len() - 1];
                let ends = line.len() == payload.pattern.len()
                    && line.iter().zip(&payload.pattern).all(|(a, b)| a == b);
                if !ends {
                    return None;
                }
                // The newline before the pattern goes with it.
                let len = payload.data.len() - start;
                let cut = if payload.data.len() > len {
                    len + 1
                } else {
                    len
                };
                payload.data.truncate(payload.data.len() - cut);
                return Some(self.complete());
            }
            if room != 0 && input.len() < room {
                // The start of a line: kept, to make room for the rest.
                payload.partial.get_or_insert(payload.data.len());
                payload.data.extend_from_slice(take(input, input.len()));
                return Some(Parsed::More);
            }
            let wanted = input.len() + payload.data.len();
            if self.max_payload == 0 || wanted + 1 > self.max_payload {
                return Some(Parsed::Error(TOO_BIG_PAYLOAD));
            }
            payload.size = (2 * wanted).min(self.max_payload);
        }
    }

    fn complete(&mut self) -> Parsed {
        let mut commands = std::mem::take(&mut self.line);
        let payload = self.payload.take().and_then(|payload| {
            commands.truncate(payload.at + 1);
            let mut data = payload.data;
            let given = !data.is_empty();
            // C works on NUL-terminated text.
            data.truncate(data.iter().position(|&c| c == 0).unwrap_or(data.len()));
            given.then_some(data)
        });
        Parsed::Line(Line { commands, payload })
    }
}

/// The words of a command, backslashes taken out. `None` if it has more than
/// [`MAX_ARGS`].
pub fn words(text: &[u8]) -> Option<Vec<Vec<u8>>> {
    let blank = |c: u8| c == b' ' || c == b'\t';
    let mut words = Vec::new();
    let mut at = 0;
    while words.len() < MAX_ARGS && at < text.len() {
        while text.get(at).copied().is_some_and(blank) {
            at += 1;
        }
        if at >= text.len() {
            break;
        }
        let start = at;
        while let Some(&c) = text.get(at) {
            if blank(c) {
                break;
            }
            at += if c == b'\\' { 2 } else { 1 };
        }
        let end = at.min(text.len());
        at = (end + 1).min(text.len());
        let raw = &text[start..end];
        let mut word = Vec::with_capacity(raw.len());
        let mut chars = raw.iter().copied().peekable();
        while let Some(c) = chars.next() {
            if c != b'\\' {
                word.push(c);
            } else if chars.peek() == Some(&b'\\') {
                word.push(b'\\');
                chars.next();
            }
        }
        words.push(word);
    }
    (at >= text.len() || words.len() < MAX_ARGS).then_some(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Commands = Vec<(Vec<u8>, Option<Vec<u8>>)>;

    fn lines(input: &mut Input, data: &[u8]) -> Result<Vec<Commands>, &'static str> {
        let mut buffer = data;
        let mut lines = Vec::new();
        loop {
            match input.parse(&mut buffer) {
                Parsed::More => return Ok(lines),
                Parsed::Line(line) => lines.push(
                    line.commands()
                        .map(|c| (c.text.to_vec(), c.payload.map(<[u8]>::to_vec)))
                        .collect(),
                ),
                Parsed::Error(message) => return Err(message),
            }
        }
    }

    fn texts(data: &[u8]) -> Vec<Vec<Vec<u8>>> {
        lines(&mut Input::new(1024, 4096), data)
            .expect("lines")
            .into_iter()
            .map(|line| line.into_iter().map(|(text, _)| text).collect())
            .collect()
    }

    #[test]
    fn several_commands_to_a_line() {
        assert_eq!(texts(b"a b;c\nd"), [[&b"a b"[..], b"c"]]);
        assert_eq!(texts(b"a\\;b\n"), [[b"a\\;b"]]);
        assert_eq!(texts(b"a\\\nb\n"), [[b"a\\\nb"]]);
        assert_eq!(texts(b"a;\n"), [[&b"a"[..], b""]]);
    }

    #[test]
    fn a_carriage_return_leaves_an_empty_command() {
        assert_eq!(texts(b"a\r\n"), [[&b"a"[..], b""]]);
    }

    #[test]
    fn a_payload_ends_at_its_pattern() {
        let mut input = Input::new(1024, 4096);
        let found = lines(&mut input, b"add x <<E\nk v\n\nEE\nE\n").expect("lines");
        assert_eq!(
            found,
            [vec![(b"add x ".to_vec(), Some(b"k v\n\nEE".to_vec()))]]
        );
        let found = lines(&mut input, b"a;b <<\nx\n\n").expect("lines");
        assert_eq!(
            found,
            [vec![
                (b"a".to_vec(), None),
                (b"b ".to_vec(), Some(b"x".to_vec()))
            ]]
        );
    }

    #[test]
    fn a_payload_grows_up_to_its_limit() {
        let mut input = Input::new(1024, 4096);
        assert_eq!(lines(&mut input, b"a <<E\n"), Ok(Vec::new()));
        // A line longer than the buffer arrives in pieces.
        for _ in 0..3 {
            assert_eq!(lines(&mut input, &[b'x'; 900]), Ok(Vec::new()));
        }
        let found = lines(&mut input, b"\nE\n").expect("lines");
        assert_eq!(found[0][0].1.as_ref().map(Vec::len), Some(2700));
        assert_eq!(lines(&mut input, b"a <<E\n"), Ok(Vec::new()));
        let mut result = Ok(Vec::new());
        for _ in 0..6 {
            result = result.and_then(|_| lines(&mut input, &[b'x'; 900]));
        }
        assert_eq!(result, Err(TOO_BIG_PAYLOAD));
    }

    #[test]
    fn a_line_may_fill_the_buffer() {
        let mut line = vec![b'x'; 1023];
        line.push(b'\n');
        assert_eq!(texts(&line)[0][0].len(), 1023);
        let mut input = Input::new(1024, 0);
        let long = vec![b'x'; 1024];
        assert_eq!(lines(&mut input, &long), Err(TOO_BIG_COMMAND));
    }

    #[test]
    fn words_are_unescaped() {
        let split = |text: &[u8]| words(text).expect("words");
        assert_eq!(split(b" a\\ b  c\\\\d \\e "), [&b"a b"[..], b"c\\d", b"e"]);
        assert_eq!(split(b"x\\"), [b"x"]);
        assert!(words(&b" a".repeat(MAX_ARGS)).is_some());
        assert!(words(&b" a".repeat(MAX_ARGS + 1)).is_none());
        let mut spaced = b" a".repeat(MAX_ARGS);
        spaced.extend_from_slice(b"  ");
        assert!(words(&spaced).is_none());
    }
}
