//! What a client of the master CLI sends, cut into what the master does itself
//! and what goes on to a process: one command at a time, after `@` prefixes and
//! the commands which only change the session.
//! C: cli.c: pcli_parse_request, pcli_find_and_exec_kw,
//! pcli_find_bidir_prefix, pcli_write_prompt

use hap_config::bind::AccessLevel;

/// How long a payload pattern may be for the master to notice it.
const MAX_PATTERN: usize = 64;

const PROMPT_USAGE: &str = "Usage: prompt [help | i | p | timed]*\n\
Changes the default prompt and interactive mode. Available options:\n\
\x20 help    display this help\n\
\x20 i       set to interactive mode only (no prompt, multi-command)\n\
\x20 p       set to prompt+interactive mode (prompt + multi-command)\n\
\x20 timed   toggle displaying the current date in the prompt\n\
Without any argument, toggles between i<->p.\n";

/// What a client has set for its session (`struct pcli_txn`).
#[derive(Debug, Clone)]
pub struct Session {
    pub level: AccessLevel,
    pub prompt: bool,
    pub timed: bool,
    pub expert: bool,
    pub experimental: bool,
    pub debug: bool,
    severity_number: bool,
    severity_string: bool,
    /// Whom commands without a prefix go to, 0 for the master.
    pub target: i32,
    /// The pattern that ends the payload being sent.
    pub payload: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// No complete command yet.
    More,
    /// Nothing to send on.
    Done,
    /// The session ends, after the prompt.
    Quit,
    /// The message, and what else has arrived is dropped.
    Error(Vec<u8>),
    /// For a process: `target` if a prefix named one. With `both`, everything
    /// goes both ways until the process closes (`@@`).
    Forward {
        data: Vec<u8>,
        target: Option<i32>,
        both: bool,
    },
}

/// The length of the command at the front of `data`, with the `;` or line feed
/// that ends it.
fn command_length(data: &[u8]) -> Option<usize> {
    let mut at = 0;
    while at < data.len() {
        match data[at] {
            b'\\' => at += 2,
            b';' | b'\n' => return Some(at + 1),
            _ => at += 1,
        }
    }
    None
}

/// Where the words of `text` are, backslashes and all.
fn split(text: &[u8]) -> Vec<(usize, usize)> {
    let blank = |c: u8| c == b' ' || c == b'\t';
    let mut words = Vec::new();
    let mut at = 0;
    while words.len() < hap_proxy::command_line::MAX_ARGS && at < text.len() {
        while at < text.len() && blank(text[at]) {
            at += 1;
        }
        if at >= text.len() || text[at] == 0 {
            break;
        }
        let start = at;
        while at < text.len() && !blank(text[at]) {
            at += if text[at] == b'\\' { 2 } else { 1 };
        }
        let end = at.min(text.len());
        words.push((start, end));
        at = end + 1;
    }
    words
}

impl Session {
    pub fn new(level: AccessLevel) -> Session {
        Session {
            level,
            prompt: false,
            timed: false,
            expert: false,
            experimental: false,
            debug: false,
            severity_number: false,
            severity_string: false,
            target: 0,
            payload: None,
        }
    }

    fn has(&self, level: AccessLevel) -> bool {
        let rank = |level| match level {
            AccessLevel::User => 1,
            AccessLevel::Operator => 2,
            AccessLevel::Admin => 3,
        };
        rank(self.level) >= rank(level)
    }

    /// What has a process treat the session as of its level.
    fn downgrade(&self) -> &'static [u8] {
        match self.level {
            AccessLevel::Admin => b"",
            AccessLevel::Operator => b"operator -;",
            AccessLevel::User => b"user -;",
        }
    }

    /// Takes from the front of `buffer` the next command, or in a payload the
    /// next line. `target_of` answers for an `@` prefix.
    pub fn step(&mut self, buffer: &mut Vec<u8>, target_of: impl Fn(&[u8]) -> Option<i32>) -> Step {
        if self.payload.is_some() {
            return self.payload_line(buffer);
        }
        let blanks = buffer
            .iter()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        if !buffer[blanks..].contains(&b'\n') {
            return Step::More;
        }
        if buffer[blanks..].starts_with(b"@@") {
            return self.both_ways(buffer, blanks, target_of);
        }
        let Some(length) = command_length(buffer) else {
            return Step::More;
        };
        let mut command: Vec<u8> = buffer.drain(..length).collect();
        let end = command.len() - 1;
        command[end] = b'\n';
        let words = split(&command[..end]);
        // The separator after each word goes on as a space.
        for &(_, after) in &words {
            if after < end {
                command[after] = b' ';
            }
        }
        // A word ends at a zero byte, as C's strings do.
        let word = |at: usize| {
            let word = words
                .get(at)
                .map_or(&[][..], |&(start, end)| &command[start..end]);
            word.split(|&c| c == 0).next().unwrap_or_default()
        };
        if let Some(last) = words.len().checked_sub(1)
            && let Some(pattern) = word(last).strip_prefix(b"<<")
            && pattern.len() < MAX_PATTERN
        {
            self.payload = Some(pattern.to_vec());
        }
        if words.is_empty() {
            return Step::Forward {
                data: self.prefixed(command, None),
                target: None,
                both: false,
            };
        }
        let first = word(0).to_vec();
        if first.starts_with(b"@") {
            let Some(pid) = target_of(&first) else {
                return Step::Error(
                    [
                        b"Can't find the target PID matching the prefix '",
                        &first[..],
                        b"'\n",
                    ]
                    .concat(),
                );
            };
            let Some(&(second, _)) = words.get(1) else {
                self.target = pid;
                return Step::Done;
            };
            command.drain(..second);
            return Step::Forward {
                data: self.prefixed(command, Some(pid)),
                target: Some(pid),
                both: false,
            };
        }
        let second = word(1);
        let denied = || Step::Error(b"Permission denied!\n".to_vec());
        match &first[..] {
            b"prompt" => {
                let (mut mode, mut timed) = (None, false);
                for at in 1..words.len() {
                    match word(at) {
                        b"i" => mode = Some(false),
                        b"p" => mode = Some(true),
                        b"timed" => timed = true,
                        _ => return Step::Error(PROMPT_USAGE.into()),
                    }
                }
                if timed {
                    self.timed = !self.timed;
                    mode = mode.or(Some(true));
                }
                self.prompt = mode.unwrap_or(!self.prompt);
                Step::Done
            }
            b"quit" => Step::Quit,
            b"operator" | b"user" => {
                let level = if first == b"operator" {
                    AccessLevel::Operator
                } else {
                    AccessLevel::User
                };
                if !self.has(level) {
                    return denied();
                }
                self.level = level;
                Step::Done
            }
            b"expert-mode" | b"experimental-mode" | b"mcli-debug-mode" => {
                if !self.has(AccessLevel::Admin) {
                    return denied();
                }
                let on = second == b"on";
                match &first[..] {
                    b"expert-mode" => self.expert = on,
                    b"experimental-mode" => self.experimental = on,
                    _ => self.debug = on,
                }
                Step::Done
            }
            b"set" if second == b"severity-output" => {
                match word(2) {
                    b"none" => (self.severity_number, self.severity_string) = (false, false),
                    b"string" => self.severity_string = true,
                    b"number" => self.severity_number = true,
                    _ => {
                        return Step::Error(
                            b"one of 'none', 'number', 'string' is a required argument\n".to_vec(),
                        );
                    }
                }
                Step::Done
            }
            _ => Step::Forward {
                data: self.prefixed(command, None),
                target: None,
                both: false,
            },
        }
    }

    /// Puts the commands which carry the session's settings in front of
    /// `command`, unless it is an empty line.
    fn prefixed(&self, mut command: Vec<u8>, target: Option<i32>) -> Vec<u8> {
        // C writes spaces over the zero bytes which end its words, and over
        // those the client sent with them.
        for byte in &mut command {
            if *byte == 0 {
                *byte = b' ';
            }
        }
        if command.len() <= 1 {
            return command;
        }
        let mut out = self.downgrade().to_vec();
        let mut add = |on: bool, text: &str| {
            if on {
                out.extend_from_slice(text.as_bytes());
            }
        };
        add(self.severity_number, "set severity-output number -;");
        add(self.severity_string, "set severity-output string -;");
        add(self.expert, "expert-mode on -;");
        add(self.experimental, "experimental-mode on -;");
        // Also for a command whose process is that of the session.
        add(
            self.debug && target.is_none_or(|pid| pid <= 0),
            "mcli-debug-mode on -;",
        );
        out.extend(command);
        out
    }

    /// `@@<process> [command]`
    fn both_ways(
        &mut self,
        buffer: &mut Vec<u8>,
        start: usize,
        target_of: impl Fn(&[u8]) -> Option<i32>,
    ) -> Step {
        let space = |c: u8| matches!(c, b'\t' | b'\n' | b'\r' | b' ');
        let rest = &buffer[start..];
        let word = rest[2..]
            .iter()
            .position(|&c| space(c))
            .map_or(rest.len(), |at| at + 2);
        let Some(pid) = target_of(&rest[1..word]) else {
            let message = [
                b"Can't find the target PID matching the prefix '",
                &rest[..word],
                b"'\n",
            ]
            .concat();
            return Step::Error(message);
        };
        let blank = rest[word..].iter().take_while(|&&c| space(c)).count();
        let mut data = rest[word + blank..].to_vec();
        if data.is_empty() {
            data = if self.prompt {
                b"prompt p".to_vec()
            } else {
                b"prompt i".to_vec()
            };
            if self.timed {
                data.extend_from_slice(b" timed");
            }
            data.push(b'\n');
        }
        let mut out = self.downgrade().to_vec();
        out.extend(data);
        buffer.clear();
        Step::Forward {
            data: out,
            target: Some(pid),
            both: true,
        }
    }

    fn payload_line(&mut self, buffer: &mut Vec<u8>) -> Step {
        let Some(at) = buffer.iter().position(|&c| c == b'\n') else {
            return Step::More;
        };
        let data: Vec<u8> = buffer.drain(..=at).collect();
        // The pattern is compared as C's strings are.
        let line = &data[..at];
        if self.payload.as_deref() == Some(line) {
            self.payload = None;
        }
        Step::Forward {
            data,
            target: None,
            both: false,
        }
    }

    /// `pcli_write_prompt()`. `master` says what the master's prompt shows, the
    /// seconds it has run and whether a reload has failed; `worker` the seconds
    /// a worker has run, `None` for one that is gone.
    pub fn write_prompt(
        &self,
        master: impl Fn() -> (u64, bool),
        worker: impl Fn(i32) -> Option<u64>,
    ) -> Vec<u8> {
        if !self.prompt {
            return Vec::new();
        }
        if self.payload.is_some() {
            return b"+ ".to_vec();
        }
        let clock = |up: u64| {
            format!(
                "[{}:{:02}:{:02}:{:02}] ",
                up / 86_400,
                up / 3600 % 24,
                up / 60 % 60,
                up % 60
            )
        };
        let mut out = String::new();
        if self.target == 0 {
            let (up, failed) = master();
            if self.timed {
                out += &clock(up);
            }
            out += "master";
            if failed {
                out += "[ReloadFailed]";
            }
        } else {
            if self.timed {
                out += &worker(self.target).map_or_else(|| "[gone] ".to_owned(), clock);
            }
            out += &self.target.to_string();
        }
        if self.experimental || self.expert || self.debug {
            out.push('(');
            for (on, letter) in [
                (self.experimental, 'x'),
                (self.expert, 'e'),
                (self.debug, 'd'),
            ] {
                if on {
                    out.push(letter);
                }
            }
            out.push(')');
        }
        out += "> ";
        out.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(prefix: &[u8]) -> Option<i32> {
        match prefix {
            b"@1" => Some(7),
            b"@master" | b"@" => Some(0),
            _ => None,
        }
    }

    fn steps(session: &mut Session, input: &str) -> Vec<Step> {
        let mut buffer = input.as_bytes().to_vec();
        let mut steps = Vec::new();
        loop {
            match session.step(&mut buffer, target) {
                Step::More => return steps,
                step @ Step::Error(_) => {
                    steps.push(step);
                    return steps;
                }
                step => steps.push(step),
            }
        }
    }

    fn forward(data: &str, target: Option<i32>, both: bool) -> Step {
        Step::Forward {
            data: data.into(),
            target,
            both,
        }
    }

    #[test]
    fn commands_are_cut_and_prefixed() {
        let mut session = Session::new(AccessLevel::Admin);
        assert_eq!(steps(&mut session, "echo a;"), []);
        assert_eq!(
            steps(&mut session, "@1\tshow  a\\;b;x\n"),
            [
                forward("show  a\\;b\n", Some(7), false),
                forward("x\n", None, false)
            ]
        );
        session.level = AccessLevel::User;
        assert_eq!(
            steps(&mut session, "@1 y\n\n"),
            [
                forward("user -;y\n", Some(7), false),
                forward("\n", None, false)
            ]
        );
        assert_eq!(
            steps(&mut session, "operator\nz\n"),
            [Step::Error(b"Permission denied!\n".to_vec())]
        );
        assert_eq!(steps(&mut session, "@1\n"), [Step::Done]);
        assert_eq!(session.target, 7);
    }

    #[test]
    fn settings_of_the_session_go_along() {
        let mut session = Session::new(AccessLevel::Operator);
        session.expert = true;
        session.debug = true;
        assert_eq!(
            steps(&mut session, "set severity-output number;a\n@1 b\n"),
            [
                Step::Done,
                forward(
                    "operator -;set severity-output number -;expert-mode on -;mcli-debug-mode on -;a\n",
                    None,
                    false
                ),
                forward(
                    "operator -;set severity-output number -;expert-mode on -;b\n",
                    Some(7),
                    false
                ),
            ]
        );
    }

    #[test]
    fn zero_bytes_go_on_as_spaces() {
        let mut session = Session::new(AccessLevel::Admin);
        assert_eq!(
            steps(&mut session, "echo a\0 b;x\0\n"),
            [
                forward("echo a  b\n", None, false),
                forward("x \n", None, false)
            ]
        );
    }

    #[test]
    fn a_payload_goes_on_line_by_line() {
        let mut session = Session::new(AccessLevel::Admin);
        assert_eq!(
            steps(&mut session, "@1 set x <<E\nl;1\nE\n"),
            [
                forward("set x <<E\n", Some(7), false),
                forward("l;1\n", None, false),
                forward("E\n", None, false),
            ]
        );
        assert_eq!(session.payload, None);
    }

    #[test]
    fn both_ways_takes_all_there_is() {
        let mut session = Session::new(AccessLevel::Admin);
        assert_eq!(
            steps(&mut session, " @@1\n"),
            [forward("prompt i\n", Some(7), true)]
        );
        session.prompt = true;
        assert_eq!(
            steps(&mut session, "@@1 \n a;b\nc"),
            [forward("a;b\nc", Some(7), true)]
        );
        assert_eq!(
            steps(&mut session, "@@9 x\n"),
            [Step::Error(
                b"Can't find the target PID matching the prefix '@@9'\n".to_vec()
            )]
        );
    }

    #[test]
    fn prompts_name_the_process() {
        let mut session = Session::new(AccessLevel::Admin);
        session.prompt = true;
        session.timed = true;
        session.expert = true;
        let text = session.write_prompt(|| (90_061, true), |_| None);
        assert_eq!(text, b"[1:01:01:01] master[ReloadFailed](e)> ");
        session.target = 7;
        let text = session.write_prompt(|| (0, false), |_| None);
        assert_eq!(text, b"[gone] 7(e)> ");
    }
}
