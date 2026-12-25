//! `show events`: what the rings hold, and with `-w` what they get.
//! C: sink.c: cli_parse_show_events, ring.c: cli_io_handler_show_ring

use hap_config::bind::AccessLevel;

use super::command::{Answer, Args, Client, Command, Reply, Severity, error};
use crate::ring::{Reader, Took};

pub(super) const COMMANDS: &[Command] = &[Command::new(
    &["show", "events"],
    "show events [-0hnrswu]* [<sink>]        : show event sink state",
    show_events,
)];

/// A ring as `show events` reads it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Follow {
    pub reader: Reader,
    /// What ends each message.
    pub delimiter: u8,
    pub sanitize: bool,
    /// `-n`: it starts after the newest one.
    pub new_only: bool,
    /// `-w`: new messages are waited for.
    pub wait: bool,
    /// `-u`: what the client sends does not end the wait.
    pub uninterruptible: bool,
}

impl Follow {
    /// Appends messages to `out` until it holds `room` bytes. True if there is
    /// no other one to read now.
    pub fn read(&mut self, out: &mut Vec<u8>, room: usize) -> bool {
        let (delimiter, sanitize) = (self.delimiter, self.sanitize);
        self.reader.read(self.new_only, |message| {
            // One too long to ever fit is skipped.
            if message.len() + 1 > room {
                return Took::Message;
            }
            if out.len() + message.len() + 1 > room {
                return Took::Nothing;
            }
            if sanitize {
                out.extend(message.iter().map(|&c| match c {
                    b'\t' => b' ',
                    c if c.is_ascii_control() || c >= 0x80 => b'?',
                    c => c,
                }));
            } else {
                out.extend_from_slice(message);
            }
            out.push(delimiter);
            Took::Message
        })
    }
}

fn show_events(client: &mut Client, args: &Args<'_>) -> Answer {
    let mut name: Option<&[u8]> = None;
    let (mut delimiter, mut sanitize, mut new_only) = (b'\n', false, false);
    let (mut wait, mut uninterruptible, mut help) = (false, false, false);
    let mut at = 2;
    'words: while !args.get(at).is_empty() {
        let word = args.get(at);
        at += 1;
        let Some(flags) = word.strip_prefix(b"-") else {
            if name.is_some() {
                return Err(error("only one sink name may be specified."));
            }
            name = Some(word);
            continue;
        };
        for flag in flags {
            match flag {
                b'0' => delimiter = 0,
                b'n' => new_only = true,
                b'w' => wait = true,
                b'u' => (wait, uninterruptible) = (true, true),
                b's' => sanitize = true,
                b'r' => sanitize = false,
                b'h' => {
                    help = true;
                    break 'words;
                }
                _ => return Err(error("unknown option")),
            }
        }
    }
    let sinks = &client.shared.logs.sinks;
    let Some(name) = name.filter(|_| !help) else {
        let mut list = b"Supported events sinks are listed below. Add combinations of -0(zero), \
                         -w(wait), -u(ninterruptible), -n(new), -r(raw), -s(anitize). Any key to \
                         stop.\n"
            .to_vec();
        for sink in sinks.list() {
            let kind = if sink.ring().is_some() {
                "buffer"
            } else {
                "fd"
            };
            list.extend_from_slice(b"    ");
            list.extend_from_slice(&sink.name);
            list.extend(std::iter::repeat_n(
                b' ',
                10usize.saturating_sub(sink.name.len()),
            ));
            let line = format!(" : type={kind}, {} dropped, ", sink.dropped());
            list.extend(line.into_bytes());
            list.extend_from_slice(&sink.description);
            list.push(b'\n');
        }
        return Ok(Reply::Message(Severity::Warning, list));
    };
    // C: without the level there is no answer.
    if client.require(AccessLevel::Operator).is_err() {
        return Ok(Reply::Silent);
    }
    let Some(sink) = client.shared.logs.sinks.find(name) else {
        return Err(error("No such event sink"));
    };
    let Some(ring) = sink.ring() else {
        return Ok(Reply::Message(
            Severity::Notice,
            b"Nothing to report for this sink".to_vec(),
        ));
    };
    let Some(reader) = Reader::attach(ring) else {
        return Err(error(
            "Sorry, too many watchers (254) on this ring buffer. What could it have so \
             interesting to attract so many watchers ?",
        ));
    };
    Ok(Reply::Follow(Follow {
        reader,
        delimiter,
        sanitize,
        new_only,
        wait,
        uninterruptible,
    }))
}
