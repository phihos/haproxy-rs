//! `show events`: what the rings hold, and with `-w` what they get.
//! C: sink.c: cli_parse_show_events, ring.c: cli_io_handler_show_ring

use std::sync::Arc;

use hap_config::bind::AccessLevel;

use super::command::{Answer, Args, Client, Command, Reply, Severity, error};
use crate::log::SINKS;
use crate::runtime::Shared;

pub(super) const COMMANDS: &[Command] = &[Command::new(
    &["show", "events"],
    "show events [-0hnrswu]* [<sink>]        : show event sink state",
    show_events,
)];

/// A ring as `show events` reads it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Follow {
    pub sink: Vec<u8>,
    /// The number of the next message.
    pub next: u64,
    /// What ends each message.
    pub delimiter: u8,
    pub sanitize: bool,
    /// `-w`: new messages are waited for.
    pub wait: bool,
    /// `-u`: what the client sends does not end the wait.
    pub uninterruptible: bool,
}

impl Follow {
    /// Appends what has arrived since the last time.
    pub fn read(&mut self, shared: &Arc<Shared>, out: &mut Vec<u8>) {
        let Some(ring) = shared.logs.sinks.ring(&self.sink) else {
            return;
        };
        let (messages, next) = ring.since(self.next);
        self.next = next;
        for message in messages {
            if self.sanitize {
                out.extend(message.iter().map(|&c| match c {
                    b'\t' => b' ',
                    c if c.is_ascii_control() || c >= 0x80 => b'?',
                    c => c,
                }));
            } else {
                out.extend_from_slice(&message);
            }
            out.push(self.delimiter);
        }
    }
}

fn show_events(client: &mut Client, args: &Args<'_>) -> Answer {
    let mut name: Option<&[u8]> = None;
    let mut follow = Follow {
        sink: Vec::new(),
        next: 0,
        delimiter: b'\n',
        sanitize: false,
        wait: false,
        uninterruptible: false,
    };
    let mut new_only = false;
    let mut help = false;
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
                b'0' => follow.delimiter = 0,
                b'n' => new_only = true,
                b'w' => follow.wait = true,
                b'u' => {
                    follow.wait = true;
                    follow.uninterruptible = true;
                }
                b's' => follow.sanitize = true,
                b'r' => follow.sanitize = false,
                b'h' => {
                    help = true;
                    break 'words;
                }
                _ => return Err(error("unknown option")),
            }
        }
    }
    let Some(name) = name.filter(|_| !help) else {
        let mut list = b"Supported events sinks are listed below. Add combinations of -0(zero), \
                         -w(wait), -u(ninterruptible), -n(new), -r(raw), -s(anitize). Any key to \
                         stop.\n"
            .to_vec();
        for (name, kind, description) in SINKS {
            let line = format!("    {name:<10} : type={kind}, 0 dropped, {description}\n");
            list.extend(line.into_bytes());
        }
        return Ok(Reply::Message(Severity::Warning, list));
    };
    // C: without the level there is no answer.
    if client.require(AccessLevel::Operator).is_err() {
        return Ok(Reply::Silent);
    }
    if !SINKS.iter().any(|(sink, ..)| sink.as_bytes() == name) {
        return Err(error("No such event sink"));
    }
    let Some(ring) = client.shared.logs.sinks.ring(name) else {
        return Ok(Reply::Message(
            Severity::Notice,
            b"Nothing to report for this sink".to_vec(),
        ));
    };
    follow.sink = name.to_vec();
    if new_only {
        follow.next = ring.end();
    }
    Ok(Reply::Follow(follow))
}
