//! `debug dev log`
//! C: debug.c: debug_parse_cli_log()

use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;

use super::command::{Answer, Args, Client, Command, Reply, Restriction};

pub(super) const COMMANDS: &[Command] = &[Command {
    words: &["debug", "dev", "log"],
    usage: "debug dev log    [msg] ...              : send this msg to global logs",
    restriction: Restriction::Expert,
    run: log,
}];

/// `LOG_INFO`
const INFO: u8 = 6;

fn log(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let shared = &client.shared;
    shared.debug_commands.fetch_add(1, Ordering::Relaxed);
    let words: Vec<&[u8]> = (3..)
        .map(|at| args.get(at))
        .take_while(|w| !w.is_empty())
        .collect();
    let mut message = words.join(&b' ');
    // C's line is made in a buffer, and `send_log()` cuts trailing line ends.
    message.truncate(shared.global.tune.bufsize as usize - 1);
    message.truncate(shared.logs.size.saturating_sub(1));
    while message.last() == Some(&b'\n') {
        message.pop();
    }
    shared.logs.send_global(INFO, &message, shared.local_time);
    Ok(Reply::Silent)
}
