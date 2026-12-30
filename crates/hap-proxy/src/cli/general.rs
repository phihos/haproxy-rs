//! The commands on the connection itself and on the process's surroundings:
//! `help`, `prompt`, `quit`, levels and modes, `show env`, `show cli`.
//! C: cli.c

use std::sync::atomic::Ordering;
use std::time::Duration;

use hap_config::bind::{AccessLevel, SeverityOutput};
use hap_core::addr::Address;
use hap_core::number::atol;
use hap_core::units::{TimeUnit, parse_time};
use hap_core::version;

use super::command::{Answer, Args, Client, Command, Dump, PART, Reply, error, info};
use crate::Owner;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(&["help"], "", help),
    Command::new(&["_getsocks"], "", getsocks),
    Command::new(
        &["echo"],
        "echo <text>                             : print text to the output",
        echo,
    ),
    Command::new(&["prompt"], "", prompt),
    Command::new(&["quit"], "", quit),
    Command::new(&["expert-mode"], "", mode),
    Command::new(&["experimental-mode"], "", mode),
    Command::new(
        &["set", "anon", "on"],
        "set anon on [value]                     : activate the anonymized mode",
        anon_on,
    ),
    Command::new(
        &["set", "anon", "off"],
        "set anon off                            : deactivate the anonymized mode",
        anon_off,
    ),
    Command::new(
        &["set", "anon", "global-key"],
        "set anon global-key <value>             : change the global anonymizing key",
        anon_key,
    ),
    Command::new(
        &["set", "severity-output"],
        "set severity-output [none|number|string]: set presence of severity level in feedback \
         information",
        severity_output,
    ),
    Command::new(
        &["set", "timeout"],
        "set timeout [cli] <delay>               : change a timeout setting",
        set_timeout,
    ),
    Command::new(
        &["show", "anon"],
        "show anon                               : display the current state of anonymized mode",
        show_anon,
    ),
    Command::new(
        &["show", "env"],
        "show env [var]                          : dump environment variables known to the process",
        show_env,
    ),
    Command::new(
        &["show", "cli", "sockets"],
        "show cli sockets                        : dump list of cli sockets",
        show_sockets,
    ),
    Command::new(
        &["show", "cli", "level"],
        "show cli level                          : display the level of the current CLI session",
        show_level,
    ),
    Command::new(
        &["show", "startup-logs"],
        "show startup-logs                       : report logs emitted during HAProxy startup",
        show_startup_logs,
    ),
    Command::new(
        &["show", "version"],
        "show version                            : show version of the current process",
        show_version,
    ),
    Command::new(
        &["operator"],
        "operator                                : lower the level of the current CLI session to \
         operator",
        lower_level,
    ),
    Command::new(
        &["user"],
        "user                                    : lower the level of the current CLI session to \
         user",
        lower_level,
    ),
];

fn help(client: &mut Client, args: &Args<'_>) -> Answer {
    Ok(info(client.usage(args)))
}

fn echo(_: &mut Client, args: &Args<'_>) -> Answer {
    let mut text = Vec::new();
    for at in (1..).take_while(|&at| !args.get(at).is_empty()) {
        if at > 1 {
            text.push(b' ');
        }
        text.extend_from_slice(args.get(at));
    }
    text.push(b'\n');
    Ok(info(text))
}

const PROMPT_USAGE: &str = "Usage: prompt [help | n | i | p | timed]*\n\
Changes the default prompt and interactive mode. Available options:\n\
\x20 help    display this help\n\
\x20 n       set to single-command mode (no prompt, single command)\n\
\x20 i       set to interactive mode only (no prompt, multi-command)\n\
\x20 p       set to prompt+interactive mode (prompt + multi-command)\n\
\x20 timed   toggle displaying the current date in the prompt\n\
Without any argument, toggles between n/i->p, p->n.\n";

fn prompt(client: &mut Client, args: &Args<'_>) -> Answer {
    // Whether to prompt and whether to stay, when a word says it.
    let mut forced = None;
    let mut timed = false;
    for at in (1..).take_while(|&at| !args.get(at).is_empty()) {
        match args.get(at) {
            b"n" => forced = Some((false, false)),
            b"i" => forced = Some((false, true)),
            b"p" => forced = Some((true, true)),
            b"timed" => timed = true,
            b"help" => return Ok(info(PROMPT_USAGE)),
            _ => return Err(error(PROMPT_USAGE)),
        }
    }
    if timed {
        client.show_prompt = false;
        client.interactive = false;
        client.timed = !client.timed;
        forced = forced.or(Some((true, true)));
    }
    let toggled = !(client.show_prompt && client.interactive);
    (client.show_prompt, client.interactive) = forced.unwrap_or((toggled, toggled));
    Ok(Reply::Silent)
}

fn quit(client: &mut Client, _: &Args<'_>) -> Answer {
    client.quit = true;
    Ok(Reply::Silent)
}

fn lower_level(client: &mut Client, args: &Args<'_>) -> Answer {
    client.no_line_feed |= args.get(1) == b"-";
    let level = if args.get(0) == b"operator" {
        AccessLevel::Operator
    } else {
        AccessLevel::User
    };
    client.require(level)?;
    client.level = level;
    client.expert = false;
    client.experimental = false;
    Ok(Reply::Silent)
}

fn mode(client: &mut Client, args: &Args<'_>) -> Answer {
    client.no_line_feed |= !args.get(1).is_empty() && args.get(2) == b"-";
    client.require(AccessLevel::Admin)?;
    let (name, flag) = if args.get(0) == b"expert-mode" {
        ("expert-mode", &mut client.expert)
    } else {
        ("experimental-mode", &mut client.experimental)
    };
    if args.get(1).is_empty() {
        let state = if *flag { "ON" } else { "OFF" };
        return Ok(info(format!("{name} is {state}\n")));
    }
    *flag = args.get(1) == b"on";
    Ok(Reply::Silent)
}

/// A key of anonymization: the number `text` starts with, if at least `least`.
fn key(text: &[u8], least: i64) -> Option<u32> {
    let value = atol(text);
    u32::try_from(value).ok().filter(|_| value >= least)
}

fn anon_on(client: &mut Client, args: &Args<'_>) -> Answer {
    client.anon_key = if args.get(3).is_empty() {
        match client.shared.anon_key.load(Ordering::Relaxed) {
            0 => crate::runtime::random().max(1),
            global => global,
        }
    } else {
        key(args.get(3), 1)
            .ok_or_else(|| error("Value out of range (1 to 4294967295 expected).\n"))?
    };
    Ok(Reply::Silent)
}

fn anon_off(client: &mut Client, args: &Args<'_>) -> Answer {
    if !args.get(3).is_empty() {
        return Err(error(
            "Key can't be added while disabling anonymized mode\n",
        ));
    }
    client.anon_key = 0;
    Ok(Reply::Silent)
}

/// C reads the key from the word `global-key`, so whatever is given, the key
/// is cleared.
fn anon_key(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let value = key(args.get(2), 0).unwrap_or(0);
    client.shared.anon_key.store(value, Ordering::Relaxed);
    Ok(Reply::Silent)
}

fn show_anon(client: &mut Client, _: &Args<'_>) -> Answer {
    let state = if client.anon_key == 0 {
        "Anonymized mode disabled"
    } else {
        "Anonymized mode enabled"
    };
    if client.anon_key != 0 && client.level != AccessLevel::User {
        return Ok(info(format!("{state}\nKey : {}\n", client.anon_key)));
    }
    Ok(info(format!("{state}\n")))
}

fn severity_output(client: &mut Client, args: &Args<'_>) -> Answer {
    client.no_line_feed |= args.get(3) == b"-";
    client.severity = match args.get(2) {
        b"none" => SeverityOutput::None,
        b"number" => SeverityOutput::Number,
        b"string" => SeverityOutput::String,
        _ => {
            return Err(error(
                "one of 'none', 'number', 'string' is a required argument\n",
            ));
        }
    };
    Ok(Reply::Silent)
}

fn set_timeout(client: &mut Client, args: &Args<'_>) -> Answer {
    if args.get(2) != b"cli" {
        return Err(error("'set timeout' only supports 'cli'.\n"));
    }
    if args.get(3).is_empty() {
        return Err(error("Expects an integer value.\n"));
    }
    let time = parse_time(args.get(3), TimeUnit::Seconds);
    match time.value(|w| client.time_warning(&w)) {
        Ok(seconds) if seconds >= 1 => {
            client.timeout = Some(Duration::from_secs(seconds.into()));
            Ok(Reply::Silent)
        }
        _ => Err(error("Invalid timeout value.\n")),
    }
}

fn show_env(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let wanted = args.get(2);
    let line = |(name, value): (&[u8], &[u8])| [name, b"=", value, b"\n"].concat();
    if !wanted.is_empty() {
        let found = client
            .shared
            .env
            .entries()
            .find(|(name, _)| *name == wanted);
        let found = found.ok_or_else(|| error("Variable not found\n"))?;
        return Ok(Reply::Output(line(found)));
    }
    let shared = client.shared.clone();
    let mut at = 0;
    Ok(Reply::Dump(Dump::new(move |out| {
        for found in shared.env.entries().skip(at) {
            if out.len() >= PART {
                return true;
            }
            out.extend(line(found));
            at += 1;
        }
        false
    })))
}

fn show_sockets(client: &mut Client, _: &Args<'_>) -> Answer {
    let mut out = b"# socket lvl processes\n".to_vec();
    let shared = &client.shared;
    for listener in &shared.listeners {
        let Owner::Cli { bind } = listener.owner else {
            continue;
        };
        let endpoint = &listener.endpoint;
        let address = match &endpoint.address {
            Address::V4(ip) => format!("ipv4@{ip}:{} ", endpoint.port).into_bytes(),
            Address::V6(ip) => format!("ipv6@[{ip}]:{} ", endpoint.port).into_bytes(),
            Address::Unix(path) => [b"unix@", &path[..], b" "].concat(),
            Address::Abns(name) | Address::Abnsz(name) => {
                let name = name.split(|&c| c == 0).next().unwrap_or_default();
                [b"abns@", name, b" "].concat()
            }
            Address::Sockpair(fd) => format!("sockpair@{fd} ").into_bytes(),
            _ => b"unknown ".to_vec(),
        };
        out.extend(address);
        out.extend_from_slice(match shared.global.stats.sockets[bind].level {
            AccessLevel::Admin => b"admin all\n",
            AccessLevel::Operator => b"operator all\n",
            AccessLevel::User => b"user all\n",
        });
    }
    Ok(Reply::Output(out))
}

fn show_level(client: &mut Client, _: &Args<'_>) -> Answer {
    Ok(info(match client.level {
        AccessLevel::Admin => "admin\n",
        AccessLevel::Operator => "operator\n",
        AccessLevel::User => "user\n",
    }))
}

fn getsocks(_: &mut Client, _: &Args<'_>) -> Answer {
    Ok(Reply::Sockets)
}

fn show_startup_logs(client: &mut Client, _: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let mut out = Vec::new();
    if let Some(log) = client.shared.startup_log.get() {
        for message in log.messages() {
            out.extend([message, b"\n"].concat());
        }
    }
    Ok(Reply::Output(out))
}

fn show_version(_: &mut Client, _: &Args<'_>) -> Answer {
    Ok(info(format!("{}\n", version::version())))
}
