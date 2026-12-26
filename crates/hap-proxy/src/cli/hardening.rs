//! `show http-hardening` and `set http-hardening`.
//! C: http.c: cli_parse_show_http_hardening(), cli_parse_set_http_hardening()

use std::fmt::Write as _;

use hap_config::bind::AccessLevel;
use hap_core::number::atol;
use hap_http::h1::{Direction, Hardening, LiveHardening};

use super::command::{Answer, Args, Client, Command, Reply, error};
use crate::runtime::Shared;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["show", "http-hardening"],
        "show http-hardening [name]              : lists the profiles, or dumps one of them's rules",
        show,
    ),
    Command::new(
        &["set", "http-hardening"],
        "set http-hardening <name> <opt> on|off : enable or disable an option of a profile",
        set,
    ),
];

const UNKNOWN_PROFILE: &str = "Unknown http-hardening profile.\n";

fn lookup(shared: &Shared, name: &[u8]) -> Option<LiveHardening> {
    shared.hardening.lookup(name)
}

fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    let name = args.get(2);
    let mut out = String::new();
    if name.is_empty() {
        let (implicit, declared) = client.shared.hardening.listed();
        for name in implicit {
            let _ = writeln!(out, "{name} (implicit)");
        }
        let mut out = out.into_bytes();
        for name in declared {
            out.extend([name, b"\n"].concat());
        }
        return Ok(Reply::Output(out));
    }
    let Some(profile) = lookup(&client.shared, name) else {
        return Ok(error(UNKNOWN_PROFILE));
    };
    let checks = profile.get();
    for &(word, check, direction) in Hardening::KEYWORDS {
        let direction = match direction {
            Direction::Request => "req",
            Direction::Response => "res",
            Direction::Both => "-",
        };
        let on = if checks.has(check) { "on" } else { "off" };
        let number = check.0.trailing_zeros() + 1;
        let _ = writeln!(out, "{number:2} {word:<40}  {direction:<3}  {on}");
    }
    Ok(Reply::Output(out.into_bytes()))
}

/// The checks and sets a word may name, in the order of C's table.
fn keywords() -> impl Iterator<Item = (&'static str, Hardening)> {
    let single = Hardening::KEYWORDS.iter().map(|&(w, check, _)| (w, check));
    single.chain([
        ("all-reject", Hardening::ALL_REJECT),
        ("all-delete", Hardening::ALL_DELETE),
        ("all", Hardening::ALL),
    ])
}

fn set(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let (name, option, value) = (args.get(2), args.get(3), args.get(4));
    if name.is_empty() || option.is_empty() || value.is_empty() || !args.get(5).is_empty() {
        return Ok(error(
            "Usage: set http-hardening <name> <option> {on|off}\n",
        ));
    }
    let Some(profile) = lookup(&client.shared, name) else {
        return Ok(error(UNKNOWN_PROFILE));
    };
    // `atoi()`: a check may be named by its number.
    let number = atol(option) as i32;
    let numbered = u32::try_from(number - 1)
        .ok()
        .filter(|&bit| bit < 32)
        .and_then(|bit| keywords().find(|(_, c)| c.0 == 1 << bit));
    let found = numbered.or_else(|| keywords().find(|(word, _)| word.as_bytes() == option));
    let Some((_, checks)) = found else {
        let near = hap_core::fingerprint::best_match(option, keywords().map(|(w, _)| w.as_bytes()));
        let mut text = b"Unknown http-hardening option.".to_vec();
        if let Some(near) = near {
            text.extend([b" Maybe you meant '", near, b"' ?"].concat());
        }
        text.push(b'\n');
        return Ok(error(text));
    };
    let on = match value {
        b"on" => true,
        b"off" => false,
        _ => return Ok(error("Expects 'on' or 'off'.\n")),
    };
    profile.set(checks, on);
    Ok(Reply::Silent)
}
