//! `add acl` and `add map`. The other commands on maps and ACLs, and the
//! versions they prepare, are not there.
//! C: map.c: cli_parse_add_map

use std::net::Ipv4Addr;

use hap_config::bind::AccessLevel;
use hap_core::number::str2ui_unchecked;
use hap_sample::pattern::Parser;

use super::command::{Answer, Args, Client, Command, Reply, error};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["add", "acl"],
        "add acl [@<ver>] <acl> <pattern>        : add an acl entry",
        add,
    ),
    Command::new(
        &["add", "map"],
        "add map [@<ver>] <map> <key> <val>      : add a map entry (payload supported instead of \
         key/val)",
        add,
    ),
];

fn add(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let map = args.get(1) == b"map";
    let what = if map { "map" } else { "ACL" };
    // A version moves the other words.
    let version = args.get(2).strip_prefix(b"@");
    let at = 2 + usize::from(version.is_some());
    let missing = |offset: usize| args.get(at + offset).is_empty();
    if map {
        let short = match args.payload {
            None => missing(0) || missing(1) || missing(2),
            Some(_) => missing(0),
        };
        if short {
            return Err(error(
                "'add map' expects three parameters (map identifier, key and value) or one \
                 parameter (map identifier) and a payload\n",
            ));
        }
    } else if missing(0) || missing(1) {
        return Err(error(
            "'add acl' expects two parameters: ACL identifier and pattern.\n",
        ));
    }
    let shared = client.shared.clone();
    let Some(file) = shared.pattern_file(args.get(at)) else {
        return Err(error(format!(
            "Unknown {what} identifier. Please use #<id> or <file>.\n"
        )));
    };
    // Only the current version exists, as long as none can be prepared.
    if version.is_some_and(|v| str2ui_unchecked(v) as i32 > 0) {
        return Err(error(format!(
            "Version number in the future, please use 'prepare {}' before.\n",
            if map { "map" } else { "acl" }
        )));
    }
    if !map && file.two_columns {
        return Err(error(
            "This ACL is shared with a map containing samples. You must use the command 'add map' \
             to add values.\n",
        ));
    }
    let resolve = |_: &[u8]| -> Option<Ipv4Addr> { None };
    let parser = Parser {
        bufsize: shared.global.tune.bufsize as usize,
        resolve: &resolve,
    };
    let add = |key: &[u8], value: Option<&[u8]>| {
        file.add(key, value, parser)
            .map(drop)
            .map_err(|message| error(format!("{message}.\n")))
    };
    let Some(payload) = args.payload else {
        add(args.get(at + 1), map.then(|| args.get(at + 2)))?;
        return Ok(Reply::Silent);
    };
    let blank = |c: u8| c == b' ' || c == b'\t';
    for line in payload.split_inclusive(|&c| c == b'\n') {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let end = line.iter().position(|&c| blank(c)).unwrap_or(line.len());
        let (key, rest) = line.split_at(end);
        if !map {
            add(key, None)?;
            continue;
        }
        if rest.is_empty() {
            return Err(error([b"Missing value for key '", key, b"'.\n"].concat()));
        }
        let from = rest.iter().position(|&c| !blank(c)).unwrap_or(rest.len());
        add(key, Some(&rest[from..]))?;
    }
    Ok(Reply::Silent)
}
