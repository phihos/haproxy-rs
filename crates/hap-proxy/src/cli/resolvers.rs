//! `show resolvers`
//! C: resolvers.c: cli_parse_stat_resolvers()

use super::command::{Answer, Args, Client, Command, Reply, error};

pub(super) const COMMANDS: &[Command] = &[Command::new(
    &["show", "resolvers"],
    "show resolvers [id]                     : dumps counters from all resolvers section and \
     associated name servers",
    show,
)];

fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    let only = Some(args.get(2)).filter(|name| !name.is_empty());
    match client.shared.resolvers.show(only) {
        Some(text) => Ok(Reply::Output(text)),
        None => Err(error("Can't find that resolvers section\n")),
    }
}
