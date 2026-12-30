//! `show resolvers`
//! C: resolvers.c: cli_parse_stat_resolvers()

use super::command::{Answer, Args, Client, Command, Dump, PART, Reply, error};

pub(super) const COMMANDS: &[Command] = &[Command::new(
    &["show", "resolvers"],
    "show resolvers [id]                     : dumps counters from all resolvers section and \
     associated name servers",
    show,
)];

fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    let only = Some(args.get(2)).filter(|name| !name.is_empty());
    let Some(start) = client.shared.resolvers.show_start(only) else {
        return Err(error("Can't find that resolvers section\n"));
    };
    let shared = client.shared.clone();
    let only = only.map(<[u8]>::to_vec);
    let (mut start, mut at) = (Some(start), 0);
    Ok(Reply::Dump(Dump::new(move |out| {
        out.extend(start.take().unwrap_or_default());
        while out.len() < PART {
            if !shared.resolvers.show_section(only.as_deref(), at, out) {
                return false;
            }
            at += 1;
        }
        true
    })))
}
