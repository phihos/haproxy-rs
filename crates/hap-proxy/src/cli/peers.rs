//! `show peers`
//! C: peers.c: cli_parse_show_peers()

use super::command::{Answer, Args, Client, Command, Dump, Reply, error};
use crate::peers::Show;

pub(super) const COMMANDS: &[Command] = &[Command::new(
    &["show", "peers"],
    "show peers [dict|-] [section]           : dump some information about all the peers or this \
     peers section",
    show,
)];

fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    let mut at = 2;
    let dictionary = args.get(at) == b"dict";
    // `-` allows to show a section called `dict`.
    if dictionary || args.get(at) == b"-" {
        at += 1;
    }
    let name = args.get(at);
    let name = (!name.is_empty()).then_some(name);
    let Some(mut show) = Show::new(&client.shared, name, dictionary) else {
        return Err(error("No such peers\n"));
    };
    let shared = client.shared.clone();
    Ok(Reply::Dump(Dump::new(move |out| show.next(&shared, out))))
}
