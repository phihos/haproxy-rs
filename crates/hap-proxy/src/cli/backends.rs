//! `publish`, `unpublish`, `del` and `purge backend`.
//! C: proxy.c: cli_parse_publish_backend and those after it

use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::proxy::Caps;

use super::command::{Answer, Args, Client, Command, Reply, error, info};
use super::proxies::find;
use crate::server::dynamic::{self, Refusal, notice};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["del", "backend"],
        "del backend <backend>                   : delete a backend",
        delete,
    ),
    Command::new(
        &["publish", "backend"],
        "publish backend <backend>               : mark backend as ready for traffic",
        publish,
    ),
    Command::new(
        &["purge", "backend"],
        "purge backend <backend>                 : remove a backend on background",
        purge,
    ),
    Command::new(
        &["unpublish", "backend"],
        "unpublish backend <backend>             : remove backend for traffic processing",
        unpublish,
    ),
];

fn set_published(client: &mut Client, args: &Args<'_>, published: bool) -> Answer {
    client.require(AccessLevel::Admin)?;
    let shared = client.shared.clone();
    let _one_at_a_time = shared.changes.lock();
    let at = find(&shared, args.get(2), Caps::BE).ok_or_else(|| error("No such backend.\n"))?;
    if shared.proxies[at].disabled {
        return Err(error("No effect on a disabled backend.\n"));
    }
    shared.states[at]
        .unpublished
        .store(!published, Ordering::Relaxed);
    dynamic::cancel_backend_purge(&shared, at);
    let said = if published {
        "Backend published."
    } else {
        "Backend unpublished."
    };
    notice(&shared, &format!("CLI : {said}"));
    Ok(info(format!("{said}\n")))
}

fn publish(client: &mut Client, args: &Args<'_>) -> Answer {
    set_published(client, args, true)
}

fn unpublish(client: &mut Client, args: &Args<'_>) -> Answer {
    set_published(client, args, false)
}

fn refused(refusal: Refusal) -> Reply {
    error(format!("{}\n", refusal.text()))
}

fn delete(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    if !args.get(3).is_empty() {
        return Err(error("Usage: del backend <name>.\n"));
    }
    let shared = client.shared.clone();
    let _one_at_a_time = shared.changes.lock();
    let at = dynamic::backend_removable(&shared, args.get(2), false).map_err(refused)?;
    dynamic::remove_backend(&shared, at);
    notice(&shared, "Backend deleted.");
    Ok(info("Backend deleted.\n"))
}

fn purge(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    if !args.get(3).is_empty() {
        return Err(error("Usage: purge backend <name>.\n"));
    }
    let shared = client.shared.clone();
    let _one_at_a_time = shared.changes.lock();
    let name = args.get(2);
    let shown = String::from_utf8_lossy(name);
    match dynamic::backend_removable(&shared, name, true) {
        Ok(at) => {
            let name = String::from_utf8_lossy(&shared.proxies[at].name);
            notice(&shared, &format!("CLI : Backend '{name}' deleted."));
            dynamic::remove_backend(&shared, at);
            Ok(info("Backend deleted.\n"))
        }
        Err(Refusal::Busy(_)) => {
            let at = find(&shared, name, Caps::BE).ok_or_else(|| error("No such backend.\n"))?;
            shared.states[at].to_purge.store(true, Ordering::Relaxed);
            shared.purge.notify_one();
            notice(
                &shared,
                &format!("CLI : Backend '{shown}' flagged for deletion."),
            );
            Ok(info("Backend scheduled for purge.\n"))
        }
        Err(refusal) => Err(refused(refusal)),
    }
}
