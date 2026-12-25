//! `publish`, `unpublish`, `del` and `purge backend`.
//! C: proxy.c: cli_parse_publish_backend and those after it

use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::dynamic::{Backend, Failure};
use hap_config::proxy::{Caps, Mode};
use hap_core::text::invalid_name_char;

use super::command::{Answer, Args, Client, Command, Reply, error, info};
use super::proxies::find;
use crate::server::backend;
use crate::server::dynamic::{self, Refusal, notice};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["add", "backend"],
        "add backend <backend>                   : add a new backend",
        add,
    ),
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
        &["show", "defaults"],
        "show defaults                           : list all proxies defaults sections",
        defaults,
    ),
    Command::new(
        &["unpublish", "backend"],
        "unpublish backend <backend>             : remove backend for traffic processing",
        unpublish,
    ),
];

fn defaults(client: &mut Client, _args: &Args<'_>) -> Answer {
    let mut names = Vec::new();
    if let Some(runtime) = client.shared.runtime.lock().as_ref() {
        for name in runtime.default_names() {
            names.extend_from_slice(name);
            names.push(b'\n');
        }
    }
    Ok(Reply::Output(names.into()))
}

const ADD_USAGE: &str =
    "Usage: add backend <name> from <defproxy> [mode <px_mode>] [guid <val>].\n";

fn add(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let name = args.get(2);
    if name.is_empty() {
        return Err(error("Require backend name.\n"));
    }
    if let Some(at) = invalid_name_char(name) {
        let mut text = b"Invalid character '".to_vec();
        text.push(name[at]);
        text.extend_from_slice(b"' in backend name.\n");
        return Err(error(text));
    }
    let from = args.get(4);
    if args.get(3) != b"from" || from.is_empty() {
        return Err(error("Usage: add backend <name> from <defproxy>.\n"));
    }
    let (mut mode, mut guid, mut at) = (None, None, 5);
    while !args.get(at).is_empty() {
        let value = args.get(at + 1);
        if !value.is_empty() && mode.is_none() && args.get(at) == b"mode" {
            mode = Some(match value {
                b"http" => Mode::Http,
                b"tcp" => Mode::Tcp,
                b"log" | b"spop" => {
                    return Err(error(
                        "Dynamic backends are compatible with only TCP or HTTP mode.\n",
                    ));
                }
                _ => return Err(error("Unknown proxy mode.\n")),
            });
        } else if !value.is_empty() && guid.is_none() && args.get(at) == b"guid" {
            guid = Some(value);
        } else {
            return Err(error(ADD_USAGE));
        }
        at += 2;
    }
    let wanted = Backend {
        name,
        from,
        mode,
        guid,
        taken: None,
    };
    let shared = client.shared.clone();
    match backend::add(&shared, wanted) {
        Err((Failure::Answer(text), _)) => Err(error(text)),
        Err((Failure::Creation(why), _)) => Err(error(
            [b"Error during backend creation : ", &why[..], b".\n"].concat(),
        )),
        Ok(made) => {
            let mut answer = Vec::new();
            for (label, message) in &made.said {
                if !shared.quiet {
                    let message = String::from_utf8_lossy(message);
                    let label = format!("[{label}]");
                    eprintln!("{label:<11}({}) : CLI : {message}", std::process::id());
                }
                answer.extend_from_slice(message);
                answer.push(b'\n');
            }
            let text = match made.no_dynamic_servers {
                Some(why) => {
                    format!("New backend registered (no support for dynamic servers: {why})")
                }
                None => "New backend registered".to_string(),
            };
            notice(&shared, &format!("CLI : {text}."));
            answer.extend_from_slice(format!("{text}.\n").as_bytes());
            Ok(info(answer))
        }
    }
}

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
