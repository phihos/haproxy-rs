//! `add server`, `del server`, `purge server` and `purge all servers`.
//! C: server.c: cli_parse_add_server and those after it

use hap_core::msg;
use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::dynamic::Said;
use hap_config::proxy::{Caps, Mode, Server};

use super::command::{Answer, Args, Client, Command, Reply, error, info};
use super::proxies::find;
use crate::checks;
use crate::server::dynamic::{self, Refusal, notice};
use crate::server::state::Change;
use crate::usermsgs;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["add", "server"],
        "add server <bk>/<srv>                   : create a new server",
        add_server,
    ),
    Command::new(
        &["del", "server"],
        "del server <bk>/<srv>                   : remove a server",
        del_server,
    ),
    Command::new(
        &["purge", "server"],
        "purge server <bk>/<srv>                 : remove on background a server",
        purge_server,
    ),
    Command::new(
        &["purge", "all", "servers"],
        "purge all servers <bk>                  : remove all servers from a backend",
        purge_all_servers,
    ),
];

/// `add server help`: the keywords C takes for a server added at run time.
const HELP: &str = "List of keywords supported for dynamic server:\n\
allow-0rtt\nalpn\nca-file\ncheck-alpn\ncheck-sni\ncheck-ssl\nciphers\nciphersuites\n\
client-sigalgs\ncrl-file\ncurves\ncrt\nforce-sslv3\nforce-tlsv10\nforce-tlsv11\n\
force-tlsv12\nforce-tlsv13\nktls\nno-check-sni-auto\nno-pha\nno-renegotiate\n\
no-sni-auto\nno-ssl-reuse\nno-sslv3\nno-tlsv10\nno-tlsv11\nno-tlsv12\nno-tlsv13\n\
no-tls-tickets\nnpn\npha\nrenegotiate\nsend-proxy-v2-ssl\nsend-proxy-v2-ssl-cn\n\
sigalgs\nsni\nssl\nssl-min-ver\nssl-max-ver\ntls-tickets\nverify\nverifyhost\nbackup\n\
cookie\ndisabled\nerror-limit\nfrom\nguid\nws\nhash-key\nid\nidle-ping\ninit-state\n\
maxconn\nmaxqueue\nminconn\nno-backup\nhttp-hardening\nno-send-proxy\n\
no-send-proxy-v2\nno-tfo\nobserve\non-error\non-marked-down\non-marked-up\n\
pool-conn-name\npool-low-conn\npool-max-conn\npool-purge-delay\nproto\n\
proxy-v2-options\nsend-proxy\nsend-proxy-v2\nset-proxy-v2-tlv-fmt\nshard\nslowstart\n\
source\nstrict-maxconn\ntfo\ntrack\nusesrc\nweight\nhealthcheck\naddr\nagent-addr\n\
agent-check\nagent-inter\nagent-port\nagent-send\ncheck\ncheck-pool-conn-name\n\
check-proto\ncheck-reuse-pool\ncheck-send-proxy\ncheck-via-socks4\nrise\nfall\ninter\n\
fastinter\ndowninter\nport\n";

/// `<backend>/<server>` (`parse_be_srv`).
fn split(text: &[u8]) -> Result<(&[u8], &[u8]), Reply> {
    let mut parts = text.splitn(2, |&c| c == b'/');
    let backend = parts.next().unwrap_or_default();
    match parts.next() {
        Some(server) if !server.is_empty() => Ok((backend, server)),
        _ => Err(error("Require 'backend/server'.\n")),
    }
}

/// Says what was found wrong or done with a server which is being added.
struct Messages<'a> {
    shared: &'a crate::runtime::Shared,
    /// `'server backend/name' : `, until a message has carried it.
    context: Vec<u8>,
}

impl Messages<'_> {
    fn say(&mut self, label: &str, message: &[u8]) {
        let own = message.strip_prefix(&self.context[..]).unwrap_or(message);
        // What is found before there is a server is about none.
        let early = own.starts_with(b"'server' expects") || own.starts_with(b"character '");
        let context = if early {
            Vec::new()
        } else {
            std::mem::take(&mut self.context)
        };
        usermsgs::say(label, &context, own, self.shared.quiet);
    }

    fn all(&mut self, said: &[Said]) {
        for (label, message) in said {
            self.say(label, message);
        }
    }
}

fn add_server(client: &mut Client, args: &Args<'_>) -> Answer {
    usermsgs::clear(true);
    client.require(AccessLevel::Admin)?;
    if args.get(2) == b"help" {
        return Ok(Reply::Output(HELP.into()));
    }
    let (backend, name) = split(args.get(2))?;
    // Only this command minds an empty backend name.
    if backend.is_empty() {
        return Err(error("Require 'backend/server'.\n"));
    }
    let shared = client.shared.clone();
    let at = find(&shared, backend, Caps::BE).ok_or_else(|| error("No such backend.\n"))?;
    let proxy = &shared.proxies[at];
    let state = &shared.states[at];
    let refused = |why: &str| {
        error(msg!(
            "Backend does not support dynamic servers : {} '{}' {}.\n",
            proxy.type_name(),
            proxy.name,
            why
        ))
    };
    if !state.balancer.takes_any_weight() {
        return Err(refused("uses a non dynamic load balancing method"));
    }
    if proxy.mode == Mode::Log {
        return Err(refused("uses mode log"));
    }
    let _one_at_a_time = shared.changes.lock();
    if proxy.servers.live().any(|(_, s)| s.name == name) || proxy.has_default_server(name) {
        return Err(error(
            "Already exists a server with the same name in backend.\n",
        ));
    }
    let mut words = vec![b"server".to_vec(), name.to_vec()];
    words.extend(
        (3..)
            .map(|i| args.get(i).to_vec())
            .take_while(|w| !w.is_empty()),
    );
    let mut runtime = shared.runtime.lock();
    let runtime = runtime
        .as_mut()
        .ok_or_else(|| error("Servers cannot be added here.\n"))?;
    shared.tls.certificates.state().loaded(runtime.store_mut());
    let (server, said) = runtime.server(proxy, &shared.proxies, &words);
    let mut messages = Messages {
        shared: &shared,
        context: [b"'server ", &proxy.name[..], b"/", name, b"' : "].concat(),
    };
    messages.all(&said);
    // A server which is not made gives up the `guid` its line has taken.
    let drop_server = |runtime: &mut hap_config::dynamic::Runtime, why: Reply| {
        runtime.forget_server(&proxy.name, name);
        why
    };
    let Some(mut server) = server else {
        return Err(drop_server(runtime, error(usermsgs::take())));
    };
    if server.id == 0 {
        server.id = dynamic::free_id(proxy);
    }
    server.tracked = tracked(client, at, &server).map_err(|why| drop_server(runtime, why))?;
    let number = proxy.servers.len();
    let made = shared.tls.servers.add(
        &shared.global,
        proxy,
        (at, number),
        &server,
        runtime.store(),
    );
    if let Err(why) = made.and_then(|()| checks::refusal_of(proxy, &server)) {
        messages.say("ALERT", why.as_bytes());
        return Err(drop_server(runtime, error(usermsgs::take())));
    }
    // C: srv_postinit().
    if let Err(why) = crate::shm_stats::added(server.settings.guid.as_deref(), true) {
        let backend = String::from_utf8_lossy(&proxy.name);
        let name = String::from_utf8_lossy(&server.name);
        let why = format!(
            "memory error while setting up shared counters for {backend}/{name} server : {why}"
        );
        messages.say("ALERT", why.as_bytes());
        return Err(drop_server(runtime, error(usermsgs::take())));
    }
    let tls = &shared.tls.certificates;
    tls.state().add_server(&shared.global, at, number, &server);
    let tracked = server.tracked;
    let cookie = server.settings.cookie.is_some() && proxy.mode != Mode::Http;
    let checked = server.check.is_some() || server.agent.is_some();
    let number = dynamic::add(&shared, at, server);
    if let Some((followed, of)) = tracked {
        dynamic::follow(&shared, (at, number), (followed, of));
    }
    if checked {
        checks::watch(&shared, (at, number));
    }
    if cookie {
        messages.say("WARNING", b"Ignoring cookie as HTTP mode is disabled.");
    }
    messages.say("NOTICE", b"New server registered.");
    Ok(info(usermsgs::take()))
}

/// The server `track` names, which the parser has found.
fn tracked(
    client: &Client,
    backend: usize,
    server: &Server,
) -> Result<Option<(usize, usize)>, Reply> {
    let Some(text) = &server.settings.track else {
        return Ok(None);
    };
    let shared = &client.shared;
    let (proxy, name) = match text.iter().rposition(|&c| c == b'/') {
        Some(slash) => (find(shared, &text[..slash], Caps::BE), &text[slash + 1..]),
        None => (Some(backend), &text[..]),
    };
    let found = proxy.and_then(|p| Some((p, dynamic::find_server(shared, p, name)?)));
    found
        .map(Some)
        .ok_or_else(|| error("unable to find the tracked server.\n"))
}

fn removal_refused(refusal: Refusal) -> Reply {
    error(format!("{}\n", refusal.text()))
}

/// The server a removal names.
fn named(client: &Client, text: &[u8]) -> Result<(usize, usize), Reply> {
    let (backend, server) = split(text)?;
    let shared = &client.shared;
    let at = find(shared, backend, Caps::BE).ok_or_else(|| error("No such backend.\n"))?;
    let server =
        dynamic::find_server(shared, at, server).ok_or_else(|| error("No such server.\n"))?;
    Ok((at, server))
}

fn name_of(client: &Client, (backend, at): (usize, usize)) -> Vec<u8> {
    let proxy = &client.shared.proxies[backend];
    msg!("{}/{}", proxy.name, proxy.servers[at].name)
}

fn del_server(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let shared = client.shared.clone();
    let _one_at_a_time = shared.changes.lock();
    let server = named(client, args.get(2))?;
    dynamic::removable(&shared, server, false).map_err(removal_refused)?;
    dynamic::remove(&shared, server);
    notice(&shared, b"Server deleted.");
    Ok(info("Server deleted.\n"))
}

/// Puts the server into maintenance, as a removal in the background does. The
/// caller holds [`Shared::changes`](crate::runtime::Shared).
fn set_maint(client: &Client, server: (usize, usize)) {
    let run = &client.shared.states[server.0].servers[server.1];
    if !run.settings().maint {
        checks::command_held(
            &client.shared,
            server,
            &[Change::Maint(true), Change::Drain(false)],
        );
    }
}

/// Flags the server, which the purge task then removes.
fn flag(client: &Client, server: (usize, usize)) {
    let shared = &client.shared;
    shared.states[server.0].servers[server.1]
        .to_purge
        .store(true, Ordering::Relaxed);
    shared.purge.notify_one();
}

fn purge_server(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let shared = client.shared.clone();
    // From finding it to removing it: another client may ask the same.
    let _one_at_a_time = shared.changes.lock();
    let server = named(client, args.get(2))?;
    if let Err(refusal @ Refusal::Never(_)) = dynamic::removable(&shared, server, true) {
        return Err(removal_refused(refusal));
    }
    set_maint(client, server);
    let name = name_of(client, server);
    if dynamic::removable(&shared, server, false).is_ok() {
        dynamic::remove(&shared, server);
        notice(&shared, &msg!("Server {} deleted.", name));
        Ok(info("Server deleted.\n"))
    } else {
        flag(client, server);
        notice(&shared, &msg!("Server '{}' flagged for deletion.", name));
        Ok(info("Server scheduled for purge.\n"))
    }
}

fn purge_all_servers(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let backend = args.get(3);
    if backend.is_empty() {
        return Err(error("A backend name is expected.\n"));
    }
    let shared = client.shared.clone();
    let at = find(&shared, backend, Caps::BE).ok_or_else(|| error("No such backend.\n"))?;
    let (mut removed, mut scheduled, mut skipped) = (0, 0, 0);
    let _one_at_a_time = shared.changes.lock();
    let numbers: Vec<usize> = shared.proxies[at].servers.live().map(|(n, _)| n).collect();
    for number in numbers {
        let server = (at, number);
        if matches!(
            dynamic::removable(&shared, server, true),
            Err(Refusal::Never(_))
        ) {
            skipped += 1;
            continue;
        }
        set_maint(client, server);
        let name = name_of(client, server);
        if dynamic::removable(&shared, server, false).is_ok() {
            dynamic::remove(&shared, server);
            notice(&shared, &msg!("Server '{}' deleted.", name));
            removed += 1;
        } else {
            flag(client, server);
            notice(&shared, &msg!("Server '{}' flagged for deletion.", name));
            scheduled += 1;
        }
    }
    Ok(info(format!(
        "Servers backend iteration performed: {removed} removed, {scheduled} scheduled, \
         {skipped} skipped.\n"
    )))
}
