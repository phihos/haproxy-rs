//! The checks that need all sections.
//! C: cfgparse.c: check_config_validity(), proxy.c: proxy_finalize()

use crate::proxy::options::Flags;
use hap_core::msg;
use hap_http::h1::parse_raw_response;
use hap_http::status;
use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::Arc;

use hap_sample::Objects;
use hap_sample::acl::Condition;
use hap_sample::expr::{ArgContext, JwtCertificates};
use hap_sample::logformat::{self, LogFormat, LogProxy, Node};
use hap_sample::place::{use_, val};

use super::checks::{self as health, Method, Protocol, Rulesets};
use super::http_rules::{Action, Body, HttpRule, RedirectText, VarValue, checks};
use super::sample::{Surroundings, print};
use super::server;
use super::stats::StatsPage;
use super::stick::{self, DataType, StickTable, find_table};
use super::{
    Caps, Mode, Proxies, Proxy, SampleState, ServerTarget, Target, balance, connections, errors,
    log_backend, logging, misc, options, persistence,
};
use crate::bind;
use crate::certificates::{self, Certificates, Files};
use crate::diag::{Diagnostics, ErrorCode};
use crate::env::Environment;
use crate::filters::{self, FilterConfig, bwlim, spoe};
use crate::global::{Global, System};
use crate::proxy::stats::STATS_USERLIST;
use crate::sections::Sections;
use crate::sections::cache::Caches;
use crate::sections::fcgi_app::{self, FcgiApps};
use crate::sections::mailers::Mailers;
use crate::sections::peers::{self, PeersSections};
use crate::sections::ring::Rings;
use crate::sections::userlist::Userlists;

/// The names arguments may refer to.
#[derive(Default)]
struct Declared {
    frontends: HashSet<Vec<u8>>,
    backends: HashSet<Vec<u8>>,
    /// Backend and server.
    servers: HashSet<(Vec<u8>, Vec<u8>)>,
    userlists: HashSet<Vec<u8>>,
    tables: HashSet<Vec<u8>>,
    /// What arguments name, as they are resolved.
    referred_proxies: RefCell<HashSet<Vec<u8>>>,
    referred_servers: RefCell<HashSet<(Vec<u8>, Vec<u8>)>>,
}

impl Declared {
    fn new(proxies: &[Proxy], userlists: &Userlists) -> Declared {
        let mut all = Declared::default();
        for proxy in proxies {
            if let Some(table) = &proxy.table {
                all.tables.insert(table.name.clone());
            }
            if proxy.caps.contains(Caps::FE) {
                all.frontends.insert(proxy.name.clone());
            }
            if proxy.caps.contains(Caps::BE) {
                all.backends.insert(proxy.name.clone());
                for server in &proxy.servers {
                    all.servers
                        .insert((proxy.name.clone(), server.name.to_vec()));
                }
            }
        }
        all.userlists = userlists.lists.iter().map(|l| l.name.clone()).collect();
        all
    }
}

impl Objects for Declared {
    fn has_frontend(&self, name: &[u8]) -> bool {
        self.frontends.contains(name)
    }

    fn has_backend(&self, name: &[u8]) -> bool {
        self.backends.contains(name)
    }

    fn has_table(&self, name: &[u8]) -> bool {
        self.tables.contains(name)
    }

    fn has_server(&self, backend: &[u8], server: &[u8]) -> bool {
        self.servers.contains(&(backend.to_vec(), server.to_vec()))
    }

    fn has_userlist(&self, name: &[u8]) -> bool {
        self.userlists.contains(name)
    }

    fn refers_server(&self, backend: &[u8], server: &[u8]) {
        let named = (backend.to_vec(), server.to_vec());
        self.referred_servers.borrow_mut().insert(named);
    }

    fn refers_proxy(&self, name: &[u8]) {
        self.referred_proxies.borrow_mut().insert(name.to_vec());
    }
}

/// What the arguments of one proxy may name: with `stats auth` also the
/// accounts of its page.
struct Own<'a> {
    declared: &'a Declared,
    accounts: bool,
}

impl Objects for Own<'_> {
    fn has_frontend(&self, name: &[u8]) -> bool {
        self.declared.has_frontend(name)
    }

    fn has_backend(&self, name: &[u8]) -> bool {
        self.declared.has_backend(name)
    }

    fn has_table(&self, name: &[u8]) -> bool {
        self.declared.has_table(name)
    }

    fn has_server(&self, backend: &[u8], server: &[u8]) -> bool {
        self.declared.has_server(backend, server)
    }

    fn has_userlist(&self, name: &[u8]) -> bool {
        self.accounts && name == STATS_USERLIST || self.declared.has_userlist(name)
    }

    fn refers_server(&self, backend: &[u8], server: &[u8]) {
        self.declared.refers_server(backend, server);
    }

    fn refers_proxy(&self, name: &[u8]) {
        self.declared.refers_proxy(name);
    }
}

/// Whether the proxy has a page with accounts, before the pages are attached.
fn has_accounts(proxy: &Proxy, pages: &[Arc<StatsPage>]) -> bool {
    let page = proxy.stats_index.and_then(|at| pages.get(at));
    page.is_some_and(|page| !page.users.is_empty())
}

struct Checks<'a> {
    declared: &'a Declared,
    userlists: &'a Userlists,
    fatal: &'a mut bool,
    global: &'a Global,
    system: &'a dyn System,
    /// Taken out of `global` while the servers are checked.
    certificates: &'a mut hap_tls::store::Store,
    env: &'a Environment,
    diag: &'a mut Diagnostics,
    state: &'a mut SampleState,
    named: checks::Sections<'a>,
    peers: &'a PeersSections,
    /// The tables of `peers` sections which `stick` rules store servers in.
    stored_to: &'a mut Vec<Vec<u8>>,
    fcgi_apps: &'a FcgiApps,
    caches: &'a Caches,
    /// What the checks found which does not end them.
    status: ErrorCode,
    guids: &'a mut Vec<(Vec<u8>, Vec<u8>)>,
    /// Something experimental was used.
    experimental: &'a mut bool,
    rulesets: &'a mut Rulesets,
    mailers: &'a mut Mailers,
    stats_pages: &'a [Arc<StatsPage>],
    rings: &'a Rings,
}

pub(crate) fn check(
    proxies: &mut Proxies,
    global: &mut Global,
    sections: &mut Sections,
    system: &dyn System,
    diag: &mut Diagnostics,
    loader: &mut spoe::Loader,
) -> ErrorCode {
    // C checks the proxies of the `log-forward` and `ring` sections like the
    // others, after them and the last declared first. They join the list for
    // that.
    let none = || Box::new(Proxy::internal(b"", Caps::empty(), 0));
    let forwards = sections.log_forwards.list.iter_mut().rev();
    let forwards: Vec<Box<Proxy>> = forwards
        .map(|f| std::mem::replace(&mut f.proxy, none()))
        .collect();
    let rings = sections.rings.list.iter_mut().rev();
    let rings: Vec<Box<Proxy>> = rings
        .map(|r| std::mem::replace(&mut r.proxy, none()))
        .collect();
    let clients = std::mem::take(&mut proxies.http_clients).into_iter();
    let clients = clients.map(Box::new).collect::<Vec<_>>();
    let (declared, extra) = (proxies.list.len(), (forwards, rings, clients));
    let status = check_all(proxies, global, sections, system, diag, loader, extra);
    let mut joined = proxies.list.split_off(declared).into_iter();
    for forward in sections.log_forwards.list.iter_mut().rev() {
        if let Some(proxy) = joined.next() {
            *forward.proxy = proxy;
        }
    }
    for ring in sections.rings.list.iter_mut().rev() {
        if let Some(proxy) = joined.next() {
            *ring.proxy = proxy;
        }
    }
    proxies.http_clients = joined.collect();
    status
}

/// The proxies of the `log-forward` sections and of the rings, and those of
/// the HTTP client.
type Internal = (Vec<Box<Proxy>>, Vec<Box<Proxy>>, Vec<Box<Proxy>>);

fn check_all(
    proxies: &mut Proxies,
    global: &mut Global,
    sections: &mut Sections,
    system: &dyn System,
    diag: &mut Diagnostics,
    loader: &mut spoe::Loader,
    (forwards, rings, clients): Internal,
) -> ErrorCode {
    let mut status = ErrorCode::empty();
    let surroundings = Surroundings {
        system,
        bufsize: global.tune.bufsize as usize,
        deprecated_allowed: global.deprecated_allowed,
        file: b"",
        line: 0,
    };
    let downgraded = global.filter_api_downgraded;
    if !filters::finalize(
        &mut proxies.list,
        &surroundings,
        &mut proxies.sample,
        diag,
        downgraded,
        &mut |proxy, words, sample, diag| {
            loader.read(proxy, words, sample, diag, global, sections, system)
        },
    ) {
        return ErrorCode::ALERT_FATAL;
    }
    let mut declared = Declared::new(&proxies.list, &sections.userlists);
    // A `log-forward` section is a frontend by its name.
    let names = forwards.iter().map(|f| f.name.clone());
    declared.frontends.extend(names);
    let shared = sections.peers.tables.iter().map(|t| t.name.clone());
    declared.tables.extend(shared);
    let mut defaults_failed = false;
    // C has freed a defaults section nothing refers to if it has no name, or
    // none that still leads to it.
    let kept = proxies.defaults.iter();
    for defaults in kept.filter(|d| d.referenced || (!d.hidden && !d.proxy.name.is_empty())) {
        let http_errors = &sections.http_errors;
        // Sharing its rules leaves it the capabilities of who shares them.
        let caps = defaults.shared_with | Caps::DEF;
        let errors = check_rules(
            global,
            named_sections(sections),
            diag,
            &proxies.list,
            &defaults.proxy,
            caps,
        );
        let accounts = has_accounts(&defaults.proxy, &proxies.stats_pages);
        let lists = &sections.userlists;
        let errors = errors + check_arguments(&defaults.proxy, &declared, accounts, lists, diag);
        // C only counts these, so the proxies are checked as usual.
        defaults_failed |= errors > 0;
        status |= errors::check(diag, http_errors, &defaults.proxy);
    }

    status |= global.check_http_buffers(diag);
    assign_numbers(&mut proxies.list);
    // The CLI's frontend is checked where it was declared.
    let cli_at = global.stats.declared_after.min(proxies.list.len());
    let tcpchecks_at = proxies.tcpchecks.as_ref().map(|c| c.after);
    // The built-in HTTP clients are the last of C's main list.
    let clients_at = proxies.list.len();
    proxies.list.extend(forwards.into_iter().map(|p| *p));
    // These are numbered after the others, the internal ones not at all.
    assign_numbers(&mut proxies.list);
    proxies.list.extend(rings.into_iter().map(|p| *p));
    // Those of the HTTP client are kept behind, to be taken off again.
    let own_clients_at = proxies.list.len();
    proxies.list.extend(clients.into_iter().map(|p| *p));
    // Something was fatal, such as a `healthcheck` that was not found or an
    // unknown `errorfiles` section: not the end of the checks, but every proxy
    // gives up at its first server.
    let mut fatal = status.contains(ErrorCode::FATAL);
    let mut experimental = false;
    let mut stored_to = Vec::new();
    let mut certificates = std::mem::take(&mut global.tls);
    certificates.store.options.buffer_size = global.tune.bufsize as usize;
    for at in 0..=proxies.list.len() {
        if at == cli_at && check_cli_binds(global, &mut proxies.guids, fatal, diag) > 0 {
            global.tls = certificates;
            return status | ErrorCode::ALERT_FATAL;
        }
        if at == clients_at {
            if !fatal && server::check_http_clients(global, diag) {
                global.tls = certificates;
                return status | ErrorCode::ALERT_FATAL;
            }
            if fatal {
                diag.set_context(server::HTTP_CLIENT.to_vec());
            }
        }
        if tcpchecks_at == Some(at)
            && let Some(tcpchecks) = &proxies.tcpchecks
            && check_arguments(
                &tcpchecks.proxy,
                &declared,
                false,
                &sections.userlists,
                diag,
            ) > 0
        {
            global.tls = certificates;
            return status | ErrorCode::ALERT_FATAL;
        }
        // C has checked its clients where `clients_at` is. After something
        // fatal they are not used, and their checks would replace what was
        // left to go in front of the next message.
        if proxies.list.get(at).is_none_or(|p| p.disabled) || (fatal && at >= own_clients_at) {
            continue;
        }
        let mut checks = Checks {
            declared: &declared,
            userlists: &sections.userlists,
            fatal: &mut fatal,
            global,
            system,
            certificates: &mut certificates.store,
            env: &certificates.env,
            diag,
            state: &mut proxies.sample,
            named: checks::Sections {
                http_errors: &sections.http_errors,
                log_profiles: &sections.log_profiles,
                loggers: &sections.loggers,
                resolvers: &sections.resolvers,
                tables: &sections.peers.tables,
            },
            peers: &sections.peers,
            stored_to: &mut stored_to,
            caches: &sections.caches,
            rings: &sections.rings,
            fcgi_apps: &sections.fcgi_apps,
            status: ErrorCode::empty(),
            guids: &mut proxies.guids,
            experimental: &mut experimental,
            rulesets: &mut proxies.rulesets,
            mailers: &mut sections.mailers,
            stats_pages: &proxies.stats_pages,
        };
        // An error ends the checks with the proxy that has it.
        if checks.finalize(&mut proxies.list, at) > 0 {
            let status = status | checks.status | ErrorCode::ALERT_FATAL;
            global.tls = certificates;
            return status;
        }
        status |= checks.status;
        fatal |= status.contains(ErrorCode::FATAL);
    }
    global.tls = certificates;
    for table in &mut sections.peers.tables {
        if stored_to.contains(&table.name) {
            table.also_store(DataType::ServerId);
            table.also_store(DataType::ServerKey);
        }
    }
    global.experimental_used |= experimental;
    if fatal {
        status |= ErrorCode::ALERT_FATAL;
    }
    let mode_async = global.ssl.mode_async;
    status |= prepare_binds(&proxies.list, system, &mut global.tls, mode_async, diag);
    let found = |id: &[u8]| sections.resolvers.find(id).is_some();
    let client = global.httpclient.check_resolvers(found, diag);
    if client.contains(ErrorCode::FATAL) {
        return status | client;
    }
    let mut certificates = std::mem::take(&mut global.tls);
    status |= sections.peers.check(peers::Surroundings {
        global,
        system,
        certificates: &mut certificates,
        diag,
    });
    global.tls = certificates;
    // The sections kept are those whose servers were prepared.
    global.experimental_used |= sections.peers.list.iter().any(|section| {
        section.peers.iter().any(|peer| {
            peer.address.as_ref().is_some_and(server::is_quic)
                && peer.server.as_ref().is_some_and(|s| s.ssl.enabled == 1)
        })
    });
    status |= init_tables(&proxies.list, &sections.peers.tables, diag);

    if defaults_failed {
        status |= ErrorCode::ALERT_FATAL;
    }
    sections.mailers.remove_unused(diag);
    status |= sections.resolvers.warn_empty(diag);
    status |= sections.resolvers.finalize(&proxies.list, system, diag);
    // C's postparser runs after everything, so that it stops no check.
    let acme = sections.acme.check(&proxies.sample.patterns, diag);
    // Another postparser, so an error which ends the checks early leaves it
    // out.
    status |= default_messages_load(global, diag);
    status |= global.check_rest(diag);
    if !status.contains(ErrorCode::FATAL) {
        status |= check_each(proxies, global, system, sections, diag);
    }
    if !status.contains(ErrorCode::FATAL) {
        for proxy in proxies.list.iter_mut().filter(|p| !p.disabled) {
            errors::finalize(&sections.http_errors, proxy);
        }
        health::resolve(proxies, &surroundings, diag);
    }
    // The servers of a proxy a script has stopped are never checked, which what follows them is not
    // told of (`PR_FL_STOPPED`).
    for &at in &proxies.stopped {
        for server in &mut proxies.list[at].servers {
            server.settings.check.enabled = false;
            server.settings.agent.enabled = false;
        }
    }
    attach_pages(proxies);
    mark_referred(&mut proxies.list, declared);
    status | acme
}

/// The default error messages must fit the configured limits
/// (`http_htx_init`).
fn default_messages_load(global: &Global, diag: &mut Diagnostics) -> ErrorCode {
    let buffer = global.tune.bufsize as usize;
    let headers = global.tune.max_http_headers.into();
    let mut load = ErrorCode::empty();
    for code in status::ERROR_CODES {
        if let Err(why) = parse_raw_response(status::error_message(code), buffer, headers) {
            diag.alert(msg!(
                "Internal error: invalid default message for HTTP return code {}: {}.",
                code,
                why.to_string()
            ));
            load = ErrorCode::ALERT_FATAL;
        }
    }
    load
}

/// Gives each proxy the statistics page it has.
fn attach_pages(proxies: &mut Proxies) {
    let pages = &proxies.stats_pages;
    for proxy in &mut proxies.list {
        proxy.stats = proxy.stats_index.map(|at| pages[at].clone());
    }
}

/// What C only says on the way to a start: `-c` ends before it.
/// C: http_htx.c: post_check_errors()
pub(crate) fn post_check(proxies: &Proxies, global: &Global, diag: &mut Diagnostics) {
    let max_rewrite = usize::try_from(global.tune.max_rewrite).unwrap_or_default();
    for warning in proxies.messages.rewrite_warnings(max_rewrite) {
        diag.warning(warning);
    }
}

/// `stktable_init()`: the tables written to must exist and fit.
fn init_tables(list: &[Proxy], shared: &[StickTable], diag: &mut Diagnostics) -> ErrorCode {
    let mut status = ErrorCode::empty();
    // The tables whose `write-to` led nowhere, and those not yet looked at
    // still name theirs.
    let mut broken: HashSet<&[u8]> = HashSet::new();
    // Those of the `peers` sections come first, the last declared first.
    for table in shared.iter().rev() {
        let Some(wanted) = &table.write_to else {
            continue;
        };
        let Err(why) = write_target(list, shared, table, wanted, &broken) else {
            continue;
        };
        broken.insert(&table.name);
        let place = msg!(":{}]: failed to initialize '", table.line);
        let message = [
            b"Parsing [",
            &table.file[..],
            place.as_slice(),
            &table.name,
            b"' stick-table: ",
            &why,
            b".",
        ];
        diag.alert(message.concat());
        status |= ErrorCode::ALERT_FATAL;
    }
    for proxy in list.iter().filter(|p| !p.disabled) {
        let Some(table) = &proxy.table else {
            continue;
        };
        let Some(wanted) = &table.write_to else {
            continue;
        };
        let Err(why) = write_target(list, shared, table, wanted, &broken) else {
            continue;
        };
        broken.insert(&table.name);
        let head = [
            b"Proxy '",
            &proxy.name[..],
            b"': failed to initialize stick-table: ",
        ];
        diag.alert([&head.concat()[..], &why, b"."].concat());
        status |= ErrorCode::ALERT_FATAL;
    }
    status
}

const CLI: bind::Frontend = bind::Frontend {
    kind: "frontend",
    name: b"GLOBAL",
    mode: Mode::Tcp,
    cli: true,
};

/// The `stats socket` lines are those of a frontend in TCP mode.
fn check_cli_binds(
    global: &mut Global,
    guids: &mut Vec<(Vec<u8>, Vec<u8>)>,
    failed: bool,
    diag: &mut Diagnostics,
) -> usize {
    let sockets = std::mem::take(&mut global.stats.sockets);
    let mut errors = 0;
    for line in &sockets {
        let found = bind::finalize(CLI, line, global, guids, failed, diag);
        errors += found.errors;
        global.experimental_used |= found.experimental;
        if found.stop {
            break;
        }
    }
    global.stats.sockets = sockets;
    errors
}

/// The TLS contexts of all lines, which are made once every proxy has been
/// checked, the disabled ones included.
fn prepare_binds(
    proxies: &[Proxy],
    system: &dyn System,
    loaded: &mut Certificates,
    mode_async: bool,
    diag: &mut Diagnostics,
) -> ErrorCode {
    let mut status = ErrorCode::empty();
    let mut versions = bind::EntryVersions::default();
    for proxy in proxies {
        let front = bind::Frontend {
            kind: proxy.type_name(),
            name: &proxy.name,
            mode: proxy.mode,
            cli: false,
        };
        for line in &proxy.binds {
            if bind::prepare(front, line, system, loaded, &mut versions, mode_async, diag) {
                status |= ErrorCode::ALERT_FATAL;
            }
        }
    }
    status
}

/// `smart accept mode is automatic in HTTP mode` (`check_config_validity`).
fn delay_acknowledgements(proxy: &mut Proxy) {
    let asked = proxy.options.on.contains(Flags::TCP_SMART_ACCEPT);
    let refused = proxy.options.off.contains(Flags::TCP_SMART_ACCEPT);
    let http = proxy.mode == Mode::Http;
    for line in &mut proxy.binds {
        line.delayed_ack = asked || !refused && (http || line.tls.enabled);
    }
}

fn write_target(
    list: &[Proxy],
    shared: &[StickTable],
    table: &StickTable,
    wanted: &[u8],
    broken: &HashSet<&[u8]>,
) -> Result<(), Vec<u8>> {
    let target = list
        .iter()
        .filter_map(|p| p.table.as_ref())
        .chain(shared)
        .find(|t| t.name == wanted);
    let Some(target) = target else {
        return Err([b"write-to: table '", wanted, b"' doesn't exist"].concat());
    };
    // A table writing to itself has its own name out of the way by now.
    if target.name != table.name
        && target.write_to.is_some()
        && !broken.contains(target.name.as_slice())
    {
        return Err([
            b"write-to: table '",
            &target.name[..],
            b"' is already used as a source table",
        ]
        .concat());
    }
    let mixed = |what: &str, theirs: Vec<u8>, ours: Vec<u8>| {
        [
            &msg!("write-to: cannot mix {} ('", what)[..],
            &target.name,
            b"' has '",
            &theirs,
            b" and '",
            &table.name,
            b"' has '",
            &ours,
            b")",
        ]
        .concat()
    };
    if target.key_type != table.key_type {
        let shown = |t: &StickTable| msg!("{}' type", t.key_type.name());
        return Err(mixed("table types", shown(target), shown(table)));
    }
    if target.key_size != table.key_size {
        let shown = |t: &StickTable| msg!("{}' key_size", t.key_size);
        return Err(mixed("key sizes", shown(target), shown(table)));
    }
    Ok(())
}

/// Flags what arguments were found to name.
fn mark_referred(proxies: &mut [Proxy], declared: Declared) {
    let named = declared.referred_proxies.into_inner();
    let servers = declared.referred_servers.into_inner();
    for proxy in proxies {
        proxy.name_referred = named.contains(&proxy.name);
        if servers.is_empty() {
            continue;
        }
        let backend = proxy.name.clone();
        for server in proxy.servers.iter_mut() {
            server.name_referred = servers.contains(&(backend.clone(), server.name.to_vec()));
        }
    }
}

/// Proxies without `id` get the lowest free numbers from 2 on.
fn assign_numbers(proxies: &mut [Proxy]) {
    let mut used: Vec<u32> = proxies.iter().map(|p| p.uuid).collect();
    used.sort_unstable();
    let mut next = 2u32;
    for proxy in proxies {
        if proxy.uuid == 0 {
            while used.binary_search(&next).is_ok() {
                next += 1;
            }
            proxy.uuid = next;
            next += 1;
        }
    }
}

/// The names and groups the expressions of a proxy refer to. The groups are
/// only looked at once all names are known.
fn check_arguments(
    proxy: &Proxy,
    declared: &Declared,
    accounts: bool,
    userlists: &Userlists,
    diag: &mut Diagnostics,
) -> usize {
    let names = Own { declared, accounts };
    match resolve_arguments(proxy, &names, diag) {
        0 => check_groups(proxy, accounts, userlists, diag),
        errors => errors,
    }
}

/// `acl_find_targets()`: the groups of `http_auth_group` must exist.
fn check_groups(
    proxy: &Proxy,
    accounts: bool,
    userlists: &Userlists,
    diag: &mut Diagnostics,
) -> usize {
    let mut errors = 0;
    for acl in proxy.acls.iter() {
        for expr in acl.exprs() {
            let Some((list, patterns)) = expr.userlist_groups() else {
                continue;
            };
            // The accounts of the page are in no group.
            let own = accounts && list == STATS_USERLIST;
            let list = userlists.find(list).filter(|_| !own);
            let mut say = |what: &[u8]| {
                let message = [
                    b"proxy ",
                    &proxy.name[..],
                    b": acl ",
                    &acl.name,
                    b" ",
                    expr.keyword.as_bytes(),
                    b"(): ",
                    what,
                    b".",
                ];
                diag.alert(message.concat());
                errors += 1;
            };
            for groups in patterns {
                if groups.is_empty() {
                    say(b"no groups specified");
                }
                for group in groups {
                    if list.is_none_or(|l| l.group(&group).is_none()) {
                        say(&[b"invalid group '", group.as_slice(), b"'"].concat());
                    }
                }
            }
        }
    }
    errors
}

/// `smp_resolve_args()`: unknown names, and the regular expressions that did
/// not compile.
fn resolve_arguments(proxy: &Proxy, names: &Own, diag: &mut Diagnostics) -> usize {
    let name = &proxy.name;
    let described = hap_sample::Proxy {
        name,
        defaults: proxy.caps.contains(Caps::DEF),
        frontend: proxy.caps.contains(Caps::FE),
        backend: proxy.caps.contains(Caps::BE),
    };
    let messages: Vec<Vec<u8>> = proxy
        .bad_regexes
        .iter()
        .filter_map(|b| b.resolve(described, names))
        .collect();
    match messages.as_slice() {
        [] => {}
        [message] => diag.alert(message.strip_suffix(b"\n").unwrap_or(message)),
        messages => {
            let lines: Vec<u8> = messages
                .iter()
                .flat_map(|m| {
                    let m = m.strip_suffix(b"\n").unwrap_or(m);
                    m.split(|&c| c == b'\n')
                })
                .flat_map(|line| msg!("\n        {}", line))
                .collect();
            diag.alert(msg!("multiple argument resolution errors:{}", lines));
        }
    }
    messages.len()
}

impl Checks<'_> {
    /// Returns the number of errors.
    fn finalize(&mut self, list: &mut [Proxy], at: usize) -> usize {
        let mut errors = 0;
        // The `bind` lines come first.
        let proxy = &list[at];
        let front = bind::Frontend {
            kind: proxy.type_name(),
            name: &proxy.name,
            mode: proxy.mode,
            cli: false,
        };
        for line in &proxy.binds {
            let found =
                bind::finalize(front, line, self.global, self.guids, *self.fatal, self.diag);
            errors += found.errors;
            *self.experimental |= found.experimental;
            if found.stop {
                return errors;
            }
        }
        delay_acknowledgements(&mut list[at]);
        persistence::ignored_without_http(self.diag, &list[at]);
        balance::ignored_without_http(self.diag, &mut list[at]);
        logging::fall_back_to_tcp(self.diag, &mut list[at]);
        balance::ignored_without_log(self.diag, &mut list[at]);
        let proxy = &list[at];
        let kind = proxy.type_name();
        let name = proxy.name.to_vec();

        // C says nothing of these of a proxy it makes for itself.
        let internal = proxy.caps.contains(Caps::INT);
        if !internal
            && proxy.caps.contains(Caps::FE)
            && proxy.binds.iter().all(|b| b.listen.is_empty())
        {
            self.diag.warning(msg!(
                "{} '{}' has no 'bind' directive. Please declare it as a backend if this \
                 was intended.",
                kind,
                name
            ));
        }

        errors += health::external_check(&mut list[at], self.global, self.diag);
        errors += self.default_backend(list, at);
        errors += self.switching_rules(list, at);
        errors += self.server_rules(&mut list[at]);
        errors += self.stick_rules(list, at);

        errors += check_rules(
            self.global,
            self.named,
            self.diag,
            list,
            &list[at],
            list[at].caps,
        );
        let proxy = &mut list[at];
        let switches = |r: &HttpRule| matches!(r.action, Action::SwitchToHttp { .. });
        proxy.http_upgrade |= proxy.tcp.content.iter().any(switches);
        if proxy.default_backend.is_none()
            && proxy.switching_rules.is_empty()
            && !proxy.servers.is_empty()
            && proxy.http_upgrade
            && proxy.mode == Mode::Tcp
        {
            self.diag.warning(msg!(
                "Proxy '{}' : 'switch-mode http' configured for a {} {} with no backend. \
                 Incoming connections upgraded to HTTP cannot be routed to TCP servers",
                name,
                proxy.mode.name(),
                kind
            ));
        }
        errors += sync_peers(proxy, self.peers, &self.global.local_peer, self.diag);
        errors += health::mailers_of(proxy, self.mailers, self.diag);
        if let Some(page) = proxy.stats_index
            && self.stats_pages[page].convert().is_err()
        {
            self.diag.alert(
                [
                    b"proxy '",
                    &proxy.name[..],
                    b"': stats 'auth'/'realm' and 'http-request' can't be used at the same time.",
                ]
                .concat(),
            );
            errors += 1;
        }
        let (global, system) = (self.global, self.system);
        let mut known = certificates::Known {
            files: certificates::Files {
                system,
                ca_dir: certificates::CA_DIR,
                env: self.env,
            },
            store: self.certificates,
            reports: Vec::new(),
        };
        errors += logging::compile(global, system, self.state, self.diag, proxy, &mut known);
        certificates::say(self.diag, std::mem::take(&mut known.reports));
        errors += balance::compile_hash(global, system, self.state, self.diag, proxy, &mut known);
        let accounts = has_accounts(proxy, self.stats_pages);
        errors += check_arguments(proxy, self.declared, accounts, self.userlists, self.diag);

        let t = &proxy.timeouts;
        let http = proxy.mode == Mode::Http;
        let no_client = proxy.caps.contains(Caps::FE) && t.client == 0;
        let no_server_side = proxy.caps.contains(Caps::BE)
            && !proxy.servers.is_empty()
            && (t.connect == 0 || (t.server == 0 && (http || t.tunnel == 0)));
        if !internal
            && matches!(proxy.mode, Mode::Tcp | Mode::Http)
            && (no_client || no_server_side)
        {
            self.diag.warning(msg!(
                "missing timeouts for {} '{}'.\n   \
                 | While not properly invalid, you will certainly encounter various problems\n   \
                 | with such a configuration. To fix this, please ensure that all following\n   \
                 | timeouts are set to a non-zero value: 'client', 'connect', 'server'.",
                kind,
                name
            ));
        }
        // Once inherited from the connect timeout.
        if proxy.timeouts.tarpit == 0 {
            proxy.timeouts.tarpit = proxy.timeouts.connect;
        }
        if proxy.caps.contains(Caps::BE) && proxy.timeouts.queue == 0 {
            proxy.timeouts.queue = proxy.timeouts.connect;
        }
        if proxy.checks.unused_tcp {
            self.diag.warning(msg!(
                "{} '{}' uses tcp-check rules without 'option tcp-check', so the rules \
                 are ignored.",
                kind,
                name
            ));
        }
        proxy.number_servers();
        self.status |= misc::truncate_cookie(self.global, self.diag, proxy);
        self.status |= misc::finish_server_state(self.global, self.diag, proxy);
        let outcome = server::check_servers(
            list,
            at,
            0,
            self.global,
            Files {
                system: self.system,
                env: self.env,
                // Only `@system-ca` asks, and CA files are loaded already.
                ca_dir: certificates::CA_DIR,
            },
            self.certificates,
            self.diag,
            self.fatal,
            self.rulesets,
        );
        errors += outcome.errors;
        *self.experimental |= outcome.experimental;
        if outcome.stopped {
            return errors;
        }
        persistence::check_dynamic_cookies(self.diag, &list[at]);
        let proxy = &list[at];
        let kind = proxy.type_name();
        self.status |= logging::report_unused(self.diag, proxy);
        self.status |= errors::check(self.diag, self.named.http_errors, proxy);

        if proxy.mode != Mode::Http && !proxy.http_upgrade {
            misc::ignored_without_http(self.diag, &mut list[at]);
            let proxy = &list[at];
            for (rules, keyword) in [
                (&proxy.http_request, "http-request"),
                (&proxy.http_response, "http-response"),
                (&proxy.http_after_response, "http-after-response"),
                (&proxy.redirects, "redirect"),
            ] {
                if !rules.is_empty() {
                    self.diag.warning(msg!(
                        "'{}' rules ignored for {} '{}' as they require HTTP mode.",
                        keyword,
                        kind,
                        name
                    ));
                }
            }
            options::ignored_without_http(self.diag, &mut list[at]);
            connections::ignored_without_http(self.diag, &mut list[at]);
        }
        let modes = server::check_modes(&mut list[at], self.global, self.diag);
        self.default_check(&mut list[at]);
        let (modes, stopped) = match modes {
            Ok(errors) => (errors, false),
            Err(errors) => (errors, true),
        };
        if stopped {
            return errors + modes;
        }
        let filters = if list[at].filters.legacy {
            let compiler = fcgi_app::Compiler {
                apps: self.fcgi_apps,
                surroundings: Surroundings {
                    system: self.system,
                    bufsize: self.global.tune.bufsize as usize,
                    deprecated_allowed: self.global.deprecated_allowed,
                    file: b"",
                    line: 0,
                },
                state: self.state,
                known: certificates::Known {
                    files: certificates::Files {
                        system: self.system,
                        ca_dir: certificates::CA_DIR,
                        env: self.env,
                    },
                    store: &mut *self.certificates,
                    reports: Vec::new(),
                },
            };
            let fcgi = fcgi_app::compile(&mut list[at], compiler, self.diag);
            let shared = &self.peers.tables;
            let mut agents = spoe::Checks {
                sinks: &self.state.sinks,
                rings: self.rings,
                profiles: self.named.log_profiles,
                converted: Vec::new(),
            };
            let (proxy, caches) = (&list[at], self.caches);
            let errors = check_filters(list, shared, proxy, caches, fcgi, &mut agents, self.diag);
            convert_to_spop(list, agents.converted);
            errors
        } else {
            0
        };
        errors + modes + filters + server::check_muxes(&mut list[at], self.diag)
    }

    /// Backends which chose no check connect and nothing more.
    fn default_check(&mut self, proxy: &mut Proxy) {
        if !proxy.caps.contains(Caps::BE) || proxy.checks.method.is_some() {
            return;
        }
        proxy.checks.method = Some(Method::Rules);
        proxy.checks.rules = Some(default_ruleset(self.rulesets));
        proxy.checks.vars.clear();
    }

    /// The backend called `wanted` that `list[at]` may use, or what is wrong
    /// with it. `how` ends the message about a wrong mode.
    fn backend(
        &mut self,
        list: &[Proxy],
        at: usize,
        wanted: &[u8],
        keyword: &str,
        how: &str,
    ) -> Option<usize> {
        let proxy = &list[at];
        let found = find(list, wanted);
        let target = match found {
            None => {
                let head = msg!(
                    "Proxy '{}': unable to find required {}: '",
                    &proxy.name,
                    keyword
                );
                self.diag.alert([head.as_slice(), wanted, b"'."].concat());
                return None;
            }
            Some(target) if target == at => {
                let head = msg!("Proxy '{}': loop detected for {}: '", &proxy.name, keyword);
                self.diag.alert([head.as_slice(), wanted, b"'."].concat());
                return None;
            }
            Some(target) => target,
        };
        let other = &list[target];
        if other.mode != proxy.mode && !(proxy.mode == Mode::Tcp && other.mode == Mode::Http) {
            let describe = |p: &Proxy| {
                (
                    msg!("{} {} '{}'", p.mode.name(), p.type_name(), &p.name),
                    msg!("({}:{})", &p.file, p.line),
                )
            };
            let ((this, here), (that, there)) = (describe(proxy), describe(other));
            self.diag.alert(msg!(
                "{} {} tries to use incompatible {} {} {} (see 'mode').",
                this,
                here,
                that,
                there,
                how
            ));
            return None;
        }
        Some(target)
    }

    fn default_backend(&mut self, list: &mut [Proxy], at: usize) -> usize {
        let Some(Target::Name(wanted)) = &list[at].default_backend else {
            return 0;
        };
        let wanted = wanted.clone();
        let Some(target) = self.backend(
            list,
            at,
            &wanted,
            "default_backend",
            "as its default backend",
        ) else {
            return 1;
        };
        let http = list[target].mode == Mode::Http;
        let proxy = &mut list[at];
        proxy.default_backend = Some(Target::Proxy(target));
        proxy.http_upgrade |= http;
        if !proxy.servers.is_empty() {
            self.diag.warning(msg!(
                "In proxy '{}', the 'default_backend' rule always has precedence over the \
                 servers, which will never be used.",
                &proxy.name
            ));
        }
        0
    }

    /// `use-server`: the servers by name, unless a request decides.
    fn server_rules(&mut self, proxy: &mut Proxy) -> usize {
        let mut errors = 0;
        for i in 0..proxy.server_rules.len() {
            let rule = &proxy.server_rules[i];
            let ServerTarget::Name(wanted) = &rule.target else {
                continue;
            };
            let (wanted, file, line) = (wanted.clone(), rule.file.clone(), rule.line);
            let compiled = match self.format(proxy, ArgContext::Usrv, &wanted, &file, line) {
                Ok(compiled) => compiled,
                Err(error) => {
                    let head = msg!(
                        "Parsing [{}:{}]; use-server rule failed to parse log-format '",
                        &file,
                        line
                    );
                    let tail = msg!("' : {}.", error);
                    self.diag
                        .alert([head.as_slice(), &wanted, tail.as_slice()].concat());
                    errors += 1;
                    continue;
                }
            };
            if !matches!(compiled.nodes.as_slice(), [] | [Node::Text(_)]) {
                proxy.server_rules[i].target = ServerTarget::Dynamic(Box::new(compiled));
                continue;
            }
            let found = proxy.servers.iter().position(|s| s.name == wanted);
            l6_ignored(self.diag, proxy, Some(&proxy.server_rules[i].condition));
            match found {
                Some(server) => proxy.server_rules[i].target = ServerTarget::Server(server),
                None => {
                    let head = msg!(
                        "{} '{}' : unable to find server '",
                        proxy.type_name(),
                        &proxy.name
                    );
                    let tail = b"' referenced in a 'use-server' rule.";
                    self.diag.alert([head.as_slice(), &wanted, tail].concat());
                    errors += 1;
                }
            }
        }
        errors
    }

    /// `resolve_stick_rule()` for every `stick` line.
    fn stick_rules(&mut self, list: &mut [Proxy], at: usize) -> usize {
        let mut errors = 0;
        let requests = list[at].stick_rules.len();
        let answers = list[at].store_response_rules.len();
        for i in 0..requests + answers {
            let proxy = &list[at];
            let rule = match proxy.stick_rules.get(i) {
                Some(rule) => rule,
                None => &proxy.store_response_rules[i - requests],
            };
            let name = rule.table.as_deref().unwrap_or(&proxy.name);
            let problem: Option<&[u8]> =
                match find_table(list, &self.peers.tables, proxy, rule.table.as_deref()) {
                    None => Some(b"unable to find stick-table '"),
                    Some(table) if !stick::accepts(table.key_type, &rule.key) => {
                        Some(b"type of fetch not usable with type of stick-table '")
                    }
                    Some(_) => None,
                };
            if let Some(problem) = problem {
                let message = [b"Proxy '", &proxy.name[..], b"': ", problem, name, b"'."];
                self.diag.alert(message.concat());
                errors += 1;
            } else {
                // Entries then also remember the server.
                let name = name.to_vec();
                let tables = list.iter_mut().filter_map(|p| p.table.as_mut());
                if let Some(table) = tables.into_iter().find(|t| t.name == name) {
                    table.also_store(DataType::ServerId);
                    table.also_store(DataType::ServerKey);
                } else {
                    self.stored_to.push(name);
                }
            }
            let proxy = &list[at];
            if let Some(rule) = proxy.stick_rules.get(i) {
                l6_ignored(self.diag, proxy, rule.condition.as_ref());
            }
        }
        errors
    }

    /// Compiles the name in a `use_backend` or `use-server` rule, which may be
    /// a log-format string.
    fn format(
        &mut self,
        proxy: &mut Proxy,
        arguments: ArgContext,
        text: &[u8],
        file: &[u8],
        line: u32,
    ) -> Result<LogFormat, Vec<u8>> {
        let surroundings = Surroundings {
            system: self.system,
            bufsize: self.global.tune.bufsize as usize,
            deprecated_allowed: self.global.deprecated_allowed,
            file,
            line,
        };
        let mut known = certificates::Known {
            files: certificates::Files {
                system: self.system,
                ca_dir: certificates::CA_DIR,
                env: self.env,
            },
            store: self.certificates,
            reports: Vec::new(),
        };
        let known_names = Some(&mut known as &mut dyn JwtCertificates);
        let state = &mut *self.state;
        let compiled =
            surroundings.run_with(known_names, state, self.diag, proxy, arguments, |env| {
                logformat::compile(text, env, 0, val::FE_HRQ_HDR)
            });
        certificates::say(self.diag, known.reports);
        compiled
    }

    fn switching_rules(&mut self, list: &mut [Proxy], at: usize) -> usize {
        let mut errors = 0;
        for i in 0..list[at].switching_rules.len() {
            let rule = &list[at].switching_rules[i];
            let Target::Name(wanted) = &rule.target else {
                continue;
            };
            let (wanted, file, line) = (wanted.clone(), rule.file.clone(), rule.line);
            let compiled = self.format(&mut list[at], ArgContext::Ubk, &wanted, &file, line);
            let target = match compiled {
                Err(error) => {
                    let head = msg!(
                        "Parsing [{}:{}]: failed to parse use_backend rule '",
                        &file,
                        line
                    );
                    let tail = msg!("' : {}.", error);
                    self.diag
                        .alert([head.as_slice(), &wanted, tail.as_slice()].concat());
                    errors += 1;
                    continue;
                }
                Ok(format) if !matches!(format.nodes.as_slice(), [] | [Node::Text(_)]) => {
                    list[at].http_upgrade = true;
                    list[at].switching_rules[i].target = Target::Dynamic(Box::new(format));
                    continue;
                }
                Ok(_) => self.backend(list, at, &wanted, "use_backend", "in a 'use_backend' rule"),
            };
            match target {
                Some(target) => {
                    let http = list[target].mode == Mode::Http;
                    list[at].switching_rules[i].target = Target::Proxy(target);
                    list[at].http_upgrade |= http;
                }
                None => errors += 1,
            }
            let proxy = &list[at];
            l6_ignored(
                self.diag,
                proxy,
                proxy.switching_rules[i].condition.as_ref(),
            );
        }
        errors
    }
}

/// The `peers` section the table of a proxy is shared through, which the
/// table forgets if it cannot be.
fn sync_peers(
    proxy: &mut Proxy,
    sections: &PeersSections,
    local_peer: &[u8],
    diag: &mut Diagnostics,
) -> usize {
    let Some(table) = proxy.table.as_mut() else {
        return 0;
    };
    let Some(name) = &table.peers else {
        return 0;
    };
    let why = match sections.find(name) {
        None => [b"unable to find sync peers '", &name[..], b"'"].concat(),
        Some(section) if section.disabled => {
            table.peers = None;
            return 0;
        }
        Some(section) if section.frontend.is_none() => [
            b"unable to find local peer '",
            local_peer,
            b"' in peers section '",
            name,
            b"'",
        ]
        .concat(),
        Some(_) => return 0,
    };
    table.peers = None;
    checks::report(diag, proxy, &why);
    1
}

/// `flt_check()` and `flt_check_instances()`: alerts about every filter that
/// cannot work and returns how many.
fn check_filters(
    list: &[Proxy],
    shared: &[StickTable],
    proxy: &Proxy,
    caches: &Caches,
    fcgi: Vec<Option<Vec<u8>>>,
    agents: &mut spoe::Checks,
    diag: &mut Diagnostics,
) -> usize {
    let mut errors = 0;
    if proxy.filters.legacy
        && let Some(message) = filters::decompression::check_order(proxy)
    {
        diag.alert(message);
        errors += 1;
    }
    if proxy.filters.legacy
        && let Some(message) = filters::cache::check_compression(proxy)
    {
        diag.alert(message);
        errors += 1;
    }
    let mut fcgi = fcgi.into_iter();
    for (at, filter) in proxy.filters.all.iter().enumerate() {
        if let Some(message) = fcgi.next().flatten() {
            diag.alert(message);
            errors += 1;
        }
        if let FilterConfig::Spoe(spoe) = &filter.config
            && !spoe::check(list, proxy, at, spoe, agents, diag)
        {
            errors += 1;
        }
        if let FilterConfig::Cache(name) = &filter.config
            && let Err(message) = filters::cache::check(proxy, caches, at, name)
        {
            diag.alert(message);
            errors += 1;
        }
        if let FilterConfig::Bwlim(bwlim) = &filter.config
            && let Err(message) = bwlim::check_filter(list, shared, proxy, bwlim)
        {
            diag.alert(message);
            errors += 1;
        }
    }
    errors
}

/// What `spoe_check()` does to the `tcp` backend of an agent.
fn convert_to_spop(list: &mut [Proxy], targets: Vec<usize>) {
    for target in targets {
        if let Some(backend) = list.get_mut(target) {
            backend.mode = Mode::Spop;
            backend.persistence.reuse = persistence::Reuse::Always;
        }
    }
}

/// The ruleset of backends which chose no check.
fn default_ruleset(rulesets: &mut Rulesets) -> health::RulesetId {
    rulesets.find_or_create(b"*tcp-check", Protocol::None, b"")
}

/// `check_proxy_tcpcheck()`: completes the steps a backend runs. Every backend
/// does, so those checked later see the steps the earlier ones added.
fn finalize_ruleset(proxy: &Proxy, rulesets: &mut Rulesets) {
    if proxy.caps.contains(Caps::BE)
        && proxy.checks.method == Some(Method::Rules)
        && let Some(ruleset) = proxy.checks.rules.and_then(|id| rulesets.get_mut(id))
    {
        health::finalize(ruleset);
    }
}

/// `proxy_be_by_name()`
pub(crate) fn find(list: &[Proxy], name: &[u8]) -> Option<usize> {
    if let Some(number) = name.strip_prefix(b"#") {
        let number = hap_core::number::atol(number);
        return list
            .iter()
            .position(|p| i64::from(p.uuid) == number && p.caps.contains(Caps::BE));
    }
    list.iter()
        .position(|p| p.name == name && p.caps.contains(Caps::BE))
}

/// `check_action_rules()` for every rule set: returns the number of errors.
fn named_sections(sections: &Sections) -> checks::Sections<'_> {
    checks::Sections {
        http_errors: &sections.http_errors,
        log_profiles: &sections.log_profiles,
        loggers: &sections.loggers,
        resolvers: &sections.resolvers,
        tables: &sections.peers.tables,
    }
}

fn check_rules(
    global: &Global,
    named: checks::Sections,
    diag: &mut Diagnostics,
    list: &[Proxy],
    proxy: &Proxy,
    caps: Caps,
) -> usize {
    let mut errors = 0;
    let tcp = &proxy.tcp;
    let rules = tcp
        .connection
        .iter()
        .chain(&tcp.session)
        .chain(&tcp.content)
        .chain(&tcp.response)
        .chain(&proxy.http_request)
        .chain(&proxy.http_response)
        .chain(&proxy.http_after_response)
        .chain(&tcp.quic_initial);
    for rule in rules {
        if let Err(error) = checks::check(global, named, diag, list, proxy, caps, rule) {
            checks::report(diag, proxy, &error);
            errors += 1;
        } else if tcp.content.iter().any(|r| std::ptr::eq(r, rule)) {
            early_track(diag, proxy, caps, rule);
        }
        if tcp.content.iter().any(|r| std::ptr::eq(r, rule)) {
            early_capture(diag, proxy, caps, rule);
        }
        l6_ignored(diag, proxy, rule.condition.as_ref());
    }
    errors
}

/// The warnings of `check_trk_action()` about a `tcp-request content`
/// `track-sc`.
fn early_track(diag: &mut Diagnostics, proxy: &Proxy, caps: Caps, rule: &HttpRule) {
    let Action::TrackSc { key, .. } = &rule.action else {
        return;
    };
    if !caps.contains(Caps::FE) {
        return;
    }
    let (kind, name) = (caps.type_name(), &proxy.name);
    if proxy.tcp.request_inspect_delay == 0 && key.fetch.places() & val::FE_SES_ACC == 0 {
        diag.warning(msg!(
            "{} '{}' : a 'tcp-request content track-sc*' rule explicitly depending on \
             request contents without any 'tcp-request inspect-delay' setting. This means that \
             this rule will randomly find its contents. This can be fixed by setting the \
             tcp-request inspect-delay.",
            kind,
            name
        ));
    }
    // Errors of the HTTP parser end a connection before content rules run.
    let request = use_::L6REQ | use_::HRQHV | use_::HRQHP | use_::HRQBO;
    let condition = rule.condition.as_ref().map_or(0, |c| c.use_bits);
    if proxy.mode == Mode::Http && (key.fetch.use_bits | condition) & request == 0 {
        diag.warning(msg!(
            "{} '{}' : a 'tcp-request content track-sc*' rule not depending on request \
             contents for an HTTP frontend should be executed at the session level, using a \
             'tcp-request session' rule (mandatory to track invalid HTTP requests).",
            kind,
            name
        ));
    }
}

/// `check_capture()`: a `tcp-request content capture` of data that may not be
/// there yet.
fn early_capture(diag: &mut Diagnostics, proxy: &Proxy, caps: Caps, rule: &HttpRule) {
    let Action::Capture { expr, .. } = &rule.action else {
        return;
    };
    if caps.contains(Caps::FE)
        && proxy.tcp.request_inspect_delay == 0
        && expr.fetch.places() & val::FE_SES_ACC == 0
    {
        diag.warning(msg!(
            "{} '{}' : a 'tcp-request capture' rule explicitly depending on request contents \
             without any 'tcp-request inspect-delay' setting. This means that this rule will \
             randomly find its contents. This can be fixed by setting the tcp-request \
             inspect-delay.",
            caps.type_name(),
            &proxy.name
        ));
    }
}

/// `warnif_tcp_http_cond()`
fn l6_ignored(diag: &mut Diagnostics, proxy: &Proxy, condition: Option<&Condition>) {
    let Some(condition) = condition else {
        return;
    };
    if proxy.mode == Mode::Http && condition.use_bits & (use_::L6REQ | use_::L6RES) != 0 {
        diag.warning(msg!(
            "Proxy '{}': L6 sample fetches ignored on HTTP proxies (declared at {}:{}).",
            &proxy.name,
            condition.file,
            condition.line
        ));
    }
}

/// The log-format strings of a rule.
fn formats(rule: &mut HttpRule) -> Vec<&mut LogFormat> {
    fn text(text: &mut Option<RedirectText>) -> Option<&mut LogFormat> {
        match text {
            Some(RedirectText::Format(format)) => Some(format),
            _ => None,
        }
    }
    match &mut rule.action {
        Action::Deny(reply) | Action::Return(reply) | Action::Tarpit(reply) => {
            let mut all: Vec<&mut LogFormat> =
                reply.headers.iter_mut().map(|(_, value)| value).collect();
            if let Body::Format(body) = &mut reply.body {
                all.push(body);
            }
            all
        }
        Action::Redirect(redirect) => text(&mut redirect.destination)
            .into_iter()
            .chain(text(&mut redirect.cookie))
            .collect(),
        Action::UpdateMap { key, value, .. } => {
            let mut all: Vec<&mut LogFormat> = vec![key];
            all.extend(value.as_deref_mut());
            all
        }
        Action::SetHeader { value, .. }
        | Action::AddHeader { value, .. }
        | Action::EarlyHint { value, .. }
        | Action::ReplaceHeader { value, .. }
        | Action::ReplaceLine { value, .. }
        | Action::SetLine { value, .. }
        | Action::SetMethod(value)
        | Action::SetVar {
            value: VarValue::Format(value),
            ..
        } => vec![value],
        _ => Vec::new(),
    }
}

/// What C checks of each proxy once all are complete: the servers, and
/// (`postcheck_logformat_proxy()`) which log-format strings need HTTP, said in
/// diagnostic mode.
fn check_each(
    proxies: &mut Proxies,
    global: &mut Global,
    system: &dyn System,
    sections: &Sections,
    diag: &mut Diagnostics,
) -> ErrorCode {
    // Expressions compiled here load the certificates they name.
    let mut store = std::mem::take(&mut global.tls.store);
    let status = check_each_with(proxies, global, system, sections, &mut store, diag);
    global.tls.store = store;
    status
}

fn check_each_with(
    proxies: &mut Proxies,
    global: &Global,
    system: &dyn System,
    sections: &Sections,
    store: &mut hap_tls::store::Store,
    diag: &mut Diagnostics,
) -> ErrorCode {
    let state = &mut proxies.sample;
    let rulesets = &mut proxies.rulesets;
    let tcpchecks_at = proxies.tcpchecks.as_ref().map(|c| c.after);
    let mut status = ErrorCode::empty();
    for at in 0..=proxies.list.len() {
        if tcpchecks_at == Some(at) {
            // C's proxy for `healthcheck` sections is a backend without a
            // check of its own.
            let id = default_ruleset(rulesets);
            if let Some(ruleset) = rulesets.get_mut(id) {
                health::finalize(ruleset);
            }
        }
        if proxies.list.get(at).is_none_or(|p| p.disabled) {
            continue;
        }
        let proxy = &mut proxies.list[at];
        let Some(sockets) = server::post_check(proxy, rulesets, diag) else {
            diag.alert("Fatal errors found in configuration.");
            return ErrorCode::ALERT_FATAL;
        };
        proxies.check_sockets += sockets;
        // The first of C's checks of a proxy.
        if let Some(message) = fcgi_app::check_proxy(&proxies.list[at]) {
            diag.alert(message);
            diag.alert("Fatal errors found in configuration.");
            return ErrorCode::ALERT_FATAL;
        }
        fcgi_app::restrict_names(&mut proxies.list[at]);
        let mut known = certificates::Known {
            files: certificates::Files {
                system,
                ca_dir: certificates::CA_DIR,
                env: &global.tls.env,
            },
            store: &mut *store,
            reports: Vec::new(),
        };
        let proxy = &mut proxies.list[at];
        status |= log_backend::post_check(proxy, global, system, state, diag, &mut known);
        if status.contains(ErrorCode::FATAL) {
            diag.alert("Fatal errors found in configuration.");
            return ErrorCode::ALERT_FATAL;
        }
        finalize_ruleset(&proxies.list[at], rulesets);
        if !proxies.list[at].filters.legacy {
            let compiler = fcgi_app::Compiler {
                apps: &sections.fcgi_apps,
                surroundings: Surroundings {
                    system,
                    bufsize: global.tune.bufsize as usize,
                    deprecated_allowed: global.deprecated_allowed,
                    file: b"",
                    line: 0,
                },
                state,
                known: certificates::Known {
                    files: certificates::Files {
                        system,
                        ca_dir: certificates::CA_DIR,
                        env: &global.tls.env,
                    },
                    store: &mut *store,
                    reports: Vec::new(),
                },
            };
            let fcgi = fcgi_app::compile(&mut proxies.list[at], compiler, diag);
            let (proxy, caches) = (&proxies.list[at], &sections.caches);
            let shared = &sections.peers.tables;
            let mut agents = spoe::Checks {
                sinks: &state.sinks,
                rings: &sections.rings,
                profiles: &sections.log_profiles,
                converted: Vec::new(),
            };
            let list = &proxies.list;
            let errors = check_filters(list, shared, proxy, caches, fcgi, &mut agents, diag);
            convert_to_spop(&mut proxies.list, agents.converted);
            if errors > 0 {
                diag.alert("Fatal errors found in configuration.");
                return ErrorCode::ALERT_FATAL;
            }
        }
        let proxy = &mut proxies.list[at];
        let bufsize = global.tune.bufsize as usize;
        status |= options::check_headers(
            system,
            bufsize,
            global.deprecated_allowed,
            state,
            diag,
            proxy,
            &mut certificates::Known {
                files: certificates::Files {
                    system,
                    ca_dir: certificates::CA_DIR,
                    env: &global.tls.env,
                },
                store: &mut *store,
                reports: Vec::new(),
            },
        );
        if status.contains(ErrorCode::FATAL) {
            diag.alert("Fatal errors found in configuration.");
            return ErrorCode::ALERT_FATAL;
        }
        // The last of C's checks of a proxy; it ends the ones of all others.
        let decompression = check_decompression(proxy);
        let mut request = std::mem::take(&mut proxy.http_request);
        let mut response = std::mem::take(&mut proxy.http_response);
        let mut after = std::mem::take(&mut proxy.http_after_response);
        let mut servers = std::mem::take(&mut proxy.servers);
        let mut tcp = std::mem::take(&mut proxy.tcp);
        let mut server_rules = std::mem::take(&mut proxy.server_rules);
        let name = proxy.name.to_vec();
        let described = LogProxy {
            without_transaction: false,
            http: proxy.mode == Mode::Http || proxy.http_upgrade,
            defaults: false,
            kind: proxy.type_name(),
            id: &name,
        };
        let http_mode = proxy.mode == Mode::Http;
        let surroundings = Surroundings {
            system,
            bufsize: global.tune.bufsize as usize,
            deprecated_allowed: global.deprecated_allowed,
            file: b"",
            line: 0,
        };
        let warnings = surroundings.run(state, diag, proxy, ArgContext::Log, |env| {
            let tcp = tcp
                .connection
                .iter_mut()
                .chain(&mut tcp.session)
                .chain(&mut tcp.content)
                .chain(&mut tcp.response);
            let http = request.iter_mut().chain(&mut response).chain(&mut after);
            for rule in tcp.chain(http) {
                for format in formats(rule) {
                    format.check(described, env);
                }
            }
            for rule in &mut server_rules {
                if let ServerTarget::Dynamic(format) = &mut rule.target {
                    format.check(described, env);
                }
            }
            if http_mode {
                server::auto_sni(&mut servers, env);
            }
            for server in &mut servers {
                for tlv in &mut server.settings.tlvs {
                    if let Some(format) = &mut tlv.compiled {
                        Arc::make_mut(format).check(described, env);
                    }
                }
            }
            rulesets.for_owned(described.id, |ruleset| {
                for format in ruleset.steps.iter_mut().flat_map(|s| s.formats()) {
                    Arc::make_mut(format).check(described, env);
                }
            });
            std::mem::take(&mut env.warnings)
        });
        print(diag, warnings);
        proxy.http_request = request;
        proxy.http_response = response;
        proxy.http_after_response = after;
        proxy.servers = servers;
        proxy.tcp = tcp;
        proxy.server_rules = server_rules;
        if let Some(message) = decompression {
            diag.alert(message);
            diag.alert("Fatal errors found in configuration.");
            return ErrorCode::ALERT_FATAL;
        }
    }
    // The internal proxies of the `resolvers` sections are checked as any
    // other, and their `tcp@` nameservers may have `proto fcgi`.
    for section in &sections.resolvers.list {
        let fcgi = |s: &&crate::proxy::Server| s.settings.mux.is_some_and(|m| m.name == "fcgi");
        if let Some(server) = section.proxy.servers.iter().find(fcgi) {
            let tail = b"' has no FCGI app configured.";
            let message = [&b"proxy '(null)': FCGI server '"[..], &server.name, tail];
            diag.alert(message.concat());
            diag.alert("Fatal errors found in configuration.");
            return ErrorCode::ALERT_FATAL;
        }
    }
    status
}

/// `postcheck_decompression_options()`: `auto` needs HTTP.
fn check_decompression(proxy: &Proxy) -> Option<Vec<u8>> {
    let decompression = proxy.decompression.as_ref()?;
    let auto = |caps, mode| {
        proxy.caps.intersects(caps) && mode == filters::decompression::DecompressionMode::Auto
    };
    if proxy.mode == Mode::Http
        || !(auto(Caps::FE, decompression.request.mode)
            || auto(Caps::BE, decompression.response.mode))
    {
        return None;
    }
    let head = msg!("{} '", proxy.type_name());
    let tail = b"': cannot use 'auto' decompression mode with non HTTP proxy. Please review \
                 decompression options on the proxy.";
    Some([head.as_slice(), &proxy.name, tail].concat())
}
