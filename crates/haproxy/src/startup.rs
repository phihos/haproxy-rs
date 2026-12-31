//! From an accepted configuration to a process that serves it: limits,
//! sockets, pid file, old processes, privileges.
//!
//! C: the rest of `step_init_2()` to the poll loop in `main()`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use hap_config::diag::Diagnostics;
use hap_config::env::Environment;
use hap_config::filters::FilterConfig;
use hap_config::global::Global;
use hap_config::proxy::Proxies;
use hap_config::proxy::options::Flags;
use hap_config::sections::cache::CacheSection;
use hap_config::sections::http_errors::HttpErrors;
use hap_config::text::os_error;
use hap_config::unserved::Unserved;
use hap_net::OldSockets;
use hap_proxy::{PostInitError, ProcessInfo, Setup, ThreadInfo};
use nix::unistd::Uid;

use crate::cli::Options;
use crate::limits::{self, Descriptors, Input};
use crate::listeners::{self, OldProcesses};
use crate::master::Worker;
use crate::output;
use crate::postmortem;
use crate::privileges::{self, Needed, OldPids, Root};
use crate::process::{self, OpenFiles, Readiness, Restrictions};
use hap_config::bind::BindLine;

/// What the start needs.
pub struct Start<'a> {
    /// `argv[0]`
    pub invoked: &'a [u8],
    /// Its file name.
    pub program: &'a str,
    /// The names of the configuration files, in the order they were read.
    pub config_files: Vec<Vec<u8>>,
    pub options: &'a Options,
    pub global: Global,
    pub proxies: Proxies,
    /// What the conditions of lines read later answer from.
    pub facts: hap_config::cond::Facts,
    /// The `http-errors` sections.
    pub http_errors: HttpErrors,
    /// The `userlist` sections.
    pub userlists: hap_config::sections::userlist::Userlists,
    /// The `http-hardening` profiles.
    pub hardening: hap_config::sections::hardening::Profiles,
    /// The `cache` sections.
    pub caches: Vec<CacheSection>,
    /// The `fcgi-app` sections.
    pub fcgi_apps: hap_config::sections::fcgi_app::FcgiApps,
    /// The `acme` sections.
    pub acme: Vec<hap_config::sections::acme::AcmeSection>,
    /// The `traces` sections and `-dt`.
    pub traces: hap_config::sections::traces::Traces,
    /// The `ring` sections.
    pub rings: Vec<hap_config::sections::ring::Ring>,
    pub forwards: Vec<hap_config::sections::log_forward::LogForward>,
    pub log_profiles: Vec<hap_config::sections::log_profile::LogProfile>,
    pub loggers: Vec<hap_config::sections::loggers::LoggerSection>,
    /// The `peers` sections.
    pub peers: hap_config::sections::peers::PeersSections,
    /// The `resolvers` sections.
    pub resolvers: hap_config::sections::resolvers::ResolversSections,
    /// The network namespaces the configuration names.
    pub netns: Vec<Arc<hap_core::netns::Netns>>,
    /// The `mailers` sections.
    pub mailers: Vec<hap_config::sections::mailers::MailerSection>,
    /// The environment as the configuration left it.
    pub env: &'a Environment,
    pub unserved: &'a Unserved,
    /// The Lua states, if the configuration has Lua.
    pub lua: Option<hap_lua::api::States>,
    /// The (group, thread of the group) of every thread.
    pub layout: Vec<(usize, usize)>,
    /// The processors each thread is to run on, if any.
    pub cpus: Vec<Option<BTreeSet<u16>>>,
    /// The clusters and thread bindings which end `show dev`.
    pub cpu_summary: String,
    /// In daemon mode.
    pub readiness: Option<Readiness>,
    /// In the worker of master-worker mode.
    pub worker: Option<Worker>,
}

/// Starts, in C's order, and serves. Returns the exit code.
pub fn run(start: Start, diag: &mut Diagnostics) -> u8 {
    let code = start_and_serve(start, diag);
    // What was still waiting when the start ended early.
    diag.release();
    code
}

fn start_and_serve(start: Start, diag: &mut Diagnostics) -> u8 {
    let booting = std::time::Instant::now();
    let mut post_mortem = postmortem::Boot::take();
    let Start {
        config_files,
        traces,
        invoked,
        program,
        options,
        global,
        mut proxies,
        facts,
        http_errors,
        userlists,
        hardening,
        caches,
        fcgi_apps,
        acme,
        rings,
        forwards,
        log_profiles,
        loggers,
        peers,
        resolvers,
        netns,
        mailers,
        env,
        unserved,
        lua,
        layout,
        cpus,
        cpu_summary,
        readiness,
        mut worker,
    } = start;
    let threads = layout.len();
    let main = |text: &str| [&b"["[..], invoked, b".main()] ", text.as_bytes()].concat();
    // Before anything outside this process is touched.
    if unserved.refuse(diag) {
        return 1;
    }

    let mut of_forwards: Vec<(&hap_config::proxy::Proxy, &[BindLine])> = forwards
        .iter()
        .map(|f| (&*f.proxy, f.proxy.binds.as_slice()))
        .collect();
    let tls = hap_proxy::tls::Tls::new(&global, &proxies.list, &ticket_files(&proxies));
    // The lines of the `peers` sections come after those of `log-forward`.
    let of_peers = peers.list.iter().filter_map(|p| {
        let frontend = p.frontend.as_deref()?;
        Some((frontend, p.bind.as_slice()))
    });
    of_forwards.extend(of_peers);
    let tls = tls.and_then(|mut tls| {
        tls.add_forwards(&global, &of_forwards)?;
        tls.add_resolvers(&global, &resolvers)?;
        let first = proxies.list.len();
        tls.add_http_clients(&global, first, &proxies.http_clients)?;
        Ok(tls)
    });
    let tls = match tls {
        Ok(tls) => tls,
        Err(message) => {
            diag.alert(message);
            return 1;
        }
    };
    // The sockets of proxies count, though the runtime will bind them.
    let forwarding: usize = forwards
        .iter()
        .flat_map(|f| &f.proxy.binds)
        .map(BindLine::sockets)
        .sum();
    let peering: usize = peers
        .list
        .iter()
        .flat_map(|p| &p.bind)
        .map(BindLine::sockets)
        .sum();
    let listening = listeners::count(&global) + forwarding + peering + proxies.sockets();
    let inherited = worker.as_ref().map_or(0, |w| w.extra_fds);
    let mut input = Input::new(
        &global,
        process::descriptor_limits_at_boot(),
        (options.maxconn, options.memory_limit),
        threads,
        listening + listeners::further(&global, &proxies.list, &forwards, &peers.list) + inherited,
    );
    // The sessions of the peers of a section do not count against `maxconn`,
    // and have their descriptors besides.
    let of_sections = peers.list.iter().filter(|p| p.frontend.is_some());
    input.sockets += of_sections.map(|p| 3 * p.peers.len() as i64).sum::<i64>();
    let splicing = Flags::SPLICE_REQUEST | Flags::SPLICE_RESPONSE | Flags::SPLICE_AUTO;
    for proxy in proxies.list.iter() {
        if proxy.options.on.intersects(splicing) {
            let full_conn = proxy.connections.full_conn;
            input.pipe_needs.add(proxy.caps, proxy.max_conn, full_conn);
        }
    }
    let enabled = || proxies.list.iter().filter(|p| !p.disabled);
    let binds = enabled().any(|p| p.binds.iter().any(|b| b.tls.enabled));
    let servers = enabled().any(|p| p.servers.iter().any(|s| s.settings.ssl.enabled == 1));
    input.tls_sides = u8::from(binds) + u8::from(servers);
    let verbose = options.verbose || options.debug && !options.daemon;
    // One of the post-checks.
    let quic = &global.quic;
    if (quic.sock_per_conn || quic.fe.udp_gso || quic.be.udp_gso)
        && let Err(error) = process::datagram_socket_can_be_made()
    {
        diag.alert(format!(
            "Fatal error on quic_test_socketopts(): {}.",
            os_error(&error.into())
        ));
        return 1;
    }
    hap_proxy::filters_initialized(&proxies.list);
    let hostname = process::host_name();
    let mailers = hap_proxy::mailers(&proxies.list, &mailers, &hostname);
    let mut lua = lua;
    if let Some(states) = &mut lua {
        crate::lua::set_environment(env);
        states.set_settings(global.lua.settings());
    }
    // C runs `new` of the `filter` lines of `lua-load`'s filters before it sets the limits, and here they
    // need what the threads share, which needs the limits: what these say waits.
    if lua
        .as_mut()
        .is_some_and(|states| has_shared_filters(states, &proxies.list))
    {
        diag.hold();
    }
    let Some(limits) = limits::compute(&input, &mut OpenFiles, verbose, diag) else {
        return 1;
    };
    process::die_on_broken_pipe(false);
    let Some(ulimit_n) = limits::apply_descriptors(&input, &limits, &mut OpenFiles, program, diag)
    else {
        return 1;
    };
    if input.memory != 0 && process::limit_memory(input.memory).is_err() {
        let message = format!(
            "[{program}.main()] Cannot fix MEM limit to {} megs.",
            input.memory
        );
        if global.strict_limits {
            diag.alert(message);
            return 1;
        }
        diag.warning(message);
    }

    let mut old = OldPids::new(&options.old_pids, options.terminate_old);
    // `init_pollers()`: only epoll runs here, but `noepoll`, `nopoll`, `-de`
    // and `-dp` decide as in C which one is named and whether any will do.
    let off = |switch: &str| {
        options.switches.disabled.contains(&switch)
            || global.no_effect.disabled_pollers.contains(&switch)
    };
    // `list_pollers()` and `list_filter_classes()`
    if diag.verbose || options.debug {
        diag.print_err(format!(
            "{}\n{}",
            output::poller_text(off, u64::try_from(limits.maxsock).unwrap_or(0)),
            output::FILTER_CLASSES
        ));
    }
    let Some(poller) = poller(
        off,
        global.no_effect.fd_tables_per_thread_group,
        limits.maxsock,
    ) else {
        // Only epoll may have tables of its own per thread group.
        if global.no_effect.fd_tables_per_thread_group && off("EPOLL") {
            for (switch, name) in [("POLL", "poll"), ("SELECT", "select")] {
                if !off(switch) {
                    diag.alert(format!(
                        "Can't use poller '{name}' with per-thread-group FD tables"
                    ));
                }
            }
        }
        diag.alert(no_poller(limits.maxconn, limits.maxsock));
        return 1;
    };
    if diag.verbose || options.debug {
        diag.print_err(format!("Using {poller}() as the polling mechanism.\n"));
    }
    // `hlua_post_init()`. C has no buffers for loggers while it reads the configuration, so what the
    // scripts logged so far is gone.
    diag.held_logs.clear();
    // `lua-load` has one state for every thread, which needs one table of descriptors.
    if lua
        .as_ref()
        .is_some_and(hap_lua::api::States::shares_a_state)
        && global.no_effect.fd_tables_per_thread_group
        && global.thread_groups.len() > 1
    {
        diag.alert_unterminated(
            "tune.fd.tables per-thread-groups is incompatible with lua-load, please use lua-load-per-thread",
        );
        return 1;
    }
    let max_conn = u32::try_from(limits.maxconn).unwrap_or(0);
    let sections = (&proxies.list[..], &forwards[..], &peers.list[..]);
    let mut plan = listeners::plan(&global, &config_files, sections, max_conn);
    let places: Vec<ThreadInfo> = layout
        .iter()
        .enumerate()
        .map(|(index, &(group, _))| ThreadInfo { index, group })
        .collect();
    let restrict = Arc::new(Restrictions {
        cpus,
        new_privileges: global.insecure_setuid,
        forks: global.insecure_fork,
    });
    let on_thread = restrict.clone();
    let after = restrict.clone();
    let restrict_first = restrict.clone();
    // `register_init` is told of what has been warned of so far, and of no descriptor limit but a
    // configured one.
    let warned = diag.warnings();
    let info = ProcessInfo {
        ulimit_n: u64::try_from(input.ulimit_n).unwrap_or(0),
        max_sockets: u64::try_from(limits.maxsock).unwrap_or(0),
        max_pipes: u32::try_from(limits.max_pipes).unwrap_or(0),
        hard_max_conn: max_conn,
        memory_mb: u64::try_from(input.memory).unwrap_or(0),
        warnings: warned,
        boot_ms: booting.elapsed().as_millis() as u64,
        listeners: 0,
    };
    tls.connections
        .limit
        .store(limits.max_ssl_conn, Ordering::Relaxed);
    let default_filters = proxies.default_filters();
    let log_sections = hap_proxy::LogSections {
        traces,
        sinks: std::mem::take(&mut proxies.sample.sinks),
        rings,
        forwards,
        profiles: log_profiles,
        loggers,
        applications: fcgi_apps
            .list
            .iter()
            .flat_map(|a| a.loggers.clone())
            .collect(),
    };
    let listening_on_checks = proxies.check_sockets();
    let sockets_by_proxy: Vec<(bool, usize)> = (proxies.list.iter())
        .map(|proxy| {
            let sockets = proxy.binds.iter().map(BindLine::sockets).sum();
            (proxy.disabled, sockets)
        })
        .collect();
    let list = std::mem::take(&mut proxies.list);
    let http_clients = std::mem::take(&mut proxies.http_clients);
    let vars = std::mem::take(&mut proxies.sample.vars);
    let master_id = worker.as_ref().map(|w| w.master_id.clone());
    let startup_log = Arc::new(OnceLock::new());
    let shown_log = startup_log.clone();
    let planned = plan.declared();
    let mut env = env.clone();
    if global.stats.frontend {
        let _ = env.set(b"HAPROXY_CLI", &plan.command_sockets(), true);
        // What Lua sees from here on.
        if lua.is_some() {
            crate::lua::set_environment(&env);
        }
    }
    let child_boot = input.boot;
    let setup = Setup {
        netns,
        http_clients,
        acme,
        master_id,
        startup_log,
        early_logs: Vec::new(),
        process: info,
        developer: Default::default(),
        tls,
        global: global.clone(),
        vars,
        patterns: Vec::new(),
        http_errors,
        userlists,
        hardening: hardening.clone(),
        caches,
        fcgi_apps,
        default_filters,
        proxies: list,
        runtime: None,
        env: env.clone(),
        hostname,
        mailers,
        lua_filters: Vec::new(),
        threads: places,
        sockets: Vec::new(),
        max_conn,
        max_fd: i32::try_from(limits.maxsock).ok(),
        local_time: process::local_time,
        child_setup: Arc::new(process::child_setup(child_boot, false)),
        lua: Vec::new(),
        quiet: diag.quiet && !diag.verbose,
        traces: options.debug && (!diag.quiet || diag.verbose),
        log_sections,
        peers,
        resolvers,
        old_processes: options.old_pids.len(),
        on_thread_start: Arc::new(move |thread| on_thread.enter_thread(thread)),
        on_threads_started: Box::new(|| {}),
        seed: process::random_seed(),
    };
    let mut served = match hap_proxy::boot(setup, planned) {
        Ok(served) => served,
        Err(error) => {
            diag.warning(error);
            return 1;
        }
    };
    served.stop(&proxies.stopped);
    if let Some(states) = lua {
        let aside = diag.aside();
        let patterns = &mut proxies.sample.patterns;
        let mut loader = hap_config::global::Loader::new(diag, &process::Host, &global, patterns);
        match served.post_init(states, &mut loader, aside) {
            Ok(()) => diag.settle(),
            Err(PostInitError::Filter { error, proxy }) => {
                diag.settle();
                diag.alert_unterminated(error);
                let name = String::from_utf8_lossy(&proxy);
                diag.alert(format!("Failed to initialize filters for proxy '{name}'."));
                return 1;
            }
            Err(PostInitError::Scripts(failed)) => {
                for error in failed.errors {
                    diag.alert(error);
                }
                return 1;
            }
        }
    }
    diag.release();
    // What a `register_init` function has stopped never listens.
    plan.stop(|proxy| served.stopped(proxy));
    let unheard: usize = (sockets_by_proxy.iter().enumerate())
        .filter(|&(at, &(disabled, _))| disabled || served.stopped(at))
        .map(|(_, &(_, sockets))| sockets)
        .sum();
    let mut needed = Needed {
        network: global.net_admin_needed,
        system: global.sys_admin_needed,
    };
    // Before the sockets are bound.
    privileges::use_permitted_capabilities(
        global.uid,
        global.capabilities,
        &mut needed,
        program,
        diag,
    );

    // `get_listeners_fd()`: the sockets of the old process, asked for on its
    // command line.
    let mut old_sockets = OldSockets::default();
    if let Some(socket) = options.old_socket.as_ref().filter(|s| *s != "/dev/null") {
        let mut warnings = Vec::new();
        let received = OldSockets::receive(socket.as_bytes(), &mut warnings);
        for warning in warnings {
            diag.warning(warning);
        }
        match received {
            Ok(sockets) => old_sockets = sockets,
            Err(messages) => {
                for message in messages {
                    // C's last step of passing its end over is an alert.
                    match message.starts_with("socketpair: ") {
                        true => diag.alert(message),
                        false => diag.warning(message),
                    }
                }
                diag.alert("Failed to get the sockets from the old process!");
                if worker.is_none() {
                    return 1;
                }
            }
        }
    }
    let Some(bound) = listeners::bind_all(
        &global,
        plan,
        &mut old_sockets,
        limits.maxsock,
        &mut old,
        program,
        diag,
    ) else {
        return 1;
    };
    // Those which no line asks for any more.
    drop(old_sockets);
    if let Some(worker) = &mut worker {
        worker.forget_old();
    }
    // A worker always has its `master-socket`.
    if listening - unheard == listening_on_checks && worker.is_none() {
        diag.alert(main(
            "No enabled listener found (check for 'bind' directives) ! Exiting.",
        ));
        return 1;
    }

    // C's `devnullfd`, opened before any chroot.
    let null = privileges::null_device();
    // `step_init_4()`: a worker of a reloaded master has the mark again unless
    // the configuration takes it away.
    let marked = env.get(crate::master::REEXEC).is_some();
    let background = options.daemon || global.daemon;
    if !marked {
        if diag.quiet && !diag.verbose {
            privileges::detach_stdio(null.as_ref());
        }
    } else if background {
        diag.quiet = true;
        diag.verbose = false;
    }
    if limits::check_descriptors(&input, &limits, &mut OpenFiles, program, diag).is_none() {
        return 1;
    }
    if global.prealloc_fd {
        let soft = OpenFiles.get().map_or(0, |(soft, _)| soft);
        let last = (soft as i32).wrapping_sub(1);
        if let Err(error) = process::preallocate_descriptor(last) {
            diag.warning_unterminated(format!(
                "[{program}.main()] Unable to preallocate file descriptor {last} : {}",
                os_error(&error)
            ));
        }
    }
    if let Some(niceness) = global.tune.renice_runtime
        && let Err(error) = process::renice(niceness)
    {
        diag.warning(main(&format!(
            "couldn't set the runtime nice value to {niceness}: {}",
            os_error(&error)
        )));
    }
    // What the call traces need of the program's files is read first.
    hap_net::stack::prepare();
    // Before the chroot.
    if let Some(path) = &global.pid_file
        && readiness.is_some()
        && privileges::write_pid_file(path).is_err()
    {
        let message = [
            format!("[{program}.main()] Cannot create pidfile ").as_bytes(),
            path,
        ]
        .concat();
        diag.alert(message);
        if old.any() {
            old.resume();
        }
        return 1;
    }

    let (uid, gid) = (global.uid, global.gid);
    // The zone is read from files which a chroot does not have (C has asked
    // for the date by now).
    let _ = process::local_time(0);
    if global.chroot.is_none() && !global.set_dumpable {
        let permitted = Uid::effective().is_root();
        if privileges::chroot(Root::Opportunistic, invoked, uid, gid).is_err() && permitted {
            diag.warning(main(
                "HAProxy was started as root without any 'chroot' directivedirective, and an \
                 attempt at opportunistically chrooting failed, so the haproxy process is not as \
                 protected as it could be. A chroot limits filesystem access of an intruder to a \
                 single, preferably empty, directory. It is strongly recommended to enable this \
                 feature whenever possible (it should always be possible when starting as root), \
                 via 'chroot auto' in the global section. If you think you have good reasons for \
                 running outside a chroot, explicitly configure 'chroot /' to silence this \
                 warning.",
            ));
        }
    }
    if let Some(directory) = &global.chroot
        && let Err(message) = privileges::chroot(Root::Configured(directory), invoked, uid, gid)
    {
        if let Some(message) = message {
            diag.alert(message);
        }
        if old.any() {
            old.resume();
        }
        return 1;
    }

    // The master tells them once the worker serves.
    if worker.is_none() {
        old.finish();
    }
    // A parent may have left these ignored.
    process::die_on_interrupt();
    let list = global.capabilities;
    if privileges::set_identity(uid, gid, list, &mut needed, invoked, diag).is_none() {
        return 1;
    }
    if needed.any() && !Uid::current().is_root() {
        if uid.is_some_and(|u| u > 0) {
            diag.alert(main(
                "Some configuration options require full privileges, so global.uid cannot be \
                 changed.",
            ));
            diag.alert(main(
                "Alternately, if your system supports Linux capabilities, you may also consider \
                 using 'setcap cap_net_raw', 'setcap cap_net_admin' or 'setcap cap_sys_admin' in \
                 the 'global' section.",
            ));
            return 1;
        }
        diag.warning(main(
            "Some options which require full privileges might not work well.",
        ));
    }
    if uid.is_none() && Uid::effective().is_root() {
        diag.warning(main(
            "HAProxy was started as the root user and does not make use of 'user' nor 'uid' \
             global options to drop the privileges. This is generally considered as a bad \
             practice security-wise. If running as root is intentional, please make it explicit \
             using 'uid 0' or 'user root', and also please consider using the 'chroot' directive \
             to isolate the process into a totally empty and read-only directory if possible. \
             Also, since your operating system supports it, always prefer relying on \
             capabilities with unprivileged users than running with full privileges (look for \
             'setcap' in the configurationmanual).",
        ));
    }
    let daemon = readiness.is_some() || worker.as_ref().is_some_and(|w| w.daemon);
    if daemon && (!diag.quiet || diag.verbose) {
        privileges::detach_stdio(null.as_ref());
        diag.verbose = false;
        diag.quiet = true;
    }
    if global.set_dumpable
        && privileges::make_dumpable(global.strict_limits, invoked, diag).is_none()
    {
        return 1;
    }
    // A process on its own which did not go to the background, but is to run
    // there, fails to tell its launcher (C's message goes unseen: it is quiet).
    if marked && background && worker.is_none() {
        return 1;
    }
    if let Some(readiness) = readiness
        && let Err(error) = readiness.ready()
    {
        diag.alert(format!(
            "[{program}.main()] Failed to write into pipe with parent process: {}",
            os_error(&error)
        ));
        return 1;
    }

    // C refuses a descriptor numbered from `maxsock` up. Ours holds a few more
    // than C does before the first connection: for each thread one of the
    // signal driver of its event loop besides the three C counts, and a handful
    // for the process. The limit is raised by those.
    let extra = layout.len() + 8;
    let info = ProcessInfo {
        ulimit_n: u64::try_from(ulimit_n).unwrap_or(0),
        warnings: diag.warnings().saturating_sub(warned),
        boot_ms: booting.elapsed().as_millis() as u64,
        ..info
    };
    let mut developer = post_mortem.report();
    developer.tail.extend_from_slice(cpu_summary.as_bytes());
    let patterns = proxies.sample.patterns.files().to_vec();
    hap_sample::pattern::number_files(&patterns);
    let runtime = hap_config::dynamic::Runtime::new(
        proxies,
        global.clone(),
        env.clone(),
        facts,
        Box::new(process::Host),
        hardening,
    );
    let invoked = String::from_utf8_lossy(invoked).into_owned();
    let on_threads_started: Box<dyn FnOnce()> = match worker {
        Some(worker) => Box::new(move || {
            after.seal_process();
            let _ = shown_log.set(worker.ready(&invoked));
        }),
        None => {
            let records: Vec<u8> = diag
                .startup_log()
                .messages()
                .flat_map(|m| [m, b"\0"].concat())
                .collect();
            let _ = shown_log.set(hap_config::diag::StartupLog::from_records(&records));
            Box::new(move || after.seal_process())
        }
    };
    let quiet = diag.quiet && !diag.verbose;
    let late = hap_proxy::Late {
        env: Some(env),
        process: Some(info),
        developer: Some(developer),
        patterns: Some(patterns),
        runtime: Some(Box::new(runtime)),
        max_fd: i32::try_from(limits.maxsock + extra as i64).ok(),
        child_setup: Some(Arc::new(process::child_setup(child_boot, quiet))),
        quiet: Some(quiet),
        traces: Some(options.debug && (!diag.quiet || diag.verbose)),
        on_threads_started: Some(on_threads_started),
    };
    // C's first thread binds itself before it creates the others: a thread
    // without processors of its own keeps those of thread 1, as does the one
    // `/proc/<pid>` shows.
    restrict_first.bind(0);
    served.serve(late, bound, &mut |message| diag.warning(message))
}

/// The poller C would take of those `off` leaves, if one can work: `select()`
/// stops at `FD_SETSIZE`.
fn poller(
    off: impl Fn(&'static str) -> bool,
    tables_per_group: bool,
    maxsock: i64,
) -> Option<&'static str> {
    if !off("EPOLL") {
        return Some("epoll");
    }
    if tables_per_group {
        return None;
    }
    if !off("POLL") {
        return Some("poll");
    }
    (maxsock <= 1024).then_some("select")
}

/// What C says when no poller could be used. Its figures are those of
/// `select()`, whose `FD_SETSIZE` is 1024 here.
fn no_poller(maxconn: i32, maxsock: i64) -> String {
    format!(
        "No polling mechanism available.\n  This may happen when using thread-groups with old \
         pollers (poll/select), or\n  it is possible that haproxy was built with TARGET=generic \
         and that FD_SETSIZE\n  is too low on this platform to support maxconn and the number of \
         listeners\n  and servers. You should rebuild haproxy specifying your system using \
         TARGET=\n  in order to support other polling systems (poll, epoll, kqueue) or reduce \
         the\n  global maxconn setting to accommodate the system's limitation. For reference,\n  \
         FD_SETSIZE=1024 on this system, global.maxconn={maxconn} resulting in a maximum of\n  \
         {maxsock} file descriptors. You should thus reduce global.maxconn by {}. Also,\n  check \
         build settings using 'haproxy -vv'.\n",
        (maxsock + 1 - 1024) / 2
    )
}

/// Whether a `filter` line names a filter which `lua-load` registered.
fn has_shared_filters(
    states: &mut hap_lua::api::States,
    proxies: &[hap_config::proxy::Proxy],
) -> bool {
    let mut enabled = proxies.iter().filter(|p| !p.disabled);
    enabled.any(|proxy| {
        proxy.filters.all.iter().any(|filter| {
            matches!(&filter.config, FilterConfig::Lua(c) if states.has_shared_filter(&c.name))
        })
    })
}

/// The content of the `tls-ticket-keys` files.
fn ticket_files(proxies: &Proxies) -> BTreeMap<Vec<u8>, Vec<u8>> {
    proxies
        .list
        .iter()
        .flat_map(|p| &p.binds)
        .filter_map(|bind| bind.tls.ticket_keys.as_ref())
        .filter_map(|path| {
            let content = std::fs::read(OsStr::from_bytes(path)).ok()?;
            Some((path.clone(), content))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::poller;

    #[test]
    fn the_poller_named_is_the_one_c_would_take() {
        let off = |names: &'static [&str]| move |switch| names.contains(&switch);
        assert_eq!(poller(off(&[]), false, 20000), Some("epoll"));
        assert_eq!(poller(off(&["EPOLL"]), false, 20000), Some("poll"));
        assert_eq!(poller(off(&["EPOLL"]), true, 100), None);
        assert_eq!(poller(off(&["EPOLL", "POLL"]), false, 1024), Some("select"));
        assert_eq!(poller(off(&["EPOLL", "POLL"]), false, 1025), None);
    }
}
