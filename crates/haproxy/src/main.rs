//! Command line, start-up order and exit codes (C's `main()`).

mod cli;
mod keywords;
mod libs;
mod limits;
mod listeners;
mod lua;
mod master;
mod memdebug;
mod output;
mod postmortem;
mod privileges;
mod process;
mod startup;
mod threads;
mod topology;

use hap_config::sections::traces::{CommandError, Traces};
use std::ffi::{OsStr, OsString};
use std::io::{Read, stderr, stdout};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::bind::ThreadGroup;
use hap_config::cond::{self, Facts};
use hap_config::diag::{Diagnostics, ErrorCode};
use hap_config::env::Environment;
use hap_config::global::{ServerVerify, Startup, Takeover};
use hap_config::load::{self, ConfigFile};
use hap_config::parse::Parser;
use hap_config::read;
use hap_config::text::os_error;

use cli::{Options, Stop};
use topology::Topology;

fn main() -> ExitCode {
    process::die_on_memory_faults();
    hap_core::features::probe_symbols(hap_net::stack::has_symbols);
    process::die_on_broken_pipe(true);
    let mut args = std::env::args_os();
    let invoked = args.next().unwrap_or_default().into_vec();
    let args: Vec<OsString> = args.collect();
    let mut diag = Diagnostics::new(Box::new(stdout()), Box::new(stderr()), process::exec_path());
    ExitCode::from(run(&invoked, &args, &mut diag))
}

fn usage(invoked: &[u8], maxpconn: i64, diag: &mut Diagnostics) -> u8 {
    let program = invoked.rsplit(|&c| c == b'/').next().unwrap_or_default();
    diag.print_out(output::version_text());
    diag.print_err(output::usage_text(program, maxpconn));
    1
}

fn run(invoked: &[u8], args: &[OsString], diag: &mut Diagnostics) -> u8 {
    let mut env = Environment::from_environ(process::environ());
    let startup_version = hap_core::version::version().as_bytes();
    let _ = env.set(b"HAPROXY_STARTUP_VERSION", startup_version, false);

    let options = match cli::parse(args, diag) {
        Ok(options) => options,
        Err(Stop::Usage { maxpconn }) => return usage(invoked, maxpconn, diag),
        Err(Stop::Exit(code)) => return code,
        Err(Stop::Version { build }) => {
            diag.print_out(output::version_text());
            if build {
                diag.print_out(output::build_text(&detected_features()));
            }
            return 0;
        }
        Err(Stop::Print(text)) => {
            diag.print_out(format!("{text}\n"));
            return 0;
        }
    };
    diag.quiet = options.quiet;
    diag.verbose = options.verbose;
    diag.diag = options.diag;
    diag.zero_warning = options.zero_warning;
    let mut facts = Facts::of_this_build(options.switches.clone());
    for name in detected_features() {
        facts.features.push_str(&format!(" +{name}"));
    }

    if let Some(condition) = &options.check_condition {
        let Some(condition) = condition else {
            return usage(invoked, options.maxpconn, diag);
        };
        return match cond::check(condition, &env, &facts) {
            Ok(true) => 0,
            Ok(false) => 1,
            Err(message) => {
                diag.alert(message);
                2
            }
        };
    }
    if let Some(dir) = &options.change_dir
        && let Err(error) = std::env::set_current_dir(dir)
    {
        let message = [
            b"Could not change to directory ",
            dir.as_bytes(),
            b" : ",
            os_error(&error).as_bytes(),
        ]
        .concat();
        diag.alert(message);
        return 1;
    }
    start(invoked, args, &options, facts, &mut env, diag)
}

/// Reads the configuration twice, as C does: first what decides how to start,
/// then everything.
fn start(
    invoked: &[u8],
    args: &[OsString],
    options: &Options,
    facts: Facts,
    env: &mut Environment,
    diag: &mut Diagnostics,
) -> u8 {
    let mut parser = Parser::new(facts, Box::new(process::Host));
    parser.dump = options.dump_config;
    let global = &mut parser.global;
    global.startup = Startup {
        check: options.check,
        master_worker: options.master_worker,
        systemd: options.systemd,
        local_peer_on_command_line: options.local_peer.is_some(),
        max_per_proxy: options.maxpconn.try_into().unwrap_or(0),
        resolve_dontfail: options.resolve_dontfail,
        debug: options.debug,
        diagnose: options.diag,
    };
    global.local_peer = options
        .local_peer
        .clone()
        .unwrap_or_else(process::host_name);
    if options.switches.ssl_verify_none {
        global.ssl_server_verify = ServerVerify::None;
    }
    // A `pidfile` line then comes second.
    global.pid_file = options.pid_file.as_ref().map(|p| p.as_bytes().to_vec());
    global.insecure_fork = options.insecure_fork;
    // `-dS`, `-dG`, `-dR`, `-dF` and `-dZ`; the configuration can only turn
    // off more.
    let disabled = &options.switches.disabled;
    global.getaddrinfo &= !disabled.contains(&"GETADDRINFO");
    global.reuseport &= !disabled.contains(&"REUSEPORT");
    global.splice &= !disabled.contains(&"SPLICE");
    global.tune.fast_forward &= !disabled.contains(&"FAST-FORWARD");
    global.tune.zero_copy_forwarding &= !options.no_zero_copy;
    global.set_dumpable = options.dumpable;
    if let Some(dumpable) = std::env::var_os("HAPROXY_FORCE_DUMPABLE") {
        global.collect_libs |= dumpable == "libs";
        global.set_dumpable |= dumpable != "off";
    }
    // Debug mode insists on neither.
    if options.debug {
        global.set_dumpable = true;
        global.strict_limits = false;
    }

    // Neither mode which only reads starts a worker.
    let mut master = None;
    // A process started with the mark of a reload takes itself for a master,
    // whatever its arguments say.
    let marked = env.get(master::REEXEC).is_some();
    if marked || (options.master_worker && !options.check && options.dump_config.is_none()) {
        master = master::Start::new(invoked, args, env, diag);
        if master.is_none() {
            return 1;
        }
    }
    diag.prefix = Some("config");
    // A file or directory which is not there ends a reloading master too.
    let Ok(paths) = load::expand_directories(&options.files, diag) else {
        return 1;
    };
    if paths.is_empty() {
        return usage(invoked, options.maxpconn, diag);
    }
    let files = match load_files(&paths, diag) {
        Ok(files) => files,
        Err(load::Reported) => {
            return match master.filter(|m| m.reexec) {
                Some(master) => keep_workers(master, "load", options, &mut parser, env, diag),
                None => 1,
            };
        }
    };
    // C's `devnullfd`: opened before the configuration is read in full, and
    // without it nothing starts, `-c` included.
    if privileges::null_device().is_none() {
        diag.prefix = None;
        diag.alert("Cannot open /dev/null");
        return 1;
    }
    if read::read(&files, &mut parser, env, diag, true).is_err() {
        // A global section which dropped the mark ends the master here.
        let kept = env.get(master::REEXEC).is_some();
        return match master.filter(|m| m.reexec && kept) {
            Some(master) => keep_workers(master, "parse", options, &mut parser, env, diag),
            None => 1,
        };
    }
    diag.prefix = None;
    drop_keylog_variable(&parser, env);

    if !options.master_cli.is_empty() && !options.master_worker {
        diag.alert("a master CLI socket was defined, but master-worker mode (-W) is not enabled.");
        return 1;
    }

    // Debug and foreground modes undo what the configuration says about
    // going into the background and keeping quiet.
    // `-Ws` keeps to the foreground too.
    if options.debug || options.foreground || options.systemd {
        parser.global.daemon = false;
        parser.global.quiet = false;
        diag.quiet = options.quiet;
    }

    // Debug mode wins over quiet, but says so only if it may speak.
    if options.debug && !options.daemon && options.quiet {
        diag.warning("<debug> mode incompatible with <quiet> and <daemon>. Keeping <debug> only.");
        diag.quiet = false;
    }

    // The command line's `-D` wins over debug and foreground modes.
    let daemon = options.daemon || parser.global.daemon;
    // Before the second reading, whose errors the launcher then reports, and
    // before any thread exists.
    // A master which the global section has taken the mark from goes to the
    // background again. One which only the configuration marks on its first
    // start goes there as usual.
    let reloaded = env.get(master::REEXEC).is_some() && master.as_ref().is_none_or(|m| m.reexec);
    let mut readiness = if daemon && !options.check && !reloaded {
        match process::daemonize(&program(invoked), diag) {
            Ok(readiness) => Some(readiness),
            Err(code) => return code,
        }
    } else {
        None
    };

    let mut worker = None;
    if let Some(master) = master {
        let settings = master::Settings {
            options,
            master_id: master::master_id(env, worker_id),
            daemon,
            readiness: readiness.take(),
        };
        match master::fork(master, settings, &mut parser, env, diag) {
            master::Side::Exit(code) => return code,
            master::Side::Worker(forked) => {
                if !forked.add_master_socket(&mut parser, env, diag) {
                    return 1;
                }
                worker = Some(*forked);
            }
        }
    }

    // A worker has the environment of the start again.
    drop_keylog_variable(&parser, env);
    diag.prefix = Some("config");
    let _ = env.set(b"HAPROXY_LOCALPEER", &parser.global.local_peer, true);
    let generated = worker_id().into_bytes();
    let _ = env.set(b"HAPROXY_WORKER_ID", &generated, true);
    parser.restart();
    if read::read(&files, &mut parser, env, diag, false).is_err() {
        return 1;
    }
    // C: step_init_2: set again, `resetenv` or `unsetenv` may have taken it.
    let id = parser.global.worker_id.as_deref().unwrap_or(&generated);
    let _ = env.set(b"HAPROXY_WORKER_ID", id, true);
    // Only of a configuration read without a fault, and by the worker of a
    // master.
    if let Some(code) = start_traces(&options.traces, &mut parser.sections.traces, diag) {
        return code;
    }
    diag.prefix = None;

    finish(
        invoked,
        options,
        &mut parser,
        env,
        (readiness, worker),
        &files,
        diag,
    )
}

/// C: main: once the global options are known, `SSLKEYLOGFILE` leaves the
/// environment (OpenSSL's own key logging) unless
/// `ssl-workaround-bogus-keylogfile` keeps it.
fn drop_keylog_variable(parser: &Parser, env: &mut Environment) {
    if !parser.global.ssl.bogus_keylogfile {
        // The name is one `unsetenv()` takes.
        let _ = env.unset(b"SSLKEYLOGFILE");
    }
}

/// `trace_parse_cmds()`: the `-dt` arguments are read after the configuration,
/// and the first which is not taken ends the process with the returned status.
fn start_traces(specs: &[Vec<u8>], traces: &mut Traces, diag: &mut Diagnostics) -> Option<u8> {
    for spec in specs {
        match traces.command(spec) {
            Ok(()) => {}
            Err(CommandError::Help(text)) => {
                diag.print_out(format!("{text}\n"));
                return Some(0);
            }
            Err(CommandError::Unknown(why)) => {
                diag.alert([&b"-dt: "[..], &why, b"."].concat());
                return Some(1);
            }
        }
    }
    None
}

/// A reloaded master which cannot `what` its configuration stays with the
/// workers it has.
fn keep_workers(
    master: master::Start,
    what: &str,
    options: &Options,
    parser: &mut Parser,
    env: &mut Environment,
    diag: &mut Diagnostics,
) -> u8 {
    let check = match what {
        "load" => "configuration file path",
        _ => "global section settings",
    };
    let program = program(&master.invoked);
    diag.warning(format!(
        "Master failed to {what} new configuration and can't start a new worker. Already \
         running worker will be kept. Please, check {check} and memory limits and reload \
         {program}."
    ));
    // C's `usermsgs_clr("config")` is in effect for as long as such a master
    // lives: what it says goes on being about the configuration.
    diag.prefix = Some("config");
    let settings = master::Settings {
        options,
        master_id: master::master_id(env, worker_id),
        daemon: options.daemon || parser.global.daemon,
        readiness: None,
    };
    master::recover(master, settings, parser, env, diag)
}

/// The name of the program without its directory.
fn program(invoked: &[u8]) -> String {
    let name = invoked.rsplit(|&c| c == b'/').next().unwrap_or_default();
    String::from_utf8_lossy(name).into_owned()
}

/// `Ok(None)` when no file was given.
fn load_files<P: AsRef<OsStr>>(
    paths: &[P],
    diag: &mut Diagnostics,
) -> Result<Vec<ConfigFile>, load::Reported> {
    paths
        .iter()
        .map(|path| load::load(path.as_ref(), diag))
        .collect()
}

/// What comes after the configuration has been accepted.
fn finish(
    invoked: &[u8],
    options: &Options,
    parser: &mut Parser,
    env: &Environment,
    (readiness, worker): (Option<process::Readiness>, Option<master::Worker>),
    config: &[ConfigFile],
    diag: &mut Diagnostics,
) -> u8 {
    if !parser.pre_check(diag) {
        return 1;
    }
    let global = &mut parser.global;
    let bound = process::affinity();
    // Asked for before any thread is bound.
    let _ = process::cpus_at_boot();
    let mut topology = Topology::detect(
        Path::new(topology::SYSFS),
        process::configured_cpus(),
        &bound,
        &global.cpu,
    );
    let request = threads::Request::from_global(global);
    let threads = threads::detect(&request, &mut topology, &bound, diag);
    // C's `check_config_validity()`, with the threads mapped on the way.
    global.check_buffers(diag);
    let Some(layout) = threads.layout(diag) else {
        return 1;
    };
    if options.dump_cpus {
        let mut text = topology.dump();
        text.push_str(&threads.dump_bindings(&layout));
        text.push('\n');
        diag.print_out(text);
    }
    if global.tune.idle_takeover == Some(Takeover::Full)
        && global.no_effect.fd_tables_per_thread_group
        && threads.groups > 1
    {
        diag.alert(
            "tune.fd.tables per-thread-group is incompatible with tune.idle-pool-shared full",
        );
        return 1;
    }
    // As many as C's `nbtgroups`, which `thread-group` lines do not raise: what
    // names a group beyond it is refused, and no listener counts its threads.
    global.thread_groups = threads.ranges(&layout);
    global
        .thread_groups
        .resize_with(threads.groups, || ThreadGroup { base: 0, count: 0 });
    global.no_ipv6_reuseport = !process::ipv6_reuseport();
    let status = parser.check_validity(diag);
    // C makes and takes over the file even for a configuration with errors.
    let files = &parser.global.state_files;
    let groups = parser.global.thread_groups.len();
    let shared = hap_proxy::shm_stats::prepare(files, groups, &parser.proxies, diag);
    if status.contains(ErrorCode::FATAL) || !shared {
        return 1;
    }
    // The first of the post-checks.
    if !hap_proxy::shm_stats::add_objects(&parser.proxies, diag) {
        diag.alert("Fatal errors found in configuration.");
        return 1;
    }
    // `netns_init()`: also `-c` needs the namespaces.
    if let Err(name) = hap_net::netns::open(&parser.sections.namespaces.entries) {
        diag.alert(match name {
            None => b"Failed to open the default namespace.".to_vec(),
            Some(name) => [b"Cannot open namespace '", &name[..], b"'."].concat(),
        });
        diag.alert("Failed to initialize namespace support.");
        return 1;
    }
    threads.check_binding(&layout, diag);
    if !parser.check_state_files(diag) {
        return 1;
    }
    if !parser.resolve_servers(diag) {
        return 1;
    }
    let listening = parser.proxies.has_listener()
        || parser.sections.log_forwards.sockets() > 0
        // Every `peers` section kept has the listener of its local peer.
        || !parser.sections.peers.list.is_empty();
    let cpus: Vec<_> = layout.iter().map(|&at| threads.cpus(at).cloned()).collect();
    let cpu_summary = topology.summary(&threads, &layout);
    let global = &parser.global;

    if diag.warned() && diag.zero_warning {
        diag.alert("Some warnings were found and 'zero-warning' is set. Aborting.");
        return 1;
    }
    // What `show libs` of the command line answers.
    let _ = hap_net::LOADED_OBJECTS.set(|| libs::list(true));
    if options.dump_libs {
        if let Some(path) = &options.libs_file
            && let Err(why) = libs::save(path)
        {
            diag.alert(why);
            return 1;
        }
        diag.say("List of loaded object files:\n");
        diag.print_out(libs::list(options.verbose && !options.quiet));
    }
    if let Some(classes) = &options.dump_keywords {
        keywords::dump(classes, parser.lua.as_ref(), diag);
    }
    parser.proxies.diagnose_servers(diag);
    if options.check {
        // The process ends here: taking a map of a million lines apart takes
        // as long as a sixth of the whole check.
        for file in parser.proxies.sample.patterns.files() {
            std::mem::forget(file.clone());
        }
        if diag.warned() {
            diag.say("Warnings were found.\n");
        }
        if listening || !global.stats.sockets.is_empty() {
            if options.verbose {
                diag.say("Configuration file is valid\n");
            }
            hap_proxy::filters_checked(&parser.proxies.list);
            hap_proxy::shm_stats::release();
            return 0;
        }
        diag.say("Configuration file has no error but will not start (no listener) => exit(2).\n");
        return 2;
    }
    if options.dump_config.is_some() {
        hap_proxy::shm_stats::release();
        return 0;
    }
    let unwritten = parser.sections.traces.unwritten_by_command();
    if !unwritten.is_empty() {
        let names = unwritten.join(", ");
        diag.alert(format!("-dt: traces are not implemented yet for: {names}"));
        return 1;
    }
    if !parser.post_check(diag) {
        return 1;
    }
    if options.ipv4_only {
        // Whatever `dns-accept-family` says.
        parser.global.dns_families = hap_config::global::DnsFamilies {
            ipv4: true,
            ipv6: false,
            auto: false,
        };
    }
    let start = startup::Start {
        invoked,
        program: &program(invoked),
        config_files: config.iter().map(|f| f.name.clone()).collect(),
        options,
        global: std::mem::take(&mut parser.global),
        proxies: std::mem::take(&mut parser.proxies),
        facts: parser.facts.clone(),
        http_errors: std::mem::take(&mut parser.sections.http_errors),
        userlists: std::mem::take(&mut parser.sections.userlists),
        hardening: std::mem::take(&mut parser.sections.hardening),
        caches: std::mem::take(&mut parser.sections.caches.list),
        fcgi_apps: std::mem::take(&mut parser.sections.fcgi_apps),
        acme: std::mem::take(&mut parser.sections.acme.list),
        traces: std::mem::take(&mut parser.sections.traces),
        rings: std::mem::take(&mut parser.sections.rings.list),
        forwards: std::mem::take(&mut parser.sections.log_forwards.list),
        log_profiles: std::mem::take(&mut parser.sections.log_profiles.list),
        loggers: std::mem::take(&mut parser.sections.loggers.list),
        mailers: std::mem::take(&mut parser.sections.mailers.sections),
        peers: std::mem::take(&mut parser.sections.peers),
        resolvers: std::mem::take(&mut parser.sections.resolvers),
        netns: std::mem::take(&mut parser.sections.namespaces.entries),
        env,
        unserved: &parser.unserved,
        lua: parser.lua.take(),
        layout,
        cpus,
        cpu_summary,
        readiness,
        worker,
    };
    startup::run(start, diag)
}

/// A UUID of version 7, which orders by the time it was made.
fn worker_id() -> String {
    let mut random = [0u8; 16];
    // Without a source of randomness the time still tells workers apart.
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut random));
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let id = u128::from_be_bytes(random);
    let version = (id >> 64) as u16 & 0x0fff | 0x7000;
    let variant = (id >> 48) as u16 & 0x3fff | 0x8000;
    format!(
        "{:08x}-{:04x}-{version:04x}-{variant:04x}-{:012x}",
        millis >> 16,
        millis & 0xffff,
        id as u64 & 0xffff_ffff_ffff
    )
}

/// What this system turns out to offer (`hap_register_feature()`).
fn detected_features() -> Vec<&'static str> {
    let md5sig = hap_net::md5sig_works().then_some("HAVE_WORKING_TCP_MD5SIG");
    md5sig.into_iter().collect()
}
