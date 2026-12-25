//! Command line, start-up order and exit codes (C's `main()`).

mod cli;
mod keywords;
mod limits;
mod listeners;
mod lua;
mod memdebug;
mod output;
mod privileges;
mod process;
mod startup;
mod threads;
mod topology;

use std::ffi::OsString;
use std::io::{Read, stderr, stdout};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::cond::{self, Facts};
use hap_config::diag::{Diagnostics, ErrorCode};
use hap_config::env::Environment;
use hap_config::global::{Global, ServerVerify, Startup, Takeover};
use hap_config::load::{self, ConfigFile};
use hap_config::parse::Parser;
use hap_config::read;
use hap_config::text::os_error;
use hap_http::h1::parse_raw_response;
use hap_http::status;

use cli::{Options, Stop};
use topology::Topology;

fn main() -> ExitCode {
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
    let mut env = Environment::new(
        std::env::vars_os().map(|(name, value)| (name.into_vec(), value.into_vec())),
    );
    let startup_version = hap_core::version::version().as_bytes();
    let _ = env.set(b"HAPROXY_STARTUP_VERSION", startup_version, false);

    let options = match cli::parse(args, diag) {
        Ok(options) => options,
        Err(Stop::Usage { maxpconn }) => return usage(invoked, maxpconn, diag),
        Err(Stop::Exit(code)) => return code,
        Err(Stop::Version { build }) => {
            diag.print_out(output::version_text());
            if build {
                diag.print_out(output::build_text());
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
    let facts = Facts::of_this_build(options.switches.clone());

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
    start(invoked, &options, facts, &mut env, diag)
}

/// Reads the configuration twice, as C does: first what decides how to start,
/// then everything.
fn start(
    invoked: &[u8],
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

    diag.prefix = Some("config");
    let files = match load_files(options, diag) {
        Ok(Some(files)) => files,
        Ok(None) => return usage(invoked, options.maxpconn, diag),
        Err(load::Reported) => return 1,
    };
    if read::read(&files, &mut parser, env, diag, true).is_err() {
        return 1;
    }
    diag.prefix = None;

    if !options.master_cli.is_empty() && !options.master_worker {
        diag.alert("a master CLI socket was defined, but master-worker mode (-W) is not enabled.");
        return 1;
    }

    // Debug and foreground modes undo what the configuration says about
    // going into the background and keeping quiet.
    if options.debug || options.foreground {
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
    let readiness = if daemon && !options.check && !options.master_worker {
        match process::daemonize(&program(invoked), diag) {
            Ok(readiness) => Some(readiness),
            Err(code) => return code,
        }
    } else {
        None
    };

    diag.prefix = Some("config");
    let _ = env.set(b"HAPROXY_LOCALPEER", &parser.global.local_peer, true);
    let _ = env.set(b"HAPROXY_WORKER_ID", worker_id().as_bytes(), true);
    parser.restart();
    if read::read(&files, &mut parser, env, diag, false).is_err() {
        return 1;
    }
    diag.prefix = None;

    finish(invoked, options, &mut parser, env, readiness, diag)
}

/// The name of the program without its directory.
fn program(invoked: &[u8]) -> String {
    let name = invoked.rsplit(|&c| c == b'/').next().unwrap_or_default();
    String::from_utf8_lossy(name).into_owned()
}

/// `Ok(None)` when no file was given.
fn load_files(
    options: &Options,
    diag: &mut Diagnostics,
) -> Result<Option<Vec<ConfigFile>>, load::Reported> {
    let paths = load::expand_directories(&options.files, diag)?;
    if paths.is_empty() {
        return Ok(None);
    }
    paths
        .iter()
        .map(|path| load::load(path, diag))
        .collect::<Result<_, _>>()
        .map(Some)
}

/// What comes after the configuration has been accepted.
fn finish(
    invoked: &[u8],
    options: &Options,
    parser: &mut Parser,
    env: &Environment,
    readiness: Option<process::Readiness>,
    diag: &mut Diagnostics,
) -> u8 {
    let global = &mut parser.global;
    let bound = process::affinity();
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
    if global.tune.idle_takeover == Some(Takeover::Full)
        && global.no_effect.fd_tables_per_thread_group
        && threads.groups > 1
    {
        diag.alert(
            "tune.fd.tables per-thread-group is incompatible with tune.idle-pool-shared full",
        );
        return 1;
    }
    global.thread_groups = threads::groups(&layout);
    global.no_ipv6_reuseport = !process::ipv6_reuseport();
    let status = parser.check_validity(diag);
    let messages_load = default_messages_load(&parser.global, diag);
    if status.contains(ErrorCode::FATAL) || !messages_load {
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
    let global = &parser.global;

    if diag.warned() && diag.zero_warning {
        diag.alert("Some warnings were found and 'zero-warning' is set. Aborting.");
        return 1;
    }
    if let Some(classes) = &options.dump_keywords {
        keywords::dump(classes, diag);
    }
    parser.proxies.diagnose_servers(diag);
    if options.check {
        if diag.warned() {
            diag.say("Warnings were found.\n");
        }
        if listening || !global.stats.sockets.is_empty() {
            if options.verbose {
                diag.say("Configuration file is valid\n");
            }
            hap_proxy::filters_checked(&parser.proxies.list);
            return 0;
        }
        diag.say("Configuration file has no error but will not start (no listener) => exit(2).\n");
        return 2;
    }
    if options.dump_config.is_some() {
        return 0;
    }
    if !parser.post_check(diag) {
        return 1;
    }
    let start = startup::Start {
        invoked,
        program: &program(invoked),
        options,
        global: std::mem::take(&mut parser.global),
        proxies: std::mem::take(&mut parser.proxies),
        facts: parser.facts.clone(),
        http_errors: std::mem::take(&mut parser.sections.http_errors),
        userlists: std::mem::take(&mut parser.sections.userlists),
        caches: std::mem::take(&mut parser.sections.caches.list),
        mailers: std::mem::take(&mut parser.sections.mailers.sections),
        env,
        unserved: &parser.unserved,
        lua: parser.lua.take(),
        layout,
        cpus,
        readiness,
    };
    startup::run(start, diag)
}

/// The default error messages must fit the configured limits
/// (`http_htx_init`).
fn default_messages_load(global: &Global, diag: &mut Diagnostics) -> bool {
    let buffer = global.tune.bufsize as usize;
    let headers = global.tune.max_http_headers.into();
    let mut load = true;
    for code in status::ERROR_CODES {
        if let Err(why) = parse_raw_response(status::error_message(code), buffer, headers) {
            diag.alert(format!(
                "Internal error: invalid default message for HTTP return code {code}: {why}."
            ));
            load = false;
        }
    }
    load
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
