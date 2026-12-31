//! Master-worker mode (`-W`, `-Ws`): a master which keeps one worker serving,
//! replaces it on reload, and has a command line of its own.
//! C: mworker.c, cli.c: the master proxy, haproxy.c
//!
//! # How the processes come about
//!
//! The master is the process that was started (or the daemon it became). It
//! reads what decides how to start and then forks the worker **while it has one
//! thread**, which makes the fork safe; the worker goes on like a standalone
//! process, reads the whole configuration and starts its threads. The master
//! never forks again. It runs a single-threaded event loop on its main thread,
//! with its signals taken through a `signalfd`.
//!
//! A reload does not fork from that loop either: the master **executes itself
//! anew** (`execvpe` of `argv[0]`, so the program may have been replaced), with
//! the arguments of the start plus `-sf`/`-st` and `-x`, and with the list of
//! its workers in `HAPROXY_PROCESSES`. The new program forks a worker in the
//! same way. What survives the exec are descriptors without close-on-exec: the
//! socket pair to each worker, and the pair on which the client that asked for
//! the reload is passed on to be answered. Signals which the old program has
//! taken stay blocked until the new one can handle them.
//!
//! # Between a master and a worker
//!
//! Each worker has a socket pair to the master. The worker accepts command line
//! connections on its end (the `master-socket` `stats socket` line), whose
//! descriptors the master passes to it, and exits when that end reads as
//! closed. A new worker passes the master one connection on which it says
//! `_send_status READY`; only then are old workers told to stop.

pub(crate) mod applet;
mod debug;
mod logs;
mod notify;
mod procs;
mod request;
mod session;
mod worker;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hap_config::bind::{AccessLevel, BindLine};
use hap_config::diag::Diagnostics;
use hap_config::env::Environment;
use hap_config::parse::Parser;
use hap_core::addr::Address;
use hap_net::{
    AcceptAction, AcceptError, AcceptOptions, BindOptions, Endpoint, InheritedFds, Listener,
    Receiver, bind_receiver,
};
use hap_proxy::debug_mode::{self, Listing};
use nix::errno::Errno;
use nix::sys::signal::{SigSet, SigmaskHow, Signal, kill, pthread_sigmask};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, execvpe};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::task::{LocalSet, spawn_local, yield_now};
use tokio::time::sleep;

use crate::cli::Options;
use crate::privileges::{self, OldPids};
use crate::process::{self, Readiness};
pub use worker::Worker;

use logs::SharedLog;
use procs::{Kind, Proc};

/// Set in a program which a master became by a reload. C asks its environment
/// for it wherever it matters, so `unsetenv` and `resetenv` of a global section
/// take it away.
pub const REEXEC: &[u8] = b"HAPROXY_MWORKER_REEXEC";

/// `maxconn` of the master's command line.
const MAX_CLIENTS: usize = 10;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// What every program that is or becomes the master starts from.
pub struct Start {
    /// `argv[0]`
    pub invoked: Vec<u8>,
    /// The arguments after it, without those of a reload.
    pub arguments: Vec<Vec<u8>>,
    /// The environment as the process got it, without the list of processes.
    pub initial_env: Environment,
    /// Executed by a master which reloads (`HAPROXY_MWORKER_REEXEC`).
    pub reexec: bool,
    procs: Vec<Proc>,
    /// The descriptor limits the program started with.
    boot_limits: (u64, u64),
    /// The socket pair ends which the previous program has listed. C counts
    /// each into `maxsock`, which its new worker inherits.
    listed_fds: usize,
}

impl Start {
    /// Takes the list of processes out of the environment of a reloaded
    /// master. `None` after the alerts of one that cannot be read.
    pub fn new(
        invoked: &[u8],
        args: &[std::ffi::OsString],
        env: &mut Environment,
        diag: &mut Diagnostics,
    ) -> Option<Start> {
        use std::os::unix::ffi::OsStrExt;
        let arguments: Vec<Vec<u8>> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
        let reexec = env.get(REEXEC).is_some();
        let mut procs = Vec::new();
        if reexec {
            let list = env.get(b"HAPROXY_PROCESSES").map(procs::deserialize);
            let Some(Some(list)) = list else {
                diag.alert(
                    "Failed to deserialize data for the master process. Unrecoverable error, \
                     exiting.",
                );
                diag.alert(
                    "Master failed to deserialize monitored processes list, it's a \
                     non-recoverable error, exiting.",
                );
                return None;
            };
            procs = list;
            let _ = env.unset(b"HAPROXY_PROCESSES");
        }
        let ends = procs.iter().flat_map(|p| p.ipc);
        Some(Start {
            listed_fds: ends.filter(|&fd| fd > -1).count(),
            invoked: invoked.to_vec(),
            arguments: procs::lasting_arguments(&arguments),
            initial_env: env.clone(),
            reexec,
            boot_limits: process::descriptor_limits_at_boot(),
            procs,
        })
    }
}

/// The signals the master takes.
fn signals() -> SigSet {
    let mut set = SigSet::empty();
    for signal in [
        Signal::SIGTERM,
        Signal::SIGINT,
        Signal::SIGUSR1,
        Signal::SIGUSR2,
        Signal::SIGHUP,
        Signal::SIGTTIN,
        Signal::SIGTTOU,
        Signal::SIGCHLD,
        Signal::SIGQUIT,
    ] {
        set.add(signal);
    }
    set
}

/// A socket pair which the next program inherits, and the worker too.
fn lasting_pair() -> io::Result<[RawFd; 2]> {
    use std::os::fd::IntoRawFd;
    let (a, b) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::SOCK_NONBLOCK,
    )?;
    Ok([a.into_raw_fd(), b.into_raw_fd()])
}

fn close(fd: RawFd) {
    if fd >= 0 {
        let _ = nix::unistd::close(fd);
    }
}

/// What a fork leaves the caller to do.
pub enum Side {
    /// The master is done.
    Exit(u8),
    /// This is the new worker, to go on starting.
    Worker(Box<Worker>),
}

/// What the master has beyond [`Start`] once the discovery reading is done.
pub struct Settings<'a> {
    pub options: &'a Options,
    /// Set in the master and the worker.
    pub master_id: Vec<u8>,
    /// In daemon mode.
    pub daemon: bool,
    /// The launcher of a new daemon.
    pub readiness: Option<Readiness>,
}

/// `HAPROXY_MASTER_ID`: the one given if it is a valid GUID, else a new one.
pub fn master_id(env: &Environment, new: impl FnOnce() -> String) -> Vec<u8> {
    let valid = |id: &&[u8]| {
        !id.is_empty()
            && id.len() <= 127
            && id
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b".:_-".contains(c))
    };
    match env.get(b"HAPROXY_MASTER_ID").filter(valid) {
        Some(id) => id.to_vec(),
        None => new().into_bytes(),
    }
}

/// Forks the worker and, in the parent, runs the master to its end
/// (`mworker_apply_master_worker_mode`, `mworker_run_master`). `env` is what
/// the discovery reading has left.
pub fn fork(
    mut start: Start,
    settings: Settings,
    parser: &mut Parser,
    env: &mut Environment,
    diag: &mut Diagnostics,
) -> Side {
    // Asked again: the global section may have dropped the variable, and then
    // the entries of the masters before stay beside this one.
    if !start.reexec || env.get(REEXEC).is_none() {
        procs::add_own(&mut start.procs, std::process::id() as i32, now());
    }
    let Ok(pair) = lasting_pair() else {
        diag.alert("Cannot create worker master CLI socketpair.");
        return Side::Exit(1);
    };
    let log = match SharedLog::new() {
        Ok(log) => log,
        Err(error) => {
            diag.alert(format!("Cannot keep the startup logs: {error}"));
            return Side::Exit(1);
        }
    };
    let mut records = Vec::new();
    for message in diag.startup_log().messages() {
        records.extend_from_slice(message);
        records.push(0);
    }
    let _ = log.writer().write_all(&records);
    diag.share(log.writer());

    // Before the fork, so that nothing is lost to a default action.
    let _ = pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&signals()), None);
    let _ = io::stdout().flush();
    match process::fork() {
        Err(_) => {
            let program = String::from_utf8_lossy(&start.invoked);
            let program = program.rsplit('/').next().unwrap_or_default();
            diag.alert(format!("[{program}.main()] Cannot fork."));
            Side::Exit(1)
        }
        Ok(ForkResult::Child) => {
            // What the worker must not keep open.
            drop(settings.readiness);
            close(pair[0]);
            let mut old_ipc = Vec::new();
            for proc in &start.procs {
                match proc.kind {
                    Kind::Master => proc.ipc.into_iter().for_each(close),
                    Kind::Worker => old_ipc.push(proc.ipc[0]),
                }
            }
            // These two end a process which has no handler for them yet.
            let mut unblock = SigSet::empty();
            unblock.add(Signal::SIGTERM);
            unblock.add(Signal::SIGINT);
            unblock.add(Signal::SIGCHLD);
            let _ = pthread_sigmask(SigmaskHow::SIG_UNBLOCK, Some(&unblock), None);
            diag.prefix = Some("config");
            for value in start.initial_env.refused_names() {
                diag.warning(refused(value));
            }
            diag.prefix = None;
            let mut worker_env = start.initial_env.clone();
            let _ = worker_env.set(b"HAPROXY_MWORKER", b"1", true);
            let _ = worker_env.set(b"HAPROXY_MASTER_ID", &settings.master_id, true);
            *env = worker_env;
            let Ok(sender) = duplicate(pair[1]) else {
                diag.alert("Cannot create worker master CLI socketpair.");
                return Side::Exit(1);
            };
            Side::Worker(Box::new(Worker::new(
                pair[1],
                sender,
                old_ipc,
                log,
                settings.daemon,
                settings.master_id,
                start.listed_fds,
            )))
        }
        Ok(ForkResult::Parent { child }) => {
            close(pair[1]);
            diag.notice(format!("Initializing new worker ({child})"));
            if settings.options.dump_cpus {
                diag.print_out(crate::threads::master_dump(&parser.global.cpu));
            }
            let mut worker = Proc::new(Kind::Worker, child.as_raw(), now());
            worker.init = true;
            worker.ipc[0] = pair[0];
            worker.version = hap_core::version::version().into();
            start.procs.push(worker);
            let _ = env.set(b"HAPROXY_MWORKER", b"1", true);
            let _ = env.set(b"HAPROXY_MASTER_ID", &settings.master_id, true);
            let code = Master::run(start, settings, parser, env, Some(log), diag);
            Side::Exit(code)
        }
    }
}

/// Keeps the workers of the previous program after its successor failed to
/// read the configuration (`run_master_in_recovery_mode`). `env` is what the
/// failed reading has left.
pub fn recover(
    mut start: Start,
    settings: Settings,
    parser: &mut Parser,
    env: &mut Environment,
    diag: &mut Diagnostics,
) -> u8 {
    for proc in &mut start.procs {
        proc.failed_reloads += 1;
    }
    let _ = pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&signals()), None);
    notify::notify(
        env.get(b"NOTIFY_SOCKET"),
        "READY=1\nSTATUS=Reload failed (master failed to load or to parse new \
         configuration)!\n",
    );
    let _ = env.set(b"HAPROXY_MWORKER", b"1", true);
    let _ = env.set(b"HAPROXY_MASTER_ID", &settings.master_id, true);
    Master::run(start, settings, parser, env, None, diag)
}

pub struct Master {
    /// The connections and requests of the master CLI, the workers' own
    /// among them.
    counted: std::cell::Cell<(u64, u64)>,
    /// The connections of the master CLI there are now.
    connected: Cell<u32>,
    /// `harden.reject-privileged-ports.tcp`, for the clients of the master CLI.
    reject_privileged_ports: bool,
    start: Start,
    diag: RefCell<Diagnostics>,
    pub(super) procs: RefCell<Vec<Proc>>,
    pub(super) env: Environment,
    /// While a worker starts, the log it writes to too.
    log: RefCell<Option<SharedLog>>,
    /// The last worker to start did become ready (`load_status`).
    loaded: Cell<bool>,
    /// Signals are handled (`mworker_unblock_signals`).
    armed: Cell<bool>,
    /// Stop listening on the socket pair of a new worker, by its process.
    ipc_listeners: RefCell<BTreeMap<i32, Rc<Notify>>>,
    master_id: Vec<u8>,
    max_reloads: i64,
    no_exit_on_failure: bool,
    pid_file: Option<Vec<u8>>,
    old: RefCell<OldPids>,
    readiness: RefCell<Option<Readiness>>,
    daemon: bool,
    /// What C calls itself in its messages (`progname`).
    program: String,
    /// `-Ws`
    systemd: bool,
    /// The first failure of a worker, -1 while there is none.
    exit_code: Cell<i32>,
    /// The workers of the last program which could not be replaced.
    recovery: bool,
    /// `-x /dev/null`
    no_takeover: bool,
    started: Instant,
    pub(super) bufsize: usize,
    pub(super) max_payload: usize,
    max_rewrite: usize,
    clients: Arc<Semaphore>,
    debug: debug::Debug,
    /// The clients of the master CLI by their numbers, for `show sess` and
    /// `show fd` with `mcli-debug-mode on`.
    listed: RefCell<BTreeMap<u64, Rc<Seen>>>,
    /// The number of the last client.
    numbered: Cell<u64>,
    /// The sockets of the `-S` lines.
    listening: RefCell<Vec<std::os::fd::RawFd>>,
}

pub(super) struct Connected(Rc<Master>, u64, Rc<Seen>);

impl Drop for Connected {
    fn drop(&mut self) {
        self.0
            .connected
            .set(self.0.connected.get().saturating_sub(1));
        self.0.listed.borrow_mut().remove(&self.1);
    }
}

impl Connected {
    /// The client's number.
    pub(super) fn number(&self) -> u64 {
        self.1
    }

    pub(super) fn seen(&self) -> &Seen {
        &self.2
    }
}

impl Master {
    fn count(&self, connections: u64, requests: u64) {
        let (had, asked) = self.counted.get();
        self.counted.set((had + connections, asked + requests));
    }

    fn counted(&self) -> (u64, u64) {
        self.counted.get()
    }

    /// A connection of the master CLI, which is there until the value is
    /// dropped.
    pub(super) fn connect_client(master: &Rc<Master>, fd: i32, listener: u32) -> Connected {
        master.connected.set(master.connected.get() + 1);
        let number = master.numbered.get() + 1;
        master.numbered.set(number);
        let accepted = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let seen = Rc::new(Seen {
            number,
            fd,
            listener,
            accepted: (accepted.as_secs(), accepted.subsec_micros()),
            begun: Instant::now(),
            read: Cell::new(0),
            written: Cell::new(0),
        });
        // Only those of a `-S` line are listed.
        if listener != 0 {
            master.listed.borrow_mut().insert(number, seen.clone());
        }
        Connected(master.clone(), number, seen)
    }

    /// What `show sess` and `show fd` say of the master, `asker` being the
    /// number of the client which asks.
    pub(super) fn listing(&self, what: Listing, asker: u64, out: &mut Vec<u8>) {
        let clients: Vec<debug_mode::Listed> = (self.listed.borrow().values())
            .map(|seen| debug_mode::Listed {
                number: seen.number,
                address: Rc::as_ptr(seen).addr(),
                fd: seen.fd,
                listener: seen.listener,
                accepted: seen.accepted,
                age: seen.begun.elapsed().as_secs(),
                read: seen.read.get(),
                written: seen.written.get(),
                asking: seen.number == asker,
            })
            .collect();
        // The ends which C accepts on: of each worker's socket pair and of
        // the one for reloads.
        let pairs: Vec<RawFd> = (self.procs.borrow().iter())
            // C accepts on no pair of an entry which is not its own.
            .filter(|p| p.is_worker() || p.own)
            .map(|p| p.ipc[usize::from(!p.is_worker())])
            .filter(|&fd| fd >= 0)
            .collect();
        self.debug_state()
            .list(what, &self.listening.borrow(), &pairs, &clients, out);
    }

    pub(super) fn connected(&self) -> u32 {
        self.connected.get()
    }

    fn run(
        mut start: Start,
        settings: Settings,
        parser: &mut Parser,
        env: &mut Environment,
        log: Option<SharedLog>,
        diag: &mut Diagnostics,
    ) -> u8 {
        let options = settings.options;
        let mut lines = Vec::new();
        for spec in &options.master_cli {
            let Some(line) = parser.master_cli_line(spec.as_bytes(), env, diag) else {
                diag.alert("Can't create the master's CLI.");
                return 1;
            };
            lines.push(line);
        }
        let recovery = log.is_none();
        // The pair on which the next program finds the client that reloads.
        if !lines.is_empty()
            && let Some(own) = start.procs.iter_mut().find(|p| p.own)
            && own.ipc[1] == -1
        {
            let Ok(pair) = lasting_pair() else {
                diag.alert("Can't create the mcli_reload socketpair.");
                return 1;
            };
            own.ipc = pair;
        }
        let options = settings.options;
        let global = &parser.global;
        let program = String::from_utf8_lossy(&start.invoked).into_owned();
        // A `-S` socket may name a namespace (`netns_init()`).
        if hap_net::netns::open(&parser.sections.namespaces.entries).is_err() {
            diag.alert("Failed to open the default namespace.");
            diag.alert("Failed to initialize namespace support.");
            return 1;
        }
        let listeners = match crate::listeners::bind_master(&lines, global, diag) {
            Some(listeners) => listeners,
            None => {
                let message = if recovery {
                    "Master failed to bind master CLI socket.".to_owned()
                } else {
                    let program = program.rsplit('/').next().unwrap_or_default();
                    format!(
                        "[{program}.main()] Some protocols failed to start their listeners! \
                         Exiting."
                    )
                };
                diag.alert(message);
                if recovery {
                    diag.alert("Master encountered an error in recovery mode, exiting.");
                }
                return 1;
            }
        };
        // `step_init_3()` limits the memory of the master as of a worker.
        let memory = options.memory_limit as i32;
        if memory != 0 && process::limit_memory(memory).is_err() {
            diag.alert(format!(
                "[{program}.main()] Cannot fix MEM limit to {memory} megs."
            ));
            return 1;
        }
        let names = crate::listeners::environment_list(listeners.iter().map(Receiver::endpoint));
        let _ = env.set(b"HAPROXY_MASTER_CLI", &names, true);
        if let Some(master) = start.procs.iter_mut().find(|p| p.own) {
            // C forgets the failures as it enters its loop, also the one
            // which made a recovery.
            master.failed_reloads = 0;
        }
        let tune = &global.tune;
        let bufsize = tune.bufsize as usize;
        let max_rewrite = usize::try_from(tune.max_rewrite).map_or(1024, |n| n.min(bufsize / 2));
        let (diag_quiet, diag_verbose) = (diag.quiet, diag.verbose);
        let master = Master {
            counted: Default::default(),
            connected: Cell::new(0),
            listed: RefCell::default(),
            numbered: Cell::new(0),
            listening: RefCell::default(),
            program: program.rsplit('/').next().unwrap_or_default().to_owned(),
            diag: RefCell::new(std::mem::replace(diag, Diagnostics::captured().0)),
            procs: RefCell::new(std::mem::take(&mut start.procs)),
            env: env.clone(),
            log: RefCell::new(log),
            loaded: Cell::new(false),
            armed: Cell::new(false),
            ipc_listeners: RefCell::default(),
            master_id: settings.master_id,
            max_reloads: global.max_reloads.into(),
            no_exit_on_failure: global.master_worker_no_exit_on_failure,
            pid_file: global.pid_file.clone(),
            reject_privileged_ports: !global.privileged_ports_tcp,
            old: RefCell::new(OldPids::new(&options.old_pids, options.terminate_old)),
            readiness: RefCell::new(settings.readiness),
            daemon: settings.daemon,
            systemd: options.systemd,
            exit_code: Cell::new(-1),
            recovery,
            no_takeover: options
                .old_socket
                .as_ref()
                .is_some_and(|s| s == "/dev/null"),
            started: Instant::now(),
            bufsize,
            max_payload: tune.cli_max_payload_size.map_or(128 * 1024, |n| n as usize),
            max_rewrite,
            clients: Arc::new(Semaphore::new(MAX_CLIENTS)),
            debug: debug::Debug::new(global, settings.options, &start, listeners.len()),
            start,
        };
        // `step_init_4()`
        if env.get(REEXEC).is_none() {
            if diag_quiet && !diag_verbose {
                privileges::detach_stdio(privileges::null_device().as_ref());
            }
        } else if master.daemon {
            let mut diag = master.diag.borrow_mut();
            diag.quiet = true;
            diag.verbose = false;
        }
        process::die_on_broken_pipe(false);
        // After the worker has left, which keeps what the process was bound
        // to; a reload inherits this, as C's does.
        if let Some(cpus) = crate::threads::master_cpus(global) {
            let restrictions = process::Restrictions {
                cpus: vec![Some(cpus)],
                new_privileges: true,
                forks: true,
            };
            restrictions.bind(0);
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let runtime = match runtime {
            Ok(runtime) => runtime,
            Err(error) => {
                master.alert(format!("Cannot start the master's event loop: {error}"));
                return 1;
            }
        };
        let master = Rc::new(master);
        LocalSet::new().block_on(&runtime, run_loop(master, lines, listeners))
    }

    fn alert(&self, message: impl AsRef<[u8]>) {
        self.diagnostics().alert(message);
    }

    fn warning(&self, message: impl AsRef<[u8]>) {
        self.diagnostics().warning(message);
    }

    fn notice(&self, message: impl AsRef<[u8]>) {
        self.diagnostics().notice(message);
    }

    /// Where the master's messages go, marked as a command has left them.
    fn diagnostics(&self) -> std::cell::RefMut<'_, Diagnostics> {
        let mut diag = self.diag.borrow_mut();
        diag.prefix = hap_proxy::debug_mode::marks_messages().then_some("CLI");
        diag
    }

    fn sd_notify(&self, message: &str) {
        if self.systemd {
            notify::notify(self.env.get(b"NOTIFY_SOCKET"), message);
        }
    }

    /// `exit()` of the master.
    fn exit(&self, code: i32) -> ! {
        if self.recovery {
            self.alert("Master encountered an error in recovery mode, exiting.");
        }
        std::process::exit(code);
    }

    /// The room for a command: a buffer less what is kept for rewriting.
    pub(super) fn request_room(&self) -> usize {
        self.bufsize - self.max_rewrite
    }

    /// Whether a worker is starting.
    pub(super) fn starting(&self) -> bool {
        self.procs.borrow().iter().any(|p| p.init)
    }

    pub(super) fn loaded(&self) -> bool {
        self.loaded.get()
    }

    /// The master's end of the socket pair of the worker `pid`.
    pub(super) fn worker_ipc(&self, pid: i32) -> Option<RawFd> {
        let procs = self.procs.borrow();
        let worker = procs.iter().find(|p| p.is_worker() && p.pid == pid)?;
        Some(worker.ipc[0])
    }

    /// What the master's prompt shows: how long it has run, and whether a
    /// reload has failed.
    pub(super) fn prompt_state(&self) -> (u64, bool) {
        let procs = self.procs.borrow();
        let failed = procs::own(&procs).is_some_and(|p| p.failed_reloads > 0);
        (self.started.elapsed().as_secs(), failed)
    }

    pub(super) fn worker_uptime(&self, pid: i32) -> Option<u64> {
        let procs = self.procs.borrow();
        let worker = procs.iter().find(|p| p.is_worker() && p.pid == pid)?;
        Some((now() - worker.started).max(0) as u64)
    }

    /// Appends the startup messages, each on its own line.
    pub(super) fn startup_logs(&self, out: &mut Vec<u8>) {
        let shared = self.log.borrow().as_ref().map(SharedLog::read);
        let diag = self.diag.borrow();
        for message in shared.as_ref().unwrap_or(diag.startup_log()).messages() {
            out.extend_from_slice(message);
            out.push(b'\n');
        }
    }

    /// Only the master writes to its log from now on.
    fn keep_log(&self) {
        if let Some(log) = self.log.borrow_mut().take() {
            self.diag.borrow_mut().unshare(log.read());
        }
    }

    /// `_send_status()`: the worker `pid` serves.
    pub(super) fn worker_ready(&self, pid: i32) {
        for p in self.procs.borrow_mut().iter_mut() {
            if p.pid == pid {
                p.init = false;
            }
            if p.is_worker() && p.leaving && i64::from(p.reloads) > self.max_reloads && p.pid > 0 {
                let _ = kill(Pid::from_raw(p.pid), Signal::SIGTERM);
            }
        }
        if let Some(path) = &self.pid_file
            && privileges::write_pid_file(path).is_err()
        {
            let program = String::from_utf8_lossy(&self.start.invoked);
            let program = program.rsplit('/').next().unwrap_or_default();
            let path = String::from_utf8_lossy(path);
            self.alert(format!("[{program}.main()] Cannot create pidfile {path}"));
            self.alert("Fatal error(s) found, exiting.");
            self.exit(1);
        }
        self.old.borrow().finish();
        if let Some(readiness) = self.readiness.take()
            && let Err(error) = readiness.ready()
        {
            self.alert(format!(
                "[{}.main()] Failed to write into pipe with parent process: {}",
                self.program,
                hap_config::text::os_error(&error)
            ));
            self.exit(1);
        }
        self.loaded.set(true);
        self.notice("Loading success.");
        // The worker reads the log once it has the answer to this.
        self.keep_log();
        self.sd_notify(&format!(
            "READY=1\nMAINPID={}\nSTATUS=Ready.\n",
            std::process::id()
        ));
        self.armed.set(true);
        if self.daemon && self.env.get(REEXEC).is_none() {
            let mut diag = self.diag.borrow_mut();
            if !diag.quiet || diag.verbose {
                privileges::detach_stdio(privileges::null_device().as_ref());
                diag.verbose = false;
                diag.quiet = true;
            }
        }
    }

    fn broadcast(&self, signal: Signal) {
        for p in self.procs.borrow().iter() {
            if p.is_worker() && p.pid > 0 {
                let _ = kill(Pid::from_raw(p.pid), signal);
            }
        }
    }

    /// `mworker_reload()`, `mworker_reexec()`: executes the program anew.
    /// `client` is to be answered by it. Returns only if that fails.
    pub(super) fn reload(&self, hard: bool, client: Option<RawFd>) {
        if let Some(client) = client {
            let reload = self.procs.borrow().iter().find(|p| p.own).map(|p| p.ipc[0]);
            if let Some(reload) = reload {
                let _ = hap_net::send_fd(reload, &client);
            }
        }
        self.notice(if hard {
            "Reloading HAProxy (hard-reload)"
        } else {
            "Reloading HAProxy"
        });
        for p in self.procs.borrow_mut().iter_mut() {
            p.reloads += 1;
        }
        self.sd_notify(&format!(
            "RELOADING=1\nSTATUS=Reloading Configuration.\nMONOTONIC_USEC={}\n",
            notify::monotonic_usec()
        ));
        let procs = self.procs.borrow();
        let mut env = self.start.initial_env.clone();
        for value in env.refused_names() {
            self.warning(refused(value));
        }
        let _ = env.set(REEXEC, b"1", true);
        let _ = env.set(b"HAPROXY_MASTER_ID", &self.master_id, true);
        let _ = env.set(b"HAPROXY_PROCESSES", &procs::serialize(&procs), true);
        let mut argv = vec![self.start.invoked.clone()];
        argv.extend(procs::reload_arguments(
            &procs,
            &self.start.arguments,
            hard,
            !self.no_takeover,
        ));
        drop(procs);
        let text = |bytes: Vec<u8>| CString::new(bytes).unwrap_or_default();
        let argv: Vec<CString> = argv.into_iter().map(text).collect();
        let env: Vec<CString> = env
            .entries()
            .map(|(name, value)| text([name, b"=", value].concat()))
            .collect();
        let mut blocked = signals();
        blocked.remove(Signal::SIGTERM);
        blocked.remove(Signal::SIGINT);
        let _ = pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&blocked), None);
        let _ = io::stdout().flush();
        // The next program is to start from the limits this one started with.
        let (soft, hard) = self.start.boot_limits;
        if let Err((current_soft, current_hard)) =
            crate::limits::restore(&mut process::OpenFiles, soft, hard)
        {
            self.warning(format!(
                "Failed to restore initial FD limits (cur={} max={}), using cur={} max={}",
                soft as u32, hard as u32, current_soft as u32, current_hard as u32,
            ));
        }
        if let Some(program) = argv.first() {
            let Err(error) = execvpe(program, &argv, &env);
            let error = hap_config::text::os_error(&error.into());
            self.warning(format!(
                "Failed to reexecute the master process [{}]: {error}",
                std::process::id()
            ));
        }
        let _ = pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&signals()), None);
    }

    /// `mworker_catch_sigchld()`
    fn reap(&self) {
        loop {
            let (pid, status) = match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::Exited(pid, code)) => (pid.as_raw(), code),
                Ok(WaitStatus::Signaled(pid, signal, _)) => (pid.as_raw(), 128 + signal as i32),
                Ok(WaitStatus::StillAlive) => return,
                Ok(_) | Err(Errno::EINTR) => continue,
                Err(Errno::ECHILD) => {
                    let code = self.exit_code.get().max(0);
                    self.warning(format!("All workers exited. Exiting... ({code})"));
                    // C does not call its handlers any more here.
                    std::process::exit(code);
                }
                Err(_) => return,
            };
            self.child_exited(pid, status);
        }
    }

    fn child_exited(&self, pid: i32, status: i32) {
        let name = if status >= 128 {
            process::signal_name(status - 128)
        } else {
            "Exit".into()
        };
        let found = {
            let mut procs = self.procs.borrow_mut();
            let at = procs.iter().position(|p| p.pid == pid);
            at.map(|at| procs.remove(at))
        };
        let Some(child) = found else {
            self.warning(format!("Process {pid} exited with code {status} ({name})"));
            return;
        };
        if child.init {
            self.new_worker_failed(pid, status, &name);
            if let Some(stop) = self.ipc_listeners.borrow_mut().remove(&pid) {
                stop.notify_one();
            }
            close(child.ipc[0]);
            // Also after a reload which made an entry of its own.
            let first = procs::own(&self.procs.borrow()).is_some_and(|p| p.reloads == 0);
            if first {
                self.exit(status);
            }
            return;
        }
        if !child.is_worker() {
            return;
        }
        close(child.ipc[0]);
        if !child.leaving {
            let message = format!("Current worker ({pid}) exited with code {status} ({name})");
            if status < 128 {
                self.warning(message);
            } else {
                self.alert(message);
            }
            if ![0, 130, 143].contains(&status) {
                self.warning(
                    "A worker process unexpectedly died and this can only be explained by a bug \
                     in haproxy or its dependencies.\nPlease check that you are running an up to \
                     date and maintained version of haproxy and open a bug report.",
                );
                self.diag
                    .borrow_mut()
                    .print_out(crate::output::version_text());
                if !self.no_exit_on_failure {
                    self.alert("exit-on-failure: killing every processes with SIGTERM");
                    self.broadcast(Signal::SIGTERM);
                }
            }
            if self.exit_code.get() < 0 && status != 0 && status != 143 {
                self.exit_code.set(status);
            }
        } else {
            let mut message = format!("Former worker ({pid}) exited with code {status} ({name})");
            if i64::from(child.reloads) > self.max_reloads {
                message += &format!(", as it exceeds max reloads ({})", self.max_reloads);
            }
            self.warning(message);
        }
    }

    /// `mworker_on_new_child_failure()`
    fn new_worker_failed(&self, pid: i32, status: i32, name: &str) {
        for p in self.procs.borrow_mut().iter_mut() {
            p.failed_reloads += 1;
        }
        self.loaded.set(false);
        self.warning(format!(
            "Failed to load worker ({pid}) exited with code {status} ({name})"
        ));
        self.keep_log();
        self.sd_notify("READY=1\nSTATUS=Reload failed!\n");
        self.armed.set(true);
    }

    fn signal(&self, signal: Signal) {
        if signal == Signal::SIGCHLD {
            return self.reap();
        }
        match signal {
            Signal::SIGTERM | Signal::SIGINT if !self.armed.get() => die_by(signal),
            Signal::SIGTERM | Signal::SIGINT | Signal::SIGUSR1 => {
                self.sd_notify("STOPPING=1");
                self.warning("Exiting Master process...");
                self.broadcast(signal);
            }
            Signal::SIGHUP | Signal::SIGUSR2 => self.reload(false, None),
            Signal::SIGTTIN | Signal::SIGTTOU => self.broadcast(signal),
            _ => {}
        }
    }
}

/// The default action of a signal which is blocked and not yet handled.
fn die_by(signal: Signal) {
    let mut set = SigSet::empty();
    set.add(signal);
    let _ = pthread_sigmask(SigmaskHow::SIG_UNBLOCK, Some(&set), None);
    let _ = nix::sys::signal::raise(signal);
}

/// Takes the signals in a thread of its own, which the next program or the end
/// of this one takes with it.
fn take_signals() -> io::Result<mpsc::Receiver<Signal>> {
    let taken = SignalFd::with_flags(&signals(), SfdFlags::SFD_CLOEXEC)?;
    let (send, receive) = mpsc::channel(32);
    std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            loop {
                let Ok(Some(info)) = taken.read_signal() else {
                    continue;
                };
                let Ok(signal) = Signal::try_from(info.ssi_signo as i32) else {
                    continue;
                };
                if send.blocking_send(signal).is_err() {
                    return;
                }
            }
        })?;
    Ok(receive)
}

/// `mworker_loop()`
async fn run_loop(master: Rc<Master>, lines: Vec<BindLine>, listeners: Vec<Receiver>) -> u8 {
    let mut signals = match take_signals() {
        Ok(signals) => signals,
        Err(error) => {
            master.alert(format!("Cannot take signals: {error}"));
            return 1;
        }
    };
    for (at, (line, receiver)) in lines.iter().zip(listeners).enumerate() {
        // C numbers the listeners of the `-S` lines from the last one on.
        let id = u32::try_from(lines.len() - at).unwrap_or(0);
        master.listening.borrow_mut().push(receiver.as_raw_fd());
        let source = Source::Cli(line.level, id);
        spawn_local(accept(master.clone(), receiver, source));
    }
    listen_ipc(&master);
    listen_reload(&master);
    master.reap();
    // What arrives before a worker is ready waits, after a reload, and is
    // else ignored, as C has it.
    let mut held: Vec<Signal> = Vec::new();
    loop {
        while master.armed.get() && !held.is_empty() {
            master.signal(held.remove(0));
        }
        let signal = tokio::select! {
            signal = signals.recv() => signal,
            () = sleep(Duration::from_millis(50)), if !held.is_empty() => continue,
        };
        let Some(signal) = signal else {
            return 1;
        };
        let early = !master.armed.get()
            && !matches!(signal, Signal::SIGCHLD | Signal::SIGTERM | Signal::SIGINT);
        if !early {
            master.signal(signal);
        } else if master.start.reexec && !held.contains(&signal) {
            held.push(signal);
        }
    }
}

/// What a listening socket of the master is for.
enum Source {
    /// A `-S` line of the level.
    Cli(AccessLevel, u32),
    /// The socket pair of a worker which is starting, until it is told to
    /// stop.
    Worker(Rc<Notify>),
    /// The pair on which the previous program passed the clients which asked
    /// it to reload.
    Reload,
}

/// Accepts the clients of one listening socket of the master.
async fn accept(master: Rc<Master>, receiver: Receiver, source: Source) {
    let listener = match Listener::new(receiver) {
        Ok(listener) => listener,
        Err(error) => {
            master.alert(format!("Cannot register a listener: {error}"));
            return;
        }
    };
    let options = AcceptOptions {
        // The next program is not to have them.
        cloexec: true,
        reject_privileged_ports: master.reject_privileged_ports,
        ..AcceptOptions::default()
    };
    let mut listener_id = 0;
    let (level, stop, preload): (_, _, &[u8]) = match source {
        Source::Cli(level, id) => {
            listener_id = id;
            (level, Rc::new(Notify::new()), b"")
        }
        Source::Worker(stop) => (AccessLevel::Admin, stop, b""),
        Source::Reload => (
            AccessLevel::Admin,
            Rc::new(Notify::new()),
            b"_loadstatus;quit\n",
        ),
    };
    let counted = preload.is_empty();
    loop {
        let pending = tokio::select! {
            pending = listener.pending() => pending,
            () = stop.notified() => return,
        };
        let Ok(pending) = pending else {
            return;
        };
        // A place is taken only for a client which is there, so that the
        // lines share the whole `maxconn`.
        let permit = match counted {
            true => master.clients.clone().acquire_owned().await.ok(),
            false => None,
        };
        match pending.accept_detached(&options) {
            Some(Ok((connection, _))) => {
                let Ok(stream) = connection.attach() else {
                    continue;
                };
                let master = master.clone();
                let origin = Some(stop.clone());
                spawn_local(async move {
                    session::run(master, stream, (level, listener_id), origin, preload).await;
                    drop(permit);
                });
            }
            // The other end of a socket pair is gone.
            Some(Err(AcceptError::Closed)) => return,
            Some(Err(error)) => match error.action() {
                AcceptAction::Retry => {}
                AcceptAction::Yield => yield_now().await,
                AcceptAction::Pause => sleep(Duration::from_millis(100)).await,
            },
            None => {}
        }
    }
}

/// Another descriptor for what the inherited `fd` is. The number itself stays
/// as it is.
fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
    let original = InheritedFds::default().claim(fd)?;
    let copy = original.try_clone();
    let _ = original.into_raw_fd();
    copy
}

/// The receiving end of the inherited socket pair end `fd`. The number stays
/// open for sending when the listener ends.
fn pair_listener(fd: RawFd) -> Option<Receiver> {
    let copy = duplicate(fd).ok()?;
    let endpoint = Endpoint {
        address: Address::Sockpair(fd),
        port: 0,
        mptcp: false,
        datagram: false,
    };
    bind_receiver(&endpoint, Some(copy), &BindOptions::default()).1
}

/// Listens on the socket pairs of the workers which are starting.
fn listen_ipc(master: &Rc<Master>) {
    for p in master.procs.borrow().iter().filter(|p| p.init) {
        let Some(receiver) = pair_listener(p.ipc[0]) else {
            continue;
        };
        let stop = Rc::new(Notify::new());
        master
            .ipc_listeners
            .borrow_mut()
            .insert(p.pid, stop.clone());
        spawn_local(accept(master.clone(), receiver, Source::Worker(stop)));
    }
}

/// Listens for the clients that have asked the previous program to reload.
fn listen_reload(master: &Rc<Master>) {
    let channel = master
        .procs
        .borrow()
        .iter()
        .find(|p| p.own)
        .map_or(-1, |p| p.ipc[1]);
    if let Some(receiver) = pair_listener(channel) {
        spawn_local(accept(master.clone(), receiver, Source::Reload));
    }
}

/// C: restore_env: the entry `=value` has no name `setenv()` takes.
fn refused(value: &[u8]) -> Vec<u8> {
    hap_core::msg!("setenv() fails for ''='{}': Invalid argument.", value)
}

/// A client of the master CLI, as `show sess` and `show fd` see it.
pub(super) struct Seen {
    number: u64,
    fd: i32,
    /// The `id` of the listener it came in on, 0 for one which is not listed.
    listener: u32,
    accepted: (u64, u32),
    begun: Instant,
    /// Bytes read from it and written to it.
    pub(super) read: Cell<u64>,
    pub(super) written: Cell<u64>,
}
