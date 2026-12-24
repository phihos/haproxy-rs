//! From an accepted configuration to a process that serves it: limits,
//! sockets, pid file, old processes, privileges.
//!
//! C: the rest of `step_init_2()` to the poll loop in `main()`.

use hap_config::diag::Diagnostics;
use hap_config::global::Global;
use hap_config::proxy::Proxies;
use hap_config::text::os_error;
use hap_config::unserved::Unserved;
use nix::unistd::Uid;

use crate::cli::Options;
use crate::limits::{self, Input};
use crate::listeners::{self, Bound, OldProcesses};
use crate::privileges::{self, OldPids, Root};
use crate::process::{self, OpenFiles, Readiness};

/// Serves the bound sockets until the process ends, with its exit code.
///
/// Whoever writes it starts the threads and then, as C does in each, forbids
/// new privileges (`insecure-setuid-wanted`) and forks
/// (`insecure-fork-wanted`).
pub type Serve = fn(Bound) -> u8;

/// What the start needs.
pub struct Start<'a> {
    /// `argv[0]`
    pub invoked: &'a [u8],
    /// Its file name.
    pub program: &'a str,
    pub options: &'a Options,
    pub global: &'a Global,
    pub proxies: &'a Proxies,
    pub unserved: &'a Unserved,
    pub threads: usize,
    /// In daemon mode.
    pub readiness: Option<Readiness>,
}

/// Starts, in C's order, and serves. Returns the exit code.
pub fn run(start: Start, serve: Option<Serve>, diag: &mut Diagnostics) -> u8 {
    let Start {
        invoked,
        program,
        options,
        global,
        proxies,
        unserved,
        threads,
        readiness,
    } = start;
    let main = |text: &str| [&b"["[..], invoked, b".main()] ", text.as_bytes()].concat();
    if options.master_worker {
        diag.alert("master-worker mode (-W, -Ws) is not implemented yet");
        return 1;
    }

    // Before anything outside this process is touched.
    if unserved.refuse(diag) {
        return 1;
    }

    // The sockets of proxies count, though the runtime will bind them.
    let listening = listeners::count(global) + proxies.sockets();
    let input = Input::new(
        global,
        process::descriptor_limits_at_boot(),
        (options.maxconn, options.memory_limit),
        threads,
        listening,
    );
    let verbose = options.verbose || options.debug && !options.daemon;
    let Some(limits) = limits::compute(&input, &mut OpenFiles, verbose, diag) else {
        return 1;
    };
    if limits::apply_descriptors(&input, &limits, &mut OpenFiles, program, diag).is_none() {
        return 1;
    }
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

    if options
        .old_socket
        .as_ref()
        .is_some_and(|s| s != "/dev/null")
    {
        diag.alert("taking over listeners (-x) is not implemented yet");
        return 1;
    }
    let mut old = OldPids::new(&options.old_pids, options.terminate_old);
    let Some(bound) = listeners::bind_all(global, limits.maxsock, &mut old, program, diag) else {
        return 1;
    };
    if listening == 0 {
        diag.alert(main(
            "No enabled listener found (check for 'bind' directives) ! Exiting.",
        ));
        return 1;
    }

    if diag.quiet && !diag.verbose {
        privileges::detach_stdio();
    }
    if limits::check_descriptors(&input, &limits, &mut OpenFiles, program, diag).is_none() {
        return 1;
    }
    if let Some(niceness) = global.tune.renice_runtime
        && let Err(error) = process::renice(niceness)
    {
        diag.warning(main(&format!(
            "couldn't set the runtime nice value to {niceness}: {}",
            os_error(&error)
        )));
    }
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

    // Old processes are only ended by one that can take their place.
    if serve.is_some() {
        old.finish();
    }
    if privileges::set_identity(uid, gid, invoked, diag).is_none() {
        return 1;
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
    let Some(serve) = serve else {
        let what = if proxies.has_listener() {
            "proxies"
        } else {
            "a stats socket"
        };
        diag.alert(format!("serving {what} is not implemented yet"));
        return 1;
    };

    if readiness.is_some() && (!diag.quiet || diag.verbose) {
        privileges::detach_stdio();
        diag.verbose = false;
        diag.quiet = true;
    }
    if global.set_dumpable
        && privileges::make_dumpable(global.strict_limits, invoked, diag).is_none()
    {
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
    serve(bound)
}
