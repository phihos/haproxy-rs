//! Messages and values as the reference gives them.

use std::cell::RefCell;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use hap_core::addr::{Address, IpFamily, SocketInfo};

use super::*;
use crate::cond::{Facts, Switches};
use crate::diag::Diagnostics;
use crate::env::Environment;
use crate::parse::Parser;

/// A system with one user, `u` (id 7), one group, `g` (id 8), a stream
/// socket on descriptor 3, and only the directory `/etc/ha`.
#[derive(Default)]
pub(crate) struct FakeSystem {
    changes: Rc<RefCell<Vec<PathBuf>>>,
}

impl System for FakeSystem {
    fn user_id(&self, name: &[u8]) -> Result<u32, i32> {
        (name == b"u").then_some(7).ok_or(0)
    }

    fn group_id(&self, name: &[u8]) -> Result<u32, i32> {
        (name == b"g").then_some(8).ok_or(0)
    }

    fn host_name(&self) -> Vec<u8> {
        b"host".to_vec()
    }

    fn resolve(&self, name: &[u8], _: Option<IpFamily>, _: bool) -> Option<IpAddr> {
        (name == b"localhost").then_some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    fn socket(&self, fd: i32) -> Result<SocketInfo, String> {
        if fd != 3 {
            return Err("Bad file descriptor".into());
        }
        Ok(SocketInfo {
            address: Address::V4(Ipv4Addr::LOCALHOST),
            port: 80,
            stream: Some(true),
        })
    }

    fn current_dir(&self) -> io::Result<PathBuf> {
        Ok("/start".into())
    }

    fn set_current_dir(&self, path: &Path) -> io::Result<()> {
        if path != Path::new("/start") && !path.starts_with("/etc/ha") {
            return Err(io::Error::from_raw_os_error(2));
        }
        self.changes.borrow_mut().push(path.into());
        Ok(())
    }

    fn set_niceness(&self, _: i32) -> io::Result<()> {
        Ok(())
    }

    fn niceness(&self) -> io::Result<i32> {
        Ok(5)
    }
}

struct Run {
    status: ErrorCode,
    /// The messages without labels, process ids and location.
    messages: Vec<String>,
    global: Global,
    env: Environment,
    changes: Vec<PathBuf>,
}

/// Parses `lines` as the body of a `global` section in the full pass.
fn run(lines: &str) -> Run {
    let system = FakeSystem::default();
    let changes = system.changes.clone();
    let mut parser = Parser::new(Facts::of_this_build(Switches::default()), Box::new(system));
    let (mut diag, _, err) = Diagnostics::captured();
    let mut env = Environment::default();
    let content = format!("global\n{lines}\n");
    let status = parser
        .parse(
            b"/etc/ha/t.cfg",
            content.as_bytes(),
            &mut env,
            &mut diag,
            false,
        )
        .expect("the file is read");
    let messages = err
        .text()
        .lines()
        .filter(|l| !l.contains("haproxy version"))
        .map(|l| l.split_once(") : ").map_or(l, |(_, m)| m))
        .map(|m| match m.split_once("] : ") {
            Some((at, rest)) if at.starts_with("parsing [") => rest.to_string(),
            _ => m.to_string(),
        })
        .collect();
    let changes = changes.borrow().clone();
    Run {
        status,
        messages,
        global: parser.global,
        env,
        changes,
    }
}

fn ok(lines: &str) -> Global {
    let run = run(lines);
    assert_eq!(run.messages, Vec::<String>::new(), "{lines}");
    run.global
}

/// Each line alone gives exactly this alert.
fn refused(cases: &[(&str, &str)]) {
    for &(line, message) in cases {
        let run = run(line);
        assert_eq!(run.messages.join("\n").trim_end(), message, "{line}");
        assert!(run.status.contains(ErrorCode::FATAL), "{line}");
    }
}

/// The last line gives this warning.
fn warned(cases: &[(&str, &str)]) {
    for &(lines, message) in cases {
        let run = run(lines);
        assert_eq!(run.messages.join("\n").trim_end(), message, "{lines}");
        assert!(!run.status.contains(ErrorCode::FATAL), "{lines}");
    }
}

#[test]
fn limits() {
    let global = ok(
        "maxconn 100\nmaxconnrate 5x\nulimit-n 7\nmaxzlibmem 2\nmaxcomprate 1\n\
                     maxcompcpuusage 40\nspread-checks 5\nmax-spread-checks 2s",
    );
    assert_eq!(
        (global.max_conn, global.max_conn_rate, global.ulimit_n),
        (100, 5, 7)
    );
    assert_eq!(
        (
            global.max_zlib_mem,
            global.max_comp_rate,
            global.comp_min_idle
        ),
        (2 << 20, 1024, 60)
    );
    assert_eq!(
        (global.spread_checks, global.max_spread_checks_ms),
        (5, 2000)
    );
    refused(&[
        ("maxconn", "'maxconn' expects an integer argument."),
        (
            "maxconn 1k",
            "cannot parse 'maxconn' value '1k', an integer is expected.",
        ),
        (
            "maxconn 1 2",
            "'maxconn' cannot handle unexpected argument '2'.",
        ),
        (
            "maxcompcpuusage 101",
            "'maxcompcpuusage' expects an integer argument between 0 and 100.",
        ),
        (
            "maxcomprate",
            "'maxcomprate' expects an integer argument in kb/s.",
        ),
        (
            "spread-checks 51",
            "'spread-checks' needs a positive value in range 0..50.",
        ),
        (
            "max-spread-checks 1x",
            "unsupported character 'x' in 'max-spread-checks' (wants an integer delay).",
        ),
    ]);
    warned(&[
        (
            "maxconn 0\nmaxconn 4\nmaxconn 5",
            "'maxconn' already specified. Continuing.",
        ),
        (
            "spread-checks 1\nspread-checks 99",
            "'spread-checks' already specified. Continuing.",
        ),
    ]);
}

#[test]
fn tune() {
    let global = ok(
        "tune.bufsize 20001\ntune.maxrewrite 100\ntune.http.maxhdr 50\n\
                     tune.defaults.purge proxies,servers,\ntune.h2.fe.enabled off\n\
                     tune.idletimer 2s\ntune.rcvbuf.client 16k\ntune.renice.startup 3",
    );
    let tune = global.tune;
    assert_eq!(
        (tune.bufsize, tune.max_rewrite, tune.max_http_headers),
        (20016, 100, 50)
    );
    assert_eq!(
        tune.purge_defaults,
        Purge {
            proxies: true,
            servers: true
        }
    );
    assert_eq!(
        (tune.h2_frontend, tune.idle_timer_ms, tune.client_rcvbuf),
        (false, 2000, 16384)
    );
    assert_eq!(
        (tune.renice_startup, tune.renice_runtime),
        (Some(3), Some(5))
    );
    refused(&[
        (
            "tune.bufsize 1x",
            "unexpected 'x' after size passed to 'tune.bufsize'",
        ),
        (
            "tune.bufsize 0",
            "'tune.bufsize' expects a positive integer argument.",
        ),
        (
            "tune.bufsize 2g",
            "'tune.bufsize' expects a size in bytes from 0 to 2147483631.",
        ),
        (
            "tune.maxaccept",
            "'tune.maxaccept' expects an integer argument",
        ),
        (
            "tune.idletimer 66s",
            "'tune.idletimer' expects a timer value between 0 and 65535 ms.",
        ),
        (
            "tune.idletimer 1y",
            "unexpected character 'y' in argument to <tune.idletimer>.",
        ),
        (
            "tune.defaults.purge",
            "'tune.defaults.purge' unknown directive ''.",
        ),
        (
            "tune.defaults.purge proxies,all",
            "'tune.defaults.purge' value 'all' is exclusive.",
        ),
        (
            "tune.streams-elasticity 99",
            "'tune.streams-elasticity' expects 0 or a positive percentage value of 100 or above",
        ),
        (
            "tune.chksize 1",
            "option 'tune.chksize' is not supported any more (tune.bufsize is used instead).",
        ),
        (
            "tune.fd.tables shared",
            "'tune.fd.tables' directive is experimental, must be allowed via a global 'expose-experimental-directives'",
        ),
        (
            "tune.renice.runtime 20",
            "'tune.renice.runtime' only supports values between -20 and 19 inclusive (was given 20)",
        ),
    ]);
    warned(&[(
        "tune.maxpollevents 1\ntune.maxpollevents 2",
        "'tune.maxpollevents' already specified. Continuing.",
    )]);
}

#[test]
fn switches_and_modifiers() {
    let global = ok(
        "no strict-limits\nbusy-polling\nno busy-polling\nset-dumpable libs\n\
                     insecure-fork-wanted\nnosplice\nssl-server-verify none\n\
                     harden.reject-privileged-ports.tcp on",
    );
    assert!(!global.strict_limits && !global.no_effect.busy_polling && !global.splice);
    assert!(global.set_dumpable && global.collect_libs && global.insecure_fork);
    assert_eq!(global.ssl_server_verify, ServerVerify::None);
    assert!(!global.privileged_ports_tcp);
    refused(&[
        (
            "set-dumpable x",
            "'set-dumpable' only supports 'on' and 'off' as an argument, found 'x'.",
        ),
        (
            "nosplice x",
            "'nosplice' cannot handle unexpected argument 'x'.",
        ),
        (
            "external-check x",
            "'external-check' only supports 'preserve-env' as an argument, found 'x'.",
        ),
    ]);
}

#[test]
fn identity() {
    let global = ok(
        "user u\ngid 4\nnode a-b.c_d\ndescription two words\nworker-id a:1\n\
                     log-send-hostname\nlog-tag t\ncluster-secret s\nanonkey 4294967295",
    );
    assert_eq!((global.uid, global.gid), (Some(7), Some(4)));
    assert_eq!(global.description.as_deref(), Some(&b"two words"[..]));
    assert_eq!(global.log_send_hostname.as_deref(), Some(&b"host"[..]));
    assert_eq!(global.anon_key, u32::MAX);
    assert_eq!(
        run("worker-id a").env.get(b"HAPROXY_WORKER_ID"),
        Some(&b"a"[..])
    );
    refused(&[
        ("user x", "cannot find user id for 'x' (0:Success)"),
        ("group x", "cannot find group id for 'x' (0:Success)"),
        (
            "node a/b",
            "'node' requires valid node name - non-empty string with digits(0-9), letters(A-Z, a-z), dot(.), hyphen(-) or underscode(_).",
        ),
        ("worker-id a/b", "'worker-id': invalid character '/'."),
        (
            "anonkey -1",
            "'anonkey' value must be within range 0-4294967295 (was '-1').",
        ),
    ]);
    warned(&[(
        "uid x",
        "uid: string 'x' is not a number.\n   | You might want to use the 'user' parameter to use a system user name.",
    )]);
    // An alert, yet not an error.
    warned(&[("uid 1\nuser u", "user/uid already specified. Continuing.")]);
}

#[test]
fn paths_and_files() {
    let global = ok("unix-bind prefix /p mode 660 user u group g\ncpu-map auto:1/1-4 0,2 4-5");
    assert_eq!(global.unix_bind.mode, 0o660);
    assert_eq!(
        (global.unix_bind.uid, global.unix_bind.gid),
        (Some(7), Some(8))
    );
    let map = &global.cpu_maps[0];
    assert_eq!((map.groups, map.threads, map.auto), (1, 0xf, true));
    assert_eq!(map.cpus.iter().copied().collect::<Vec<_>>(), [0, 2, 4, 5]);
    refused(&[
        ("unix-bind user x", "'unix-bind' : 'x' unknown user."),
        (
            "unix-bind foo",
            "'unix-bind' only supports the 'prefix', 'mode', 'uid', 'gid', 'user' and 'group' options.",
        ),
        (
            "cpu-map 65 0",
            "cpu-map : '65' is not a valid number/range. It supports numbers from 1 to 64.",
        ),
        ("cpu-map 1 a", "cpu-map : 'a' is not a CPU range."),
        (
            "cpu-map 1 1024",
            "cpu-map : supports CPU numbers from 0 to 1023.",
        ),
        (
            "cpu-map auto:1-2/1-3 0",
            "cpu-map : TGROUP/THREAD range and CPU sets must have the same size to be automatically bound",
        ),
    ]);
}

#[test]
fn default_path() {
    let run_ = run("default-path parent");
    let paths = ["/start", "/etc/ha/..", "/start"].map(PathBuf::from);
    assert_eq!(run_.changes, paths);
    let run_ = run("default-path origin /etc/ha/x\ndefault-path current");
    let paths = ["/start", "/etc/ha/x", "/start", "/start"].map(PathBuf::from);
    assert_eq!(run_.changes, paths);
    refused(&[
        (
            "default-path",
            "missing default-path mode '' for 'default-path', supported modes include 'current', 'config', 'parent', and 'origin'.",
        ),
        (
            "default-path origin",
            "'default-path origin' expects a directory as an argument.",
        ),
        (
            "default-path origin /no",
            "couldn't set 'default-path' to origin '/no': Impossible to get back to directory '/start': No such file or directory.",
        ),
    ]);
}

#[test]
fn stats_socket() {
    let global = ok(
        "stats socket /s,localhost:80-81 level admin expose-fd listeners mode 600 user u\n\
                     stats socket fd@3 severity-output number\nstats timeout 2m\nstats maxconn 3",
    );
    let stats = global.stats;
    assert_eq!((stats.client_timeout_ms, stats.max_conn), (120_000, 3));
    let first = &stats.sockets[0];
    assert_eq!(first.listen.len(), 2);
    assert_eq!(
        (first.level, first.mode, first.uid),
        (AccessLevel::Admin, 0o600, Some(7))
    );
    assert!(first.expose_listeners);
    assert_eq!(stats.sockets[1].level, AccessLevel::Operator);
    refused(&[
        (
            "stats socket",
            "'stats socket' in global section expects an address or a path to a UNIX socket",
        ),
        (
            "stats socket :0",
            "parsing [/etc/ha/t.cfg:2] : 'stats socket' : invalid port '0'",
        ),
        (
            "stats socket fd@4",
            "parsing [/etc/ha/t.cfg:2] : 'stats socket' : cannot use file descriptor '4' : Bad file descriptor.",
        ),
        (
            "stats socket /s lvel x",
            "'stats socket' : unknown keyword 'lvel'. Did you mean 'level' maybe ?",
        ),
        (
            "stats socket /s level x",
            "'stats socket' : ''level' only supports 'user', 'operator', and 'admin' (got 'x')'",
        ),
        (
            "stats socket /s mode 9",
            "'stats socket' : ''mode' : missing or invalid mode '9' (octal integer expected)'",
        ),
        (
            "stats timeout 0",
            "'stats timeout' expects a positive value",
        ),
        ("stats timeout", "'stats timeout' : unexpected character '"),
        (
            "stats x",
            "'stats' only supports 'socket', 'maxconn', 'bind-process', 'calculate-max-counters'  and 'timeout' (got 'x')",
        ),
    ]);
}

#[test]
fn experimental_directives() {
    let run_ = run("expose-experimental-directives\nstats socket rhttp@x/y");
    assert!(run_.global.experimental_used);
    let (mut diag, _, err) = Diagnostics::captured();
    ok("expose-experimental-directives").check_validity(&mut diag);
    assert!(err.text().contains("is no longer used"));
    refused(&[(
        "force-cfg-parser-pause 1",
        "'force-cfg-parser-pause' directive is experimental, must be allowed via a global 'expose-experimental-directives'",
    )]);
}
