//! Messages and values as the reference gives them.

use crate::unserved::Unserved;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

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
    changes: Arc<Mutex<Vec<PathBuf>>>,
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

    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        match path.to_str() {
            Some("/etc/ha/page") => Ok(b"hello".to_vec()),
            // A public key for the `jwt_*` converters.
            Some("/etc/ha/jwt.pub") => Ok(b"-----BEGIN PUBLIC KEY-----\n\
                MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAESPSH66X/XQcmJbLwsk6cNnX5BwCc\n\
                8Z3LU/btrGPZ7OHiTfGPiyDIwpWf7kjFxl7ayQmKXt1L9/weqlgfG5UiWg==\n\
                -----END PUBLIC KEY-----\n"
                .to_vec()),
            // A certificate and its key on secp224r1.
            Some("/etc/ha/p224.pem") => Ok(b"-----BEGIN CERTIFICATE-----\n\
                MIIBWzCCAQqgAwIBAgIUa/SJKpDt5dO7FeeE5Qy5gVIyUKcwCgYIKoZIzj0EAwIw\n\
                DDEKMAgGA1UEAwwBYTAgFw0yNjEyMjYxMzUwMzFaGA8yMTI2MTIwMjEzNTAzMVow\n\
                DDEKMAgGA1UEAwwBYTBOMBAGByqGSM49AgEGBSuBBAAhAzoABDp5HzuRi8UtLrGH\n\
                kAtTCDZ8B+Mpd6N0Zdo0l8zwiuaXUkrN80R8EvMihmQ5Zd4W6NZ07nQUh8OFo1Mw\n\
                UTAdBgNVHQ4EFgQUkevsK7hexGhRT79jT/AXJu6hChgwHwYDVR0jBBgwFoAUkevs\n\
                K7hexGhRT79jT/AXJu6hChgwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgM/\n\
                ADA8AhwxEufbOzLw/A4jsET3bLr4kbKnCrZgu9k61ZpEAhxThKCk4SPfow8Hvxc7\n\
                2sizxwZ4Mb4nnE472grs\n\
                -----END CERTIFICATE-----\n\
                -----BEGIN EC PRIVATE KEY-----\n\
                MGgCAQEEHDlXc1VZuzTM97fALiUkGUWh56UK0Svg+fredG2gBwYFK4EEACGhPAM6\n\
                AAQ6eR87kYvFLS6xh5ALUwg2fAfjKXejdGXaNJfM8Irml1JKzfNEfBLzIoZkOWXe\n\
                FujWdO50FIfDhQ==\n\
                -----END EC PRIVATE KEY-----\n"
                .to_vec()),
            _ => Err(io::Error::from_raw_os_error(2)),
        }
    }

    fn current_dir(&self) -> io::Result<PathBuf> {
        Ok("/start".into())
    }

    fn set_current_dir(&self, path: &Path) -> io::Result<()> {
        if path != Path::new("/start") && !path.starts_with("/etc/ha") {
            return Err(io::Error::from_raw_os_error(2));
        }
        self.changes.lock().unwrap().push(path.into());
        Ok(())
    }

    fn set_niceness(&self, _: i32) -> io::Result<()> {
        Ok(())
    }

    fn niceness(&self) -> io::Result<i32> {
        Ok(5)
    }
}

mod mux;

struct Run {
    status: ErrorCode,
    /// The messages without labels, process ids and location.
    messages: Vec<String>,
    global: Global,
    unserved: Unserved,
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
    let changes = changes.lock().unwrap().clone();
    Run {
        status,
        messages,
        global: parser.global,
        unserved: parser.unserved,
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

#[test]
fn threads() {
    let threads = ok(
        "thread-groups 2\nnbthread 4\nthread-hard-limit 8\nmax-threads-per-group 0\n\
                      thread-group 1 1-2\nthread-group 2 3 4",
    )
    .threads;
    assert_eq!((threads.count, threads.groups), (Some(4), Some(2)));
    assert_eq!((threads.hard_limit, threads.max_per_group), (Some(8), None));
    let ranges = threads.assignments.groups.map(|g| (g.base, g.count));
    assert_eq!(ranges[..2], [(0, 2), (2, 2)]);
    refused(&[
        (
            "nbthread",
            "'nbthread' passed a missing or unparsable integer value in ''",
        ),
        (
            "nbthread 1025",
            "'nbthread' value must be between 1 and 1024 (was 1025)",
        ),
        (
            "thread-groups 0",
            "'thread-groups' value must be between 1 and 32 (was 0)",
        ),
        (
            "thread-hard-limit 2000",
            "'thread-hard-limit' value must be at least 1 (was 2000)",
        ),
        (
            "max-threads-per-group 65",
            "'max-threads-per-group' value must be an integer between 1 and 64,  got '65'",
        ),
        (
            "thread-group 33",
            "'thread-group' thread-group number must be between 1 and 32 (was 33)",
        ),
        (
            "thread-group 1 1-",
            "'thread-group 1' passed an unparsable or invalid thread number '1-' (valid range is 1 to 1024)",
        ),
        (
            "thread-group 1 1 3",
            "'thread-group 1' assigned sparse threads, only contiguous supported",
        ),
    ]);
    warned(&[
        (
            "thread-group 1 1 1",
            "'thread-group 1': thread 1 assigned more than once on the same line.",
        ),
        (
            "thread-group 1 1\nthread-group 2 1",
            "'thread-group 2': thread 1 was previously assigned to thread group 1 and will be overridden.",
        ),
        (
            "thread-group 1 1-2\nthread-group 1 1-2",
            "'thread-group 1' was already defined and will be overridden.\n\
             'thread-group 1': thread 2 assigned more than once on the same line.",
        ),
    ]);
}

#[test]
fn processors() {
    let cpu = ok(
        "cpu-policy efficiency threads-per-core 1\ncpu-affinity per-group loose\n\
                  cpu-set reset drop-cpu 0-1 only-node 0,2 only-node 2-3",
    )
    .cpu;
    assert_eq!(
        (POLICIES[cpu.policy].0, cpu.one_thread_per_core),
        ("efficiency", true)
    );
    assert_eq!(
        cpu.affinity,
        Affinity::PER_GROUP | Affinity::PER_GROUP_LOOSE
    );
    assert!(cpu.reset);
    assert_eq!(cpu.selections[Resource::Cpu as usize].drop, [0, 1].into());
    assert_eq!(
        cpu.selections[Resource::Node as usize].only,
        Some([2].into())
    );
    refused(&[
        (
            "cpu-set drop-cpu x",
            "'cpu-set drop-cpu': 'x' is not a CPU range.\n.",
        ),
        (
            "cpu-set only-core",
            "'cpu-set only-core': missing core set\n.",
        ),
        (
            "cpu-affinity per-core x",
            "'per-core' provided with unknown optional argument 'x'.",
        ),
        (
            "cpu-affinity x",
            "'cpu-affinity' parsed an unknown directive 'x'. Known values are : per-core per-group per-thread per-ccx auto",
        ),
        (
            "cpu-policy none threads-per-core 2",
            "'cpu-policy' passed an unknown value '2' to keyword 'threads-per-core', known values are 1 or auto",
        ),
    ]);
}

#[test]
fn stopping() {
    let global = ok("grace 2s\nhard-stop-after 1m\nclose-spread-time 5");
    assert_eq!(
        (
            global.grace_ms,
            global.hard_stop_after_ms,
            global.close_spread_ms
        ),
        (2000, 60_000, 5)
    );
    assert!(!ok("close-spread-time infinite").active_close);
    refused(&[
        ("grace", "'grace' expects <time> as argument."),
        (
            "hard-stop-after 1x",
            "unexpected character 'x' in argument to <hard-stop-after>.",
        ),
        (
            "close-spread-time 99999999d",
            "timer overflow in argument '99999999d' to 'close-spread-time' (maximum value is 2147483647 ms or ~24.8 days)",
        ),
    ]);
}

#[test]
fn status_codes() {
    let global = ok("http-err-codes +500 -404,405\nhttp-fail-codes 200,300-301");
    let err = global.http_err_codes;
    assert!(err.contains(400) && err.contains(500) && !err.contains(404) && !err.contains(405));
    // Without a sign only the last range stays.
    let fail = global.http_fail_codes;
    assert!(!fail.contains(200) && fail.contains(300) && !fail.contains(503));
    refused(&[
        (
            "http-err-codes",
            "Missing status codes range for 'http-err-codes'.",
        ),
        (
            "http-err-codes 200x",
            "Invalid status codes range '200x' in 'http-err-codes' at position 3. Ranges must be in the form [+-]{low[-{high}]}[,...].",
        ),
        (
            "http-fail-codes 99",
            "Invalid status codes range '99' in 'http-fail-codes'.\n Codes must be between 100 and 599 and ranges in ascending order.",
        ),
    ]);
}

#[test]
fn violations() {
    let global = ok(
        "acceptable-http-request-violations fragment-in-url,non-ascii-in-url\n\
                     acceptable-http-response-violations -all,+long-status-code",
    );
    assert_eq!(global.accept_request_violations.0, 0b11);
    // A sign applies to what follows it up to the next one.
    assert_eq!(global.accept_response_violations.0, 0b100);
    refused(&[
        (
            "acceptable-http-request-violations long-status-code",
            "http-violation 'long-status-code' is not compatible with 'acceptable-http-request-violations'.",
        ),
        (
            "acceptable-http-request-violations nul-in-header-valu",
            "Invalid http-violation type 'nul-in-header-valu' in 'acceptable-http-request-violations' at position 35. Maybe you meant 'nul-in-header-value' ?",
        ),
    ]);
}

#[test]
fn header_case() {
    let global = ok("h1-case-adjust content-length Content-Length");
    assert_eq!(
        global.h1.case_adjust.get(&b"content-length"[..]).unwrap(),
        b"Content-Length"
    );
    refused(&[
        (
            "h1-case-adjust a b",
            "<from> and <to> must not differ except the case",
        ),
        (
            "h1-case-adjust a A\nh1-case-adjust A a",
            "duplicate entry 'A'",
        ),
    ]);
    assert_eq!(
        ok("h1-case-adjust-file x").h1.case_adjust_file.unwrap(),
        b"/start/x"
    );
}

#[test]
fn datagram_buffers() {
    assert_eq!(ok("tune.sndbuf.backend 2k").tune.backend_sndbuf, 2048);
    warned(&[(
        "tune.rcvbuf.backend 1\ntune.rcvbuf.backend 2",
        "parsing [/etc/ha/t.cfg:3] : ignoring 'tune.rcvbuf.backend' which was already specified.",
    )]);
    refused(&[(
        "tune.rcvbuf.frontend 0",
        "parsing [/etc/ha/t.cfg:2] : 'tune.rcvbuf.frontend' expects a strictly positive integer argument.",
    )]);
}

#[test]
fn checks_after_parsing() {
    let mut global = ok("tune.bufsize 512\ntune.bufsize.large 100");
    let (mut diag, _, err) = Diagnostics::captured();
    global.check_buffers(&mut diag);
    assert_eq!(global.check_validity(&mut diag), ErrorCode::empty());
    assert_eq!(
        (global.tune.bufsize_large, global.tune.bufsize_small),
        (0, 0)
    );
    assert!(err.text().contains("tune.bufsize.large (100) is lower"));
    assert!(err.text().contains("invalid small buffer size 1024"));

    let mut global = ok("tune.bufsize 300m");
    let (mut diag, _, _) = Diagnostics::captured();
    assert!(global.check_validity(&mut diag).contains(ErrorCode::FATAL));
}

#[test]
fn what_nothing_serves_refuses_a_start() {
    let named = |lines: &str| {
        let run = run(lines);
        assert_eq!(run.messages, Vec::<String>::new(), "{lines}");
        let settings = run.unserved.settings().iter();
        settings
            .map(|s| String::from_utf8_lossy(&s.keyword).into_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        named("tune.epoll.mask-events rdhup\nstats calculate-max-counters off"),
        ["tune.epoll.mask-events", "stats calculate-max-counters off"]
    );
    assert_eq!(
        named("stats calculate-max-counters on"),
        Vec::<String>::new()
    );
}

#[test]
fn replaced_mechanisms() {
    let no_effect = ok(
        "tune.epoll.mask-events err,rdhup\ntune.sched.remote-work-budget 0x10\n\
                        tune.buffers.limit 1\nwarn-blocked-traffic-after 1s",
    )
    .no_effect;
    assert!(no_effect.epoll_mask_events.error && !no_effect.epoll_mask_events.hangup);
    assert_eq!(no_effect.remote_work_budget, Some(16));
    assert_eq!(
        (no_effect.buffer_limit, no_effect.warn_blocked_ms),
        (3, 1000)
    );
    refused(&[
        (
            "tune.epoll.mask-events ,err",
            "'tune.epoll.mask-events' expects a comma-delimited list of 'err', 'hup' and 'rdhup' but got ''.",
        ),
        (
            "warn-blocked-traffic-after 2s",
            "timer out of range in argument '2s' to 'warn-blocked-traffic-after' (value must be between 1 and 1000 ms)",
        ),
        (
            "tune.vars.txn-max-size 1k",
            "tune.vars.txn-max-size: '1k' is an invalid size",
        ),
    ]);
}

#[test]
fn tls_keywords() {
    let global = ok(
        "ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets strict-sni\n\
         ssl-default-server-options no-renegotiate no-tlsv13\nssl-default-server-ciphers HIGH\n\
         ssl-security-level 0\nssl-load-extra-files key sctl\nca-base /ca\nssl-provider base\n\
         tune.ssl.default-dh-param -1\nssl-passphrase-cmd /bin/cmd a b",
    );
    assert_eq!(global.ssl.bind.versions.min, 4);
    assert!(global.ssl.bind.no_tickets && global.ssl.bind.strict_sni);
    assert_eq!(global.ssl.server.ciphers.as_deref(), Some(&b"HIGH"[..]));
    assert_eq!(global.ssl.server.versions.disabled, 0x10);
    assert_eq!(global.ssl.renegotiate, Some(false));
    assert_eq!(global.ssl.ca_base.as_deref(), Some(&b"/ca"[..]));
    assert_eq!(global.tls.store.options.security_level, 0);
    assert!(global.tls.store.options.extra_files.key);
    assert!(!global.tls.store.options.extra_files.bundle);
    let command = global.tls.store.options.passphrase_command.expect("set");
    assert_eq!(command, [&b"/bin/cmd"[..], b"a", b"b"]);
    refused(&[
        (
            "ssl-default-server-options ssl-min-ver x",
            "'x' : unknown ssl/tls version on global statement 'ssl-default-server-options'.",
        ),
        (
            "ssl-default-bind-curves",
            "global statement 'ssl-default-bind-curves' expects a curves suite as an arguments.",
        ),
        (
            "tune.ssl.lifetime 1x",
            "unexpected character 'x' in argument to <tune.ssl.lifetime>.",
        ),
        (
            "ssl-load-extra-files none key",
            "'ssl-load-extra-files' 'none' and 'all' can be only used alone",
        ),
        ("ssl-propquery a=1,b=2,c=3 x", "(null)"),
    ]);
}

#[test]
fn global_variables_are_kept_in_order() {
    let text = "global\n set-var proc.a int(1)\n set-var-fmt proc.b,ifexists x%[var(proc.a)]\n";
    let messages = crate::proxy::tests::messages(text);
    assert!(
        !messages.iter().any(|m| m.contains("set-var")),
        "{messages:?}"
    );
    let messages = crate::proxy::tests::messages("global\n set-var txn.a int(1)\n");
    assert_eq!(
        messages[0],
        "parsing [t.cfg:2] : 'set-var': cannot set variable 'txn.a', only scope 'proc' is \
         permitted in the global section."
    );
}

#[test]
fn check_rules_name_variables_too() {
    let proxies = crate::proxy::tests::accepted(
        "backend b\n mode http\n option tcp-check\n tcp-check set-var(proc.seen) int(1)\n",
    );
    let entries = proxies.sample.vars.entries();
    assert!(entries.iter().any(|(name, ..)| *name == Some(&b"seen"[..])));
}

#[test]
fn state_files_setcap_and_jwt() {
    let global = ok(
        "server-state-base /var\nsetcap cap_net_raw,cap_net_admin,\njwt.allow_none_alg\n\
         jwt.decrypt_alg_list dir",
    );
    assert_eq!(global.state_files.server_state_base, Some(b"/var".to_vec()));
    assert_eq!(global.capabilities, 1 << 13 | 1 << 12);
    assert!(global.jwt.allow_none_alg);
    assert_eq!(global.jwt.algorithms.iter().filter(|&&on| on).count(), 1);
    let supported = "Supported ones are: cap_net_raw, cap_net_admin, cap_net_bind_service and \
                     cap_sys_admin.";
    let unsupported =
        |name: &str| format!("'setcap' : unsupported capability '{name}'.  {supported}");
    refused(&[
        ("setcap x,cap_net_raw", &unsupported("x")),
        // An empty name counts unless it is the last one.
        ("setcap ,x", &unsupported("")),
        ("setcap cap_net_raw,,x", &unsupported("cap_net_raw")),
        ("jwt.decrypt_enc_list x", "Unknown algorithm/encoding x"),
        (
            "stats-file",
            "'stats-file' expects one argument: a file path.",
        ),
    ]);
}

#[test]
fn ocsp_update() {
    let global = ok("ocsp-update.mode on\nocsp-update.disable on\n\
         ocsp-update.mindelay 12abc\nocsp-update.maxdelay 4294967896\n\
         ocsp-update.timeout 2s\nocsp-update.httpproxy 1.2.3.4:80");
    assert!(global.tls.store.options.ocsp_update);
    assert!(global.tls.store.options.ocsp_update_disabled);
    let ocsp = global.ocsp;
    assert_eq!(
        (ocsp.delay_min, ocsp.delay_max, ocsp.timeout_ms),
        (12, 600, 2000)
    );
    assert_eq!(ocsp.proxy.map(|p| p.port), Some(80));
    warned(&[(
        "ocsp-update.mode yes",
        "'ocsp-update.mode' : expecting <on|off>",
    )]);
    refused(&[
        (
            "ocsp-update.mindelay 3601",
            "'ocsp-update.mindelay' can not be higher than tune.ssl.ocsp-update.maxdelay.",
        ),
        (
            "tune.ssl.ocsp-update.maxdelay -1",
            "'tune.ssl.ocsp-update.maxdelay' expects a positive numeric value.",
        ),
        (
            "ocsp-update.timeout 5x",
            "unsupported character 'x' in 'ocsp-update.timeout' (wants an integer delay).",
        ),
    ]);
}

/// C says the same for each of its built-in clients and then dies of the
/// missing one, which no comparison can hold.
#[test]
fn a_ca_file_of_the_http_client_which_cannot_be_loaded() {
    let system = Box::new(FakeSystem::default());
    let mut parser = Parser::new(Facts::of_this_build(Switches::default()), system);
    let (mut diag, _, err) = Diagnostics::captured();
    let content = b"global\n httpclient.ssl.ca-file /none\n";
    let mut env = Environment::default();
    parser
        .parse(b"/etc/ha/t.cfg", content, &mut env, &mut diag, false)
        .expect("the file is read");
    assert!(!parser.pre_check(&mut diag));
    let text = err.text();
    let pair = "httpclient: cannot initialize: cannot initialize SSL verify with \
                'ca-file \"/none\"'.";
    assert_eq!(text.matches(pair).count(), 3, "{text}");
    assert_eq!(
        text.matches("Couldn't open the ca-file '/none' (").count(),
        3
    );

    parser.global.httpclient.ssl_verify = ServerVerify::None;
    assert!(parser.pre_check(&mut diag));
}

/// `cfgparse_ssl_post_check()` runs at start only, which `-c` does not reach.
#[test]
fn async_tls_with_tables_per_thread_group() {
    let mut global = run(" ssl-mode-async\n").global;
    let (mut diag, _, err) = Diagnostics::captured();
    global.no_effect.fd_tables_per_thread_group = true;
    assert!(global.check_async_tables(&mut diag));
    let group = crate::bind::ThreadGroup { base: 0, count: 1 };
    global.thread_groups = vec![group, group];
    assert!(!global.check_async_tables(&mut diag));
    let said = err.text();
    let why = "tune.fd.tables per-thread-group is incompatible with ssl-mode-async";
    assert!(said.contains(why), "{said}");
}
