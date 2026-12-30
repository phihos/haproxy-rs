//! `global.maxconn`, the descriptors it needs and the resource limits.
//!
//! C: `limits.c` and the computations of `step_init_2()`.

use std::io;

use hap_config::diag::Diagnostics;
use hap_config::global::Global;
use hap_config::proxy::Caps;

/// The `maxconn` C always accepts to run with.
const MIN_MAXCONN: i64 = 100;
/// The descriptor limit assumed when nothing at all is configured.
const DEFAULT_MAXFD: i32 = 1 << 20;
/// Descriptors C reserves before counting listeners.
const RESERVED_FDS: i64 = 10;
/// Memory of one stream in C, without the capture buffers.
const STREAM_COST: i64 = 1056 + 2 * 104 + 2 * 264;
/// Length of a logged URI and of a captured cookie, plus one, by default.
const REQURI_LEN: i64 = 1024;
const COOKIE_LEN: i64 = 64;
/// Memory of a TLS session and of a handshake, which only one message uses.
const SSL_COSTS: i64 = SSL_SESSION_COST + SSL_HANDSHAKE_COST;
const SSL_SESSION_COST: i64 = 16 * 1024;
const SSL_HANDSHAKE_COST: i64 = 76 * 1024;

/// `getrlimit()` and `setrlimit()` of `RLIMIT_NOFILE`.
pub trait Descriptors {
    /// (soft, hard)
    fn get(&self) -> io::Result<(u64, u64)>;
    fn set(&mut self, soft: u64, hard: u64) -> io::Result<()>;
}

/// `raise_rlim_nofile()`: sets the limits only if one of them grows. Returns
/// the limits from before.
fn raise(fds: &mut dyn Descriptors, soft: u64, hard: u64) -> io::Result<(u64, u64)> {
    let old = fds.get()?;
    if old.1 < hard || old.0 < soft {
        fds.set(soft, hard)?;
    }
    Ok(old)
}

/// [`raise`] as a reload does it: `Err` has the limits which stay in effect.
pub fn restore(fds: &mut dyn Descriptors, soft: u64, hard: u64) -> Result<(), (u64, u64)> {
    raise(fds, soft, hard)
        .map(drop)
        .map_err(|_| fds.get().unwrap_or((soft, hard)))
}

/// What the proxies with a splicing option may hold in pipes
/// (`compute_ideal_maxpipes()`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PipeNeeds {
    /// The sum of their frontends' `maxconn`.
    front: i64,
    /// The sum of their backends' `fullconn`.
    back: i64,
    /// Backends without one, which count the global `maxconn`.
    back_unset: i64,
    /// A frontend without `maxconn`.
    unlimited: bool,
}

impl PipeNeeds {
    /// Adds a proxy with any `option splice-*`.
    pub fn add(&mut self, caps: Caps, max_conn: u32, full_conn: u32) {
        if caps.contains(Caps::FE) {
            self.front += i64::from(max_conn);
            self.unlimited |= max_conn == 0;
        }
        if caps.contains(Caps::BE) {
            self.back += i64::from(full_conn);
            self.back_unset += i64::from(full_conn == 0);
        }
    }

    /// The pipes wanted with a global `maxconn` of `max_conn`; -1 is no
    /// limit.
    fn ideal(&self, max_conn: i32) -> i64 {
        let unlimited = self.unlimited || max_conn == 0 && self.back_unset != 0;
        let back = self.back + self.back_unset * i64::from(max_conn);
        // C adds in an `int`.
        let mut pipes = i64::from((self.front as i32).max(back as i32));
        if max_conn != 0 {
            if pipes > i64::from(max_conn) || unlimited {
                pipes = i64::from(max_conn);
            }
        } else if unlimited {
            pipes = -1;
        }
        if pipes >= 4 { pipes / 4 } else { pipes }
    }
}

/// What the limits are computed from.
#[derive(Debug, Clone)]
pub struct Input {
    /// The soft and hard limit the process started with.
    pub boot: (u64, u64),
    /// `maxconn`, or what `-n` overrides it with.
    pub maxconn: i32,
    /// `-m`, in megabytes.
    pub memory: i32,
    pub ulimit_n: i32,
    pub fd_hard_limit: i32,
    /// `maxpipes`; 0 is not given.
    pub max_pipes: i32,
    pub pipe_needs: PipeNeeds,
    pub threads: i64,
    /// Descriptors of listeners and of the CLI frontend's connections.
    pub sockets: i64,
    pub strict: bool,
    pub bufsize: i64,
    pub requri_len: Option<i32>,
    pub cookie_len: Option<i32>,
    pub max_zlib_mem: i64,
    /// The sides with TLS, `bind` lines and servers
    /// (`ssl_used_frontend` and `ssl_used_backend`).
    pub tls_sides: u8,
    /// `maxsslconn`; 0 is not given.
    pub max_ssl_conn: u32,
    /// `tune.ssl.cachesize`
    pub ssl_cache_size: u32,
}

impl Input {
    /// `boot` are the limits the process started with, `listeners` the number
    /// of listening sockets.
    pub fn new(
        global: &Global,
        boot: (u64, u64),
        command_line: (i64, i64),
        threads: usize,
        listeners: usize,
    ) -> Self {
        let (maxconn, memory) = command_line;
        // The CLI frontend's connections need descriptors too.
        let stats = &global.stats;
        let frontend = if stats.frontend {
            i64::from(stats.max_conn)
        } else {
            0
        };
        Self {
            boot,
            maxconn: if maxconn as i32 > 0 {
                maxconn as i32
            } else {
                global.max_conn
            },
            memory: memory as i32,
            ulimit_n: global.ulimit_n,
            fd_hard_limit: global.fd_hard_limit,
            max_pipes: global.max_pipes,
            pipe_needs: PipeNeeds::default(),
            threads: threads as i64,
            sockets: listeners as i64 + frontend,
            strict: global.strict_limits,
            bufsize: i64::from(global.tune.bufsize),
            requri_len: global.tune.requri_len.map(std::num::NonZeroI32::get),
            cookie_len: global.tune.cookie_len.map(std::num::NonZeroI32::get),
            max_zlib_mem: global.max_zlib_mem,
            tls_sides: 0,
            max_ssl_conn: global.ssl.max_connections,
            ssl_cache_size: global.ssl.cache_size,
        }
    }

    fn pipes(&self, max_conn: i32) -> i64 {
        match self.max_pipes {
            0 => self.pipe_needs.ideal(max_conn),
            n => i64::from(n),
        }
    }

    fn stream_cost(&self) -> i64 {
        STREAM_COST
            + self.requri_len.map_or(REQURI_LEN, i64::from)
            + 2 * self.cookie_len.map_or(COOKIE_LEN, i64::from)
    }
}

/// The limits the process runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub maxconn: i32,
    /// Descriptors the process may need.
    pub maxsock: i64,
    pub fd_hard_limit: i32,
    /// `maxsslconn`; 0 is no limit.
    pub max_ssl_conn: u32,
    pub max_pipes: i32,
}

/// `round_2dig()`
fn round_two_digits(mut n: u32) -> u32 {
    let mut scale = 1u32;
    while n >= 100 {
        n /= 10;
        scale = scale.wrapping_mul(10);
    }
    n.wrapping_mul(scale)
}

fn descriptors_needed(input: &Input, maxconn: i64) -> i64 {
    let pipes = input.pipes(maxconn as i32);
    RESERVED_FDS + input.sockets + 2 * maxconn + 2 * pipes + 3 * input.threads
}

/// `check_if_maxsock_permitted()`
fn permitted(fds: &mut dyn Descriptors, fd_hard_limit: i32, needed: i64) -> bool {
    if fd_hard_limit != 0 && needed > i64::from(fd_hard_limit) {
        return false;
    }
    let Ok((soft, hard)) = fds.get() else {
        return true;
    };
    if raise(fds, soft, hard).is_err() {
        return true;
    }
    let wanted = (needed.max(0) as u64).max(hard);
    let accepted = raise(fds, wanted, wanted).is_ok();
    raise(fds, soft, hard).is_err() || accepted
}

/// `set_global_maxconn()`. `None` once an error that ends the process has
/// been reported.
pub fn compute(
    input: &Input,
    fds: &mut dyn Descriptors,
    verbose: bool,
    diag: &mut Diagnostics,
) -> Option<Limits> {
    let mut fd_hard_limit = input.fd_hard_limit;
    if input.maxconn == 0 && input.ulimit_n == 0 && input.memory == 0 && fd_hard_limit == 0 {
        fd_hard_limit = DEFAULT_MAXFD;
    }
    // `compute_ideal_maxconn()`
    let mut remain = input.boot.0.max(input.boot.1) as i32;
    if fd_hard_limit != 0 && remain > fd_hard_limit {
        remain = fd_hard_limit;
    }
    let used = RESERVED_FDS + input.sockets + 3 * input.threads;
    let mut remain = i64::from(remain) - used;
    let pipes = input.pipes(input.maxconn);
    if pipes >= 0 && pipes * 2 < remain {
        remain -= pipes * 2;
    }
    // Without a limit on the pipes, half of one for each connection.
    let ideal = if pipes < 0 {
        2 * remain / 5
    } else {
        remain / 2
    };
    let ideal = ideal.max(MIN_MAXCONN);

    let mut maxconn = input.maxconn;
    let mut max_ssl_conn = input.max_ssl_conn;
    let mut memory = i64::from(input.memory) * 1_048_576 - input.max_zlib_mem;
    let tls = input.tls_sides > 0;
    let sides = i32::from(input.tls_sides);
    if tls {
        // About 200 bytes per entry of the session cache.
        memory -= i64::from(input.ssl_cache_size) * 200;
    }
    let memory = (memory as f64 * 0.97) as i64;
    let per_stream = input.stream_cost() + 2 * input.bufsize;
    if input.memory != 0 && tls && maxconn == 0 && max_ssl_conn == 0 {
        // One handshake, and a session for each side.
        let per_connection = i64::from(sides) * SSL_SESSION_COST + SSL_HANDSHAKE_COST;
        for attempt in 0..3 {
            maxconn = (memory / (per_stream + per_connection)) as i32;
            if attempt == 1 {
                maxconn = maxconn.min(ideal as i32);
            }
            maxconn = round_two_digits(maxconn as u32) as i32;
            max_ssl_conn = maxconn.saturating_mul(sides).max(0) as u32;
            if permitted(
                fds,
                fd_hard_limit,
                descriptors_needed(input, maxconn.into()),
            ) {
                break;
            }
        }
        diag.notice(format!(
            "Automatically setting global.maxconn to {maxconn} and global.maxsslconn to \
             {max_ssl_conn}."
        ));
    } else if input.memory != 0 && tls && max_ssl_conn == 0 {
        let ssl_memory = memory - i64::from(maxconn) * per_stream;
        let found = round_two_digits((ssl_memory / SSL_COSTS) as u32) as i32;
        if ssl_memory <= 0 || found < sides {
            diag.alert(format!(
                "Cannot compute the automatic maxsslconn because global.maxconn is already too \
                 high for the global.memmax value ({} MB). The absolute maximum possible value \
                 without SSL is {}, but {maxconn} was found and SSL is in use.",
                input.memory,
                (memory / per_stream) as i32
            ));
            return None;
        }
        max_ssl_conn = found.min(maxconn.saturating_mul(sides)).max(0) as u32;
        if verbose {
            diag.print_err(format!(
                "Note: setting global.maxsslconn to {max_ssl_conn}\n"
            ));
        }
    } else if input.memory == 0 {
        if maxconn == 0 {
            maxconn = ideal as i32;
            diag.notice(format!(
                "Automatically setting global.maxconn to {maxconn}."
            ));
        }
    } else if maxconn == 0 {
        let clear = if tls {
            memory - SSL_COSTS * i64::from(max_ssl_conn)
        } else {
            memory
        };
        for attempt in 0..3 {
            maxconn = (clear / per_stream) as i32;
            if attempt == 1 {
                maxconn = maxconn.min(ideal as i32);
            }
            maxconn = round_two_digits(maxconn as u32) as i32;
            if clear <= 0 || maxconn == 0 {
                diag.alert(format!(
                    "Cannot compute the automatic maxconn because global.maxsslconn is already \
                     too high for the global.memmax value ({} MB). The absolute maximum possible \
                     value is {}, but {max_ssl_conn} was found.",
                    input.memory,
                    (memory / SSL_COSTS) as i32
                ));
                return None;
            }
            if permitted(
                fds,
                fd_hard_limit,
                descriptors_needed(input, maxconn.into()),
            ) {
                break;
            }
        }
        if verbose {
            diag.print_err(format!("Note: setting global.maxconn to {maxconn}\n"));
        }
    }
    Some(Limits {
        maxconn,
        maxsock: descriptors_needed(input, maxconn.into()),
        fd_hard_limit,
        max_ssl_conn,
        max_pipes: input.pipes(maxconn) as i32,
    })
}

/// `apply_nofile_limit()`. `program` is the name messages start with. Returns
/// what `ulimit-n` is afterwards: the limit which was got, if not the wanted one.
pub fn apply_descriptors(
    input: &Input,
    limits: &Limits,
    fds: &mut dyn Descriptors,
    program: &str,
    diag: &mut Diagnostics,
) -> Option<i64> {
    let wanted = match input.ulimit_n {
        0 => limits.maxsock,
        n => i64::from(n),
    };
    let hard_cap = match limits.fd_hard_limit {
        0 => None,
        n => Some(i64::from(n) as u64),
    };
    if wanted == 0 {
        return Some(0);
    }
    let soft = wanted as u64;
    let too_high = hard_cap.is_some_and(|cap| soft > cap);
    if !too_high && raise(fds, soft, input.boot.1.max(soft)).is_ok() {
        return Some(wanted);
    }
    let cap = |n: u64| hard_cap.map_or(n, |cap| n.min(cap));
    let (current, hard) = fds.get().unwrap_or((soft, soft));
    let mut current = cap(current);
    // Half of what is left of the hard limit, in C's unsigned arithmetic.
    let used = (RESERVED_FDS + input.sockets + 3 * input.threads) as u64;
    let spare = hard.wrapping_sub(used).max(3) as u32;
    let suggestion = round_two_digits((u64::from(spare) * 49 / 100) as u32);
    let message = |current: u64| {
        format!(
            "[{program}.main()] Cannot raise FD limit to {}, current limit is {} and hard limit \
             is {}. You may prefer to let HAProxy adjust the limit by itself; for this, please \
             just drop any 'maxconn' and 'ulimit-n' from the global section, and possibly add \
             'fd-hard-limit' lower than this hard limit. You may also force a new 'maxconn' value \
             that is a bit lower than half of the hard limit minus listeners and checks. This \
             results in roughly {suggestion} here.",
            wanted as i32, current as i32, hard as i32
        )
    };
    if input.strict {
        diag.alert(message(current));
        return None;
    }
    // At least go as high as possible.
    current = cap(hard);
    if raise(fds, current, hard).is_ok() {
        current = fds.get().map_or(current, |(soft, _)| soft);
    }
    diag.warning(format!(
        "[{program}.main()] Cannot raise FD limit to {}, limit is {}.",
        wanted as i32, current as i32
    ));
    diag.warning(message(current));
    Some(i64::from(current as i32))
}

/// `check_nofile_lim_and_prealloc_fd()`, without the preallocation, which the
/// caller does.
pub fn check_descriptors(
    input: &Input,
    limits: &Limits,
    fds: &mut dyn Descriptors,
    program: &str,
    diag: &mut Diagnostics,
) -> Option<()> {
    let soft = fds.get().map_or(0, |(soft, _)| soft);
    if i128::from(soft) >= i128::from(limits.maxsock) {
        return Some(());
    }
    diag.alert(format!(
        "[{program}.main()] FD limit ({}) too low for maxconn={}/maxsock={}. Please raise \
         'ulimit-n' to {} or more to avoid any trouble.",
        soft as i32, limits.maxconn, limits.maxsock, limits.maxsock
    ));
    (!input.strict).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process that may raise its limits up to `most`.
    struct Fake {
        now: (u64, u64),
        most: u64,
    }

    impl Descriptors for Fake {
        fn get(&self) -> io::Result<(u64, u64)> {
            Ok(self.now)
        }

        fn set(&mut self, soft: u64, hard: u64) -> io::Result<()> {
            if hard > self.now.1.max(self.most) || soft > hard {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.now = (soft, hard);
            Ok(())
        }
    }

    fn input(change: impl FnOnce(&mut Input)) -> Input {
        let mut input = Input::new(&Global::default(), (1000, 20000), (0, 0), 4, 0);
        change(&mut input);
        input
    }

    fn run(input: &Input, most: u64) -> (Option<Limits>, String) {
        let mut fds = Fake {
            now: input.boot,
            most,
        };
        let (mut diag, _, err) = Diagnostics::captured();
        let limits = compute(input, &mut fds, true, &mut diag).filter(|limits| {
            apply_descriptors(input, limits, &mut fds, "haproxy", &mut diag).is_some()
                && check_descriptors(input, limits, &mut fds, "haproxy", &mut diag).is_some()
        });
        (limits, err.text())
    }

    #[test]
    fn automatic_maxconn() {
        let (limits, text) = run(&input(|_| {}), 0);
        assert_eq!(limits.map(|l| (l.maxconn, l.maxsock)), Some((9989, 20000)));
        assert!(text.contains("Automatically setting global.maxconn to 9989."));
        let (limits, _) = run(&input(|i| i.memory = 100), 0);
        assert_eq!(limits.map(|l| l.maxconn), Some(2800));
        let (limits, _) = run(&input(|i| i.memory = 1000), 0);
        assert_eq!(limits.map(|l| l.maxconn), Some(9900));
        let (limits, text) = run(&input(|i| i.memory = -1), 0);
        assert_eq!(limits, None);
        assert!(text.contains("The absolute maximum possible value is -10"));
    }

    #[test]
    fn descriptor_limit_out_of_reach() {
        let (limits, text) = run(&input(|i| i.maxconn = 20000), 0);
        assert_eq!(limits, None);
        assert!(text.contains("Cannot raise FD limit to 40022, current limit is 1000"));
        assert!(text.contains("roughly 9700 here"), "{text}");
        let lenient = input(|i| {
            i.maxconn = 20000;
            i.strict = false;
        });
        let (limits, text) = run(&lenient, 0);
        assert!(limits.is_some());
        assert!(text.contains("Cannot raise FD limit to 40022, limit is 20000."));
        assert!(text.contains("FD limit (20000) too low for maxconn=20000/maxsock=40022"));
    }
}
