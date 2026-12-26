//! The command line, read option by option as C does.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use hap_config::cond::Switches;
use hap_config::diag::Diagnostics;
use hap_config::parse::Dump;
use hap_config::sections::hardening;
use hap_core::number::{atol, is_space, strtol};

use crate::memdebug::{self, Outcome};

/// Everything the command line can ask for.
#[derive(Default)]
pub struct Options {
    /// `-f` and what follows `--`, in order.
    pub files: Vec<OsString>,
    /// `-c`
    pub check: bool,
    /// `-cc`, with nothing when the condition is missing.
    pub check_condition: Option<Option<Vec<u8>>>,
    /// `-C`
    pub change_dir: Option<OsString>,
    /// `-q`
    pub quiet: bool,
    /// `-V`
    pub verbose: bool,
    /// `-d`
    pub debug: bool,
    /// `-dr`: server addresses that do not resolve are no error.
    pub resolve_dontfail: bool,
    /// `-4`: names are only ever given IPv4 addresses.
    pub ipv4_only: bool,
    /// `-db`
    pub foreground: bool,
    /// `-D`
    pub daemon: bool,
    /// `-W` and `-Ws`
    pub master_worker: bool,
    /// `-Ws`
    pub systemd: bool,
    /// `-dD`
    pub diag: bool,
    /// `-dW`
    pub zero_warning: bool,
    /// `-dd`
    pub dumpable: bool,
    /// `-dI`
    pub insecure_fork: bool,
    /// `-dC`
    pub dump_config: Option<Dump>,
    /// `-dL`, which `-dA` implies.
    pub dump_libs: bool,
    /// `-dA<file>`
    pub libs_file: Option<Vec<u8>>,
    /// `-dc`
    pub dump_cpus: bool,
    /// `-dK`
    pub dump_keywords: Option<Vec<u8>>,
    /// The arguments of `-dt`.
    pub traces: Vec<Vec<u8>>,
    /// `-L`
    pub local_peer: Option<Vec<u8>>,
    /// `-n`
    pub maxconn: i64,
    /// `-N`
    pub maxpconn: i64,
    /// `-m`, in megabytes
    pub memory_limit: i64,
    /// `-p`
    pub pid_file: Option<OsString>,
    /// `-sf` and `-st`
    pub old_pids: Vec<i32>,
    /// `-st` rather than `-sf`
    pub terminate_old: bool,
    /// `-x`
    pub old_socket: Option<OsString>,
    /// `-S`
    pub master_cli: Vec<OsString>,
    /// `-dp`, `-de`, `-dS`, `-dG`, `-dR`, `-dF`, `-dV`
    pub switches: Switches,
    /// `-dZ`
    pub no_zero_copy: bool,
}

/// Why the command line ends the process.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// Print the version and usage, exit 1.
    Usage { maxpconn: i64 },
    /// Already reported.
    Exit(u8),
    /// `-v`, `-vv`
    Version { build: bool },
    /// `-vq`, `-vqs`, `-vqb`
    Print(&'static str),
}

/// Whether every option that takes a value has one (C's `copy_argv()`).
fn values_present(args: &[OsString]) -> bool {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        let arg = arg.as_bytes();
        i += 1;
        let Some(flag) = arg.strip_prefix(b"-") else {
            continue;
        };
        match flag.first() {
            _ if flag == b"-" => return true,
            Some(b's') if matches!(flag.get(1), Some(b'f' | b't')) => {
                while args.get(i).is_some_and(|a| !a.as_bytes().starts_with(b"-")) {
                    i += 1;
                }
            }
            Some(b's' | b'x') => i += 1,
            Some(b'C' | b'n' | b'm' | b'N' | b'L' | b'f' | b'p' | b'S') => {
                if i >= args.len() {
                    return false;
                }
                i += 1;
            }
            _ => {}
        }
    }
    true
}

/// Reads the arguments after the program name. Messages which C prints while
/// reading them go to `diag`.
pub fn parse(args: &[OsString], diag: &mut Diagnostics) -> Result<Options, Stop> {
    if !values_present(args) {
        diag.alert("failed to copy argv.");
        return Err(Stop::Exit(1));
    }
    let mut options = Options::default();
    let mut pools = memdebug::Settings::default();
    let mut args = args.iter().peekable();

    while let Some(arg) = args.next() {
        let usage = Stop::Usage {
            maxpconn: options.maxpconn,
        };
        let Some(flag) = arg.as_bytes().strip_prefix(b"-") else {
            return Err(usage);
        };
        let first = flag.first().copied().unwrap_or(0);
        let second = flag.get(1).copied().unwrap_or(0);
        let value = flag.get(2..).unwrap_or_default();
        match (first, second) {
            (b'v', _) => {
                return Err(match &flag[1..] {
                    b"qs" => Stop::Print(hap_core::version::short()),
                    b"qb" => Stop::Print(hap_core::version::branch()),
                    b"q" => Stop::Print(hap_core::version::version()),
                    _ => Stop::Version {
                        build: second == b'v',
                    },
                });
            }
            (b'd', b'e') => options.switches.disabled.push("EPOLL"),
            (b'd', b'p') => options.switches.disabled.push("POLL"),
            (b'd', b'S') => options.switches.disabled.push("SPLICE"),
            (b'd', b'G') => options.switches.disabled.push("GETADDRINFO"),
            (b'd', b'R') => options.switches.disabled.push("REUSEPORT"),
            (b'd', b'F') => options.switches.disabled.push("FAST-FORWARD"),
            (b'd', b'V') => options.switches.ssl_verify_none = true,
            (b'd', b'Z') => options.no_zero_copy = true,
            // Settings for mechanisms that do not exist here yet.
            (b'd', b'T') => {}
            (b'd', b'd') => options.dumpable = true,
            (b'd', b'I') => options.insecure_fork = true,
            (b'V', _) => options.verbose = true,
            (b'd', b'C') => {
                let line_numbers = value.split(|&c| c == b',').any(|k| k == b"line");
                // C keeps 32 bits of it.
                let key = atol(value) as u32;
                options.dump_config = Some(Dump { line_numbers, key });
            }
            (b'd', b'b') => options.foreground = true,
            (b'd', b'D') => options.diag = true,
            (b'd', b'W') => options.zero_warning = true,
            (b'd', b'M') => match pools.apply(value) {
                Outcome::Accepted => {}
                Outcome::Help(mut text) => {
                    text.push('\n');
                    diag.print_out(text);
                    return Err(Stop::Exit(0));
                }
                Outcome::Unknown(name) => {
                    diag.alert(
                        [&b"-dM: unknown pool debugging feature <"[..], &name, b">"].concat(),
                    );
                    return Err(Stop::Exit(1));
                }
            },
            (b'd', b'A') if value.is_empty() => {
                diag.alert("-dA: missing output file name");
                return Err(Stop::Exit(1));
            }
            (b'd', b'A') => {
                options.libs_file = Some(value.to_vec());
                options.dump_libs = true;
            }
            (b'd', b'L') => options.dump_libs = true,
            (b'd', b'c') => options.dump_cpus = true,
            // Printed at once, before anything is read.
            (b'd', b'H') => diag.print_out(hardening::dump_settings(value)),
            // The next word too, unless it looks like an option.
            (b'd', b't') => {
                let next = match value.is_empty() {
                    true => args.next_if(|a| !a.as_bytes().starts_with(b"-")),
                    false => None,
                };
                let spec = next.map_or(value, |a| a.as_bytes());
                options.traces.push(spec.to_vec());
            }
            (b'd', b'K') => options.dump_keywords = Some(value.to_vec()),
            (b'd', b'r') => options.resolve_dontfail = true,
            (b'd', _) => options.debug = true,
            (b'c', b'c') => {
                options.check_condition = Some(args.next().map(|a| a.as_bytes().to_vec()));
            }
            (b'4', _) => options.ipv4_only = true,
            (b'c', _) => options.check = true,
            (b'D', _) => options.daemon = true,
            (b'W', second) => {
                options.master_worker = true;
                options.systemd |= second == b's';
            }
            (b'q', _) => options.quiet = true,
            (b'x', _) => {
                let Some(socket) = args.next() else {
                    diag.alert("Unix socket path expected with the -x flag\n");
                    return Err(usage);
                };
                if options.old_socket.is_some() {
                    diag.warning("-x option already set, overwriting the value");
                }
                options.old_socket = Some(socket.clone());
            }
            (b'S', _) => {
                let Some(bind) = args.next() else {
                    diag.alert("Socket and optional bind parameters expected with the -S flag");
                    return Err(usage);
                };
                options.master_cli.push(bind.clone());
            }
            (b's', signal @ (b'f' | b't')) => {
                options.terminate_old = signal == b't';
                while let Some(pid) = args.next_if(|a| !a.as_bytes().starts_with(b"-")) {
                    let pid = old_pid(flag, pid.as_bytes(), diag)?;
                    if pid <= 0 {
                        return Err(usage);
                    }
                    options.old_pids.push(pid);
                }
            }
            (b'-', 0) => {
                options.files.extend(args.by_ref().cloned());
            }
            _ => {
                let Some(value) = args.next() else {
                    return Err(usage);
                };
                let number = || atol(value.as_bytes());
                match first {
                    b'C' => options.change_dir = Some(value.clone()),
                    b'n' => options.maxconn = number(),
                    b'm' => options.memory_limit = number(),
                    b'N' => options.maxpconn = i64::from(number() as i32),
                    b'L' => options.local_peer = Some(value.clone().into_vec()),
                    b'f' => options.files.push(value.clone()),
                    b'p' => options.pid_file = Some(value.clone()),
                    _ => return Err(usage),
                }
            }
        }
    }
    Ok(options)
}

/// One process id of `-sf` or `-st`.
fn old_pid(flag: &[u8], text: &[u8], diag: &mut Diagnostics) -> Result<i32, Stop> {
    // C prints the option with a width of two.
    let option = format!("-{:>2}", String::from_utf8_lossy(flag)).into_bytes();
    let (value, used) = strtol(text, 10);
    if value == i64::MAX || value == i64::MIN {
        let parts: [&[u8]; 4] = [
            &option,
            b" option: failed to parse {",
            text,
            b"}: Numerical result out of range",
        ];
        diag.alert(parts.concat());
        return Err(Stop::Exit(1));
    }
    let rest = &text[used..];
    let spaces = rest.iter().take_while(|&&c| is_space(c)).count();
    if spaces < rest.len() {
        let parts: [&[u8]; 4] = [
            &option,
            b" option: some bytes unconsumed in PID list {",
            &rest[spaces..],
            b"}",
        ];
        diag.alert(parts.concat());
        return Err(Stop::Exit(1));
    }
    Ok(value as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(line: &str) -> (Result<Options, Stop>, String) {
        let args: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
        let (mut diag, out, err) = Diagnostics::captured();
        let result = parse(&args, &mut diag);
        (result, out.text() + &err.text())
    }

    fn options(line: &str) -> Options {
        run(line).0.ok().unwrap()
    }

    fn stop(line: &str) -> (Stop, String) {
        let (result, text) = run(line);
        (result.err().unwrap(), text)
    }

    #[test]
    fn options_are_matched_by_prefix() {
        let o = options("-qfoo -cx -f a -fjunk b -Ws -dM0x50 -dI -4 -n 12x -- -f c");
        assert!(o.quiet && o.check && o.master_worker);
        assert_eq!(o.files, ["a", "b", "-f", "c"]);
        let o = options("-sf 1 2 -st 3 -dCx,line -cc");
        assert_eq!(o.old_pids, [1, 2, 3]);
        assert!(o.terminate_old);
        assert_eq!(o.check_condition, Some(None));
    }

    #[test]
    fn versions_and_usage() {
        assert_eq!(stop("-vfoo").0, Stop::Version { build: false });
        assert_eq!(stop("-vv").0, Stop::Version { build: true });
        assert_eq!(stop("-vqs").0, Stop::Print(hap_core::version::short()));
        assert_eq!(stop("-zz -v").0, Stop::Usage { maxpconn: 0 });
        assert_eq!(stop("-N 7 foo").0, Stop::Usage { maxpconn: 7 });
        assert_eq!(stop("-").0, Stop::Usage { maxpconn: 0 });
    }

    #[test]
    fn errors() {
        for line in ["-f", "-v -L", "-x a -C"] {
            let (stop, text) = stop(line);
            assert_eq!(stop, Stop::Exit(1));
            assert!(text.contains("failed to copy argv."), "{line}");
        }
        assert!(
            stop("-st 1x")
                .1
                .contains("-st option: some bytes unconsumed in PID list {x}")
        );
        assert_eq!(stop("-sf -1").0, Stop::Usage { maxpconn: 0 });
        assert!(
            stop("-dMfoo")
                .1
                .contains("-dM: unknown pool debugging feature <foo>")
        );
    }
}
