//! The processes a master looks after, and how it hands them to the program
//! it becomes on a reload (`proc_list`, `HAPROXY_PROCESSES`).
//! C: mworker.c

use std::os::fd::RawFd;

use hap_core::number::strtol;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Master,
    Worker,
}

/// `struct mworker_proc`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub kind: Kind,
    /// The master's entry which stands for this process (`proc_self`). There
    /// are others once the configuration drops `HAPROXY_MWORKER_REEXEC`.
    /// Not handed on.
    pub own: bool,
    pub pid: i32,
    /// Forked and not yet ready (`PROC_O_INIT`).
    pub init: bool,
    /// Of a previous configuration (`PROC_O_LEAVING`).
    pub leaving: bool,
    /// Reloads since it was started.
    pub reloads: i32,
    pub failed_reloads: i32,
    /// Of a worker, the master's and the worker's end of the socket pair
    /// between them; of the master, those of the pair on which the next
    /// program finds who asked for the reload. -1 where there is none.
    pub ipc: [RawFd; 2],
    /// When it was started, in seconds since 1970.
    pub started: i64,
    pub version: Vec<u8>,
}

impl Proc {
    pub fn new(kind: Kind, pid: i32, started: i64) -> Proc {
        Proc {
            kind,
            own: false,
            pid,
            init: false,
            leaving: false,
            reloads: 0,
            failed_reloads: 0,
            ipc: [-1, -1],
            started,
            version: Vec::new(),
        }
    }

    pub fn is_worker(&self) -> bool {
        self.kind == Kind::Worker
    }
}

/// `mworker_proc_list_to_env()`
pub fn serialize(procs: &[Proc]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in procs.iter().filter(|p| p.pid > -1) {
        let kind = match p.kind {
            Kind::Master => 'm',
            Kind::Worker => 'w',
        };
        let head = format!(
            "|type={kind};fd={};cfd={};pid={};reloads={};failedreloads={};timestamp={};id=;version=",
            p.ipc[0], p.ipc[1], p.pid, p.reloads, p.failed_reloads, p.started
        );
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(&p.version);
    }
    out
}

/// C's `atoi()` of what it wrote itself.
fn number(text: &[u8]) -> i64 {
    std::str::from_utf8(text)
        .ok()
        .and_then(|t| t.parse().ok())
        .unwrap_or(0)
}

/// `mworker_env_to_proc_list()`: in the order of the reloads they have seen.
/// `None` without a master among them.
pub fn deserialize(text: &[u8]) -> Option<Vec<Proc>> {
    let mut procs = Vec::new();
    for entry in text.split(|&c| c == b'|').filter(|e| !e.is_empty()) {
        let mut p = Proc::new(Kind::Worker, -1, -1);
        for field in entry.split(|&c| c == b';') {
            let Some(at) = field.iter().position(|&c| c == b'=') else {
                continue;
            };
            let (name, value) = (&field[..at], &field[at + 1..]);
            match name {
                b"type" if value == b"m" => p.kind = Kind::Master,
                b"fd" => p.ipc[0] = number(value) as RawFd,
                b"cfd" => p.ipc[1] = number(value) as RawFd,
                b"pid" => p.pid = number(value) as i32,
                b"reloads" => p.reloads = number(value) as i32,
                b"failedreloads" => p.failed_reloads = number(value) as i32,
                b"timestamp" => p.started = number(value),
                b"version" => p.version = value.to_vec(),
                _ => {}
            }
        }
        if p.pid > 0 {
            // The last master listed stands for this process.
            if p.kind == Kind::Master {
                procs.iter_mut().for_each(|p: &mut Proc| p.own = false);
                p.own = true;
            }
            p.leaving = p.reloads > 0 && p.is_worker();
            procs.push(p);
        }
    }
    procs.sort_by_key(|p| p.reloads);
    procs
        .iter()
        .any(|p| p.kind == Kind::Master)
        .then_some(procs)
}

/// The entry of this master (`proc_self`).
pub fn own(procs: &[Proc]) -> Option<&Proc> {
    procs.iter().find(|p| p.own)
}

/// Adds the entry of a master which has none yet or has dropped the mark of a
/// reload (`mworker_prepare_master`); it stands for this process from now on.
pub fn add_own(procs: &mut Vec<Proc>, pid: i32, started: i64) {
    procs.iter_mut().for_each(|p| p.own = false);
    let mut master = Proc::new(Kind::Master, pid, started);
    master.own = true;
    procs.push(master);
}

/// The worker that `@1` means: that of the current configuration, else the
/// latest.
pub fn current(procs: &[Proc]) -> Option<&Proc> {
    let ready = procs.iter().filter(|p| p.is_worker() && !p.init);
    ready.min_by_key(|p| p.reloads)
}

/// `pcli_prefix_to_pid()`: whom the prefix `@...` names, 0 for the master.
pub fn prefix_to_pid(procs: &[Proc], prefix: &[u8]) -> Option<i32> {
    let name = prefix.strip_prefix(b"@")?;
    if name.is_empty() || name == b"master" {
        return Some(0);
    }
    if let Some(pid) = name.strip_prefix(b"!") {
        let pid = whole_number(pid)?;
        let mut ready = procs.iter().filter(|p| p.is_worker() && !p.init);
        return ready.find(|p| i64::from(p.pid) == pid).map(|p| p.pid);
    }
    match whole_number(name)? {
        0 => Some(0),
        1 => current(procs).map(|p| p.pid),
        _ => None,
    }
}

/// The number that all of a text which is not empty spells.
fn whole_number(text: &[u8]) -> Option<i64> {
    let (value, used) = strtol(text, 10);
    (!text.is_empty() && used == text.len()).then_some(value)
}

/// `copy_argv()`: the arguments without those of one reload, `-sf`, `-st` and
/// `-x`.
pub fn lasting_arguments(args: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(arg) = args.get(at) {
        at += 1;
        let Some(flag) = arg.strip_prefix(b"-") else {
            out.push(arg.clone());
            continue;
        };
        match flag {
            b"-" => {
                out.push(arg.clone());
                out.extend_from_slice(&args[at..]);
                break;
            }
            [b's', b'f' | b't', ..] => {
                while args.get(at).is_some_and(|a| !a.starts_with(b"-")) {
                    at += 1;
                }
            }
            // C takes the next argument for `-s` with anything else, and `-x`.
            [b's' | b'x', ..] => at += 1,
            [b'C' | b'n' | b'm' | b'N' | b'L' | b'f' | b'p' | b'S', ..] => {
                out.push(arg.clone());
                out.extend(args.get(at).cloned());
                at += 1;
            }
            _ => out.push(arg.clone()),
        }
    }
    out
}

/// The arguments of the next master (`mworker_reexec`), without `argv[0]`:
/// `lasting` after what names the processes to take over from. `takeover` is
/// false where `-x /dev/null` was given.
pub fn reload_arguments(
    procs: &[Proc],
    lasting: &[Vec<u8>],
    hard: bool,
    takeover: bool,
) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut current = None;
    if procs.iter().any(Proc::is_worker) {
        out.push(if hard { b"-st".into() } else { b"-sf".into() });
        for p in procs.iter().filter(|p| p.is_worker()) {
            if !p.leaving {
                current = Some(p);
            }
            if p.pid > -1 {
                out.push(p.pid.to_string().into_bytes());
            }
        }
    }
    if let Some(worker) = current
        && takeover
    {
        out.push(b"-x".into());
        out.push(format!("sockpair@{}", worker.ipc[0]).into_bytes());
    }
    if !takeover {
        out.extend([b"-x".to_vec(), b"/dev/null".to_vec()]);
    }
    out.extend_from_slice(lasting);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(text: &[&str]) -> Vec<Vec<u8>> {
        text.iter().map(|t| t.as_bytes().to_vec()).collect()
    }

    fn master_and_two_workers() -> Vec<Proc> {
        let text = b"|type=m;fd=8;cfd=9;pid=10;reloads=2;failedreloads=0;timestamp=5;id=;version=v\
            |type=w;fd=6;cfd=-1;pid=12;reloads=0;failedreloads=0;timestamp=7;id=;version=v\
            |type=w;fd=4;cfd=-1;pid=11;reloads=1;failedreloads=0;timestamp=6;id=;version=v";
        deserialize(text).expect("a master")
    }

    #[test]
    fn processes_survive_the_environment() {
        let procs = master_and_two_workers();
        let order: Vec<i32> = procs.iter().map(|p| p.pid).collect();
        assert_eq!(order, [12, 11, 10]);
        assert!(!procs[0].leaving && procs[1].leaving && !procs[2].leaving);
        assert_eq!(deserialize(&serialize(&procs)), Some(procs));
        let mut procs = master_and_two_workers();
        add_own(&mut procs, 20, 9);
        let again = deserialize(&serialize(&procs)).expect("masters");
        let own: Vec<i32> = again.iter().filter(|p| p.own).map(|p| p.pid).collect();
        assert_eq!(own, [20]);
        assert_eq!(deserialize(b"|type=w;pid=1"), None);
    }

    #[test]
    fn prefixes_name_processes() {
        let mut procs = master_and_two_workers();
        for (prefix, pid) in [
            ("@", Some(0)),
            ("@master", Some(0)),
            ("@0", Some(0)),
            ("@1", Some(12)),
            ("@2", None),
            ("@!11", Some(11)),
            ("@!10", None),
            ("@!", None),
            ("@1x", None),
        ] {
            assert_eq!(prefix_to_pid(&procs, prefix.as_bytes()), pid, "{prefix}");
        }
        procs[0].init = true;
        assert_eq!(prefix_to_pid(&procs, b"@1"), Some(11));
    }

    #[test]
    fn reload_arguments_replace_those_of_the_last() {
        let given = list(&[
            "-W", "-sf", "1", "2", "-x", "s", "-f", "-a", "-st", "-db", "--", "-x",
        ]);
        let lasting = lasting_arguments(&given);
        assert_eq!(lasting, list(&["-W", "-f", "-a", "-db", "--", "-x"]));
        let procs = master_and_two_workers();
        let next = reload_arguments(&procs, &list(&["-W"]), false, true);
        assert_eq!(next, list(&["-sf", "12", "11", "-x", "sockpair@6", "-W"]));
        let next = reload_arguments(&procs, &[], true, false);
        assert_eq!(next, list(&["-st", "12", "11", "-x", "/dev/null"]));
    }
}
