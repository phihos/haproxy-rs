//! What the operating system knows about this process, its limits and its
//! forks. The only place in the binary that may need `unsafe`.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::diag::Diagnostics;
use hap_config::env::Environment;
use hap_config::global::{Datagram, System};
use hap_core::addr::{Address, IpFamily, SocketInfo};
use hap_lua::api::Platform;
use hap_sample::LocalTime;
use std::sync::OnceLock;

use nix::sched::{CpuSet, sched_getaffinity, sched_setaffinity};
use nix::sys::prctl;
use nix::sys::resource::{RLIM_INFINITY, Resource, getrlimit, setrlimit};
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, setsockopt, socket, sockopt};
use nix::sys::utsname::uname;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Group, Pid, SysconfVar, User, pipe, setsid, sysconf};

use crate::limits::Descriptors;

/// `_sock_supports_reuseport()` for IPv6 sockets.
pub fn ipv6_reuseport() -> bool {
    let socket = socket(
        AddressFamily::Inet6,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    );
    socket.is_ok_and(|s| setsockopt(&s, sockopt::ReusePort, &true).is_ok())
}

/// `quic_test_socketopts()`: C tries the kernel with datagram sockets at
/// every start, QUIC in use or not, and ends if it cannot make one.
pub fn datagram_socket_can_be_made() -> nix::Result<()> {
    let flags = SockFlag::SOCK_CLOEXEC;
    socket(AddressFamily::Inet, SockType::Datagram, flags, None).map(drop)
}

/// The system as configuration parsing sees it.
pub struct Host;

/// Whether `inet_aton()` reads `name` as an address written with hexadecimal
/// numbers.
fn hexadecimal_address(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    let number = |part: &str| match part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        Some(digits) => u32::from_str_radix(digits, 16).ok(),
        None if part.starts_with('0') => u32::from_str_radix(part, 8).ok(),
        None => part.parse().ok(),
    };
    let Some(values) = parts
        .iter()
        .map(|p| number(p))
        .collect::<Option<Vec<u32>>>()
    else {
        return false;
    };
    let Some((&last, octets)) = values.split_last() else {
        return false;
    };
    octets.len() < 4
        && octets.iter().all(|&v| v <= 255)
        && u64::from(last) < 1 << (32 - 8 * octets.len())
        && parts
            .iter()
            .any(|p| p.starts_with("0x") || p.starts_with("0X"))
}

impl System for Host {
    fn local_time(&self, seconds: i64) -> LocalTime {
        local_time(seconds)
    }

    fn random(&self) -> u32 {
        random_seed() as u32
    }

    fn lua_platform(&self) -> Arc<dyn Platform> {
        crate::lua::platform()
    }

    fn lua_environment(&self, env: &Environment) {
        crate::lua::set_environment(env);
    }

    fn log_stamp(&self) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let tm = local_time(now).tm;
        let start = hap_core::time::Tm {
            month: 0,
            day: 1,
            ..tm
        };
        let day = (hap_core::time::timegm(&tm) - hap_core::time::timegm(&start)) / 86_400;
        format!(
            "{day:03}/{:02}{:02}{:02} ({})",
            tm.hour,
            tm.minute,
            tm.second,
            std::process::id()
        )
    }

    fn exit(&self, status: i32) {
        std::process::exit(status);
    }

    fn user_id(&self, name: &[u8]) -> Result<u32, i32> {
        let name = std::str::from_utf8(name).map_err(|_| 0)?;
        let user = User::from_name(name).map_err(|e| e as i32)?;
        user.map(|u| u.uid.as_raw()).ok_or(0)
    }

    fn group_id(&self, name: &[u8]) -> Result<u32, i32> {
        let name = std::str::from_utf8(name).map_err(|_| 0)?;
        let group = Group::from_name(name).map_err(|e| e as i32)?;
        group.map(|g| g.gid.as_raw()).ok_or(0)
    }

    fn host_name(&self) -> Vec<u8> {
        host_name()
    }

    fn resolve(&self, name: &[u8], family: Option<IpFamily>, gai: bool) -> Option<IpAddr> {
        let name = std::str::from_utf8(name).ok()?;
        // `gethostbyname()` takes what is digits and dots as an address.
        // Numbers in hexadecimal are only read by `getaddrinfo()`: to the
        // former they are names, which no resolver knows.
        if !gai && hexadecimal_address(name) {
            return None;
        }
        let mut found: Vec<IpAddr> = (name, 0).to_socket_addrs().ok()?.map(|a| a.ip()).collect();
        match family {
            Some(IpFamily::V4) => found.retain(IpAddr::is_ipv4),
            Some(IpFamily::V6) => found.retain(IpAddr::is_ipv6),
            // `gethostbyname()` answers with IPv4.
            None if !gai => found.sort_by_key(IpAddr::is_ipv6),
            None => {}
        }
        found.first().copied()
    }

    fn socket(&self, fd: i32) -> Result<SocketInfo, String> {
        hap_net::socket_info(fd)
    }

    fn datagram_socket(&self, address: &Address, port: i32) -> Datagram {
        // Only the family and the address matter: nothing is sent.
        let port = u16::try_from(port).unwrap_or_default();
        let connected = match address {
            Address::V4(ip) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
                .map(|socket| socket.connect((*ip, port))),
            Address::V6(ip) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
                .map(|socket| socket.connect((*ip, port))),
            Address::Unix(path) => {
                UnixDatagram::unbound().map(|socket| socket.connect(OsStr::from_bytes(path)))
            }
            Address::Abns(name) | Address::Abnsz(name) => UnixDatagram::unbound().map(|socket| {
                let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
                socket.connect_addr(&address)
            }),
            Address::Unresolved(_) => return Datagram::Ready,
            _ => return Datagram::NoSocket,
        };
        match connected {
            Ok(Ok(())) => Datagram::Ready,
            Ok(Err(_)) => Datagram::NoConnect,
            Err(_) => Datagram::NoSocket,
        }
    }

    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    fn file_size(&self, path: &Path) -> u64 {
        std::fs::metadata(path).map_or(0, |m| m.len())
    }

    fn open(&self, path: &Path) -> io::Result<Box<dyn io::Read + '_>> {
        Ok(Box::new(std::fs::File::open(path)?))
    }

    fn seekable(&self, path: &Path) -> bool {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(path).map_or(true, |m| {
            let kind = m.file_type();
            !kind.is_fifo() && !kind.is_socket()
        })
    }

    fn is_dir(&self, path: &Path) -> io::Result<bool> {
        Ok(std::fs::metadata(path)?.is_dir())
    }

    fn is_file(&self, path: &Path) -> io::Result<bool> {
        Ok(std::fs::metadata(path)?.is_file())
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<Vec<u8>>> {
        std::fs::read_dir(path)?
            .map(|entry| Ok(entry?.file_name().into_encoded_bytes()))
            .collect()
    }

    fn run(&self, command: &[&[u8]], env: &Environment, limit: u64) -> io::Result<(u8, Vec<u8>)> {
        let Some((program, args)) = command.split_first() else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let variables = env
            .entries()
            .map(|(name, value)| (OsStr::from_bytes(name), OsStr::from_bytes(value)));
        let mut child = Command::new(OsStr::from_bytes(program))
            .args(args.iter().map(|a| OsStr::from_bytes(a)))
            .env_clear()
            .envs(variables)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut output = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            // The pipe closes before the child is waited for.
            stdout.take(limit).read_to_end(&mut output)?;
        }
        // A child that a signal ends has exit status 0 for C.
        let status = child.wait()?.code().unwrap_or(0);
        Ok((status as u8, output))
    }

    fn create_key_file(&self, path: &Path, content: &[u8]) -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.write_all(content)
    }

    fn current_dir(&self) -> io::Result<PathBuf> {
        std::env::current_dir()
    }

    fn set_current_dir(&self, path: &Path) -> io::Result<()> {
        std::env::set_current_dir(path)
    }

    fn set_niceness(&self, niceness: i32) -> io::Result<()> {
        // SAFETY: setpriority() takes no pointers.
        match unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, niceness) } {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    }

    fn niceness(&self) -> io::Result<i32> {
        // SAFETY: getpriority() takes no pointers.
        match unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) } {
            // C takes a nice value of -1 for a failure too.
            -1 => Err(io::Error::last_os_error()),
            niceness => Ok(niceness),
        }
    }
}

/// The path the executable was started with, as the kernel recorded it.
pub fn exec_path() -> Option<Vec<u8>> {
    // SAFETY: getauxval() only reads the auxiliary vector.
    let address = unsafe { libc::getauxval(libc::AT_EXECFN) };
    if address == 0 {
        return None;
    }
    // SAFETY: a non-zero AT_EXECFN points to the NUL-terminated file name the
    // kernel placed on the initial stack, which stays for the whole process.
    let path = unsafe { CStr::from_ptr(address as *const libc::c_char) };
    Some(path.to_bytes().to_vec())
}

/// An object file the dynamic loader has put into this process.
pub struct Object {
    /// Empty for the executable.
    pub name: Vec<u8>,
    /// The first and last address it occupies, unless it has no segments at all.
    pub range: Option<(u64, u64)>,
}

/// The object files of the process, in the order of the loader.
pub fn loaded_objects() -> Vec<Object> {
    unsafe extern "C" fn object(
        info: *mut libc::dl_phdr_info,
        _size: libc::size_t,
        data: *mut libc::c_void,
    ) -> libc::c_int {
        // SAFETY: the loader passes a valid record, and `data` is the vector below.
        let (info, objects) = unsafe { (&*info, &mut *data.cast::<Vec<Object>>()) };
        if info.dlpi_name.is_null() {
            return 0;
        }
        // SAFETY: the name of a record is a NUL-terminated string.
        let name = unsafe { CStr::from_ptr(info.dlpi_name) }.to_bytes();
        let count = usize::from(info.dlpi_phnum);
        let segments = if info.dlpi_phdr.is_null() || count == 0 {
            &[]
        } else {
            // SAFETY: the record has as many program headers as it says.
            unsafe { std::slice::from_raw_parts(info.dlpi_phdr, count) }
        };
        let used = segments.iter().filter(|s| s.p_memsz != 0);
        let begin = used.clone().map(|s| s.p_vaddr).min().unwrap_or(u64::MAX);
        let end = used
            .map(|s| s.p_vaddr.wrapping_add(s.p_memsz - 1))
            .max()
            .unwrap_or(0);
        let range = (count != 0).then(|| {
            (
                info.dlpi_addr.wrapping_add(begin),
                info.dlpi_addr.wrapping_add(end),
            )
        });
        objects.push(Object {
            name: name.to_vec(),
            range,
        });
        0
    }

    let mut objects: Vec<Object> = Vec::new();
    // SAFETY: the callback gets the pointer to `objects`, which outlives the call.
    unsafe { libc::dl_iterate_phdr(Some(object), (&raw mut objects).cast()) };
    objects
}

pub fn host_name() -> Vec<u8> {
    uname().map_or_else(|_| Vec::new(), |u| u.nodename().to_os_string().into_vec())
}

/// `sysname release version machine`, as the version output shows it.
pub fn system() -> Option<String> {
    let u = uname().ok()?;
    let parts = [u.sysname(), u.release(), u.version(), u.machine()];
    Some(parts.map(|p| p.to_string_lossy()).join(" "))
}

/// The processors this process may run on.
pub fn affinity() -> BTreeSet<u16> {
    let allowed = sched_getaffinity(Pid::from_raw(0)).map(|set| {
        (0..CpuSet::count())
            .filter(|&i| set.is_set(i).unwrap_or(false))
            .map(|i| i as u16)
            .collect()
    });
    allowed.unwrap_or_else(|_| BTreeSet::from([0]))
}

/// `thread_cpus_enabled_at_boot`: how many processors the process could run
/// on when first asked, which is before any thread is bound.
pub fn cpus_at_boot() -> usize {
    static AT_BOOT: OnceLock<usize> = OnceLock::new();
    *AT_BOOT.get_or_init(|| affinity().len().clamp(1, 1024))
}

/// The number of processors the system has.
pub fn configured_cpus() -> usize {
    let configured = sysconf(SysconfVar::_NPROCESSORS_CONF).ok().flatten();
    configured
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1)
}

/// The descriptor limits of this process.
pub struct OpenFiles;

impl Descriptors for OpenFiles {
    fn get(&self) -> io::Result<(u64, u64)> {
        Ok(getrlimit(Resource::RLIMIT_NOFILE)?)
    }

    fn set(&mut self, soft: u64, hard: u64) -> io::Result<()> {
        Ok(setrlimit(Resource::RLIMIT_NOFILE, soft, hard)?)
    }
}

/// The limits start-up computes from: an unlimited hard one counts as the
/// soft one.
pub fn descriptor_limits_at_boot() -> (u64, u64) {
    let (soft, hard) = OpenFiles.get().unwrap_or((0, 0));
    (soft, if hard == RLIM_INFINITY { soft } else { hard })
}

/// Limits the data segment to `megabytes` (`-m`).
pub fn limit_memory(megabytes: i32) -> io::Result<()> {
    let bytes = i64::from(megabytes) as u64;
    let bytes = bytes.wrapping_mul(1 << 20);
    Ok(setrlimit(Resource::RLIMIT_DATA, bytes, bytes)?)
}

/// `setpriority()` for this process (`tune.renice.runtime`).
pub fn renice(niceness: i32) -> io::Result<()> {
    Host.set_niceness(niceness)
}

/// The pipe on which a daemon tells its launcher that it has started.
pub struct Readiness(File);

impl Readiness {
    pub fn ready(mut self) -> io::Result<()> {
        self.0.write_all(b"READY\n")
    }
}

/// The name of a signal as C prints it.
pub fn signal_name(signal: i32) -> String {
    // SAFETY: strsignal() takes any number and returns a NUL-terminated
    // string that stays valid until the next call on this only thread.
    let name = unsafe { CStr::from_ptr(libc::strsignal(signal)) };
    name.to_string_lossy().into_owned()
}

/// `fork()`, for a process which has one thread.
pub fn fork() -> nix::Result<ForkResult> {
    // Nothing buffered may be written by both processes.
    let _ = io::stdout().flush();
    // SAFETY: the process has a single thread, so the child may go on as any
    // process.
    let forked = unsafe { nix::unistd::fork() };
    if matches!(forked, Ok(ForkResult::Child)) {
        // What a log line gives as the process's id is asked anew.
        hap_proxy::log_forked();
    }
    forked
}

/// `apply_daemon_mode()`. Returns in the new daemon with its `Readiness`; the
/// launcher waits and returns its exit code as the error.
///
/// Call it while the process has one thread only.
pub fn daemonize(program: &str, diag: &mut Diagnostics) -> Result<Readiness, u8> {
    let Ok((read, write)) = pipe() else {
        diag.alert(format!(
            "[{program}.main()] Cannot create pipe for getting the status of child process."
        ));
        return Err(1);
    };
    match fork() {
        Err(_) => {
            diag.alert(format!("[{program}.main()] Cannot fork."));
            Err(1)
        }
        Ok(ForkResult::Child) => {
            drop(read);
            let _ = setsid();
            Ok(Readiness(File::from(write)))
        }
        Ok(ForkResult::Parent { child }) => {
            drop(write);
            Err(await_daemon(File::from(read), child, program, diag))
        }
    }
}

/// The launcher's exit code: 0 once the daemon is ready, else the daemon's.
fn await_daemon(mut pipe: File, child: Pid, program: &str, diag: &mut Diagnostics) -> u8 {
    if !matches!(pipe.read(&mut [0]), Ok(0)) {
        return 0;
    }
    let status = match waitpid(child, None) {
        Ok(WaitStatus::Exited(_, code)) => code,
        Ok(WaitStatus::Signaled(_, signal, _)) => 128 + signal as i32,
        Ok(_) => 255,
        Err(error) => {
            let error = hap_config::text::os_error(&error.into());
            diag.alert(format!("[{program}.main()] waitpid() failed: {error}"));
            return 1;
        }
    };
    let name = if status >= 128 {
        signal_name(status - 128)
    } else {
        "Exit".into()
    };
    diag.alert(format!(
        "Process {child} exited with code {status} ({name})"
    ));
    if status == 143 { 0 } else { status as u8 }
}

/// `struct __user_cap_data_struct`: 32 of the capabilities of a thread.
#[derive(Debug, Default, Clone, Copy)]
#[repr(C)]
pub struct CapabilityWord {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

/// `struct __user_cap_header_struct`
#[repr(C)]
struct CapabilityHeader {
    version: u32,
    pid: libc::c_int,
}

/// `_LINUX_CAPABILITY_VERSION_3`, of which the data is two words, for the
/// calling thread.
const fn capability_header() -> CapabilityHeader {
    CapabilityHeader {
        version: 0x2008_0522,
        pid: 0,
    }
}

/// `capget()`, for which neither libc nor nix has a wrapper.
pub fn capabilities() -> io::Result<[CapabilityWord; 2]> {
    let mut header = capability_header();
    let mut words = [CapabilityWord::default(); 2];
    // SAFETY: the header and the two words are what this version of the call
    // reads and writes.
    let done = unsafe { libc::syscall(libc::SYS_capget, &mut header, words.as_mut_ptr()) };
    if done == 0 {
        Ok(words)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `capset()`, which changes the calling thread only: used while there is one.
pub fn set_capabilities(words: &[CapabilityWord; 2]) -> io::Result<()> {
    let mut header = capability_header();
    // SAFETY: as for `capget()`.
    let done = unsafe { libc::syscall(libc::SYS_capset, &mut header, words.as_ptr()) };
    if done == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The preallocation of `check_nofile_lim_and_prealloc_fd()`: has the kernel
/// size the table of descriptors for `last` at once.
pub fn preallocate_descriptor(last: i32) -> io::Result<()> {
    // SAFETY: these calls touch no memory, and the descriptor which is closed
    // is the one just made, at a number which was free.
    unsafe {
        if libc::fcntl(last, libc::F_GETFD) != -1 {
            return Ok(());
        }
        if libc::dup2(0, last) == -1 {
            return Err(io::Error::last_os_error());
        }
        libc::close(last);
    }
    Ok(())
}

/// What a serving process gives up, unless the configuration keeps it.
pub struct Restrictions {
    /// The processors of each thread.
    pub cpus: Vec<Option<BTreeSet<u16>>>,
    /// `insecure-setuid-wanted`
    pub new_privileges: bool,
    /// `insecure-fork-wanted`
    pub forks: bool,
}

impl Restrictions {
    /// `thread_bind_to_cpu_map()`: binds the calling thread to the processors
    /// of thread number `thread`, if it has any.
    pub fn bind(&self, thread: usize) {
        if let Some(Some(cpus)) = self.cpus.get(thread) {
            let mut set = CpuSet::new();
            for &cpu in cpus {
                let _ = set.set(cpu.into());
            }
            // C ignores a refusal.
            let _ = sched_setaffinity(Pid::from_raw(0), &set);
        }
    }

    /// Binds the calling thread, which is number `thread`, to its processors and
    /// keeps it from gaining privileges.
    pub fn enter_thread(&self, thread: usize) {
        self.bind(thread);
        if !self.new_privileges && prctl::set_no_new_privs().is_err() {
            eprintln!(
                "[WARNING]  Failed to disable setuid, please report to developers with detailed \
                 information about your operating system. You can silence this warning by adding \
                 'insecure-setuid-wanted' in the 'global' section."
            );
        }
    }

    /// Once every thread runs, no more threads or processes. Called by the
    /// first thread, which `/proc/<pid>` shows: C's first thread serves and
    /// has given up privileges like the others.
    pub fn seal_process(&self) {
        if !self.new_privileges {
            // The threads have complained already.
            let _ = prctl::set_no_new_privs();
        }
        if !self.forks && setrlimit(Resource::RLIMIT_NPROC, 0, 0).is_err() {
            eprintln!(
                "[WARNING]  Failed to disable forks, please report to developers with detailed \
                 information about your operating system. You can silence this warning by adding \
                 'insecure-fork-wanted' in the 'global' section."
            );
        }
    }
}

/// Says on standard error, which `quiet` has closed, that the program of an
/// external check keeps the descriptor limit of the process. It runs between
/// `fork()` and `exec()`, so it must not allocate.
fn warn_limits(boot: (u64, u64), quiet: bool) {
    let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE) else {
        return;
    };
    if quiet {
        return;
    }
    let mut line = [0u8; 200];
    let mut rest = &mut line[..];
    // C prints these as `unsigned int`.
    let _ = writeln!(
        rest,
        "[WARNING]  ({}) : External check: failed to restore initial FD limits \
         (cur={} max={}), using cur={} max={}",
        std::process::id(),
        boot.0 as u32,
        boot.1 as u32,
        soft as u32,
        hard as u32,
    );
    let left = rest.len();
    let used = line.len() - left;
    // SAFETY: the pointer and length are those of the filled part of `line`.
    unsafe { libc::write(2, line.as_ptr().cast(), used) };
}

/// What `connect_proc_chk()` does between `fork()` and `exec()`: the program
/// gets no descriptor but the standard three, and `quiet` not even those; a
/// descriptor limit below the one the process started with, `boot`, is raised
/// back to it.
pub fn child_setup(boot: (u64, u64), quiet: bool) -> impl Fn(&mut std::process::Command) {
    let first: libc::c_uint = if quiet { 0 } else { 3 };
    move |command| {
        let prepare = move || {
            if let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE)
                && (soft < boot.0 || hard < boot.1)
                && setrlimit(Resource::RLIMIT_NOFILE, boot.0, boot.1).is_err()
            {
                warn_limits(boot, quiet);
            }
            // Marked rather than closed: the descriptor which carries the
            // error of `exec()` back has to live until then.
            // SAFETY: a system call which touches no memory.
            unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    first,
                    libc::c_uint::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                );
            }
            // C leaves these ignored for the program.
            // SAFETY: ignoring a signal installs no handler.
            unsafe {
                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                libc::signal(libc::SIGUSR2, libc::SIG_IGN);
            }
            Ok(())
        };
        // SAFETY: the closure only makes system calls, which may be made
        // between `fork()` and `exec()` of a process with threads.
        unsafe { command.pre_exec(prepare) };
    }
}

/// The time in the zone of the process, the last one of each thread kept:
/// every log line asks for it (`get_localtime`).
pub fn local_time(seconds: i64) -> LocalTime {
    thread_local! {
        static LAST: RefCell<Option<(i64, LocalTime)>> = const { RefCell::new(None) };
    }
    LAST.with_borrow_mut(|last| match last {
        Some((at, time)) if *at == seconds => time.clone(),
        _ => last.insert((seconds, broken_down_local(seconds))).1.clone(),
    })
}

/// `localtime_r()` in the zone of the process.
fn broken_down_local(seconds: i64) -> LocalTime {
    let mut tm = MaybeUninit::<libc::tm>::zeroed();
    let time = seconds as libc::time_t;
    // SAFETY: both pointers are valid, and localtime_r() writes the structure
    // unless it returns null.
    let done = unsafe { !libc::localtime_r(&time, tm.as_mut_ptr()).is_null() };
    if !done {
        return hap_proxy::utc(seconds);
    }
    // SAFETY: localtime_r() succeeded, and all fields were zeroed before.
    let tm = unsafe { tm.assume_init() };
    let zone = if tm.tm_zone.is_null() {
        String::new()
    } else {
        // SAFETY: tm_zone points to the NUL-terminated abbreviation that the C
        // library keeps.
        unsafe { CStr::from_ptr(tm.tm_zone) }
            .to_string_lossy()
            .into_owned()
    };
    let offset = tm.tm_gmtoff;
    LocalTime {
        tm: hap_core::time::gmtime(seconds + offset),
        seconds,
        offset: offset as i32,
        zone: zone.into(),
    }
}

fn clock_nanos(clock: libc::clockid_t) -> u128 {
    let mut time = MaybeUninit::<libc::timespec>::zeroed();
    // SAFETY: the pointer is valid for the structure clock_gettime() writes.
    if unsafe { libc::clock_gettime(clock, time.as_mut_ptr()) } != 0 {
        return 0;
    }
    // SAFETY: clock_gettime() succeeded, and all fields were zeroed before.
    let time = unsafe { time.assume_init() };
    time.tv_sec as u128 * 1_000_000_000 + time.tv_nsec as u128
}

/// The CPU time of the calling thread in milliseconds, asked for only when the coarse monotonic
/// clock has ticked since the last time, as `now_cpu_time_fast` does: reading it is a system call,
/// which a script's callbacks would make twice each.
// C: clock.c: now_cpu_time_fast
pub fn thread_cpu_ms() -> u64 {
    thread_local! {
        /// The tick of the last look and what it gave.
        static LAST: Cell<(u128, u64)> = const { Cell::new((0, 0)) };
    }
    let tick = clock_nanos(libc::CLOCK_MONOTONIC_COARSE);
    let (at, cpu) = LAST.get();
    if at == tick {
        return cpu;
    }
    let cpu = (clock_nanos(libc::CLOCK_THREAD_CPUTIME_ID) / 1_000_000) as u64;
    LAST.set((tick, cpu));
    cpu
}

/// The CPU time of the process, as `clock()` counts it.
pub fn process_cpu_seconds() -> f64 {
    clock_nanos(libc::CLOCK_PROCESS_CPUTIME_ID) as f64 / 1e9
}

/// A seed for the random choices of the runtime. By system call: once the
/// process has been moved into an empty root, there is no `/dev/urandom`.
pub fn random_seed() -> u64 {
    let mut bytes = [0u8; 8];
    // SAFETY: the pointer and length are those of `bytes`.
    let got = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    // Without a source of randomness the process id still differs.
    if got == bytes.len() as isize {
        u64::from_ne_bytes(bytes)
    } else {
        u64::from(std::process::id())
    }
}

/// Whether writing where nobody reads ends the process. Rust starts with
/// `SIGPIPE` ignored; C ignores it only once the configuration has been read.
pub fn die_on_broken_pipe(die: bool) {
    let handler = if die {
        SigHandler::SigDfl
    } else {
        SigHandler::SigIgn
    };
    let action = SigAction::new(handler, SaFlags::empty(), SigSet::empty());
    // SAFETY: neither disposition runs code of ours.
    let _ = unsafe { sigaction(Signal::SIGPIPE, &action) };
}

/// Takes away the handlers by which Rust tells a stack overflow, so that a
/// `SIGSEGV` or `SIGBUS` which is sent ends the process at once, as in C. An
/// overflow still ends it by the same signal.
pub fn die_on_memory_faults() {
    let action = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
    for signal in [Signal::SIGSEGV, Signal::SIGBUS] {
        // SAFETY: SIG_DFL installs no handler, so no code of ours runs in one.
        let _ = unsafe { sigaction(signal, &action) };
    }
}

/// Makes `SIGINT` and `SIGTERM` end the process by signal again.
pub fn die_on_interrupt() {
    let action = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
    for signal in [Signal::SIGINT, Signal::SIGTERM] {
        // SAFETY: SIG_DFL installs no handler, so no code of ours runs in one.
        let _ = unsafe { sigaction(signal, &action) };
    }
}

/// Every string of `environ`. `std::env::vars_os` leaves out those which
/// `resetenv` stumbles over.
pub fn environ() -> Vec<Vec<u8>> {
    unsafe extern "C" {
        static environ: *const *const libc::c_char;
    }
    let mut entries = Vec::new();
    // SAFETY: called before any thread exists and nothing here changes the
    // environment: `environ` is null or ends with a null pointer, and each
    // entry before it is a string.
    unsafe {
        let mut next = environ;
        while !next.is_null() && !(*next).is_null() {
            entries.push(CStr::from_ptr(*next).to_bytes().to_vec());
            next = next.add(1);
        }
    }
    entries
}

#[cfg(test)]
mod hexadecimal_tests {
    use super::hexadecimal_address;

    #[test]
    fn what_only_getaddrinfo_reads() {
        for name in ["0x3", "0x1.2.3.4", "1.0X2.3.4", "0x7f000001", "127.0x1"] {
            assert!(hexadecimal_address(name), "{name}");
        }
        for name in [
            "1.2.3",
            "010.0.0.1",
            "0x",
            "0xg",
            "a.0x1",
            "0x100.1",
            "0x1.2.3.4.",
        ] {
            assert!(!hexadecimal_address(name), "{name}");
        }
    }
}
