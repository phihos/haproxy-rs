//! Starts the program of an external check as `connect_proc_chk()` does, without
//! waiting for the program to run or to fail.
//!
//! The child is made as `posix_spawn()` makes one, with `CLONE_VM |
//! CLONE_VFORK`: it borrows the memory of this process until `exec()`, so
//! nothing is copied, neither page tables now nor pages when another thread
//! writes to them later. `std`'s `Command` forks as soon as anything has to run
//! in the child. `posix_spawn()` itself cannot set a limit, ignore a signal,
//! say what `ha_alert()` says when `exec()` fails or run a script without an
//! interpreter line.

use std::ffi::CString;
use std::io::{self, Write};
use std::mem::MaybeUninit;

use hap_proxy::Program;
use nix::sys::resource::{Resource, getrlimit, setrlimit};

/// What the child needs, all of it made before there is a child: it may not
/// allocate.
struct Prepared {
    /// The files to try, in the order of `execvp()`.
    files: Vec<CString>,
    /// Whether the name has a slash, so that there is no search.
    direct: bool,
    /// What the pointers lead into.
    _strings: Vec<CString>,
    /// `/bin/sh`, a place for the file, the arguments and a null pointer. The
    /// program's own arguments begin at the second entry.
    args: Vec<*const libc::c_char>,
    environment: Vec<*const libc::c_char>,
    /// What `execvp()` says when there is nothing to try.
    nothing: i32,
    first_closed: libc::c_uint,
    boot: (u64, u64),
    quiet: bool,
}

/// The longest name of a file and of a path, as `execvp()` bounds them.
const NAME_MAX: usize = 255;
const PATH_MAX: usize = 4096;

/// The files `execvp()` tries for `command` with `search` as `PATH`, or the
/// error it has before it tries any.
fn candidates(command: &[u8], search: &[u8]) -> Result<Vec<CString>, i32> {
    if command.is_empty() {
        return Err(libc::ENOENT);
    }
    let file = |parts: &[&[u8]]| CString::new(parts.concat()).map_err(|_| libc::EINVAL);
    if command.contains(&b'/') {
        return Ok(vec![file(&[command])?]);
    }
    if command.len() > NAME_MAX {
        return Err(libc::ENAMETOOLONG);
    }
    search
        .split(|&b| b == b':')
        .filter(|directory| directory.len() < PATH_MAX)
        // An empty one is the current directory, with nothing before the name.
        .map(|directory| match directory {
            [] => file(&[command]),
            _ => file(&[directory, b"/", command]),
        })
        .collect()
}

fn prepare(program: Program<'_>, boot: (u64, u64), quiet: bool) -> io::Result<Prepared> {
    let search = program
        .environment
        .iter()
        .find_map(|entry| entry.to_bytes().strip_prefix(b"PATH="));
    // `confstr(_CS_PATH)` where there is no `PATH`.
    let (files, nothing) = match candidates(program.command, search.unwrap_or(b"/bin:/usr/bin")) {
        Ok(files) => (files, libc::ENOENT),
        Err(errno) => (Vec::new(), errno),
    };
    let mut strings = program.environment;
    let variables = strings.len();
    for text in [b"/bin/sh", program.command]
        .into_iter()
        .chain(program.args)
    {
        strings.push(CString::new(text)?);
    }
    let null = std::ptr::null();
    let pointers = |of: &[CString]| {
        of.iter()
            .map(|s| s.as_ptr())
            .chain([null])
            .collect::<Vec<_>>()
    };
    Ok(Prepared {
        files,
        direct: program.command.contains(&b'/'),
        args: pointers(&strings[variables..]),
        environment: pointers(&strings[..variables]),
        _strings: strings,
        nothing,
        first_closed: if quiet { 0 } else { 3 },
        boot,
        quiet,
    })
}

/// Writes to standard error in one piece without allocating.
fn say(line: std::fmt::Arguments<'_>) {
    let mut space = [0u8; 256];
    let mut rest = &mut space[..];
    let _ = rest.write_fmt(line);
    let left = rest.len();
    let used = space.len() - left;
    // SAFETY: the pointer and length are those of the filled part of `space`.
    unsafe { libc::write(2, space.as_ptr().cast(), used) };
}

/// `strerror()`, of a text which needs neither a lock nor memory.
fn description(errno: i32) -> &'static str {
    #[cfg(target_env = "gnu")]
    let text = {
        unsafe extern "C" {
            safe fn strerrordesc_np(errno: libc::c_int) -> *const libc::c_char;
        }
        strerrordesc_np(errno)
    };
    // SAFETY: that of musl gives a string of a table.
    #[cfg(not(target_env = "gnu"))]
    let text = unsafe { libc::strerror(errno) }.cast_const();
    if text.is_null() {
        return "Unknown error";
    }
    // SAFETY: a non-null answer is a string which stays.
    let text = unsafe { std::ffi::CStr::from_ptr(text) };
    text.to_str().unwrap_or("Unknown error")
}

fn last_error() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// The descriptor limit of the process which started, if it is below that now.
/// It says on standard error, which `quiet` has closed, that it stays.
fn restore_limits(boot: (u64, u64), quiet: bool) {
    let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE) else {
        return;
    };
    if (soft >= boot.0 && hard >= boot.1)
        || setrlimit(Resource::RLIMIT_NOFILE, boot.0, boot.1).is_ok()
        || quiet
    {
        return;
    }
    let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE) else {
        return;
    };
    // C prints these as `unsigned int`.
    say(format_args!(
        "[WARNING]  ({}) : External check: failed to restore initial FD limits \
         (cur={} max={}), using cur={} max={}\n",
        std::process::id(),
        boot.0 as u32,
        boot.1 as u32,
        soft as u32,
        hard as u32,
    ));
}

/// Gives every signal which is caught its default action, so that no handler
/// runs in the borrowed memory, ignores those C leaves ignored for the program
/// and blocks none.
///
/// # Safety
///
/// Only for a child which has one thread and its own table of signals.
unsafe fn reset_signals() {
    // SAFETY: an all-zero `sigaction` is the default action with no mask; the
    // calls read and write only these, and install no handler.
    unsafe {
        let default: libc::sigaction = std::mem::zeroed();
        for signal in 1..=libc::SIGRTMAX() {
            let mut now = default;
            if libc::sigaction(signal, std::ptr::null(), &mut now) == 0
                && now.sa_sigaction != libc::SIG_DFL
                && now.sa_sigaction != libc::SIG_IGN
            {
                libc::sigaction(signal, &default, std::ptr::null_mut());
            }
        }
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(libc::SIGUSR2, libc::SIG_IGN);
        let mut none = MaybeUninit::zeroed();
        libc::sigemptyset(none.as_mut_ptr());
        libc::sigprocmask(libc::SIG_SETMASK, none.as_ptr(), std::ptr::null_mut());
    }
}

/// `execvp()` with the environment of the program. Comes back with the error.
///
/// # Safety
///
/// The pointers of `prepared` must be valid.
unsafe fn execute(prepared: &mut Prepared) -> i32 {
    let mut refused = false;
    let mut errno = prepared.nothing;
    for file in &prepared.files {
        let environment = prepared.environment.as_ptr();
        // SAFETY: the file is a string, and both arrays hold strings and end
        // in a null pointer. `args` has an entry for `/bin/sh` before the
        // program's and one for its name.
        unsafe {
            libc::execve(file.as_ptr(), prepared.args[1..].as_ptr(), environment);
            errno = last_error();
            // A script without an interpreter line is one of the shell.
            if errno == libc::ENOEXEC {
                let name = prepared.args[1];
                prepared.args[1] = file.as_ptr();
                libc::execve(prepared.args[0], prepared.args.as_ptr(), environment);
                errno = last_error();
                prepared.args[1] = name;
            }
        }
        if prepared.direct {
            return errno;
        }
        match errno {
            libc::EACCES => refused = true,
            libc::ENOENT | libc::ESTALE | libc::ENOTDIR | libc::ENODEV | libc::ETIMEDOUT => {}
            _ => return errno,
        }
    }
    if refused { libc::EACCES } else { errno }
}

/// The child, from `clone()` to `exec()`. Every signal is blocked as it starts.
/// The thread which made it waits, the others run: only system calls, nothing
/// which allocates, locks or panics.
extern "C" fn child(argument: *mut libc::c_void) -> libc::c_int {
    // SAFETY: the argument is the `Prepared` of the waiting thread, which
    // nothing else looks at until this child has left its memory.
    let prepared = unsafe { &mut *argument.cast::<Prepared>() };
    // SAFETY: a system call which touches no memory. The table of descriptors
    // is the child's own.
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            prepared.first_closed,
            libc::c_uint::MAX,
            // Marked rather than closed, so that a kernel which refuses the
            // range does so for both ways.
            libc::CLOSE_RANGE_CLOEXEC,
        );
    }
    restore_limits(prepared.boot, prepared.quiet);
    // SAFETY: without `CLONE_SIGHAND` and `CLONE_THREAD` the table is a copy.
    unsafe { reset_signals() };
    // SAFETY: the pointers lead into the strings of `prepared`.
    let errno = unsafe { execute(prepared) };
    if !prepared.quiet {
        say(format_args!(
            "[ALERT]    ({}) : Failed to exec process for external health check: {}. Aborting.\n",
            std::process::id(),
            description(errno),
        ));
    }
    // SAFETY: ends this process only, and runs nothing of the parent's.
    unsafe { libc::_exit(255) }
}

/// Blocks every signal of the calling thread and gives back what was blocked.
fn block_signals() -> libc::sigset_t {
    let mut all = MaybeUninit::zeroed();
    let mut before = MaybeUninit::zeroed();
    // SAFETY: both sets are valid for what is written to them.
    unsafe {
        libc::sigfillset(all.as_mut_ptr());
        libc::pthread_sigmask(libc::SIG_SETMASK, all.as_ptr(), before.as_mut_ptr());
        before.assume_init()
    }
}

/// The room of the child until `exec()`, in units of its alignment.
const STACK: usize = 4096;

/// Makes the child and gives its number. The calling thread waits until the
/// child has called `exec()` or ended.
fn start(mut prepared: Prepared) -> io::Result<i32> {
    let mut stack: Vec<MaybeUninit<u128>> = Vec::with_capacity(STACK);
    let before = block_signals();
    // SAFETY: the stack grows down from the end of an allocation aligned as the
    // ABI wants it, and both it and `prepared` outlive the child's use of the
    // memory, as `CLONE_VFORK` returns only after that. `child` keeps to what
    // may be done there.
    let pid = unsafe {
        libc::clone(
            child,
            stack.as_mut_ptr().add(STACK).cast(),
            libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD,
            std::ptr::from_mut(&mut prepared).cast(),
        )
    };
    // The child shares `errno`.
    let failed = (pid < 0).then(io::Error::last_os_error);
    // SAFETY: the set is the one the thread had.
    unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &before, std::ptr::null_mut()) };
    match failed {
        Some(error) => Err(error),
        None => Ok(pid),
    }
}

/// What `connect_proc_chk()` does between `fork()` and `exec()`: the program
/// gets no descriptor but the standard three, and `quiet` not even those; a
/// descriptor limit below the one the process started with, `boot`, is raised
/// back to it.
pub fn child_setup(
    boot: (u64, u64),
    quiet: bool,
) -> impl Fn(Program<'_>) -> io::Result<i32> + Send + Sync {
    move |program| start(prepare(program, boot, quiet)?)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use nix::sys::wait::{WaitStatus, waitpid};
    use nix::unistd::Pid;

    use super::*;

    fn run(command: &[u8], path: &str) -> i32 {
        let program = Program {
            command,
            args: [b"a", b"b", b"c", b"d"],
            environment: vec![CString::new(format!("PATH={path}")).unwrap_or_default()],
        };
        // Quiet would close the standard descriptors of the test's programs.
        let pid = child_setup((0, 0), false)(program).expect("a child");
        match waitpid(Pid::from_raw(pid), None).expect("its end") {
            WaitStatus::Exited(_, code) => code,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_program_is_found_as_execvp_finds_it() {
        let directory = std::env::temp_dir().join(format!("hap-launch-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("a directory");
        let write = |name: &str, text: &str, mode: u32| {
            let file = directory.join(name);
            std::fs::write(&file, text).expect("a script");
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&file, mode).expect("its mode");
        };
        // Without an interpreter line it is run by the shell, with the arguments.
        write("bare", "[ \"$1$2$3$4\" = abcd ] && exit 7\n", 0o755);
        write("shut", "#!/bin/sh\n", 0o644);
        let path = directory.to_str().expect("a text");
        let search = format!("/nowhere:{path}:/bin");
        assert_eq!(run(b"bare", &search), 7);
        assert_eq!(run(format!("{path}/bare").as_bytes(), ""), 7);
        assert_eq!(run(b"true", &search), 0);
        assert_eq!(run(b"shut", &search), 255);
        assert_eq!(run(b"", &search), 255);
        assert_eq!(run(b"missing", &search), 255);
        std::fs::remove_dir_all(&directory).expect("to clear up");
    }

    #[test]
    fn the_search_takes_an_empty_directory_for_the_current_one() {
        let files = candidates(b"x", b":/a:").expect("some");
        let names: Vec<&[u8]> = files.iter().map(|f| f.to_bytes()).collect();
        assert_eq!(names, [&b"x"[..], b"/a/x", b"x"]);
        assert_eq!(candidates(&[b'x'; 256], b"/a"), Err(libc::ENAMETOOLONG));
        assert_eq!(candidates(b"", b"/a"), Err(libc::ENOENT));
    }
}
