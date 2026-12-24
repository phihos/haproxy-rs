//! What the operating system knows about this process. The only place in the
//! binary that may need `unsafe`.

use std::ffi::CStr;
use std::os::unix::ffi::OsStringExt;

use nix::sched::{CpuSet, sched_getaffinity};
use nix::sys::utsname::uname;
use nix::unistd::Pid;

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

pub fn host_name() -> Vec<u8> {
    uname().map_or_else(|_| Vec::new(), |u| u.nodename().to_os_string().into_vec())
}

/// `sysname release version machine`, as the version output shows it.
pub fn system() -> Option<String> {
    let u = uname().ok()?;
    let parts = [u.sysname(), u.release(), u.version(), u.machine()];
    Some(parts.map(|p| p.to_string_lossy()).join(" "))
}

/// Number of CPUs this process may run on.
pub fn usable_cpus() -> usize {
    let allowed = sched_getaffinity(Pid::from_raw(0)).map(|set| {
        (0..CpuSet::count())
            .filter(|&i| set.is_set(i).unwrap_or(false))
            .count()
    });
    allowed.unwrap_or(1).max(1)
}
