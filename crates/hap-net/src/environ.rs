//! The environment of a program which is run, in an order of the caller's.
//! `std` sorts the variables it is given, and the program sees the order.

use std::ffi::CString;
use std::os::unix::process::CommandExt;
use std::process::Command;

struct Array {
    /// What the pointers lead into.
    _strings: Vec<CString>,
    pointers: Vec<*const libc::c_char>,
}

// SAFETY: the pointers lead into the strings beside them, which nothing
// changes, and they are only read.
unsafe impl Send for Array {}
// SAFETY: the same.
unsafe impl Sync for Array {}

/// Has `command` run its program with `entries`, each `name=value`, as its
/// environment, in their order. `PATH` among them is where the program is
/// searched for. The command must not be given any variable of its own, which
/// would replace the whole list.
pub fn ordered_environment(command: &mut Command, entries: Vec<CString>) {
    let pointers = entries
        .iter()
        .map(|e| e.as_ptr())
        .chain([std::ptr::null()])
        .collect();
    let array = Array {
        _strings: entries,
        pointers,
    };
    let install = move || {
        // As a whole, so that the closure holds all of it.
        let array = &array;
        unsafe extern "C" {
            static mut environ: *const *const libc::c_char;
        }
        // SAFETY: the child of a `fork()` has one thread, and the array ends
        // in a null pointer and lives as long as the closure does.
        unsafe { environ = array.pointers.as_ptr() };
        Ok(())
    };
    // SAFETY: the closure only stores a pointer.
    unsafe { command.pre_exec(install) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_sees_the_order_given() {
        let mut command = Command::new("env");
        let entries = [&b"PATH=/usr/bin:/bin"[..], b"Z=1", b"A=2"];
        let entries = entries.iter().filter_map(|e| CString::new(*e).ok());
        ordered_environment(&mut command, entries.collect());
        let said = command.output().map(|o| o.stdout).unwrap_or_default();
        assert_eq!(said, b"PATH=/usr/bin:/bin\nZ=1\nA=2\n");
    }
}
