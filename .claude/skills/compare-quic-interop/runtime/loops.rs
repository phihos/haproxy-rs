// What a haproxy does between two looks for events, ours or the reference: preloaded, it writes a line a loop to
// $SHIM/loop.PID - when it went to sleep and woke (us), events, timeout, and the UDP bytes sent since the loop before,
// by descriptor. Both haproxy chroot before their loops, so the file is opened at load: $SHIM must exist.
//     rustc -O --edition 2021 --crate-type cdylib -o loops.so loops.rs
//     LD_PRELOAD=$PWD/loops.so SHIM=/dev/shm/mine haproxy -f x.cfg -db
// Wall time: on a loaded machine a loop is long because the process was not run.
use std::ffi::c_void;
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

extern "C" {
    fn dlsym(handle: *const c_void, name: *const u8) -> *const c_void;
    fn getpid() -> i32;
    fn clock_gettime(clock: i32, time: *mut [i64; 2]) -> i32;
}

static OUT: OnceLock<std::fs::File> = OnceLock::new();
static LOG: Mutex<(String, String)> = Mutex::new((String::new(), String::new()));
static WAIT: AtomicUsize = AtomicUsize::new(0);
static SEND: AtomicUsize = AtomicUsize::new(0);

extern "C" fn init() {
    if let Ok(dir) = std::env::var("SHIM") {
        let path = format!("{dir}/loop.{}", unsafe { getpid() });
        if let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = OUT.set(file);
        }
    }
}

#[used]
#[link_section = ".init_array"]
static INIT: extern "C" fn() = init;

fn real(kept: &AtomicUsize, name: &[u8]) -> usize {
    let mut f = kept.load(Ordering::Relaxed);
    if f == 0 {
        // RTLD_NEXT
        f = unsafe { dlsym(-1isize as *const c_void, name.as_ptr()) } as usize;
        kept.store(f, Ordering::Relaxed);
    }
    f
}

fn micros() -> i64 {
    let mut t = [0; 2];
    unsafe { clock_gettime(1, &mut t) };
    t[0] * 1_000_000 + t[1] / 1000
}

#[no_mangle]
pub extern "C" fn sendmsg(fd: i32, message: *const c_void, flags: i32) -> isize {
    type Send = extern "C" fn(i32, *const c_void, i32) -> isize;
    let next: Send = unsafe { std::mem::transmute(real(&SEND, b"sendmsg\0")) };
    let n = next(fd, message, flags);
    if n > 0 {
        let _ = write!(LOG.lock().unwrap().1, " {fd}:{n}");
    }
    n
}

#[no_mangle]
pub extern "C" fn epoll_wait(poll: i32, events: *mut c_void, most: i32, timeout: i32) -> i32 {
    type Wait = extern "C" fn(i32, *mut c_void, i32, i32) -> i32;
    let next: Wait = unsafe { std::mem::transmute(real(&WAIT, b"epoll_wait\0")) };
    let before = micros();
    let n = next(poll, events, most, timeout);
    let after = micros();
    let mut log = LOG.lock().unwrap();
    let (lines, sent) = &mut *log;
    let _ = writeln!(lines, "{before} {after} {n} {timeout}{sent}");
    sent.clear();
    if lines.len() > 4000 {
        if let Some(mut out) = OUT.get() {
            let _ = out.write_all(lines.as_bytes());
        }
        lines.clear();
    }
    n
}
