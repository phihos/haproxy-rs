//! The call stacks of threads, for the dumps of a process.
//!
//! A thread is interrupted with `SIGURG` (C's `DEBUGSIG`) and walks its own
//! stack in the handler, which allocates nothing and takes no lock: the
//! addresses go to a place set aside when the thread was registered. The walk
//! follows the unwind tables of the loaded objects, so the program needs no
//! frame pointers, and it reads nothing outside of the thread's stack, however
//! damaged that is. Names are looked up afterwards, by who asked.
//! C: debug.c: ha_dump_backtrace, debug_handler; sym.c: resolve_sym_name

use std::cell::{Cell, UnsafeCell};
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, TryLockError};
use std::time::{Duration, Instant};

use framehop::{Cache, MustNotAllocateDuringUnwind};

mod modules;
mod symbols;

pub use symbols::{Frame, describe, has_symbols};

/// The most calls a trace has (`callers[100]`).
const DEPTH: usize = 100;

/// What a thread runs, noted by itself and read by anyone: its place and the
/// function which names it.
#[derive(Debug, Default)]
pub struct Running {
    task: AtomicUsize,
    name: AtomicPtr<()>,
}

/// The function a [`Running`] keeps.
pub type Name = fn() -> &'static str;

impl Running {
    /// The task at `task`, which `name` names, is under way.
    pub fn enter(&self, task: usize, name: Name) {
        self.task.store(task, Ordering::Relaxed);
        self.name.store(name as *mut (), Ordering::Release);
    }

    pub fn leave(&self) {
        self.name.store(std::ptr::null_mut(), Ordering::Release);
    }

    pub fn get(&self) -> Option<(usize, &'static str)> {
        let name = self.name.load(Ordering::Acquire);
        if name.is_null() {
            return None;
        }
        // SAFETY: what is not null was stored by `enter()` from a `Name`.
        let name = unsafe { std::mem::transmute::<*mut (), Name>(name) };
        Some((self.task.load(Ordering::Relaxed), name()))
    }
}

const IDLE: u32 = 0;
const REQUESTED: u32 = 1;
const WRITING: u32 = 2;
const DONE: u32 = 3;

/// What a registered thread shares with who asks for its calls.
struct Thread {
    tid: i32,
    /// The addresses its stack occupies.
    stack: (u64, u64),
    /// One asker at a time.
    asking: Mutex<()>,
    state: AtomicU32,
    count: AtomicUsize,
    frames: [AtomicU64; DEPTH],
    /// Used by the signal handler of the thread alone.
    cache: UnsafeCell<Cache<framehop::ArchNative, MustNotAllocateDuringUnwind>>,
}

// SAFETY: `cache` is only touched by the thread itself, in its signal handler,
// which the signal's mask keeps from running twice at once. All else is atomic
// or a lock.
unsafe impl Sync for Thread {}
// SAFETY: nothing in it belongs to the thread which made it.
unsafe impl Send for Thread {}

thread_local! {
    static OWN: Cell<*const Thread> = const { Cell::new(std::ptr::null()) };
}

/// The stack of the first thread, which has to be asked for while `/proc` can
/// still be read.
static FIRST_STACK: OnceLock<(u64, u64)> = OnceLock::new();

/// Reads what is needed of the loaded objects and installs the handler. To be
/// called on the first thread, before the process moves to its `chroot`;
/// every later call does nothing.
pub fn prepare() {
    static DONE_ONCE: std::sync::Once = std::sync::Once::new();
    DONE_ONCE.call_once(|| {
        if first_thread() {
            FIRST_STACK.get_or_init(own_stack);
        }
        modules::loaded();
        install();
    });
}

fn first_thread() -> bool {
    nix::unistd::gettid() == nix::unistd::getpid()
}

/// Where the calling thread's stack is, or nowhere.
fn own_stack() -> (u64, u64) {
    let mut attributes = std::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
    let mut low: *mut libc::c_void = std::ptr::null_mut();
    let mut size = 0;
    // SAFETY: pthread_getattr_np() initialises the attributes it is given,
    // which are read and destroyed only if it says so.
    unsafe {
        if libc::pthread_getattr_np(libc::pthread_self(), attributes.as_mut_ptr()) != 0 {
            return (0, 0);
        }
        let read = libc::pthread_attr_getstack(attributes.as_ptr(), &raw mut low, &raw mut size);
        libc::pthread_attr_destroy(attributes.as_mut_ptr());
        if read != 0 {
            return (0, 0);
        }
    }
    (low.addr() as u64, low.addr() as u64 + size as u64)
}

fn install() {
    // SAFETY: an all-zero `sigaction` is a value of the type, its mask is set
    // up by sigemptyset(), and the handler does only what a handler may.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        libc::sigemptyset(&raw mut action.sa_mask);
        libc::sigaction(libc::SIGURG, &raw const action, std::ptr::null_mut());
    }
}

/// The interrupted thread: its instruction, stack and frame pointers, and on
/// some machines the link register.
#[derive(Debug, Clone, Copy)]
struct Registers {
    pc: u64,
    sp: u64,
    fp: u64,
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    lr: u64,
}

/// `None` on a machine whose registers are not known here.
///
/// # Safety
/// `context` is the third argument of a signal handler.
unsafe fn registers(context: *const libc::c_void) -> Option<Registers> {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: as the caller promises.
        let context = unsafe { &*context.cast::<libc::ucontext_t>() };
        let of = |at: libc::c_int| context.uc_mcontext.gregs[at as usize] as u64;
        Some(Registers {
            pc: of(libc::REG_RIP),
            sp: of(libc::REG_RSP),
            fp: of(libc::REG_RBP),
            lr: 0,
        })
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: as the caller promises.
        let context = unsafe { &*context.cast::<libc::ucontext_t>() };
        let machine = &context.uc_mcontext;
        Some(Registers {
            pc: machine.pc,
            sp: machine.sp,
            fp: machine.regs[29],
            lr: machine.regs[30],
        })
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = context;
        None
    }
}

extern "C" fn handler(_: libc::c_int, _: *mut libc::siginfo_t, context: *mut libc::c_void) {
    let thread = OWN.get();
    if thread.is_null() {
        return;
    }
    // SAFETY: the pointer is set while the registration keeps the value alive,
    // and cleared before it lets go.
    let thread = unsafe { &*thread };
    if thread
        .state
        .compare_exchange(REQUESTED, WRITING, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    // SAFETY: the errno of the calling thread, which is put back, so that what
    // was interrupted does not see another one.
    let errno = unsafe { *libc::__errno_location() };
    // SAFETY: `context` is what the kernel has handed to this handler.
    if let Some(registers) = unsafe { registers(context) } {
        // SAFETY: only this handler of this thread uses the cache.
        let cache = unsafe { &mut *thread.cache.get() };
        let mut count = 0;
        walk(registers, thread.stack, cache, |address| {
            if let Some(slot) = thread.frames.get(count) {
                slot.store(address, Ordering::Relaxed);
                count += 1;
            }
            count < DEPTH
        });
        thread.count.store(count, Ordering::Relaxed);
    }
    // SAFETY: as above.
    unsafe {
        *libc::__errno_location() = errno;
    }
    thread.state.store(DONE, Ordering::Release);
}

/// Hands `found` the address each call of the thread is at, the innermost
/// first, until it says to stop. Of memory only `stack` is read, and only from
/// the stack pointer up.
fn walk(
    registers: Registers,
    stack: (u64, u64),
    cache: &mut Cache<framehop::ArchNative, MustNotAllocateDuringUnwind>,
    mut found: impl FnMut(u64) -> bool,
) {
    let (low, high) = stack;
    let bottom = registers.sp.max(low);
    // A stack pointer which is not in the stack leaves nothing to read.
    let inside = registers.sp >= low && registers.sp < high;
    let mut read = |address: u64| {
        if !inside || !address.is_multiple_of(8) || address < bottom || address >= high - 7 {
            return Err(());
        }
        // SAFETY: the address is aligned and lies between the stack pointer
        // and the end of the thread's stack, which is all mapped.
        Ok(unsafe { std::ptr::read_volatile(std::ptr::with_exposed_provenance(address as usize)) })
    };
    #[cfg(target_arch = "x86_64")]
    let unwind = framehop::UnwindRegsNative::new(registers.pc, registers.sp, registers.fp);
    #[cfg(target_arch = "aarch64")]
    let unwind = framehop::UnwindRegsNative::new(registers.lr, registers.sp, registers.fp);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let unwinder = &modules::loaded().unwinder;
        let mut frames = unwinder.iter_frames(registers.pc, unwind, cache, &mut read);
        let mut left = DEPTH;
        while left > 0
            && let Ok(Some(frame)) = frames.next()
        {
            left -= 1;
            if !found(frame.address()) {
                break;
            }
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (cache, &mut read);
        found(registers.pc);
    }
}

/// The calling thread can be asked for its calls while this lives.
pub struct Registered(Arc<Thread>);

/// Who may ask a thread for its calls.
#[derive(Clone)]
pub struct Handle(Arc<Thread>);

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Handle({})", self.0.tid)
    }
}

/// Registers the calling thread, which does this once.
pub fn register() -> Registered {
    prepare();
    let stack = match FIRST_STACK.get() {
        Some(&stack) if first_thread() => stack,
        _ => own_stack(),
    };
    let thread = Arc::new(Thread {
        tid: nix::unistd::gettid().as_raw(),
        stack,
        asking: Mutex::new(()),
        state: AtomicU32::new(IDLE),
        count: AtomicUsize::new(0),
        frames: std::array::from_fn(|_| AtomicU64::new(0)),
        cache: UnsafeCell::new(Cache::with_shared(modules::loaded().rules.clone())),
    });
    OWN.set(Arc::as_ptr(&thread));
    // The process may have been started with the signal blocked.
    let mut set = nix::sys::signal::SigSet::empty();
    set.add(nix::sys::signal::Signal::SIGURG);
    let _ = set.thread_unblock();
    Registered(thread)
}

impl Registered {
    pub fn handle(&self) -> Handle {
        Handle(self.0.clone())
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        if OWN.get() == Arc::as_ptr(&self.0) {
            OWN.set(std::ptr::null());
        }
    }
}

impl Handle {
    /// The calls the thread is in, the innermost first; the calling thread may
    /// ask for its own. Nothing if it does not answer within `patience`.
    pub fn trace(&self, patience: Duration) -> Vec<u64> {
        let thread = &*self.0;
        let limit = Instant::now() + patience;
        let _asking = loop {
            match thread.asking.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) if Instant::now() < limit => {
                    std::thread::sleep(Duration::from_micros(100));
                }
                Err(TryLockError::WouldBlock) => return Vec::new(),
            }
        };
        // One who gave up may have left a walk under way.
        while thread.state.load(Ordering::Acquire) == WRITING {
            if Instant::now() >= limit {
                return Vec::new();
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        thread.count.store(0, Ordering::Relaxed);
        thread.state.store(REQUESTED, Ordering::Release);
        // SAFETY: tgkill() takes three numbers; a thread which is gone is an
        // error.
        let sent =
            unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), thread.tid, libc::SIGURG) };
        let mut tries = 0u32;
        loop {
            match thread.state.load(Ordering::Acquire) {
                DONE => break,
                state if sent != 0 || Instant::now() >= limit => {
                    // Taken back, unless the walk has begun: that one ends.
                    if state == WRITING && Instant::now() < limit + patience {
                        std::thread::yield_now();
                        continue;
                    }
                    let _ = thread.state.compare_exchange(
                        state,
                        IDLE,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                    return Vec::new();
                }
                _ => {}
            }
            tries = tries.wrapping_add(1);
            if tries < 100 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_micros(100));
            }
        }
        let count = thread.count.load(Ordering::Relaxed).min(DEPTH);
        let frames = thread.frames[..count]
            .iter()
            .map(|frame| frame.load(Ordering::Relaxed))
            .collect();
        thread.state.store(IDLE, Ordering::Release);
        frames
    }
}

#[cfg(test)]
mod tests;
