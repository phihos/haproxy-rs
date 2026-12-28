use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::AtomicBool;

use super::*;

/// Counts what is allocated in a signal handler.
struct Counting;

static IN_HANDLER: AtomicUsize = AtomicUsize::new(0);
static TRACED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static WATCHED: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: everything goes to the system's allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if WATCHED.get() {
            IN_HANDLER.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: as the caller promises.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        // SAFETY: as the caller promises.
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[inline(never)]
fn spin_here(stop: &AtomicBool) {
    // Nothing allocates here, so what is counted is the handler's.
    WATCHED.set(true);
    while !stop.load(Ordering::Relaxed) {
        std::hint::spin_loop();
    }
    WATCHED.set(false);
}

#[test]
fn another_thread_is_walked_without_allocating() {
    let stop = AtomicBool::new(false);
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let stop = &stop;
        scope.spawn(move || {
            let registered = register();
            send.send(registered.handle()).unwrap();
            spin_here(stop);
        });
        let handle = receive.recv().unwrap();
        let mut names = Vec::new();
        for _ in 0..200 {
            let trace = handle.trace(Duration::from_secs(10));
            names = describe(&trace);
            TRACED.store(true, Ordering::Relaxed);
            if names.iter().any(|f| f.symbol.contains("spin_here")) && names.len() > 2 {
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        let all: Vec<&str> = names.iter().map(|f| f.symbol.as_str()).collect();
        assert!(all.iter().any(|s| s.contains("spin_here")), "{all:?}");
        assert!(all.len() > 2, "{all:?}");
    });
    assert_eq!(IN_HANDLER.load(Ordering::Relaxed), 0);
}

#[test]
fn the_own_thread_is_walked_and_a_gone_one_is_not() {
    let handle = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let registered = register();
                let names = describe(&registered.handle().trace(Duration::from_secs(10)));
                let all: Vec<&str> = names.iter().map(|f| f.symbol.as_str()).collect();
                assert!(
                    all.iter().any(|s| s.contains("the_own_thread_is_walked")),
                    "{all:?}"
                );
                assert!(!all[0].starts_with("<hap_net::stack::Handle"), "{all:?}");
                assert!(!all[0].starts_with("libc:syscall"), "{all:?}");
                registered.handle()
            })
            .join()
            .unwrap()
    });
    assert!(handle.trace(Duration::from_millis(100)).is_empty());
}

/// The frames a walk finds in a made up stack, from an instruction no object
/// has, which leaves the chain of frame pointers.
fn walked(words: &[u64], fp: u64, sp: u64) -> Vec<u64> {
    let low = words.as_ptr().expose_provenance() as u64;
    let stack = (low, low + 8 * words.len() as u64);
    let registers = Registers {
        pc: 0x1000,
        sp,
        fp,
        lr: 0x2000,
    };
    let mut cache = Cache::with_shared(modules::loaded().rules.clone());
    let mut found = Vec::new();
    walk(registers, stack, &mut cache, |address| {
        found.push(address);
        true
    });
    found
}

#[test]
fn a_damaged_chain_ends_the_walk() {
    let mut words = vec![0u64; 64];
    let low = words.as_ptr().expose_provenance() as u64;
    let at = |n: u64| low + 8 * n;
    // Two good frames, then one whose saved pointer is `bad`.
    for bad in [
        0,
        1,
        at(3),
        at(10),
        at(20),
        at(20) + 3,
        low - 8,
        at(64),
        at(63),
        u64::MAX,
        u64::MAX - 7,
    ] {
        words.fill(0);
        words[10] = at(20);
        words[11] = 0x1111;
        words[20] = bad;
        words[21] = 0x2222;
        let found = walked(&words, at(10), at(2));
        assert!(
            !found.is_empty() && found.len() <= DEPTH,
            "{bad:#x}: {found:x?}"
        );
    }
    // A chain which leads to itself, and addresses which are no code.
    words.fill(0);
    words[10] = at(10);
    words[11] = u64::MAX;
    assert!(walked(&words, at(10), at(2)).len() <= DEPTH);
    // A stack pointer outside of the stack: nothing is read.
    assert!(walked(&words, at(10), 8).len() <= 2);
    assert!(walked(&words, at(10), u64::MAX - 7).len() <= 2);
}

#[test]
fn random_stacks() {
    let mut words = vec![0u64; 256];
    let low = words.as_ptr().expose_provenance() as u64;
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let code = (register as *const ()).addr() as u64;
    for _ in 0..5000 {
        for word in &mut words {
            let r = next();
            *word = match r % 5 {
                0 => low + (r >> 8) % 2100,
                1 => code + (r >> 8) % 100_000,
                2 => u64::MAX - (r >> 8) % 32,
                3 => (r >> 8) % 32,
                _ => r,
            };
        }
        let registers = Registers {
            pc: code + next() % 100_000,
            sp: low + (next() % 260) * 8,
            fp: low + (next() % 260) * 8,
            lr: next(),
        };
        let mut cache = Cache::with_shared(modules::loaded().rules.clone());
        let mut count = 0;
        walk(registers, (low, low + 2048), &mut cache, |_| {
            count += 1;
            true
        });
        assert!(count <= DEPTH);
    }
}
