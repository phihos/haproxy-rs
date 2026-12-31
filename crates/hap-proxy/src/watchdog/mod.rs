//! The lockup detection: a thread of its own looks at the processor time each
//! runtime thread has used. Every `warn-blocked-traffic-after` of it is a
//! tick, at which the thread must have gone on since the one before. One which
//! has not is warned about, and after a second of it the process ends.
//!
//! A runtime thread pays for this with a counter its connections move when
//! they are polled; a thread all of whose work is elsewhere shows that it goes
//! on by running the empty task each tick leaves it.
//! C: wdt.c: wdt_handler; debug.c: ha_stuck_warning, ha_panic

use std::cell::OnceCell;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use hap_net::stack::{self, Running};
use nix::time::{ClockId, clock_gettime};
use parking_lot::Mutex;
use tokio::runtime::Handle;

use crate::runtime::Shared;

mod report;
mod ticks;

pub(crate) use report::{blocked_warnings, panic_now, threads_text};
use ticks::{Tick, Ticks};

/// What a thread says of itself. It alone writes, so no update needs more than
/// a load and a store.
#[derive(Debug, Default)]
struct Slot {
    /// The stream the thread is at, or 0.
    stream: std::sync::atomic::AtomicUsize,
    /// The thread's place among all threads, from 0.
    index: usize,
    /// Polls of its connections.
    polls: AtomicU32,
    /// The task polled last, and whether another one was before it.
    last: std::sync::atomic::AtomicUsize,
    crowded: AtomicBool,
    /// The last probe it has run.
    probed: AtomicU32,
    /// The code under way says that it knows it takes long (`~TH_FL_STUCK`).
    excused: AtomicBool,
    /// It is in work which we are slower at than C, see [`Ticks::grace`].
    graced: AtomicBool,
    /// Streams it has.
    streams: AtomicU32,
    /// [`Lua`] which runs on it, and whether that is the shared state.
    lua: AtomicU8,
    lua_shared: AtomicBool,
    /// It is at what C does a buffer at a time, see [`InPieces`].
    pieces: AtomicBool,
    /// A command of the command line keeps it: 2 for one of `debug.c`'s list.
    command: AtomicU8,
    /// It waits for events.
    parked: AtomicBool,
    /// What it had run when it was last seen to wait or to have gone on: the
    /// watching thread writes this, the thread itself would pay a system call.
    seen: AtomicU64,
    /// Blocked for a second.
    stuck: AtomicBool,
    /// The task it is at.
    running: Running,
    /// The calls of its script are wanted, and what they are.
    ask_script: AtomicBool,
    script: Mutex<Option<String>>,
}

/// Whether a dump waits for the calls of the script the calling thread runs.
pub fn traceback_wanted() -> bool {
    own(|slot| slot.ask_script.load(Ordering::Relaxed)).unwrap_or(false)
}

/// The calls of that script.
pub fn traceback(lines: Vec<u8>) {
    own(|slot| {
        slot.ask_script.store(false, Ordering::Relaxed);
        *slot.script.lock() = Some(String::from_utf8_lossy(&lines).into_owned());
    });
}

/// The calling thread waits for events from here on.
pub(crate) fn parked() {
    own(|slot| slot.parked.store(true, Ordering::Relaxed));
}

/// It has woken up.
pub(crate) fn unparked() {
    own(|slot| {
        slot.parked.store(false, Ordering::Relaxed);
        slot.stuck.store(false, Ordering::Relaxed);
    });
}

thread_local! {
    static OWN: OnceCell<Arc<Slot>> = const { OnceCell::new() };
}

fn own<T>(with: impl FnOnce(&Slot) -> T) -> Option<T> {
    OWN.with(|own| own.get().map(|slot| with(slot)))
}

fn add(counter: &AtomicU32, by: u32) {
    let now = counter.load(Ordering::Relaxed);
    counter.store(now.wrapping_add(by), Ordering::Relaxed);
}

/// How often the connections of the calling thread have been polled.
pub(crate) fn polls() -> u32 {
    own(|slot| slot.polls.load(Ordering::Relaxed)).unwrap_or(0)
}

/// Whether another task of the calling thread's connections was polled before
/// the one which runs, since that one was polled before.
pub(crate) fn among_others() -> bool {
    own(|slot| slot.crowded.load(Ordering::Relaxed)).unwrap_or(false)
}

/// One watched thread.
#[derive(Debug)]
struct Watched {
    /// The kernel's number of it.
    tid: i32,
    runtime: Handle,
    slot: Arc<Slot>,
    /// Asks it for its calls.
    stack: stack::Handle,
    ticks: Ticks,
    /// The number of polls at the last tick, and of the probe sent then.
    polls: u32,
    probe: u32,
    /// The wake-ups and polls at the last look.
    moved: (u32, u32),
}

/// The threads being watched.
#[derive(Debug, Default)]
pub(crate) struct Watch {
    threads: Mutex<Vec<Watched>>,
}

/// Ends the watch over the calling thread when dropped.
pub(crate) struct Watching(Arc<Shared>, i32, #[allow(dead_code)] stack::Registered);

impl Drop for Watching {
    fn drop(&mut self) {
        self.0.watch.threads.lock().retain(|w| w.tid != self.1);
    }
}

/// How long the thread `tid` has run, in nanoseconds, from the clock Linux
/// keeps for it (`CPUCLOCK_SCHED` of one thread), which needs no `/proc`.
pub(crate) fn cpu_nanos(tid: i32) -> u64 {
    let clock = ClockId::from_raw((!tid << 3) | 6);
    clock_gettime(clock).map_or(0, |time| {
        time.tv_sec().unsigned_abs() * 1_000_000_000 + time.tv_nsec().unsigned_abs()
    })
}

/// Starts the thread which watches. To be called before the other threads are:
/// once they all run, a process which may not fork cannot make one either.
/// `entering` gives it on its own thread what a thread which serves gets: C has
/// no such thread, so it is to differ from none of them.
pub(crate) fn start(shared: &Arc<Shared>, entering: impl FnOnce() + Send + 'static) {
    let every = warn_every(shared);
    let watched = Arc::downgrade(shared);
    let spawned = std::thread::Builder::new()
        .name("haproxy-wdt".to_owned())
        .spawn(move || {
            entering();
            run(&watched, every);
        });
    if spawned.is_err() {
        let _ = nix::unistd::write(
            std::io::stderr(),
            format!(
                "[WARNING]  ({}) : Failed to setup watchdog timer for thread 0, \
                 disabling lockup detection.\n",
                std::process::id()
            )
            .as_bytes(),
        );
    }
}

/// `warn-blocked-traffic-after`, in nanoseconds.
fn warn_every(shared: &Shared) -> u64 {
    u64::from(shared.global.no_effect.warn_blocked_ms.max(1)) * 1_000_000
}

/// Watches the calling thread, which has the runtime it is in, from now on.
pub(crate) fn watch(shared: &Arc<Shared>, index: usize) -> Watching {
    let slot = Arc::new(Slot {
        index,
        ..Slot::default()
    });
    // Each thread is watched once in its life.
    OWN.with(|own| drop(own.set(slot.clone())));
    let tid = nix::unistd::gettid().as_raw();
    let every = warn_every(shared);
    let registered = stack::register();
    shared.watch.threads.lock().push(Watched {
        tid,
        runtime: Handle::current(),
        slot,
        stack: registered.handle(),
        ticks: Ticks::new(every, cpu_nanos(tid)),
        polls: 0,
        probe: 0,
        moved: (0, 0),
    });
    Watching(shared.clone(), tid, registered)
}

/// The least time between two looks while no thread has run.
const RESTING: u64 = 10_000_000;

/// The least time between two looks.
const SOONEST: u64 = 1_000_000;

fn run(shared: &Weak<Shared>, every: u64) {
    loop {
        let Some(shared) = shared.upgrade() else {
            return;
        };
        let mut pause = every.max(RESTING);
        let mut due = Vec::new();
        {
            let mut threads = shared.watch.threads.lock();
            for watched in threads.iter_mut() {
                let ran = cpu_nanos(watched.tid);
                seen(&shared, watched, ran);
                if let Some(left) = watched.ticks.running(ran) {
                    pause = pause.min(left.max(SOONEST));
                }
                if let Some(warning) = look(watched, ran) {
                    due.push(warning);
                }
            }
        }
        // Written without the lock: who reads standard error may be slow.
        for (slot, tick) in due {
            match tick {
                Tick::Warn { since, now, .. } => {
                    report::warn(&shared, &slot, since, now);
                }
                Tick::Panic { since } => report::panic_now(&shared, slot.index, Some(since)),
                Tick::Nothing => {}
            }
        }
        drop(shared);
        std::thread::sleep(Duration::from_nanos(pause));
    }
}

/// Notes what a thread which waits, or has gone on since the last look, has
/// run: `poll=` of a dump, late by one look at most.
fn seen(shared: &Shared, watched: &mut Watched, ran: u64) {
    let slot = &watched.slot;
    let wakes = shared.activity.get(slot.index);
    let moved = (
        wakes.map_or(0, |a| a.loops.load(Ordering::Relaxed)),
        slot.polls.load(Ordering::Relaxed),
    );
    if slot.parked.load(Ordering::Relaxed) || moved != watched.moved {
        watched.moved = moved;
        slot.seen.store(ran, Ordering::Relaxed);
    }
}

/// What is due for a thread which has run for `ran` so far.
fn look(watched: &mut Watched, ran: u64) -> Option<(Arc<Slot>, Tick)> {
    if !watched.ticks.due(ran) {
        return None;
    }
    let slot = &watched.slot;
    let polls = slot.polls.load(Ordering::Relaxed);
    let answered = slot.probed.load(Ordering::Relaxed) == watched.probe;
    // Without a probe under way there is nothing it can have failed to do.
    let pieces = slot.pieces.load(Ordering::Relaxed);
    let alive = watched.probe == 0 || answered || pieces || polls != watched.polls;
    watched.polls = polls;
    if alive && (watched.probe == 0 || answered) {
        watched.probe = watched.probe.wrapping_add(1).max(1);
        let (slot, probe) = (slot.clone(), watched.probe);
        drop(watched.runtime.spawn(async move {
            slot.probed.store(probe, Ordering::Relaxed);
        }));
    }
    let excused = slot.excused.swap(false, Ordering::Relaxed);
    if slot.graced.swap(false, Ordering::Relaxed) {
        watched.ticks.grace(ran);
    }
    let tick = watched.ticks.at(ran, alive, excused);
    slot.stuck.store(watched.ticks.stuck(), Ordering::Relaxed);
    match tick {
        Tick::Nothing => None,
        tick => Some((watched.slot.clone(), tick)),
    }
}

/// A task whose polls show that its thread goes on.
pub(crate) struct Moving<F> {
    slot: Option<Arc<Slot>>,
    /// Its place in the run queue, where `rq-load` asks for that.
    queue: Option<crate::h2::load::Runnable>,
    task: Pin<Box<F>>,
}

/// Counts the polls of `task`, which stays on the calling thread.
pub(crate) fn watched<F: Future>(task: F) -> Moving<F> {
    watched_in_place(|| task)
}

/// [`watched`] for a large future: what `make` returns is written where it is
/// going to stay. That spares two copies of the whole of it where `make`
/// returns an `async` block, which only stores what it has taken along: the
/// future of an `async fn` is still made elsewhere and moved.
#[inline(always)]
pub(crate) fn watched_in_place<F: Future>(make: impl FnOnce() -> F) -> Moving<F> {
    let slot = Box::new_uninit();
    Moving {
        slot: OWN.with(|own| own.get().cloned()),
        queue: crate::h2::load::runnable(),
        task: Box::into_pin(Box::write(slot, make())),
    }
}

impl<F: Future> Future for Moving<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<F::Output> {
        let this = &mut *self;
        let _turn = crate::clock::turn();
        if let Some(slot) = &this.slot {
            add(&slot.polls, 1);
            let task = std::ptr::from_ref::<F>(&this.task).addr();
            slot.running.enter(task, std::any::type_name::<F>);
            slot.crowded
                .store(slot.last.load(Ordering::Relaxed) != task, Ordering::Relaxed);
            slot.last.store(task, Ordering::Relaxed);
        }
        let done = match &this.queue {
            Some(queue) => {
                let waker = queue.running(context.waker());
                this.task.as_mut().poll(&mut Context::from_waker(&waker))
            }
            None => this.task.as_mut().poll(context),
        };
        if let Some(slot) = &this.slot {
            slot.running.leave();
        }
        done
    }
}

/// Notes the stream whose task the calling thread runs from now on, by
/// what [`super::stream::registry`] knows it by, and returns the one before.
#[inline]
pub(crate) fn at_stream(stream: usize) -> usize {
    own(|slot| {
        let before = slot.stream.load(Ordering::Relaxed);
        slot.stream.store(stream, Ordering::Relaxed);
        before
    })
    .unwrap_or(0)
}

/// A stream of the calling thread, for as long as this lives.
pub(crate) struct Stream(());

impl Stream {
    pub(crate) fn new() -> Stream {
        own(|slot| add(&slot.streams, 1));
        Stream(())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        own(|slot| add(&slot.streams, u32::MAX));
    }
}

/// Who runs a script, as far as a warning tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Lua {
    Other = 1,
    /// A rule, a fetch or a converter of a stream.
    Stream,
    Task,
}

/// A script's state is in use on the calling thread for as long as this lives.
pub(crate) struct Script {
    before: (u8, bool),
}

impl Script {
    pub(crate) fn new(shared_state: bool) -> Script {
        let before = own(|slot| {
            let before = (
                slot.lua.load(Ordering::Relaxed),
                slot.lua_shared.load(Ordering::Relaxed),
            );
            slot.lua.store(Lua::Other as u8, Ordering::Relaxed);
            slot.lua_shared.store(shared_state, Ordering::Relaxed);
            before
        });
        Script {
            before: before.unwrap_or_default(),
        }
    }

    pub(crate) fn run_by(&self, who: Lua) {
        own(|slot| slot.lua.store(who as u8, Ordering::Relaxed));
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        own(|slot| {
            slot.lua.store(self.before.0, Ordering::Relaxed);
            slot.lua_shared.store(self.before.1, Ordering::Relaxed);
        });
    }
}

/// What is under way on the calling thread while this lives is computed here in
/// one piece where C gives the scheduler its turn after every buffer of it: it
/// is not what keeps a thread from going on.
pub(crate) struct InPieces(());

impl InPieces {
    pub(crate) fn new() -> InPieces {
        own(|slot| slot.pieces.store(true, Ordering::Relaxed));
        InPieces(())
    }
}

impl Drop for InPieces {
    fn drop(&mut self) {
        own(|slot| {
            slot.pieces.store(false, Ordering::Relaxed);
            add(&slot.polls, 1);
        });
    }
}

/// What runs on the calling thread says that it is known to take long.
pub(crate) fn excuse() {
    own(|slot| slot.excused.store(true, Ordering::Relaxed));
}

/// A walk, a library function or a collection of a script says that it is still going: it ends by itself,
/// and takes us longer than C, which would not have come to the second.
pub(crate) fn still_working() {
    own(|slot| slot.graced.store(true, Ordering::Relaxed));
}

/// A command of the command line keeps the calling thread while this lives.
pub(crate) struct Command(());

impl Command {
    /// For the command of `words`.
    pub(crate) fn new(words: &[&str]) -> Command {
        // 1 for one of no list which is known, else two more than the list's
        // place in the table.
        let code = crate::cli::registered::list_of(words)
            .and_then(|at| u8::try_from(at + 2).ok())
            .unwrap_or(1);
        own(|slot| slot.command.store(code, Ordering::Relaxed));
        Command(())
    }
}

impl Drop for Command {
    fn drop(&mut self) {
        own(|slot| slot.command.store(0, Ordering::Relaxed));
    }
}
