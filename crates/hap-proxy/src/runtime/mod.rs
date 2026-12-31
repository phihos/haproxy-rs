//! Threads, the state they share and the process's end.
//!
//! Each HAProxy thread is an OS thread with its own current-thread tokio
//! `LocalRuntime`; a connection is a task of the thread that accepted
//! it. The main thread waits for signals.
//! C: haproxy.c: run_poll_loop, proxy.c: soft_stop

pub mod control;
pub mod counters;
mod once;
mod shared;
pub mod shm_stats;
mod signals;
pub(crate) mod timer;

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io::PipeReader;
use std::marker::PhantomData;
use std::num::NonZeroI32;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use hap_net::Receiver;
use nix::fcntl::{FcntlArg, fcntl};
use tokio::task::spawn_local;

pub(crate) use once::{at_once, discard_arrived};
pub(crate) use shared::NO_CONNECTION;
pub use shared::{ListenerState, ProxyState, Shared, Status, ThreadInfo, Totals, is_untrusted};

use signals::Event;
pub(crate) use signals::Signals;
pub use signals::block_signals;

use crate::filters;
use crate::listener::{self, Inbox, Queues, Socket};

/// What the process is doing. Paused listeners are not a state of the
/// process: see [`control::pause_all`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Running,
    /// `SIGUSR1` with `grace`: stopping, though everything still serves.
    Grace,
    /// No new connections; the process ends with the last one.
    Stopping,
    /// `hard-stop-after`: every stream is ended.
    HardStop,
}

/// Whether the calling thread was told to stop hard, and who waits for that.
/// Every stream does, so a place costs no allocation and no lock.
#[derive(Default)]
struct HardStop {
    stopped: bool,
    waiting: Vec<Option<Waker>>,
    free: Vec<usize>,
}

/// Completes once the calling thread is told to stop hard, when every stream
/// of it is to end.
pub(crate) fn hard_stopped() -> HardStopped {
    HardStopped {
        place: None,
        of_its_thread: PhantomData,
    }
}

/// See [`hard_stopped`].
pub(crate) struct HardStopped {
    place: Option<usize>,
    /// The place is one of the thread which first polled it.
    of_its_thread: PhantomData<*const ()>,
}

impl Future for HardStopped {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        HARD_STOP.with_borrow_mut(|stop| {
            if stop.stopped {
                return Poll::Ready(());
            }
            let place = match self.place {
                Some(place) => place,
                None => {
                    let place = stop.free.pop().unwrap_or_else(|| {
                        stop.waiting.push(None);
                        stop.waiting.len() - 1
                    });
                    self.place = Some(place);
                    place
                }
            };
            let waker = &mut stop.waiting[place];
            if !waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                *waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
    }
}

impl Drop for HardStopped {
    fn drop(&mut self) {
        let Some(place) = self.place else {
            return;
        };
        // The list goes before the last tasks of an ending thread do.
        let _ = HARD_STOP.try_with(|stop| {
            let mut stop = stop.borrow_mut();
            stop.waiting[place] = None;
            stop.free.push(place);
        });
    }
}

fn stop_hard() {
    // Woken outside the borrow: a waker may run what drops a waiter.
    let waiting: Vec<Waker> = HARD_STOP.with_borrow_mut(|stop| {
        stop.stopped = true;
        stop.waiting.iter().flatten().cloned().collect()
    });
    waiting.into_iter().for_each(Waker::wake);
}

thread_local! {
    static HARD_STOP: RefCell<HardStop> = Default::default();
    static SEED: Cell<u64> = const { Cell::new(0x9e37_79b9_7f4a_7c15) };
    static CURRENT: Cell<ThreadInfo> = const { Cell::new(ThreadInfo { index: 0, group: 0 }) };
}

/// Keeps the process's slot of `shm-stats-file` until it is told to stop,
/// which C does already during `grace`.
async fn shm_heartbeat(shared: Arc<Shared>) {
    while !shared.stopping() {
        match shm_stats::heartbeat() {
            Some(true) => crate::runtime::timer::sleep(Duration::from_secs(1)).await,
            Some(false) => {
                let text = b"shm_stats_file: heartbeat for the current process slot already \
                             expired, it is not safe to use it anymore\n";
                crate::usermsgs::say("WARNING", b"", text, shared.quiet);
                return;
            }
            None => return,
        }
    }
}

/// Where the calling thread is, for what has no connection to ask.
pub(crate) fn current_thread() -> ThreadInfo {
    CURRENT.get()
}

/// Seeds the calling thread's [`random`].
pub fn seed(value: u64) {
    SEED.set(value | 1);
}

/// 32 random bits (xorshift).
pub fn random() -> u32 {
    let mut x = SEED.get();
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    SEED.set(x);
    (x >> 16) as u32
}

/// The threads that serve.
pub(crate) struct Running {
    handles: Vec<thread::JoinHandle<()>>,
    /// Closed at the other end once every thread is gone.
    ended: PipeReader,
}

#[cfg(test)]
impl Running {
    /// Waits for every thread to end. False if `limit` passes first.
    pub(crate) fn wait(self, limit: Duration) -> bool {
        let until = Instant::now() + limit;
        while !self.handles.iter().all(thread::JoinHandle::is_finished) {
            if Instant::now() > until {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        self.handles.into_iter().all(|handle| handle.join().is_ok())
    }
}

/// Gives the process a table of descriptors with room for the first
/// connections. Once there are threads, Linux takes some ten milliseconds to
/// make it larger, and the call which needs the room waits: an `accept` or a
/// `socket` at 64 descriptors, then at 128.
pub(crate) fn grow_descriptor_table() {
    let out = std::io::stdout();
    // The limit on descriptors may be lower than the first.
    for at in [1023, 255, 127] {
        if let Ok(copy) = fcntl(&out, FcntlArg::F_DUPFD_CLOEXEC(at)) {
            let _ = nix::unistd::close(copy);
            return;
        }
    }
}

/// Takes the signals until the process is to end: the threads have ended
/// after a soft stop, or a hard stop has not ended all.
pub(crate) fn supervise(shared: &Arc<Shared>, running: Running, signals: &Signals) {
    /// What the time `due` is for.
    enum Timer {
        Grace,
        HardStop,
        Resisted,
    }
    let mut timer: Option<(Instant, Timer)> = None;
    let hard_stop_after = |shared: &Shared| {
        let limit = crate::server::millis(shared.global.hard_stop_after_ms)?;
        Some((Instant::now() + limit, Timer::HardStop))
    };
    // A second `SIGUSR1` finds no handler.
    let mut stopping = false;
    loop {
        let due = timer.as_ref().map(|(due, _)| *due);
        match signals.wait(&running.ended, due) {
            Event::SoftStop if !stopping => {
                stopping = true;
                timer = match control::soft_stop(shared) {
                    Some(grace) => Some((Instant::now() + grace, Timer::Grace)),
                    None => hard_stop_after(shared),
                };
            }
            Event::SoftStop => {}
            Event::Pause => {
                if !control::pause_all(shared) {
                    control::refused_pause(shared);
                    if !stopping {
                        stopping = true;
                        timer = match control::soft_stop(shared) {
                            Some(grace) => Some((Instant::now() + grace, Timer::Grace)),
                            None => hard_stop_after(shared),
                        };
                    }
                }
            }
            Event::Resume => control::resume_all(shared),
            Event::Dump => control::dump_state(shared),
            Event::Child => crate::checks::reap::reap(),
            Event::Due => {
                timer = match timer.map(|(_, timer)| timer) {
                    Some(Timer::Grace) => {
                        control::grace_expired(shared);
                        hard_stop_after(shared)
                    }
                    Some(Timer::HardStop) => {
                        control::hard_stop(shared);
                        Some((Instant::now() + Duration::from_secs(1), Timer::Resisted))
                    }
                    Some(Timer::Resisted) => {
                        control::resisted(shared);
                        return;
                    }
                    None => None,
                };
            }
            Event::Ended => break,
        }
    }
    for handle in running.handles {
        let _ = handle.join();
    }
}

/// Starts one thread per place, each accepting on every socket it is to,
/// all through the one descriptor of it.
pub(crate) fn start(
    shared: &Arc<Shared>,
    places: &[ThreadInfo],
    sockets: Vec<(Socket, Receiver)>,
    on_thread_start: Arc<dyn Fn(usize) + Send + Sync>,
) -> std::io::Result<Running> {
    let mut handles = Vec::new();
    let (ended, alive) = std::io::pipe()?;
    let alive = Arc::new(alive);
    let all: Arc<[ThreadInfo]> = places.into();
    let (queues, inboxes) = listener::queues(places.len());
    let entering = on_thread_start.clone();
    // With the processors of thread 1, as the process itself has.
    crate::watchdog::start(shared, move || entering(0));
    if !hap_sample::expr::tcp_info_asked() {
        hap_net::leave_tcp_info_unasked();
    }
    for (&place, inbox) in places.iter().zip(inboxes) {
        let mut own = Vec::new();
        for (socket, receiver) in sockets
            .iter()
            .filter(|(socket, _)| socket.threads.get(place.index) != Some(&false))
        {
            own.push((socket.clone(), receiver.share()));
        }
        let shared = shared.clone();
        let on_thread_start = on_thread_start.clone();
        let alive = alive.clone();
        let (all, queues) = (all.clone(), queues.clone());
        let builder = thread::Builder::new().name(format!("haproxy-{}", place.index + 1));
        handles.push(builder.spawn(move || {
            on_thread_start(place.index);
            CURRENT.set(place);
            hap_sample::pattern::start_cache(shared.global.tune.pattern_cache_size);
            seed(shared.seed ^ (place.index as u64 + 1).wrapping_mul(0x2545_f491_4f6c_dd1d));
            run_thread(shared, place, all, queues, inbox, own);
            drop(alive);
        })?);
    }
    Ok(Running { handles, ended })
}

/// `busy-polling`: the thread asks for events again at once instead of
/// sleeping until there are some, so the hooks of a sleeping thread are not
/// run: the loops and the idle share are counted here instead, by whether a
/// connection was served since the last look. It ends with the thread's other
/// tasks.
async fn busy_poll(shared: Arc<Shared>, index: usize) {
    let mut seen = crate::watchdog::polls();
    loop {
        filters::load::sleeping();
        tokio::task::yield_now().await;
        let polls = crate::watchdog::polls();
        if polls != seen {
            seen = polls;
            if let Some(activity) = shared.activity.get(index) {
                activity
                    .loops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            continue;
        }
        filters::load::woken();
        if let Some((_, idle)) = shared.idle.get(index) {
            let now = filters::load::idle_percent();
            idle.store(now, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// The most tasks of one turn, whatever the tuning says.
const LONGEST_TURN: u32 = 1000;

/// How many tasks a thread runs before it asks for events again
/// (`tune.runqueue-depth`, C: `RUNQUEUE_DEPTH`), and how many events it takes
/// at once (`tune.maxpollevents`, C: `MAX_POLL_EVENTS`). The longer the turn,
/// the more messages for one peer go out while it is still awake. A value of
/// zero or less is the default, as in C. The turn has an end at 1000 tasks: one
/// which queues itself again is run that often before a socket is looked at
/// (C runs a task once a turn).
fn turn_limits(depth: Option<NonZeroI32>, events: Option<NonZeroI32>) -> (u32, usize) {
    let set = |value: Option<NonZeroI32>| {
        value
            .and_then(|n| u32::try_from(n.get()).ok())
            .filter(|&n| n > 0)
    };
    (
        set(depth).map_or(280, |n| n.min(LONGEST_TURN)),
        set(events).map_or(200, |n| n as usize),
    )
}

fn run_thread(
    shared: Arc<Shared>,
    place: ThreadInfo,
    places: Arc<[ThreadInfo]>,
    queues: Arc<Queues>,
    inbox: Inbox,
    sockets: Vec<(Socket, Receiver)>,
) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let tune = &shared.global.no_effect;
    let (depth, events) = turn_limits(tune.runqueue_depth, tune.max_poll_events);
    builder
        .enable_io()
        .enable_time()
        .event_interval(depth)
        .max_io_events_per_tick(events);
    // How busy it is, for `maxcompcpuusage` and whoever asks.
    filters::load::set_group(place.group);
    let published = shared.clone();
    if let Some(activity) = shared.activity.get(place.index) {
        let tid = nix::unistd::gettid().as_raw();
        activity
            .tid
            .store(tid, std::sync::atomic::Ordering::Relaxed);
    }
    crate::h2::load::count_runs(shared.global.h2.fe_rq_load);
    hap_net::read_clock_with(|| crate::clock::now().into_std());
    builder
        .on_thread_park(|| {
            filters::load::sleeping();
            crate::watchdog::parked();
        })
        .on_thread_unpark(move || {
            crate::clock::renew();
            filters::load::woken();
            crate::watchdog::unparked();
            if let Some(activity) = published.activity.get(place.index) {
                activity
                    .loops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            if let Some((_, idle)) = published.idle.get(place.index) {
                let now = filters::load::idle_percent();
                idle.store(now, std::sync::atomic::Ordering::Relaxed);
            }
        });
    let runtime = match timer::on_the_grid(|| builder.build_local(Default::default())) {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Cannot create a runtime for a thread: {error}");
            std::process::exit(1);
        }
    };
    filters::trace::thread(shared.proxies.live().map(|(_, p)| p), place.index, true);
    let proxies = shared.clone();
    runtime.block_on(async move {
        crate::cli::engine::dev::register_thread(place.index);
        let _watched = crate::watchdog::watch(&shared, place.index);
        shared.lua.start_tasks(&shared, place.index);
        let forwarders = crate::log::forward::start(&shared, place.index, places.len());
        crate::checks::start(&shared, place);
        crate::resolvers::start(&shared, place.index, places.len());
        // One thread looks after the tables, which all share.
        if place.index == 0 {
            shared.tables.start_expiry(shared.clock);
            crate::stick::start_purge(&shared);
            crate::peers::start(&shared);
            crate::ocsp::start(&shared);
            crate::acme::start(&shared);
            // And for what is added and removed at run time.
            spawn_local(crate::server::dynamic::purge_task(shared.clone()));
            spawn_local(crate::checks::added(shared.clone(), place));
            spawn_local(shm_heartbeat(shared.clone()));
        }
        if shared.global.no_effect.busy_polling {
            spawn_local(busy_poll(shared.clone(), place.index));
        }
        let handed = spawn_local(listener::serve_queue(
            shared.clone(),
            place,
            queues.clone(),
            inbox,
        ));
        for (socket, receiver) in sockets {
            spawn_local(listener::run(
                shared.clone(),
                place,
                places.clone(),
                queues.clone(),
                socket,
                receiver,
            ));
        }
        for listener in &shared.reverse {
            crate::rhttp::start(&shared, place, listener);
        }
        let mut state = shared.state.subscribe();
        while *state.borrow_and_update() < State::Stopping {
            if state.changed().await.is_err() {
                return;
            }
        }
        spawn_local(async move {
            while *state.borrow_and_update() != State::HardStop {
                if state.changed().await.is_err() {
                    return;
                }
            }
            stop_hard();
        });
        // Takes what is still on its way, then closes the queue.
        let _ = handed.await;
        for forwarder in forwarders {
            let _ = forwarder.await;
        }
        // The last connections end the process.
        loop {
            let released = shared.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if shared.jobs.load(std::sync::atomic::Ordering::Acquire) == 0 {
                return;
            }
            released.await;
        }
    });
    // Idle connections to servers go with the runtime.
    hap_net::leave_unannounced();
    filters::trace::thread(proxies.proxies.live().map(|(_, p)| p), place.index, false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_turn_is_what_the_tuning_says_or_as_long_as_in_c() {
        let n = NonZeroI32::new;
        assert_eq!(turn_limits(None, None), (280, 200));
        assert_eq!(turn_limits(n(-1), n(-7)), (280, 200));
        assert_eq!(turn_limits(n(1), n(3)), (1, 3));
        assert_eq!(turn_limits(n(i32::MAX), n(1_000_000)), (1000, 1_000_000));
    }
}
