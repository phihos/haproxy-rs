//! `bind rhttp@<backend>/<server>`: the connections of the line, `nbconn` of
//! them at most, one being made at a time.
//! C: proto_rhttp.c: rhttp_process and the listener's state; listener.c:
//! listener_accept, listener_release

use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::runtime::timer::{sleep, sleep_until, timeout};
use hap_config::bind::{BindLine, Member, line_listeners};
use hap_config::global::Global;
use hap_core::addr::Protocol;
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio::task::spawn_local;
use tokio::time::{Duration, Instant};

use super::dial::{self, Failed, Turned};
use crate::listener::{Admitted, Socket, admit, reserve};
use crate::log;
use crate::runtime::{Shared, Status, ThreadInfo};
use crate::server::idle::Place;
use crate::server::millis;
use crate::session::{self, ClientMux, Session};

/// How long after a preconnect which failed the next one is made.
const RETRY: Duration = Duration::from_secs(1);

/// What a thread tells of the connection it was asked to make.
#[derive(Debug, Clone, Copy)]
enum Event {
    Failed(Failed),
    /// It is a connection of the frontend.
    Accepted,
    /// An accepted one has ended.
    Released,
}

struct Mailbox<T> {
    send: mpsc::UnboundedSender<T>,
    /// Taken by the task which reads it.
    receive: Mutex<Option<mpsc::UnboundedReceiver<T>>>,
}

impl<T> Mailbox<T> {
    fn new() -> Mailbox<T> {
        let (send, receive) = mpsc::unbounded_channel();
        Mailbox {
            send,
            receive: Mutex::new(Some(receive)),
        }
    }
}

/// The connections of every `bind rhttp@` line which each thread has, to
/// place the next one.
pub(crate) type Load = Arc<[AtomicU32]>;

/// One `bind rhttp@` line, shared by the threads of its `thread` set. A task
/// on the first of them decides when a connection is made, and by whom.
pub(crate) struct Listener {
    socket: Socket,
    proxy: usize,
    bind: usize,
    place: Place,
    /// `<backend>/<server>` as written.
    name: Vec<u8>,
    /// `nbconn`
    wanted: u32,
    load: Load,
    /// Asks a thread, by number, for a connection.
    asks: Vec<Mailbox<()>>,
    events: Mailbox<Event>,
}

impl Listener {
    pub(crate) fn new(
        socket: Socket,
        (proxy, bind): (usize, usize),
        (place, name): (Place, Vec<u8>),
        wanted: u32,
        load: Load,
    ) -> Listener {
        Listener {
            asks: socket.threads.iter().map(|_| Mailbox::new()).collect(),
            socket,
            proxy,
            bind,
            place,
            name,
            wanted: wanted.max(1),
            load,
            events: Mailbox::new(),
        }
    }

    /// `preconnect <frontend>::<server>: <what>`, to the frontend's log.
    fn say(&self, shared: &Shared, level: u8, what: &str) {
        let proxy = &shared.proxies[self.proxy];
        let message = [
            &b"preconnect "[..],
            &proxy.name,
            b"::",
            &self.name,
            b": ",
            what.as_bytes(),
        ]
        .concat();
        log::proxy_line(shared, self.proxy, level, &message);
    }

    fn stopped(&self, shared: &Shared) -> bool {
        shared.stops_proxies() || shared.states[self.proxy].status() == Status::Stopped
    }
}

/// The threads of each listener C makes of a `bind rhttp@` line, one for each
/// thread group of its `thread` set.
///
/// C's first task for the listener of the group from 0 `g` is on a thread
/// counted from the base of group `g + 1`, past the last one being thread 0 on
/// (`rhttp_bind_listener` indexes `ha_tgroup_info` with the number from 1), and
/// the connections stay among the threads of the group where that lands.
pub(crate) fn placements(
    line: &BindLine,
    global: &Global,
    threads: &[ThreadInfo],
) -> Vec<Arc<[bool]>> {
    let groups = &global.thread_groups;
    let of = |member: Member| {
        let base = groups.get(member.group + 1).map_or(0, |g| g.base);
        let first = (base + member.mask.trailing_zeros()) as usize;
        let home = threads.get(first).map_or(0, |t| t.group);
        let home = groups.get(home).map_or((0, 64), |g| (g.base, g.count));
        let within = member.mask & u64::MAX >> (64 - home.1.clamp(1, 64));
        let may = |t: &ThreadInfo| match within.count_ones() {
            0 | 1 => t.index == first,
            _ => t
                .index
                .checked_sub(home.0 as usize)
                .is_some_and(|n| n < 64 && within & (1 << n) != 0),
        };
        threads.iter().map(may).collect()
    };
    line_listeners(line, Protocol::Rhttp, global)
        .into_iter()
        .map(of)
        .collect()
}

/// Starts what `thread` has to do for `listener`.
pub(crate) fn start(shared: &Arc<Shared>, thread: ThreadInfo, listener: &Arc<Listener>) {
    let threads = &listener.socket.threads;
    if !threads.get(thread.index).copied().unwrap_or(false) {
        return;
    }
    if let Some(asked) = listener.asks[thread.index].receive.lock().take() {
        spawn_local(work(shared.clone(), thread, listener.clone(), asked));
    }
    if threads.iter().position(|&may| may) == Some(thread.index)
        && let Some(events) = listener.events.receive.lock().take()
    {
        spawn_local(coordinate(shared.clone(), thread, listener.clone(), events));
    }
}

/// What the lines in the log go by (`LI_PRECONN_ST_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Said {
    Initiating,
    Error,
    Full,
}

/// Has one connection made after the other while the line has fewer than
/// `nbconn`: at once after one which is accepted or one which ends at the
/// limit, a second after one which failed.
async fn coordinate(
    shared: Arc<Shared>,
    thread: ThreadInfo,
    listener: Arc<Listener>,
    mut events: mpsc::UnboundedReceiver<Event>,
) {
    let mut state = shared.state.subscribe();
    listener.say(&shared, log::INFO, "Initiating.");
    let mut said = Said::Initiating;
    let mut accepted = 0;
    let mut pending = false;
    // With `tune.maxaccept 1` C looks at the listener no more after the first
    // connection it accepts.
    let mut over = false;
    // The frontend or the process is full.
    let mut held = false;
    let mut retry_at: Option<Instant> = None;
    let mut turn = thread.index;
    loop {
        state.borrow_and_update();
        let stopped = listener.stopped(&shared);
        // What is under way is still told of.
        if stopped && !pending {
            return;
        }
        // Registered before looking, so that no release is missed.
        let released = shared.released.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        held = held && limited(&shared, &listener);
        if !stopped
            && !held
            && !pending
            && !over
            && accepted < listener.wanted
            && retry_at.is_none()
        {
            // To another thread only for one which has strictly fewer.
            let load = |at: usize| listener.load[at].load(Ordering::Relaxed);
            let threads = listener.socket.threads.iter().enumerate();
            for (at, _) in threads.filter(|&(_, &may)| may) {
                if load(at) < load(turn) {
                    turn = at;
                }
            }
            listener.load[turn].fetch_add(1, Ordering::Relaxed);
            pending = true;
            if listener.asks[turn].send.send(()).is_err() {
                return;
            }
        }
        tokio::select! {
            event = events.recv() => match event {
                Some(Event::Failed(why)) => {
                    pending = false;
                    retry_at = Some(Instant::now() + RETRY);
                    if said != Said::Error {
                        said = Said::Error;
                        listener.say(&shared, log::ERR, match why {
                            Failed::Allocation => "Error on conn allocation.",
                            Failed::Connection => "Error encountered.",
                        });
                    }
                }
                Some(Event::Accepted) => {
                    pending = false;
                    accepted += 1;
                    held = shared.max_accept > 1 && limited(&shared, &listener);
                    if shared.max_accept == 1 {
                        over = true;
                    } else if (held || accepted >= listener.wanted) && said < Said::Full {
                        said = Said::Full;
                        let what = format!("Running with nbconn {} reached.", listener.wanted);
                        listener.say(&shared, log::INFO, &what);
                    }
                }
                Some(Event::Released) => {
                    // One which ends at the limit is replaced at once.
                    if accepted >= listener.wanted {
                        retry_at = None;
                    }
                    accepted = accepted.saturating_sub(1);
                }
                None => return,
            },
            () = sleep_until(retry_at.unwrap_or_else(Instant::now)), if retry_at.is_some() => {
                retry_at = None;
            }
            () = released, if held => {}
            // It stays changed, and is looked at once.
            changed = state.changed(), if !stopped => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

/// Makes the connections the coordinator asks this thread for.
async fn work(
    shared: Arc<Shared>,
    thread: ThreadInfo,
    listener: Arc<Listener>,
    mut asked: mpsc::UnboundedReceiver<()>,
) {
    while asked.recv().await.is_some() {
        spawn_local(connection(shared.clone(), thread, listener.clone()));
    }
}

/// One connection, from the preconnect to its end.
async fn connection(shared: Arc<Shared>, thread: ThreadInfo, listener: Arc<Listener>) {
    let tell = |event| {
        let _ = listener.events.send.send(event);
    };
    let load = &listener.load[thread.index];
    let mut session = new_session(&shared, thread, &listener);
    // A preconnect under way keeps a stopping process (`jobs`). C makes its
    // session, which is counted, ahead of the connection.
    shared.jobs.fetch_add(1, Ordering::AcqRel);
    shared.totals.lock().connections += 1;
    let made = dial::dial(&shared, &mut session, listener.place).await;
    let accepted = match made {
        Ok(mut turned) => match accept(&shared, &listener, &mut session).await {
            // One which the rules refuse counts as failed.
            Ok(admitted) if start_session(&shared, &mut session, &mut turned) => {
                Ok((turned, admitted))
            }
            Ok(_) => Err(Failed::Connection),
            Err(failed) => Err(failed),
        },
        Err(failed) => Err(failed),
    };
    shared.jobs.fetch_sub(1, Ordering::AcqRel);
    shared.released.notify_waiters();
    match accepted {
        Ok((turned, (slot, arriving))) => {
            tell(Event::Accepted);
            drop(arriving);
            let Turned {
                transport,
                conn,
                demux,
                output,
            } = turned;
            crate::h2::turned(shared.clone(), session, transport, conn, demux, output).await;
            drop(slot);
            tell(Event::Released);
        }
        Err(failed) => tell(Event::Failed(failed)),
    }
    load.fetch_sub(1, Ordering::Relaxed);
}

/// Waits until the limits let the connection be one of the frontend's, which
/// its client's time bounds.
async fn accept(
    shared: &Arc<Shared>,
    listener: &Listener,
    session: &mut Session,
) -> Result<Admitted, Failed> {
    let patience = millis(shared.proxies[listener.proxy].timeouts.client);
    let admitted = async {
        let mut state = shared.state.subscribe();
        loop {
            state.borrow_and_update();
            if listener.stopped(shared) {
                return Err(Failed::Connection);
            }
            // Registered before looking, so that no release is missed.
            let released = shared.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            let wait = match reserve(shared) {
                Some(process) => match admit(shared, &listener.socket, process) {
                    // Counted when it was begun.
                    Ok(admitted) => {
                        let mut totals = shared.totals.lock();
                        totals.connections = totals.connections.saturating_sub(1);
                        drop(totals);
                        return Ok(admitted);
                    }
                    Err((_, wait)) => wait,
                },
                None => None,
            };
            tokio::select! {
                () = released => {}
                () = sleep(wait.unwrap_or_default()), if wait.is_some() => {}
                _ = state.changed() => {}
            }
        }
    };
    let admitted = match patience {
        Some(limit) => timeout(limit, admitted)
            .await
            .unwrap_or(Err(Failed::Connection)),
        None => admitted.await,
    };
    session.handshake = crate::clock::since(session.accepted_at).as_millis() as i64;
    admitted
}

/// What an accepted connection is told of itself, and the frontend's rules of
/// a connection and a session. `false` if they refuse it.
fn start_session(shared: &Arc<Shared>, session: &mut Session, turned: &mut Turned) -> bool {
    let transport = &mut turned.transport;
    session.set_connection(hap_sample::Addresses {
        source: session.source,
        destination: session.destination,
    });
    session.client_socket = Some(transport.options());
    session.client_fd = Some(transport.as_raw_fd());
    session.probe = Some(transport.probe());
    if crate::tcp::handshake::admit(shared, session, false, None).is_err() {
        return false;
    }
    session::count(shared, session);
    session
        .counters
        .count(hap_stick::Event::Session, shared.clock);
    session::count_mux(shared, session, 2);
    true
}

/// Whether the frontend or the process has all the connections it may have,
/// after which C's listener is not looked at until one has ended.
fn limited(shared: &Shared, listener: &Listener) -> bool {
    let had = shared.states[listener.proxy]
        .connections
        .load(Ordering::Relaxed);
    had >= shared.frontend_limit(listener.proxy) || reserve(shared).is_none()
}

/// The session of a connection which is yet to be made.
fn new_session(shared: &Arc<Shared>, thread: ThreadInfo, listener: &Listener) -> Session {
    let line = &shared.proxies[listener.proxy].binds[listener.bind];
    Session {
        frontend: listener.proxy,
        hardening: line.hardening.clone(),
        thread,
        source: None,
        destination: None,
        connected: Some(Box::new(hap_sample::Addresses {
            source: None,
            destination: None,
        })),
        accepted: session::now(),
        accepted_at: Instant::now(),
        handshake: 0,
        idle: None,
        client_socket: None,
        client_fd: None,
        listener: i64::from(shared.listeners[listener.socket.place()].number),
        socket: listener.socket.place(),
        vars: Default::default(),
        counters: Rc::new(shared.tables.slots()),
        glitches: Default::default(),
        private: Default::default(),
        prefer_last: Default::default(),
        tlvs: Vec::new(),
        tls: None,
        early: None,
        mux: ClientMux::H1(0),
        probe: None,
        rcvd_proxy: false,
        attach: None,
    }
}
