//! A stream's way to a server: the choice, the wait in a queue while servers
//! are full, and the slot it holds until it is done with the server.
//! C: backend.c: assign_server_and_queue, back_try_conn_req; queue.c:
//! process_srv_queue, pendconn_redistribute

use crate::checks::Observed;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::runtime::timer::sleep;
use hap_config::proxy::Proxy;
use hap_config::proxy::connections::RetryOn;
use hap_config::proxy::options::Flags;
use hap_http::method::Method;
use tokio::sync::oneshot;

use super::Stream;
use crate::balance;
use crate::runtime::{ProxyState, Shared};
use crate::server::queue::{Grant, Key, Queues};
use crate::server::shutdown::{Holder, Kill};
use crate::server::state::Operational;
use crate::server::{Failure, millis};

/// A server's slot (`s->srv_conn`), given back on drop to whoever waits.
pub(crate) struct Slot {
    shared: Arc<Shared>,
    backend: usize,
    server: usize,
    /// The stream's place among those which may be ended for holding it.
    holder: Holder,
    /// The thread group of the stream, which gives it back.
    group: usize,
}

impl Slot {
    /// The slot of `server`, which has been counted already.
    fn new(
        shared: &Arc<Shared>,
        backend: usize,
        server: usize,
        (thread, group): (usize, usize),
        kill: &Arc<Kill>,
    ) -> Slot {
        let holders = &shared.states[backend].servers[server].holders;
        let holder = holders.add(thread, kill);
        Slot {
            shared: shared.clone(),
            backend,
            server,
            holder,
            group,
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let state = &self.shared.states[self.backend];
        state.servers[self.server].holders.remove(self.holder);
        let load = state.balancer.load();
        if load.unlimited() && load.total_queued() == 0 {
            state.balancer.give_back(self.server);
            if load.waits_after_release() {
                dequeue_after(state, &mut state.queues.lock(), self.server, self.group);
            }
        } else {
            let mut queues = state.queues.lock();
            state.balancer.give_back(self.server);
            dequeue_after(state, &mut queues, self.server, self.group);
        }
    }
}

/// [`dequeue`] for a stream which has come or gone, which C only does with a
/// stream waiting for the server while it has fewer connections than it may
/// have (`may_dequeue_tasks`). The server may then be found idle.
fn dequeue_after(state: &ProxyState, queues: &mut Queues, server: usize, group: usize) {
    let load = state.balancer.load();
    let run = &state.servers[server];
    let waits = load.queued(server) != 0 || load.backend_queued() != 0 && run.peek(|s| s.usable());
    if waits
        && (load.max_conn(server) == 0
            || u64::from(run.current.load(Ordering::Relaxed)) < u64::from(load.dynamic_max(server)))
    {
        dequeue(state, queues, server, group);
        queues.is_idle(load, server);
    }
}

/// Gives the free slots of `server` to those who wait, and returns how many
/// it took (`process_srv_queue`). The backend's own queue is only served by a
/// server which new streams may reach. `group` is that of the thread which
/// looks; C's commands and checks run on any thread, ours count as of the
/// first.
pub(crate) fn dequeue(state: &ProxyState, queues: &mut Queues, server: usize, group: usize) -> u32 {
    let load = state.balancer.load();
    if load.total_queued() == 0 {
        return 0;
    }
    let any = state.servers[server].peek(|s| s.usable()) && !state.balancer.is_spare(server);
    let served = queues.process(load, server, group, any);
    if served != 0 {
        state.balancer.load_changed(server);
    }
    served
}

/// A stream waiting in a queue. Dropping it leaves the queue, and passes on a
/// slot which was given meanwhile.
pub(crate) struct Ticket {
    shared: Arc<Shared>,
    backend: usize,
    /// The server whose queue it is in, `None` for the backend's.
    server: Option<usize>,
    key: Key,
    granted: oneshot::Receiver<Grant>,
    kill: Arc<Kill>,
    /// The stream's thread and its group.
    thread: (usize, usize),
    /// It is out of the queue and what it was given has been taken over.
    done: bool,
}

/// How a wait ended.
pub(crate) enum End {
    /// A slot of the server is the stream's.
    Slot(Slot, usize),
    /// The queue has been emptied (`pendconn_redistribute`): the stream is to
    /// choose again, or to go to this server without a slot.
    Again(Option<usize>),
    /// `timeout queue`
    TimedOut,
    /// The client has given up.
    Gone,
    /// `timeout client`, with the request not whole.
    Idle,
}

/// How a wait ended, and where it was for `%sq` and `%bq`.
pub(crate) struct Waited {
    pub end: End,
    pub in_server_queue: bool,
    pub passed: u64,
}

impl Ticket {
    /// Leaves the queue: how many left it while the stream waited, or what has
    /// been granted if it is out already.
    fn leave(&mut self) -> Result<u64, Option<Grant>> {
        if std::mem::replace(&mut self.done, true) {
            return Err(None);
        }
        let state = &self.shared.states[self.backend];
        let mut queues = state.queues.lock();
        match queues.leave(
            state.balancer.load(),
            (self.thread.1, self.server),
            self.key,
        ) {
            Some(passed) => {
                if let Some(server) = self.server {
                    state.balancer.load_changed(server);
                }
                Ok(passed)
            }
            None => Err(self.granted.try_recv().ok()),
        }
    }

    fn slot(&self, server: usize) -> Slot {
        Slot::new(&self.shared, self.backend, server, self.thread, &self.kill)
    }

    /// Waits for a slot at most `limit`, unless `abort` completes first.
    pub(crate) async fn wait(
        mut self,
        limit: Option<Duration>,
        mut abort: Pin<&mut impl Future<Output = bool>>,
    ) -> Waited {
        let expired = async {
            match limit {
                Some(limit) => sleep(limit).await,
                None => std::future::pending().await,
            }
        };
        // Why the stream gives up, or what it was told.
        let told = tokio::select! {
            // What has been granted counts, whatever else has happened.
            biased;
            granted = &mut self.granted => Ok(granted.ok()),
            () = expired => Err(End::TimedOut),
            idle = abort.as_mut() => Err(if idle { End::Idle } else { End::Gone }),
        };
        let in_server_queue = self.server.is_some();
        let woken = told.is_ok();
        let (gave_up, grant, mut passed) = match told {
            Ok(grant) => {
                self.done = true;
                (None, grant, 0)
            }
            Err(why) => match self.leave() {
                Ok(passed) => (Some(why), None, passed),
                Err(grant) => (Some(why), grant, 0),
            },
        };
        let end = match grant {
            Some(Grant::Slot { server, passed: n }) => {
                passed = n;
                // Owned before anything is awaited: a wait which is dropped
                // passes it on.
                let slot = self.slot(server);
                // A slot and the client's end which come together end the
                // stream: C looks at the client when the grant has woken it.
                // By then the stream which gave the slot is done, its log line
                // included (`%sc` shows), which a turn without a look at the
                // driver does not give.
                let left = if woken {
                    tokio::task::yield_now().await;
                    tokio::select! {
                        biased;
                        idle = abort => Some(if idle { End::Idle } else { End::Gone }),
                        () = std::future::ready(()) => None,
                    }
                } else {
                    None
                };
                match (gave_up, left) {
                    // The next one gets it.
                    (Some(end @ (End::Gone | End::Idle)), _) | (_, Some(end)) => {
                        drop(slot);
                        end
                    }
                    _ => End::Slot(slot, server),
                }
            }
            Some(Grant::Again { keep, passed: n }) => {
                passed = n;
                End::Again(keep)
            }
            None => gave_up.unwrap_or(End::Gone),
        };
        Waited {
            end,
            in_server_queue,
            passed,
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Err(Some(Grant::Slot { server, .. })) = self.leave() {
            drop(self.slot(server));
        }
    }
}

/// What the choice of a server comes to.
pub(crate) enum Assign {
    /// The stream has its server, and its slot if it needs one.
    Ready(usize),
    Wait(Ticket),
    Refused(Refusal),
}

/// Why a stream gets no server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// None is usable (`SC`).
    NoServer,
    /// The queue of the server is full (`SQ`).
    QueueFull,
    /// `timeout queue` has passed (`sQ`).
    TimedOut,
    /// The client gave up in the queue (`CQ`).
    Gone,
    /// Its time to send the rest of the request ran out there (`cQ`).
    Idle,
}

impl Refusal {
    /// The termination state.
    pub(crate) fn termination(self) -> &'static [u8; 2] {
        match self {
            Refusal::NoServer => b"SC",
            Refusal::QueueFull => b"SQ",
            Refusal::TimedOut => b"sQ",
            Refusal::Gone => b"CQ",
            Refusal::Idle => b"cQ",
        }
    }
}

/// What a failed attempt to connect leads to.
pub(crate) enum Retry {
    /// No more attempts: the first failure ends the stream.
    GiveUp(Failure),
    /// Another attempt after `delay`, to a server chosen anew if `choose`.
    Again {
        delay: Option<Duration>,
        choose: bool,
    },
}

impl Stream<'_> {
    /// How many more attempts than one the stream may make (`max_retries`).
    pub(crate) fn max_retries(&self) -> u32 {
        let retries = self.shared.proxies[self.backend].retries;
        self.max_retries
            .unwrap_or_else(|| u32::try_from(retries).unwrap_or(0))
    }

    /// Whether the next attempt is to choose a server anew under `option
    /// redispatch` (`stream_choose_redispatch`).
    fn redispatches(&self) -> bool {
        let backend = &self.shared.proxies[self.backend];
        let state = &self.shared.states[self.backend];
        let Some(server) = self.server else {
            return false;
        };
        if !backend.options.on.contains(Flags::REDISPATCH) || self.persist.force {
            return false;
        }
        let after = i64::from(backend.options.redispatch_after);
        let retries = i64::from(self.record.retries);
        let every = match after {
            1.. => after,
            0 => 0,
            _ => i64::from(self.max_retries()) + 1 + after,
        };
        // One which only stops taking new load is not down (`cur_state <
        // SRV_ST_RUNNING`).
        state.servers[server].peek(|s| s.operational == Operational::Stopped)
            || retries.checked_rem(every) == Some(0)
            || !self.persist.direct
                && state.balancer.active_servers() > 1
                && !balance::hashes(&backend.balance)
    }

    /// Counts the next attempt, on the same server unless it is to be chosen
    /// anew, in which case the slot goes and the choice counts it.
    fn next_attempt(&mut self) -> bool {
        self.record.retries += 1;
        let choose = self.redispatches();
        if choose {
            self.slot = None;
            self.persist.direct = false;
        } else {
            self.both(|c| c.retries += 1);
        }
        choose
    }

    /// An attempt to connect has failed (`back_handle_st_cer`). `reused` tells
    /// of a connection which had served before.
    /// Tells `observe` what the traffic showed of the stream's server.
    pub(crate) fn observe(&self, observed: Observed) {
        if let Some(server) = self.server {
            crate::checks::observe(self.shared, self.backend, server, observed);
        }
    }

    pub(crate) fn connect_failed(&mut self, failure: Failure) -> Retry {
        // `connect_server` gives an internal error up at once, and nothing is
        // observed of the server. An earlier failure stays the stream's.
        if failure == Failure::Internal {
            self.count_internal_failure();
            return Retry::GiveUp(*self.record.failure.get_or_insert(failure));
        }
        self.observe(Observed::ConnectFailed);
        self.count_disconnection();
        let first = self.record.failure.unwrap_or(failure);
        // One which could not be begun leaves `conn_err_type` as it was, so
        // that a later attempt tells what the stream ends with.
        if failure != Failure::Unreached {
            self.record.failure = Some(first);
        }
        let backend = &self.shared.proxies[self.backend];
        let retries = backend.connections.retry_on.contains(RetryOn::CONN_FAILED);
        let connect = backend.timeouts.connect;
        // The attempts left are used up without being made or counted, so
        // that the client cannot have the server asked over and over.
        if failure == Failure::WrongName {
            self.record.retries = self.max_retries();
        }
        if self.record.retries >= self.max_retries() || !retries {
            self.record.failure = Some(first);
            self.both(|c| c.failed_connections += 1);
            self.slot = None;
            return Retry::GiveUp(first);
        }
        let choose = self.next_attempt();
        // A server which refused is not asked again at once (`SC_ST_TAR`).
        let alone = self.shared.states[self.backend].balancer.active_servers() <= 1;
        let delay = (failure == Failure::Refused && (!choose || alone)).then(|| {
            let second = Duration::from_secs(1);
            millis(connect).map_or(second, |limit| limit.min(second))
        });
        Retry::Again { delay, choose }
    }

    /// The request is to be sent again for what the server has answered, or
    /// not answered (`do_l7_retry`). True if to a server chosen anew.
    pub(crate) fn l7_retry(&mut self) -> bool {
        self.count_disconnection();
        self.both(|c| c.retries += 1);
        self.next_attempt()
    }
}

/// A server for the stream, waited for in a queue if need be. `abort` tells
/// that the client has given up (`abortonclose`).
pub(crate) async fn obtain(
    stream: &mut Stream<'_>,
    preferred: Option<usize>,
    abort: impl Future<Output = bool>,
) -> Result<usize, Refusal> {
    obtain_made(stream, preferred, || abort).await
}

/// [`obtain`], with `abort` made only for a stream which has to wait: it is
/// large, and most find their server at once.
pub(crate) async fn obtain_made<F: Future<Output = bool>>(
    stream: &mut Stream<'_>,
    preferred: Option<usize>,
    abort: impl FnOnce() -> F,
) -> Result<usize, Refusal> {
    match assign(stream, preferred) {
        Assign::Ready(server) => Ok(server),
        Assign::Refused(why) => Err(why),
        // Not boxed: this takes less room than the forwarding which follows
        // it, so it costs nothing while the two are never awaited at once.
        Assign::Wait(ticket) => queued(stream, ticket, std::pin::pin!(abort())).await,
    }
}

/// The wait of a stream which has found no server.
async fn queued(
    stream: &mut Stream<'_>,
    mut ticket: Ticket,
    mut abort: Pin<&mut impl Future<Output = bool>>,
) -> Result<usize, Refusal> {
    loop {
        let waited = ticket.wait(stream.queue_timeout(), abort.as_mut()).await;
        match stream.leave_queue(waited) {
            Step::Connect(server) => return Ok(server),
            Step::Choose => {}
            Step::Refused(why) => return Err(why),
        }
        ticket = match assign(stream, None) {
            Assign::Ready(server) => return Ok(server),
            Assign::Refused(why) => return Err(why),
            Assign::Wait(ticket) => ticket,
        };
    }
}

/// Where the choice of [`assign`] is to lead.
pub(crate) enum Step {
    Connect(usize),
    /// Choose again.
    Choose,
    Refused(Refusal),
}

/// Chooses a server for the stream, or `preferred`, and takes its slot or a
/// place in a queue (`assign_server_and_queue`). A stream which had a server
/// before counts a retry or a redispatch.
pub(crate) fn assign(stream: &mut Stream<'_>, preferred: Option<usize>) -> Assign {
    let shared = stream.shared;
    let backend = stream.backend;
    let proxy = &shared.proxies[backend];
    let state = &shared.states[backend];
    let balancer = &state.balancer;
    // A stream holds no slot while it chooses.
    stream.slot = None;
    let group = stream.session.thread.group;
    // Limits are looked at and slots taken under one lock. Without limits
    // only a stream which waits needs it.
    let queues = (!balancer.load().unlimited()).then(|| state.queues.lock());
    // A server which the request names is not chosen.
    let named = std::mem::take(&mut stream.persist.assigned);
    let previous = stream.server.filter(|_| !named);
    let preferred = stream.forced.as_ref().map(|f| f.server).or(preferred);
    // One it has had is avoided if there is another.
    let chosen = stream
        .server
        .filter(|_| named)
        .or(preferred)
        .or_else(|| balancer.pick_avoiding(group, stream, previous));
    if let Some(previous) = previous {
        stream.count_rechoice(previous, chosen);
    }
    stream.server = chosen;
    let load = balancer.load();
    let kill = stream.kill.clone();
    let thread = (stream.session.thread.index, group);
    let ticket = |server: Option<usize>, key, granted| Ticket {
        kill: kill.clone(),
        thread,
        shared: shared.clone(),
        backend,
        server,
        key,
        granted,
        done: false,
    };
    let priority = stream.record.priority;
    let Some(server) = chosen else {
        if balancer.weightless() {
            return Assign::Refused(Refusal::NoServer);
        }
        let mut queues = queues.unwrap_or_else(|| state.queues.lock());
        if let Some(server) = queues.take_ready(load) {
            // C joins the queue and then leaves it for the server.
            queues.passed_through(group);
            stream.count_queued(None, load.backend_queued() + 1);
            stream.server = Some(server);
            balancer.take(server);
            stream.slot = Some(Slot::new(shared, backend, server, thread, &stream.kill));
            return Assign::Ready(server);
        }
        let (key, granted) = queues.join(load, (group, None), priority, stream.persist.force);
        let waiting = ticket(None, key, granted);
        stream.count_queued(None, load.backend_queued());
        // Nobody is at work whose end would wake it (`ready_srv`).
        if load.total_served() == 0 {
            // Only one whose count is 0 says that it is ready.
            for (server, _) in proxy.servers.live().filter(|&(s, _)| load.served(s) == 0) {
                dequeue(state, &mut queues, server, group);
            }
        }
        return Assign::Wait(waiting);
    };
    stream.count_chosen(!named && preferred.is_none() && previous != Some(server));
    // A server which only redirects is not waited for, however full it is.
    if redirects(stream, proxy, server) {
        balancer.take_uncounted(server);
        stream.slot = Some(Slot::new(shared, backend, server, thread, &stream.kill));
        return Assign::Ready(server);
    }
    if load.max_conn(server) == 0
        || load.queued(server) == 0 && load.served(server) < load.dynamic_max(server)
    {
        balancer.take(server);
        stream.slot = Some(Slot::new(shared, backend, server, thread, &stream.kill));
        return Assign::Ready(server);
    }
    let mut queues = queues.unwrap_or_else(|| state.queues.lock());
    let max_queue = load.max_queue(server);
    if max_queue > 0 && load.queued(server) >= max_queue {
        // One sent by its cookie may be sent elsewhere.
        if stream.persist.direct
            && !stream.persist.force
            && proxy.options.on.contains(Flags::REDISPATCH)
        {
            stream.persist.direct = false;
            drop(queues);
            return assign(stream, None);
        }
        return Assign::Refused(Refusal::QueueFull);
    }
    let (key, granted) = queues.join(load, (group, Some(server)), priority, stream.persist.force);
    let waiting = ticket(Some(server), key, granted);
    balancer.load_changed(server);
    stream.count_queued(Some(server), load.queued(server));
    dequeue_after(state, &mut queues, server, group);
    Assign::Wait(waiting)
}

fn redirects(stream: &Stream<'_>, proxy: &Proxy, server: usize) -> bool {
    proxy.servers[server].settings.redirect.is_some()
        && stream
            .request
            .request_line()
            .is_some_and(|line| matches!(line.method, Method::Get | Method::Head))
}

impl Stream<'_> {
    /// Takes over what a wait in a queue has come to.
    pub(crate) fn leave_queue(&mut self, waited: Waited) -> Step {
        let position = if waited.in_server_queue {
            &mut self.record.server_queue
        } else {
            &mut self.record.backend_queue
        };
        *position += waited.passed;
        // The request has been read in full by the time a server is there to be written to.
        if std::mem::take(&mut self.read_late) {
            self.no_l7_retry = false;
        }
        match waited.end {
            End::Slot(slot, server) => {
                self.slot = Some(slot);
                self.server = Some(server);
                Step::Connect(server)
            }
            End::Again(Some(server)) => Step::Connect(server),
            End::Again(None) => {
                self.persist.direct = false;
                Step::Choose
            }
            End::TimedOut => {
                self.record.queue = self.elapsed();
                Step::Refused(Refusal::TimedOut)
            }
            End::Idle => {
                self.record.queue = self.elapsed();
                Step::Refused(Refusal::Idle)
            }
            End::Gone => {
                self.record.queue = self.elapsed();
                Step::Refused(Refusal::Gone)
            }
        }
    }

    /// What a stream which gets no server counts, and its termination state.
    pub(crate) fn refused(&mut self, why: Refusal) {
        // After a connection which failed, its error stays the stream's
        // whatever the queue says (`conn_err_type`).
        let queued = matches!(why, Refusal::QueueFull | Refusal::TimedOut);
        self.end(match self.record.failure {
            Some(Failure::Timeout) if queued => b"sC",
            Some(_) if queued => b"SC",
            _ => why.termination(),
        });
        match why {
            Refusal::NoServer => self.count_no_server(),
            Refusal::QueueFull | Refusal::TimedOut => self.both(|c| c.failed_connections += 1),
            // The server too, if it was its queue.
            Refusal::Gone | Refusal::Idle => self.both(|c| c.client_aborts += 1),
        }
    }

    /// The stream is done with its server: the server counts its connection
    /// no more, and its slot goes to whoever waits (`SC_ST_DIS`). Under
    /// `strict-maxconn` it keeps the slot until it is gone itself, by when
    /// its connection is closed or idle.
    pub(crate) fn release_server(&mut self) {
        self.release(false);
    }

    /// [`Stream::release_server`] for a stream which ends: the backend counts
    /// it no more (`beconn`) when `stream_free` looks at the queue.
    pub(crate) fn release_server_at_end(&mut self) {
        self.release(true);
    }

    fn release(&mut self, ending: bool) {
        self.count_disconnection();
        let strict = self.server.is_some_and(|server| {
            self.shared.proxies[self.backend].servers[server]
                .settings
                .strict_max_conn
        });
        if self.slot.is_none() {
            // One which was sent to its server without a slot, as those a
            // queue gives back under `option redispatch`, lets the queue
            // move all the same (`stream_free`).
            if let Some(server) = self.server {
                let state = &self.shared.states[self.backend];
                let load = state.balancer.load();
                if load.waits_after_release() {
                    let group = self.session.thread.group;
                    let mut queues = state.queues.lock();
                    // `maxconn` by `minconn` goes by the streams it counts.
                    let less = u32::from(ending && self.assigned);
                    load.streams.fetch_sub(less, Ordering::Relaxed);
                    dequeue_after(state, &mut queues, server, group);
                    load.streams.fetch_add(less, Ordering::Relaxed);
                }
            }
        } else if !strict {
            self.slot = None;
        }
    }

    /// The server of the stream has been marked down, one which takes over
    /// marked up, or the streams of the server are to end: the stream ends
    /// where it is (`stream_shutdown`).
    pub(crate) fn shut_down(&mut self, cause: u8) {
        self.end(&[cause, b'C']);
        // `stream_shutdown_self` calls `srv_error`, which for an HTTP stream
        // (`http_return_srv_error`) sets it whatever was sent.
        if self.pipe.is_none() {
            self.status = 500;
        }
    }

    /// `timeout queue`, which defaults to `timeout connect`.
    pub(crate) fn queue_timeout(&self) -> Option<Duration> {
        self.timeouts.queue()
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Waker};

    use super::*;
    use crate::tests::{Proxying, free_port};

    /// A wait which is dropped between the grant and the look at the client,
    /// as a stream which is ended then is, passes the slot on.
    #[test]
    fn a_wait_dropped_once_granted_passes_the_slot_on() {
        let proxying = Proxying::start(&format!(
            "defaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\n\
             listen li\n bind 127.0.0.1:{}\n server s1 127.0.0.1:1 maxconn 1\n",
            free_port()
        ));
        let shared = proxying.shared();
        let state = &shared.states[0];
        let kill = Arc::new(Kill::default());
        let join = || {
            let load = state.balancer.load();
            let (key, granted) = state.queues.lock().join(load, (0, Some(0)), (0, 0), false);
            Ticket {
                shared: shared.clone(),
                backend: 0,
                server: Some(0),
                key,
                granted,
                kill: kill.clone(),
                thread: (0, 0),
                done: false,
            }
        };
        state.balancer.take(0);
        let held = Slot::new(shared, 0, 0, (0, 0), &kill);
        let first = join();
        let mut second = join();
        drop(held);
        {
            let abort = std::pin::pin!(std::future::pending::<bool>());
            let mut wait = std::pin::pin!(first.wait(None, abort));
            let mut context = Context::from_waker(Waker::noop());
            assert!(wait.as_mut().poll(&mut context).is_pending());
            assert!(second.granted.try_recv().is_err());
        }
        assert!(matches!(
            second.granted.try_recv(),
            Ok(Grant::Slot { server: 0, .. })
        ));
        assert_eq!(state.balancer.served(0), 1);
    }
}
