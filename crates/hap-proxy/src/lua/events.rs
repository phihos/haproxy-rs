//! Events of the servers: who has subscribed to them, what is published when, and the task which calls the
//! function of each subscription. C: server.c: srv_update_status, hlua.c: hlua_event_runner

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::runtime::timer::sleep;
use hap_config::proxy::Caps;
use hap_lua::api::{
    AcmeDeploy, AcmeEvent, CheckResult, Coroutine, Detail, Outcome, ProxyEvent, Queued,
    ServerEvent, Signal, StreamContext, Subscribed, Subscription, Target, Wake, admin, kind,
    proxy_kind,
};
use parking_lot::{Mutex, RwLock};
use tokio::sync::Notify;
use tokio::task::{JoinHandle, spawn_local};

use super::task::TaskHost;
use super::{Job, host, send_error, turn};
use crate::checks::Kind;
use crate::checks::status::Status;
use crate::runtime::{Shared, State};
use crate::server::state::{Change, Operational, Settings};

/// More than any script means to have; each event is offered to every one.
const SUBSCRIPTIONS: usize = 1 << 16;

/// What wakes the task of a function which waits.
#[derive(Default, Debug)]
pub(crate) struct Waker(Notify);

impl Signal for Waker {
    fn raise(&self) {
        self.0.notify_one();
    }
}

impl Waker {
    /// Waits for the next [`Signal::raise`], or one which nobody has waited for yet.
    pub(crate) async fn raised(&self) {
        self.0.notified().await;
    }
}

/// The revision ids of the servers added at run time (`srv_id_reuse_cnt`).
#[derive(Default)]
struct Revisions {
    count: u64,
    servers: HashMap<(usize, usize), u32>,
}

/// The subscriptions there are.
#[derive(Default)]
pub(crate) struct Events {
    list: RwLock<Vec<Arc<Subscription>>>,
    /// How long the list is, so that nothing is made of an event nobody asked for.
    count: AtomicUsize,
    revisions: Mutex<Revisions>,
}

impl Events {
    pub(crate) fn wanted(&self) -> bool {
        self.count.load(Ordering::Relaxed) != 0
    }

    /// Whether the list takes it.
    pub(super) fn add(self: &Arc<Self>, subscribed: &Subscribed) -> bool {
        // Before the lock of the list: a change holds the file's while it takes that one.
        if let Some(file) = &subscribed.file {
            let (events, target) = (Arc::downgrade(self), subscribed.subscription.target);
            file.watch(move |kind| {
                if let Some(events) = events.upgrade() {
                    events.publish_patref(target, kind);
                }
            });
        }
        let subscription = subscribed.subscription.clone();
        let mut list = self.list.write();
        if list.len() >= SUBSCRIPTIONS {
            return false;
        }
        list.push(subscription);
        self.count.store(list.len(), Ordering::Relaxed);
        true
    }

    fn remove(&self, subscription: &Arc<Subscription>) {
        let mut list = self.list.write();
        list.retain(|s| !Arc::ptr_eq(s, subscription));
        self.count.store(list.len(), Ordering::Relaxed);
    }

    pub(super) fn rid(&self, server: (usize, usize)) -> u32 {
        let revisions = self.revisions.lock();
        revisions.servers.get(&server).copied().unwrap_or(0)
    }

    fn server_added(&self, server: (usize, usize)) {
        let mut revisions = self.revisions.lock();
        revisions.count += revisions.count & 1;
        let rid = (revisions.count / 2) as u32;
        revisions.servers.insert(server, rid);
    }

    fn server_removed(&self) {
        self.revisions.lock().count |= 1;
    }

    /// Offers an event to the list of `own` and then to the global one, in each the newest first, as C
    /// inserts them.
    fn offer(&self, own: Target, offer: impl Fn(&Subscription)) {
        let list = self.list.read();
        for target in [own, Target::Global] {
            for one in list.iter().rev().filter(|s| s.target == target) {
                offer(one);
            }
        }
    }

    fn publish_acme(&self, event: AcmeEvent) {
        let event = Arc::new(event);
        // C puts each new subscription in front.
        for one in self.list.read().iter().rev() {
            one.publish_acme(&event);
        }
    }

    fn publish(&self, event: ServerEvent) {
        let own = Target::Server(event.server.0, event.server.1);
        let event = Arc::new(event);
        self.offer(own, |one| one.publish(&event));
    }

    fn publish_proxy(&self, event: ProxyEvent) {
        let own = Target::Proxy(event.proxy);
        let event = Arc::new(event);
        self.offer(own, |one| one.publish_proxy(&event));
    }

    /// C tells the list of the reference alone.
    fn publish_patref(&self, own: Target, kind: u32) {
        let when = now();
        let list = self.list.read();
        for one in list.iter().rev().filter(|s| s.target == own) {
            one.publish_patref(kind, when);
        }
    }

    /// The subscriptions to what is gone end with it.
    fn end_of_target(&self, target: Target) {
        for one in self.list.read().iter().filter(|s| s.target == target) {
            one.unsubscribe();
        }
    }
}

fn now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default().as_secs() as i64
}

fn publish(shared: &Shared, kind: u32, (at, number): (usize, usize), detail: Detail) {
    let proxy = &shared.proxies[at];
    let server = &proxy.servers[number];
    shared.lua.events.publish(ServerEvent {
        kind,
        server: (at, number),
        name: server.name.to_vec(),
        puid: server.id,
        rid: shared.lua.events.rid((at, number)),
        proxy_name: proxy.name.clone(),
        proxy_uuid: proxy.uuid,
        detail,
        when: now(),
    });
}

/// `_srv_event_hdl_prepare_checkres`
fn check_result(shared: &Shared, (at, number): (usize, usize), kind: Kind) -> CheckResult {
    let check = shared.states[at].servers[number].check(kind).lock();
    let status: Status = check.status;
    CheckResult {
        agent: kind == Kind::Agent,
        result: match check.result {
            2 => Some("FAILED"),
            3 => Some("PASSED"),
            4 => Some("CONDPASS"),
            _ => None,
        },
        duration: check.duration,
        short: status.info(),
        description: status.description(),
        code: status.has_code().then_some(check.code.into()),
        health: check.health.into(),
        rise: check.rise.into(),
        fall: check.fall.into(),
    }
}

/// `cur_state`
fn state_name(settings: &Settings) -> &'static str {
    match settings.operational {
        Operational::Stopped => "STOPPED",
        Operational::Stopping => "STOPPING",
        Operational::Running if settings.warming.is_some() => "STARTING",
        Operational::Running => "RUNNING",
    }
}

/// `cur_admin`
fn admin_bits(configured_disabled: bool, settings: &Settings) -> u8 {
    [
        (settings.forced_maint, admin::FMAINT),
        (settings.inherited_maint, admin::IMAINT),
        (configured_disabled, admin::CMAINT),
        (settings.forced_drain, admin::FDRAIN),
        (settings.inherited_drain, admin::IDRAIN),
    ]
    .into_iter()
    .filter_map(|(on, bit)| on.then_some(bit))
    .fold(0, |bits, bit| bits | bit)
}

/// What one change of a server's state publishes (`srv_update_status`): `reason` is what the log message says
/// of why, by which the cause is told.
pub(crate) fn changed(
    shared: &Shared,
    server: (usize, usize),
    before: &Settings,
    change: Change,
    reason: &[u8],
    requeued: u32,
    by: Kind,
) {
    let (at, number) = server;
    let settings = shared.states[at].servers[number].settings();
    let disabled = shared.proxies[at].servers[number].settings.disabled;
    let administrative = !matches!(change, Change::Health(_));
    let cause = match reason {
        b", changed from CLI" => "changed from CLI",
        b", changed from Web interface" => "changed from Web interface",
        b" ('disable' on stats page)" => "'disable' on stats page",
        b" ('stop' on stats page)" => "'stop' on stats page",
        _ => "",
    };
    if administrative {
        let old = admin_bits(disabled, before);
        let new = admin_bits(disabled, &settings);
        if old != new {
            let detail = Detail::Admin {
                cause,
                old,
                new,
                requeued,
            };
            publish(shared, kind::SERVER_ADMIN, server, detail);
        }
    }
    let (old, new) = (state_name(before), state_name(&settings));
    if old == new {
        return;
    }
    if old == "STOPPED" {
        publish(shared, kind::SERVER_UP, server, Detail::None);
    } else if new == "STOPPED" {
        publish(shared, kind::SERVER_DOWN, server, Detail::None);
    }
    // A check's result comes with why it failed or passed; a command names itself, a tracker says nothing.
    let checked = !administrative && cause.is_empty() && !reason.is_empty();
    let detail = Detail::State {
        admin: administrative,
        check: checked.then(|| check_result(shared, server, by)),
        cause,
        old,
        new,
        requeued,
    };
    publish(shared, kind::SERVER_STATE, server, detail);
}

/// A check's status or health has changed.
pub(crate) fn checked(shared: &Shared, server: (usize, usize), kind: Kind) {
    if shared.lua.events.wanted() {
        let detail = Detail::Check(check_result(shared, server, kind));
        publish(shared, kind::SERVER_CHECK, server, detail);
    }
}

/// A `slowstart` is over.
pub(crate) fn warmed(shared: &Shared, server: (usize, usize)) {
    if shared.lua.events.wanted() {
        let detail = Detail::State {
            admin: false,
            check: None,
            cause: "",
            old: "STARTING",
            new: "RUNNING",
            requeued: 0,
        };
        publish(shared, kind::SERVER_STATE, server, detail);
    }
}

pub(crate) fn added(shared: &Shared, server: (usize, usize)) {
    shared.lua.events.server_added(server);
    if shared.lua.events.wanted() {
        publish(shared, kind::SERVER_ADD, server, Detail::None);
    }
}

pub(crate) fn removed(shared: &Shared, server: (usize, usize)) {
    if shared.lua.events.wanted() {
        publish(shared, kind::SERVER_DEL, server, Detail::None);
        shared
            .lua
            .events
            .end_of_target(Target::Server(server.0, server.1));
    }
    shared.lua.events.server_removed();
}

/// The address or a port of a server has changed, or its name.
pub(crate) fn altered(shared: &Shared, server: (usize, usize), what: u32) {
    if shared.lua.events.wanted() {
        publish(shared, what, server, Detail::None);
    }
}

/// The ACME client wants a record deployed, or has installed a certificate.
pub(crate) fn acme(
    shared: &Shared,
    certificate: &[u8],
    deploy: impl FnOnce() -> Option<AcmeDeploy>,
) {
    if shared.lua.events.wanted() {
        shared.lua.events.publish_acme(AcmeEvent {
            certificate: certificate.to_vec(),
            deploy: deploy(),
            when: now(),
        });
    }
}

/// What one change of a backend publishes (`_proxy_event_hdl_publish`), while the backend is there.
pub(crate) fn proxy(shared: &Shared, at: usize, kind: u32) {
    if let Some(event) = proxy_event(shared, at, kind) {
        shared.lua.events.publish_proxy(event);
    }
}

fn proxy_event(shared: &Shared, at: usize, kind: u32) -> Option<ProxyEvent> {
    if !shared.lua.events.wanted() {
        return None;
    }
    let proxy = &shared.proxies[at];
    Some(ProxyEvent {
        kind,
        proxy: at,
        name: proxy.name.clone(),
        uuid: proxy.uuid,
        cap: match (proxy.caps.contains(Caps::FE), proxy.caps.contains(Caps::BE)) {
            (true, false) => "frontend",
            (false, true) => "backend",
            _ => "proxy",
        },
        // C prints the pointer of a proxy without a guid as `(null)`.
        guid: proxy.guid.clone().unwrap_or_else(|| b"(null)".to_vec()),
        when: now(),
    })
}

/// The `PROXY_DEL` of a backend, to be told once it is gone, so that no function finds it.
pub(crate) fn removing(shared: &Shared, at: usize) -> impl FnOnce() + '_ {
    let event = proxy_event(shared, at, proxy_kind::DEL);
    move || {
        if let Some(event) = event {
            shared.lua.events.publish_proxy(event);
        }
        shared.lua.events.end_of_target(Target::Proxy(at));
    }
}

/// Takes what a function has subscribed to and handles its events on the calling thread.
pub(super) fn subscribe(shared: &Arc<Shared>, subscribed: Subscribed) {
    if register(shared, &subscribed) {
        spawn_local(run(shared.clone(), subscribed));
    }
}

pub(super) fn register(shared: &Shared, subscribed: &Subscribed) -> bool {
    let taken = shared.lua.events.add(subscribed);
    if !taken {
        host::warning(b"Lua event_hdl: too many subscriptions, the new one is left out.");
    }
    taken
}

/// C: `event_hdl_deinit`: a soft stop ends the subscriptions there are, each after what it has queued. One made
/// by then stays.
fn end_at_soft_stop(shared: &Shared, subscription: &Arc<Subscription>) -> Option<JoinHandle<()>> {
    let mut state = shared.state.subscribe();
    if *state.borrow_and_update() >= State::Stopping {
        return None;
    }
    let subscription = subscription.clone();
    Some(spawn_local(async move {
        if state.wait_for(|&s| s >= State::Stopping).await.is_ok() {
            subscription.unsubscribe();
        }
    }))
}

pub(super) async fn run(shared: Arc<Shared>, subscribed: Subscribed) {
    let at = subscribed.state() as usize;
    let subscription = subscribed.subscription.clone();
    // C: an async subscription is one of the `jobs` until its end has been taken.
    let _job = Job::new(&shared);
    let ending = end_at_soft_stop(&shared, &subscription);
    let waker = Arc::new(Waker::default());
    subscription.attend(waker.clone());
    let mut context = StreamContext::default();
    let mut current: Option<Coroutine> = None;
    loop {
        if let Some(waiting) = subscription.take_overflow() {
            let trace = current.as_ref().and_then(|coroutine| {
                let state = shared.lua.lock(at)?;
                Some(state.trace_of(coroutine))
            });
            let mut message = format!(
                "Lua event_hdl: pausing the subscription because the handler fails to keep up the pace \
                 ({waiting} unconsumed events) from "
            )
            .into_bytes();
            message.extend(trace.unwrap_or_default());
            message.push(b'.');
            host::warning(&message);
        }
        if current.is_none() {
            match subscription.next() {
                None => {
                    waker.raised().await;
                    continue;
                }
                Some(Queued::End) => break,
                Some(event) => {
                    let Some(mut state) = shared.lua.lock(at) else {
                        break;
                    };
                    let started = match &event {
                        Queued::Acme(event) => state.start_acme_event(&subscribed, event),
                        Queued::Event(event) => state.start_event(&subscribed, event),
                        Queued::Proxy(event) => state.start_proxy_event(&subscribed, event),
                        &Queued::Patref { kind, when } => {
                            state.start_patref_event(&subscribed, kind, when)
                        }
                        Queued::End => break,
                    };
                    match started {
                        Ok(coroutine) => current = Some(coroutine),
                        Err(_) => {
                            drop(state);
                            send_error(&shared, None, &[b"Lua event_hdl: unknown error."]);
                            continue;
                        }
                    }
                }
            }
        }
        let Some(coroutine) = current.as_mut() else {
            continue;
        };
        let outcome = {
            let Some(mut state) = shared.lua.lock(at) else {
                break;
            };
            let mut host = TaskHost {
                stream: None,
                shared: &shared,
                waker: &waker,
                applet: None,
            };
            state.resume(coroutine, &mut context, &mut host, true)
        };
        crate::clock::renew();
        let failure: &[u8] = match outcome {
            Outcome::Again(Wake::Now) => {
                turn().await;
                continue;
            }
            // An event which comes wakes the function too.
            Outcome::Again(Wake::After(millis)) => {
                tokio::select! {
                    () = sleep(Duration::from_millis(millis)) => {}
                    () = waker.raised() => {}
                }
                continue;
            }
            Outcome::Again(Wake::Event | Wake::Sent) => {
                waker.raised().await;
                continue;
            }
            Outcome::Done { .. } => b"",
            Outcome::Error(ref text) | Outcome::Panic(ref text) => text,
            Outcome::Timeout => b"execution timeout",
            Outcome::BurstTimeout => b"burst timeout",
            Outcome::OutOfMemory => b"unknown error",
            Outcome::NotAllowed => b"unknown error",
        };
        if !failure.is_empty() {
            let message = [b"Lua event_hdl: ", failure, b"."].concat();
            send_error(&shared, None, &[&message]);
        }
        if let Some(coroutine) = current.take()
            && let Some(mut state) = shared.lua.lock(at)
        {
            state.finish(coroutine);
        }
        // Others run between two events.
        turn().await;
    }
    if let Some(ending) = ending {
        ending.abort();
    }
    shared.lua.events.remove(&subscription);
    if let Some(mut state) = shared.lua.lock(at) {
        if let Some(coroutine) = current {
            state.finish(coroutine);
        }
        state.release(context);
        state.release_subscription(subscribed);
    }
}
