//! Events of the servers: who has subscribed to them, what is published when, and the task which calls the
//! function of each subscription. C: server.c: srv_update_status, hlua.c: hlua_event_runner

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hap_lua::api::{
    AcmeDeploy, AcmeEvent, CheckResult, Coroutine, Detail, Outcome, Queued, ServerEvent, Signal,
    StreamContext, Subscribed, Subscription, Target, Wake, admin, kind,
};
use parking_lot::{Mutex, RwLock};
use tokio::sync::Notify;
use tokio::task::{spawn_local, yield_now};
use tokio::time::sleep;

use super::task::TaskHost;
use super::{host, send_error};
use crate::checks::Kind;
use crate::checks::status::Status;
use crate::runtime::Shared;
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
    pub(super) fn add(&self, subscription: Arc<Subscription>) -> bool {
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

    /// The subscriptions of the server first, then the global ones.
    fn publish(&self, event: ServerEvent) {
        let server = event.server;
        let event = Arc::new(event);
        let list = self.list.read();
        for target in [Target::Server(server.0, server.1), Target::Global] {
            for one in list.iter().filter(|s| s.target == target) {
                one.publish(&event);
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

    /// The subscriptions to one server end with it.
    fn end_of(&self, server: (usize, usize)) {
        let target = Target::Server(server.0, server.1);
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
        shared.lua.events.end_of(server);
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

/// Takes what a function has subscribed to and handles its events on the calling thread.
pub(super) fn subscribe(shared: &Arc<Shared>, subscribed: Subscribed) {
    if register(shared, &subscribed) {
        spawn_local(run(shared.clone(), subscribed));
    }
}

pub(super) fn register(shared: &Shared, subscribed: &Subscribed) -> bool {
    let taken = shared.lua.events.add(subscribed.subscription.clone());
    if !taken {
        host::warning(b"Lua event_hdl: too many subscriptions, the new one is left out.");
    }
    taken
}

pub(super) async fn run(shared: Arc<Shared>, subscribed: Subscribed) {
    let at = subscribed.state() as usize;
    let subscription = subscribed.subscription.clone();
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
                shared: &shared,
                waker: &waker,
                applet: None,
            };
            state.resume(coroutine, &mut context, &mut host, true)
        };
        let failure: &[u8] = match outcome {
            Outcome::Again(Wake::Now) => {
                yield_now().await;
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
            Outcome::Error(ref text) => text,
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
        yield_now().await;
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
