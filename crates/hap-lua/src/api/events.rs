//! `core.event_sub` and `:event_sub`: functions called for what happens to the servers (`hlua_event_*`,
//! `event_hdl.c`).
//!
//! Every subscription has a queue, which whoever an event happens to fills ([`Subscription::publish`]) and the
//! runtime empties, one call after the other. The queue is cut at the length C cuts it at: past
//! [`QUEUE_LIMIT`] the subscription takes no more until what waits has been handled.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use hap_sample::pattern::File;

use super::core::{Outcome, nothing};
use super::{Shared, Signal, lock, proxy};
use crate::error::LuaError;
use crate::value::{TableRef, Type, Value};
use crate::vm::{Action, Lua, Ref};

/// The events which wait when C pauses a subscription.
pub const QUEUE_LIMIT: usize = 100;

/// The kinds of one family of events, as bits.
pub mod kind {
    pub const SERVER_ADD: u32 = 1;
    pub const SERVER_DEL: u32 = 2;
    pub const SERVER_UP: u32 = 4;
    pub const SERVER_DOWN: u32 = 8;
    pub const SERVER_STATE: u32 = 16;
    pub const SERVER_ADMIN: u32 = 32;
    pub const SERVER_CHECK: u32 = 64;
    pub const SERVER_INETADDR: u32 = 128;
    pub const SERVER_NAME: u32 = 256;
}

const SERVER: u8 = 1;
const PAT_REF: u8 = 2;
const ACME: u8 = 3;
const PROXY: u8 = 4;

/// `event_hdl_sub_type_map`
const TYPES: [(&str, u8, u32); 24] = [
    ("SERVER", SERVER, u32::MAX),
    ("SERVER_ADD", SERVER, kind::SERVER_ADD),
    ("SERVER_DEL", SERVER, kind::SERVER_DEL),
    ("SERVER_UP", SERVER, kind::SERVER_UP),
    ("SERVER_DOWN", SERVER, kind::SERVER_DOWN),
    ("SERVER_STATE", SERVER, kind::SERVER_STATE),
    ("SERVER_ADMIN", SERVER, kind::SERVER_ADMIN),
    ("SERVER_CHECK", SERVER, kind::SERVER_CHECK),
    ("SERVER_INETADDR", SERVER, kind::SERVER_INETADDR),
    ("SERVER_NAME", SERVER, kind::SERVER_NAME),
    ("PAT_REF", PAT_REF, u32::MAX),
    ("PAT_REF_ADD", PAT_REF, 1),
    ("PAT_REF_DEL", PAT_REF, 2),
    ("PAT_REF_SET", PAT_REF, 4),
    ("PAT_REF_COMMIT", PAT_REF, 8),
    ("PAT_REF_CLEAR", PAT_REF, 16),
    ("ACME", ACME, u32::MAX),
    ("ACME_NEWCERT", ACME, 1),
    ("ACME_DEPLOY", ACME, 2),
    ("PROXY", PROXY, u32::MAX),
    ("PROXY_ADD", PROXY, 1),
    ("PROXY_DEL", PROXY, 2),
    ("PROXY_PUB", PROXY, 4),
    ("PROXY_UNPUB", PROXY, 8),
];

/// Whose events a subscription is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Global,
    Proxy(usize),
    Server(usize, usize),
    /// A pattern reference, by the address of its file.
    Patref(usize),
}

/// The bits of the types of `PROXY`.
pub mod proxy_kind {
    pub const ADD: u32 = 1;
    pub const DEL: u32 = 2;
    pub const PUB: u32 = 4;
    pub const UNPUB: u32 = 8;
}

/// Something which has happened to a backend added at run time (`event_hdl_cb_data_proxy`).
#[derive(Debug, Clone)]
pub struct ProxyEvent {
    /// One of [`proxy_kind`].
    pub kind: u32,
    /// The number of the proxy.
    pub proxy: usize,
    pub name: Vec<u8>,
    pub uuid: u32,
    /// `proxy_cap_str`
    pub cap: &'static str,
    /// `(null)` where there is none.
    pub guid: Vec<u8>,
    /// Seconds since the epoch.
    pub when: i64,
}

/// The result of a check (`event_hdl_cb_data_server_checkres`).
#[derive(Debug, Clone)]
pub struct CheckResult {
    pub agent: bool,
    /// `FAILED`, `PASSED` or `CONDPASS`; `None` while there is none.
    pub result: Option<&'static str>,
    pub duration: i64,
    pub short: &'static str,
    pub description: &'static str,
    /// Only for a check which got to the data.
    pub code: Option<i64>,
    pub health: i64,
    pub rise: i64,
    pub fall: i64,
}

/// The bits of `SRV_ADMF_*`.
pub mod admin {
    pub const FMAINT: u8 = 0x01;
    pub const IMAINT: u8 = 0x02;
    pub const CMAINT: u8 = 0x04;
    pub const FDRAIN: u8 = 0x08;
    pub const IDRAIN: u8 = 0x10;
    pub const RMAINT: u8 = 0x20;
}

/// What an event carries beside what names the server.
#[derive(Debug, Clone)]
pub enum Detail {
    None,
    State {
        /// The change is an administrative one.
        admin: bool,
        check: Option<CheckResult>,
        cause: &'static str,
        old: &'static str,
        new: &'static str,
        requeued: u32,
    },
    Admin {
        cause: &'static str,
        old: u8,
        new: u8,
        requeued: u32,
    },
    Check(CheckResult),
}

/// Something which has happened to a server.
#[derive(Debug, Clone)]
pub struct ServerEvent {
    /// One of [`kind`].
    pub kind: u32,
    /// The numbers of the proxy and the server.
    pub server: (usize, usize),
    pub name: Vec<u8>,
    pub puid: u32,
    pub rid: u32,
    pub proxy_name: Vec<u8>,
    pub proxy_uuid: u32,
    pub detail: Detail,
    /// Seconds since the epoch.
    pub when: i64,
}

impl ServerEvent {
    fn name_of_kind(&self) -> &'static str {
        name_of(SERVER, self.kind)
    }
}

/// What a `dns-01` challenge wants deployed (`event_hdl_cb_data_acme_deploy`).
#[derive(Debug, Clone)]
pub struct AcmeDeploy {
    pub domain: Vec<u8>,
    pub wildcard: bool,
    pub thumbprint: Vec<u8>,
    pub dns_record: Vec<u8>,
    pub provider: Option<Vec<u8>>,
    pub vars: Option<Vec<u8>>,
}

/// Something the ACME client tells: a record to deploy, or else a new
/// certificate.
#[derive(Debug, Clone)]
pub struct AcmeEvent {
    pub certificate: Vec<u8>,
    pub deploy: Option<AcmeDeploy>,
    /// Seconds since the epoch.
    pub when: i64,
}

impl AcmeEvent {
    fn kind(&self) -> (u32, &'static str) {
        match self.deploy {
            None => (1, "ACME_NEWCERT"),
            Some(_) => (2, "ACME_DEPLOY"),
        }
    }
}

/// The name of one type of a family.
fn name_of(family: u8, bits: u32) -> &'static str {
    let found = TYPES.iter().find(|t| t.1 == family && t.2 == bits);
    found.map_or("", |t| t.0)
}

/// What the runtime takes from the queue of a subscription.
#[derive(Debug)]
pub enum Queued {
    Event(Arc<ServerEvent>),
    Acme(Arc<AcmeEvent>),
    Proxy(Arc<ProxyEvent>),
    /// An event of a pattern reference, which carries nothing but its name.
    Patref {
        kind: u32,
        when: i64,
    },
    /// No more will come: the subscription is over.
    End,
}

/// One subscription, as those who tell of events and the one who handles them share it.
pub struct Subscription {
    family: u8,
    mask: u32,
    pub target: Target,
    queue: Mutex<VecDeque<Queued>>,
    paused: AtomicBool,
    unsubscribed: AtomicBool,
    /// The length of the queue when it was paused, until it has been said.
    overflow: AtomicUsize,
    signal: Mutex<Option<Arc<dyn Signal>>>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Subscription {
    fn new(family: u8, mask: u32, target: Target) -> Subscription {
        Subscription {
            family,
            mask,
            target,
            queue: Mutex::default(),
            paused: AtomicBool::new(false),
            unsubscribed: AtomicBool::new(false),
            overflow: AtomicUsize::new(0),
            signal: Mutex::default(),
        }
    }

    pub fn is_over(&self) -> bool {
        self.unsubscribed.load(Ordering::Acquire)
    }

    /// Queues the event if the subscription takes it.
    pub fn publish(&self, event: &Arc<ServerEvent>) {
        if self.family == SERVER && self.mask & event.kind == event.kind {
            self.queue(Queued::Event(event.clone()));
        }
    }

    /// The same of an event of the ACME client, which the global list alone
    /// hears of.
    pub fn publish_acme(&self, event: &Arc<AcmeEvent>) {
        let kind = event.kind().0;
        if self.family == ACME && self.target == Target::Global && self.mask & kind == kind {
            self.queue(Queued::Acme(event.clone()));
        }
    }

    pub fn publish_proxy(&self, event: &Arc<ProxyEvent>) {
        if self.family == PROXY && self.mask & event.kind == event.kind {
            self.queue(Queued::Proxy(event.clone()));
        }
    }

    /// One of `hap_sample::pattern::change`, which only a list of that reference hears of.
    pub fn publish_patref(&self, kind: u32, when: i64) {
        if self.family == PAT_REF && self.mask & kind == kind {
            self.queue(Queued::Patref { kind, when });
        }
    }

    fn queue(&self, event: Queued) {
        {
            let mut queue = guard(&self.queue);
            if self.paused.load(Ordering::Relaxed) || self.is_over() {
                return;
            }
            queue.push_back(event);
            if queue.len() > QUEUE_LIMIT {
                self.paused.store(true, Ordering::Relaxed);
                self.overflow.store(queue.len(), Ordering::Relaxed);
            }
        }
        self.raise();
    }

    fn raise(&self) {
        if let Some(signal) = &*guard(&self.signal) {
            signal.raise();
        }
    }

    /// What wakes whoever handles the queue.
    pub fn attend(&self, signal: Arc<dyn Signal>) {
        *guard(&self.signal) = Some(signal);
    }

    /// The next of the queue. One which has found it empty takes events again.
    pub fn next(&self) -> Option<Queued> {
        let mut queue = guard(&self.queue);
        let next = queue.pop_front();
        if next.is_none() {
            self.paused.store(false, Ordering::Relaxed);
        }
        next
    }

    /// How many events waited when the subscription was paused, once.
    pub fn take_overflow(&self) -> Option<usize> {
        Some(self.overflow.swap(0, Ordering::Relaxed)).filter(|&n| n != 0)
    }

    /// `event_hdl_unsubscribe`: what waits is still handled.
    pub fn unsubscribe(&self) {
        {
            let mut queue = guard(&self.queue);
            if self.unsubscribed.swap(true, Ordering::AcqRel) {
                return;
            }
            queue.push_back(Queued::End);
        }
        self.raise();
    }
}

/// A subscription and the function of the state it was made in.
pub struct Subscribed {
    pub subscription: Arc<Subscription>,
    pub(super) function: Ref,
    /// The `core.thread` of that state.
    pub(super) state: u32,
    /// The file whose list it is, for [`Target::Patref`].
    pub file: Option<Arc<File>>,
}

impl Subscribed {
    /// The `core.thread` of the state the function is in.
    pub fn state(&self) -> u32 {
        self.state
    }
}

/// `hlua_check_event_sub_types`: the family of the first type and the types of it.
fn types(lua: &mut Lua, at: usize) -> Result<(u8, u32), LuaError> {
    let value = lua.arg(at);
    let Value::Table(table) = value else {
        let message = format!("table of strings expected, got {}", lua.type_name(value));
        return Err(lua.arg_error(1, &message));
    };
    let (mut family, mut mask) = (0, 0);
    let mut key = Value::Nil;
    while let Some((next, value)) = lua.next_entry(table, key)? {
        key = next;
        let Value::Str(_) = value else {
            // C names the type of the table.
            let message = "table of strings expected, got table";
            return Err(lua.arg_error(1, message));
        };
        let name = lua.bytes(value).map(|b| super::c_bytes(b).to_vec());
        let name = name.unwrap_or_default();
        let Some(&(_, of, bits)) = TYPES.iter().find(|t| t.0.as_bytes() == name) else {
            let name = String::from_utf8_lossy(&name);
            let message = format!("'{name}' event type is unknown");
            return Err(lua.arg_error(1, &message));
        };
        if family == 0 {
            family = of;
        }
        if family == of {
            mask |= bits;
        }
    }
    Ok((family, mask))
}

/// `hlua_event_sub`: the types and the function, of `target`. `method` calls have the object before them,
/// which C takes off the stack first, so that its errors count from the types.
pub(super) fn subscribe(lua: &mut Lua, data: &Shared, target: Target, method: bool) -> Outcome {
    subscribe_to(lua, data, target, None, method)
}

/// The same of the list of a pattern reference.
pub(super) fn subscribe_patref(lua: &mut Lua, data: &Shared, file: Arc<File>) -> Outcome {
    let target = Target::Patref(Arc::as_ptr(&file) as usize);
    subscribe_to(lua, data, target, Some(file), true)
}

fn subscribe_to(
    lua: &mut Lua,
    data: &Shared,
    target: Target,
    file: Option<Arc<File>>,
    method: bool,
) -> Outcome {
    let skip = usize::from(method);
    if lua.top() != skip + 2 {
        return Err(lua.error_from_host("'event_sub' needs 2 arguments"));
    }
    let (state, running) = {
        let data = lock(data);
        (data.state, data.running.is_some())
    };
    // While the configuration is read, the first thread alone subscribes.
    if !running && state > 1 {
        return nothing();
    }
    let (family, mask) = types(lua, skip + 1)?;
    if family == 0 {
        return Err(lua.error_from_host("event_sub: no valid event types were provided"));
    }
    let function = lua.arg(skip + 2);
    if function.type_of() != Type::Function {
        let message = format!("function expected, got {}", lua.type_name(function));
        return Err(lua.arg_error(2, &message));
    }
    let function = lua.create_ref(function)?;
    let subscription = Arc::new(Subscription::new(family, mask, target));
    let subscribed = Subscribed {
        subscription: subscription.clone(),
        function,
        state,
        file,
    };
    let object = object(lua, &subscription)?;
    if !running {
        lock(data).subscriptions.push(subscribed);
        lua.push(object)?;
        return Ok(Action::Return(1));
    }
    lua.push(object)?;
    let mut subscribed = Some(subscribed);
    Ok(Action::Host(Box::new(move |_, host| {
        if let Some(subscribed) = subscribed.take() {
            host.subscribe(subscribed);
        }
        Ok(Action::Return(1))
    })))
}

/// `core.event_sub`
pub(super) fn global(lua: &mut Lua, data: &Shared) -> Outcome {
    subscribe(lua, data, Target::Global, false)
}

/// The registry name of the class of the objects.
const CLASS: &str = "EventSub";

fn class(lua: &mut Lua) -> Result<TableRef, LuaError> {
    let registry = lua.registry;
    if let Value::Table(class) = lua.get_field(registry, CLASS)? {
        return Ok(class);
    }
    let class = lua.create_table(0, 1)?;
    lua.set_field(registry, CLASS, Value::Table(class))?;
    let tostring = lua.create_function(Vec::new(), |lua| {
        let text = lua.new_string("HAProxy class EventSub")?;
        lua.push(text)?;
        Ok(Action::Return(1))
    })?;
    lua.set_field(class, "__tostring", tostring)?;
    let collect = lua.create_function(Vec::new(), collect)?;
    lua.set_field(class, "__gc", collect)?;
    Ok(class)
}

/// The subscription of the object in argument 1.
fn subscription(lua: &mut Lua) -> Result<Arc<Subscription>, LuaError> {
    let object = lua.arg(1);
    let class = class(lua)?;
    if let Value::Table(table) = object
        && lua.metatable(object) == Some(class)
    {
        let held = lua.raw_get(table, Value::Int(0));
        if let Some(subscription) = lua.userdata::<Arc<Subscription>>(held) {
            return Ok(subscription.clone());
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

fn unsub(lua: &mut Lua) -> Outcome {
    subscription(lua)?.unsubscribe();
    nothing()
}

/// `hlua_event_sub_gc`: the object gives up its reference, and the subscription stays.
fn collect(lua: &mut Lua) -> Outcome {
    subscription(lua)?;
    nothing()
}

/// `hlua_fcn_new_event_sub`
fn object(lua: &mut Lua, subscription: &Arc<Subscription>) -> Result<Value, LuaError> {
    let class = class(lua)?;
    let object = lua.create_table(0, 0)?;
    lua.set_metatable(Value::Table(object), Some(class));
    let held = lua.create_userdata(subscription.clone(), 0)?;
    lua.raw_set(object, Value::Int(0), held)?;
    let function = lua.create_function(Vec::new(), unsub)?;
    lua.set_field(object, "unsub", function)?;
    Ok(Value::Table(object))
}

fn set_text(lua: &mut Lua, table: TableRef, name: &str, text: &[u8]) -> Result<(), LuaError> {
    let text = lua.new_string(text)?;
    lua.set_field(table, name, text)
}

fn set_int(lua: &mut Lua, table: TableRef, name: &str, value: i64) -> Result<(), LuaError> {
    lua.set_field(table, name, Value::Int(value))
}

fn set_bool(lua: &mut Lua, table: TableRef, name: &str, value: bool) -> Result<(), LuaError> {
    lua.set_field(table, name, Value::Bool(value))
}

fn subtable(lua: &mut Lua, table: TableRef, name: &str) -> Result<TableRef, LuaError> {
    let new = lua.create_table(0, 0)?;
    lua.set_field(table, name, Value::Table(new))?;
    Ok(new)
}

/// `hlua_event_hdl_cb_push_event_checkres`
fn check_fields(lua: &mut Lua, table: TableRef, check: &CheckResult) -> Result<(), LuaError> {
    set_bool(lua, table, "agent", check.agent)?;
    if let Some(result) = check.result {
        set_text(lua, table, "result", result.as_bytes())?;
    }
    set_int(lua, table, "duration", check.duration)?;
    let reason = subtable(lua, table, "reason")?;
    set_text(lua, reason, "short", check.short.as_bytes())?;
    set_text(lua, reason, "desc", check.description.as_bytes())?;
    if let Some(code) = check.code {
        set_int(lua, reason, "code", code)?;
    }
    let health = subtable(lua, table, "health")?;
    set_int(lua, health, "cur", check.health)?;
    set_int(lua, health, "rise", check.rise)?;
    set_int(lua, health, "fall", check.fall)
}

fn admin_matrix(lua: &mut Lua, table: TableRef, name: &str, flags: u8) -> Result<(), LuaError> {
    use admin::{CMAINT, FDRAIN, FMAINT, IDRAIN, IMAINT, RMAINT};
    let matrix = subtable(lua, table, name)?;
    for (name, mask) in [
        ("MAINT", FMAINT | IMAINT | RMAINT),
        ("FMAINT", FMAINT),
        ("IMAINT", IMAINT),
        ("RMAINT", RMAINT),
        ("CMAINT", CMAINT),
        ("DRAIN", FDRAIN | IDRAIN),
        ("FDRAIN", FDRAIN),
        ("IDRAIN", IDRAIN),
    ] {
        set_bool(lua, matrix, name, flags & mask != 0)?;
    }
    Ok(())
}

fn data_table(lua: &mut Lua, data: &Shared, event: &ServerEvent) -> Result<Value, LuaError> {
    let table = lua.create_table(0, 0)?;
    set_text(lua, table, "name", &event.name)?;
    set_int(lua, table, "puid", event.puid.into())?;
    set_int(lua, table, "rid", event.rid.into())?;
    set_text(lua, table, "proxy_name", &event.proxy_name)?;
    set_int(lua, table, "proxy_uuid", event.proxy_uuid.into())?;
    match &event.detail {
        Detail::None => {}
        Detail::State {
            admin,
            check,
            cause,
            old,
            new,
            requeued,
        } => {
            let state = subtable(lua, table, "state")?;
            set_bool(lua, state, "admin", *admin)?;
            if let Some(check) = check {
                let fields = subtable(lua, state, "check")?;
                check_fields(lua, fields, check)?;
            }
            set_text(lua, state, "cause", cause.as_bytes())?;
            set_text(lua, state, "old_state", old.as_bytes())?;
            set_text(lua, state, "new_state", new.as_bytes())?;
            set_int(lua, state, "requeued", (*requeued).into())?;
        }
        Detail::Admin {
            cause,
            old,
            new,
            requeued,
        } => {
            let admin = subtable(lua, table, "admin")?;
            set_text(lua, admin, "cause", cause.as_bytes())?;
            admin_matrix(lua, admin, "old_admin", *old)?;
            admin_matrix(lua, admin, "new_admin", *new)?;
            set_int(lua, admin, "requeued", (*requeued).into())?;
        }
        Detail::Check(check) => {
            let fields = subtable(lua, table, "check")?;
            check_fields(lua, fields, check)?;
        }
    }
    let world = lock(data).world.clone();
    let (at, number) = event.server;
    if world.is_some_and(|w| w.server(at, number).is_some_and(|s| s.present)) {
        let server = proxy::new_server(lua, data, at, number)?;
        lua.set_field(table, "reference", server)?;
    }
    Ok(Value::Table(table))
}

/// The arguments of the function for one event.
pub(super) fn arguments(
    lua: &mut Lua,
    data: &Shared,
    subscribed: &Subscribed,
    event: &ServerEvent,
) -> Result<Vec<Value>, LuaError> {
    Ok(vec![
        lua.new_string(event.name_of_kind())?,
        data_table(lua, data, event)?,
        object(lua, &subscribed.subscription)?,
        Value::Int(event.when),
    ])
}

/// The registry name of the class of what the ACME client's events carry.
const ACME_CLASS: &str = "AcmeEvent";

fn acme_class(lua: &mut Lua) -> Result<TableRef, LuaError> {
    let registry = lua.registry;
    if let Value::Table(class) = lua.get_field(registry, ACME_CLASS)? {
        return Ok(class);
    }
    let class = lua.create_table(0, 1)?;
    lua.set_field(registry, ACME_CLASS, Value::Table(class))?;
    let tostring = lua.create_function(Vec::new(), |lua| {
        let text = lua.new_string("HAProxy class AcmeEvent")?;
        lua.push(text)?;
        Ok(Action::Return(1))
    })?;
    lua.set_field(class, "__tostring", tostring)?;
    Ok(class)
}

/// `hlua_fcn_new_acme_event_deploy()`, `hlua_fcn_new_acme_event_newcert()`
fn acme_table(lua: &mut Lua, event: &AcmeEvent) -> Result<Value, LuaError> {
    let table = lua.create_table(0, 0)?;
    let class = acme_class(lua)?;
    lua.set_metatable(Value::Table(table), Some(class));
    set_text(lua, table, "crtname", &event.certificate)?;
    if let Some(deploy) = &event.deploy {
        set_text(lua, table, "domain", &deploy.domain)?;
        set_bool(lua, table, "wildcard", deploy.wildcard)?;
        set_text(lua, table, "thumbprint", &deploy.thumbprint)?;
        set_text(lua, table, "dns_record", &deploy.dns_record)?;
        if let Some(provider) = &deploy.provider {
            set_text(lua, table, "provider", provider)?;
        }
        if let Some(vars) = &deploy.vars {
            set_text(lua, table, "vars", vars)?;
        }
    }
    Ok(Value::Table(table))
}

/// The table of a proxy event, with the object of the proxy while it is there.
fn proxy_table(lua: &mut Lua, data: &Shared, event: &ProxyEvent) -> Result<Value, LuaError> {
    let table = lua.create_table(0, 0)?;
    set_text(lua, table, "name", &event.name)?;
    set_int(lua, table, "uuid", event.uuid.into())?;
    set_text(lua, table, "cap", event.cap.as_bytes())?;
    set_text(lua, table, "guid", &event.guid)?;
    let world = lock(data).world.clone();
    let there = |w: Arc<dyn super::World>| {
        // Not one which has been deleted.
        w.proxies().contains(&event.proxy)
            && w.proxy(event.proxy).is_some_and(|p| p.uuid == event.uuid)
    };
    if world.is_some_and(there) {
        let proxy = proxy::new_proxy(lua, data, event.proxy)?;
        lua.set_field(table, "reference", proxy)?;
    }
    Ok(Value::Table(table))
}

/// The arguments of the function for one event of the ACME client.
pub(super) fn acme_arguments(
    lua: &mut Lua,
    subscribed: &Subscribed,
    event: &AcmeEvent,
) -> Result<Vec<Value>, LuaError> {
    Ok(vec![
        lua.new_string(event.kind().1)?,
        acme_table(lua, event)?,
        object(lua, &subscribed.subscription)?,
        Value::Int(event.when),
    ])
}

/// The arguments of the function for one event of a proxy.
pub(super) fn proxy_arguments(
    lua: &mut Lua,
    data: &Shared,
    subscribed: &Subscribed,
    event: &ProxyEvent,
) -> Result<Vec<Value>, LuaError> {
    let name = name_of(PROXY, event.kind);
    Ok(vec![
        lua.new_string(name)?,
        proxy_table(lua, data, event)?,
        object(lua, &subscribed.subscription)?,
        Value::Int(event.when),
    ])
}

/// `ACME.challenge_ready(crt, domain)`
fn challenge_ready(lua: &mut Lua, data: &Shared) -> Outcome {
    if lua.top() != 2 {
        return Err(lua.error_from_host("'ACME.challenge_ready' needs 2 arguments."));
    }
    let certificate = lua.check_string(1)?;
    let domain = lua.check_string(2)?;
    let (certificate, domain) = (super::c_bytes(&certificate), super::c_bytes(&domain));
    let world = lock(data).world.clone();
    let answer = world.map_or(Err(false), |w| w.acme_challenge_ready(certificate, domain));
    match answer {
        Ok(remain) => {
            lua.push(Value::Int(remain as i64))?;
            Ok(Action::Return(1))
        }
        Err(known) => {
            let message = if known {
                [
                    b"ACME.challenge_ready: domain '",
                    domain,
                    b"' not found for certificate '",
                    certificate,
                    b"'",
                ]
                .concat()
            } else {
                [
                    b"ACME.challenge_ready: certificate '",
                    certificate,
                    b"' not found",
                ]
                .concat()
            };
            Err(lua.error_from_host(message))
        }
    }
}

/// The `ACME` table.
pub(super) fn open(lua: &mut Lua, data: &Shared) -> Result<(), LuaError> {
    let table = lua.create_table(0, 1)?;
    lua.set_global("ACME", Value::Table(table))?;
    super::core::add(lua, data, table, "challenge_ready", challenge_ready)
}

/// The arguments of the function for one event of a pattern reference.
pub(super) fn patref_arguments(
    lua: &mut Lua,
    subscribed: &Subscribed,
    kind: u32,
    when: i64,
) -> Result<Vec<Value>, LuaError> {
    Ok(vec![
        lua.new_string(name_of(PAT_REF, kind))?,
        object(lua, &subscribed.subscription)?,
        Value::Int(when),
    ])
}
