//! `core.proxies`, `core.frontends`, `core.backends` and the Proxy and Server objects (`hlua_proxy_*`,
//! `hlua_server_*`, `hlua_listable_*`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::c_bytes;
use super::core::{Outcome, add, not_served, nothing};
use super::stktable;
use super::{
    Forced, MailersInfo, Object, ProxyCommand, ProxyInfo, ServerCommand, ServerInfo, Shared, Stat,
    World, events, lock, trace,
};
use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua};

type Method = fn(&mut Lua, &Shared) -> Outcome;

/// What the userdata of an object holds.
#[derive(Clone, Copy)]
struct Proxy(usize);

#[derive(Clone, Copy)]
struct Server(usize, usize);

/// A list of proxies: those with one of these capabilities.
#[derive(Clone, Copy)]
struct Proxies {
    frontends: bool,
    backends: bool,
}

#[derive(Clone, Copy)]
struct Servers(usize);

/// What there is to list while the scripts are loaded: C has read no proxy before its `global` section.
struct Empty;

impl World for Empty {
    fn proxies(&self) -> Vec<usize> {
        Vec::new()
    }
    fn proxy(&self, _: usize) -> Option<ProxyInfo> {
        None
    }
    fn servers(&self, _: usize) -> Vec<usize> {
        Vec::new()
    }
    fn server(&self, _: usize, _: usize) -> Option<ServerInfo> {
        None
    }
    fn mailers(&self, _: usize) -> Option<Arc<MailersInfo>> {
        None
    }
}

pub(super) fn world(data: &Shared) -> Arc<dyn World> {
    lock(data).world.clone().unwrap_or_else(|| Arc::new(Empty))
}

/// The class registered as `name`, made with `fill` on first use.
pub(super) fn class(
    lua: &mut Lua,
    name: &str,
    fill: impl FnOnce(&mut Lua, TableRef) -> Result<(), LuaError>,
) -> Result<TableRef, LuaError> {
    let registry = lua.registry;
    if let Value::Table(class) = lua.get_field(registry, name)? {
        return Ok(class);
    }
    let class = lua.create_table(0, 4)?;
    fill(lua, class)?;
    set_tostring(lua, class, name)?;
    lua.set_field(registry, name, Value::Table(class))?;
    Ok(class)
}

/// `hlua_register_metatable`: what `tostring` says of an object of the class.
pub(super) fn set_tostring(lua: &mut Lua, class: TableRef, name: &str) -> Result<(), LuaError> {
    let text = format!("HAProxy class {name}");
    let tostring = lua.create_function(Vec::new(), move |lua| {
        let text = lua.new_string(&text)?;
        lua.push(text)?;
        Ok(Action::Return(1))
    })?;
    lua.set_field(class, "__tostring", tostring)
}

/// Gives `class` a `__gc` which only looks at its argument.
fn collector(
    lua: &mut Lua,
    class: TableRef,
    check: fn(&mut Lua) -> Result<(), LuaError>,
) -> Result<(), LuaError> {
    let function = lua.create_function(Vec::new(), move |lua| {
        check(lua)?;
        nothing()
    })?;
    lua.set_field(class, "__gc", function)
}

/// A table of the class `class` with `held` at 0.
pub(super) fn object<T: std::any::Any + Send>(
    lua: &mut Lua,
    class: TableRef,
    held: T,
) -> Result<TableRef, LuaError> {
    let object = lua.create_table(0, 0)?;
    lua.set_metatable(Value::Table(object), Some(class));
    let held = lua.create_userdata(held, 0)?;
    lua.raw_set(object, Value::Int(0), held)?;
    Ok(object)
}

/// `hlua_checkudata`: what the object in argument 1, of the class `name`, holds.
pub(super) fn held<T: std::any::Any + Copy>(lua: &mut Lua, name: &str) -> Result<T, LuaError> {
    let object = lua.arg(1);
    let registry = lua.registry;
    let class = lua.get_field(registry, name)?;
    if let (Value::Table(table), Value::Table(class)) = (object, class)
        && lua.metatable(object) == Some(class)
    {
        let held = lua.raw_get(table, Value::Int(0));
        if let Some(held) = lua.userdata::<T>(held) {
            return Ok(*held);
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

pub(super) fn returns(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn string(lua: &mut Lua, text: &[u8]) -> Outcome {
    let text = lua.new_string(text)?;
    returns(lua, text)
}

fn boolean(lua: &mut Lua, value: bool) -> Outcome {
    returns(lua, Value::Bool(value))
}

fn integer(lua: &mut Lua, value: u32) -> Outcome {
    returns(lua, Value::Int(value.into()))
}

/// Says once that an attribute is deprecated (`hlua_proxy_index`, `hlua_server_index`).
fn deprecated(
    lua: &mut Lua,
    data: &Shared,
    said: &'static AtomicBool,
    what: (&'static str, &'static str, &'static str),
    method: Method,
) -> Outcome {
    let result = method(lua, data)?;
    if said.swap(true, Ordering::Relaxed) {
        return Ok(result);
    }
    let (class, attribute, function) = what;
    let trace = trace::traceback(lua, lua.current_thread());
    let mut message = format!(
        "hlua: use of {class} '{attribute}' attribute is deprecated and will eventually be removed, \
         please use {function}() function instead: "
    )
    .into_bytes();
    message.extend(trace);
    Ok(Action::Host(Box::new(move |_, host| {
        host.warning(&message);
        Ok(result)
    })))
}

fn proxy_name(lua: &mut Lua, data: &Shared) -> Outcome {
    let proxy: Proxy = held(lua, "Proxy")?;
    match world(data).proxy(proxy.0) {
        Some(info) => string(lua, &info.name),
        None => returns(lua, Value::Nil),
    }
}

fn proxy_uuid(lua: &mut Lua, data: &Shared) -> Outcome {
    let proxy: Proxy = held(lua, "Proxy")?;
    match world(data).proxy(proxy.0) {
        Some(info) => string(lua, info.uuid.cast_signed().to_string().as_bytes()),
        None => returns(lua, Value::Nil),
    }
}

fn proxy_cap(lua: &mut Lua, data: &Shared) -> Outcome {
    let proxy: Proxy = held(lua, "Proxy")?;
    let Some(info) = world(data).proxy(proxy.0) else {
        return returns(lua, Value::Nil);
    };
    let cap: &[u8] = match (info.frontend, info.backend) {
        (true, false) => b"frontend",
        (false, true) => b"backend",
        _ => b"proxy",
    };
    string(lua, cap)
}

fn proxy_mode(lua: &mut Lua, data: &Shared) -> Outcome {
    let proxy: Proxy = held(lua, "Proxy")?;
    match world(data).proxy(proxy.0) {
        Some(info) => string(lua, info.mode.as_bytes()),
        None => returns(lua, Value::Nil),
    }
}

fn proxy_active(lua: &mut Lua, data: &Shared) -> Outcome {
    let proxy: Proxy = held(lua, "Proxy")?;
    match world(data).proxy(proxy.0) {
        Some(info) => integer(lua, info.active),
        None => returns(lua, Value::Nil),
    }
}

fn proxy_backups(lua: &mut Lua, data: &Shared) -> Outcome {
    let proxy: Proxy = held(lua, "Proxy")?;
    match world(data).proxy(proxy.0) {
        Some(info) => integer(lua, info.backups),
        None => returns(lua, Value::Nil),
    }
}

fn proxy_mailers(lua: &mut Lua, data: &Shared) -> Outcome {
    let proxy: Proxy = held(lua, "Proxy")?;
    let Some(mailers) = world(data).mailers(proxy.0) else {
        return nothing();
    };
    // In C's order, which `pairs` follows.
    let table = lua.create_table(0, 0)?;
    let tracked = Value::Bool(mailers.track_server_health);
    lua.set_field(table, "track_server_health", tracked)?;
    let level = Value::Int(mailers.level.into());
    lua.set_field(table, "log_level", level)?;
    let servers = lua.create_table(0, 0)?;
    for (name, address) in &mailers.servers {
        let name = lua.new_string(name)?;
        let address = lua.new_string(address)?;
        lua.raw_set(servers, name, address)?;
    }
    lua.set_field(table, "mailservers", Value::Table(servers))?;
    let timeout = Value::Int(mailers.timeout.into());
    lua.set_field(table, "mailservers_timeout", timeout)?;
    for (field, text) in [
        ("smtp_hostname", &mailers.hostname),
        ("smtp_from", &mailers.from),
        ("smtp_to", &mailers.to),
    ] {
        let text = lua.new_string(text)?;
        lua.set_field(table, field, text)?;
    }
    returns(lua, Value::Table(table))
}

fn proxy_event_sub(lua: &mut Lua, data: &Shared) -> Outcome {
    let proxy: Proxy = held(lua, "Proxy")?;
    events::subscribe(lua, data, events::Target::Proxy(proxy.0), true)
}

/// The methods of `Proxy` which change it. A proxy which has been deleted is left alone.
macro_rules! proxy_commands {
    ($($function:ident => ($command:expr, $name:literal)),*) => {
        $(fn $function(lua: &mut Lua, data: &Shared) -> Outcome {
            let proxy: Proxy = held(lua, "Proxy")?;
            let world = world(data);
            if world.proxy(proxy.0).is_some() && !world.proxy_command(proxy.0, $command) {
                return Err(lua.error_from_host(not_served($name)));
            }
            warned(data, nothing())
        })*
    };
}

proxy_commands!(
    pause => (ProxyCommand::Pause, "Proxy:pause"),
    resume => (ProxyCommand::Resume, "Proxy:resume"),
    stop => (ProxyCommand::Stop, "Proxy:stop"),
    shut_bcksess => (ProxyCommand::ShutBackupSessions, "Proxy:shut_bcksess")
);

/// The table of `get_stats`.
fn stats(lua: &mut Lua, data: &Shared, proxy: usize, object: Object, name: &str) -> Outcome {
    let Some(columns) = world(data).stats(proxy, object) else {
        return Err(lua.error_from_host(not_served(name)));
    };
    let table = stat_table(lua, columns)?;
    // The script gives way to others at once.
    lua.yield_soon();
    returns(lua, Value::Table(table))
}

/// A table of statistics by the names of their columns (`hlua_fcn_pushfield`).
pub(super) fn stat_table(
    lua: &mut Lua,
    columns: Vec<(&'static str, Stat)>,
) -> Result<TableRef, LuaError> {
    let table = lua.create_table(0, 0)?;
    for (name, value) in columns {
        let value = match value {
            Stat::Signed(v) => Value::Int(v),
            Stat::Unsigned(v) => match i64::try_from(v) {
                Ok(v) => Value::Int(v),
                Err(_) => Value::Float(v as f64),
            },
            Stat::Text(text) => lua.new_string(c_bytes(&text))?,
        };
        lua.set_field(table, name, value)?;
    }
    Ok(table)
}

fn server_stats(lua: &mut Lua, data: &Shared) -> Outcome {
    let Some((server, _)) = present(lua, data)? else {
        return returns(lua, Value::Nil);
    };
    stats(
        lua,
        data,
        server.0,
        Object::Server(server.1),
        "Server:get_stats",
    )
}

fn proxy_stats(lua: &mut Lua, data: &Shared) -> Outcome {
    let proxy: Proxy = held(lua, "Proxy")?;
    stats(lua, data, proxy.0, Object::Proxy, "Proxy:get_stats")
}

#[derive(Clone, Copy)]
struct Listener(usize, usize);

fn listener_stats(lua: &mut Lua, data: &Shared) -> Outcome {
    let listener: Listener = held(lua, "Listener")?;
    let object = Object::Listener(listener.1);
    stats(lua, data, listener.0, object, "Listener:get_stats")
}

/// `hlua_fcn_new_listener`
fn new_listener(
    lua: &mut Lua,
    data: &Shared,
    proxy: usize,
    number: usize,
) -> Result<Value, LuaError> {
    let class = class(lua, "Listener", |_, _| Ok(()))?;
    let object = object(lua, class, Listener(proxy, number))?;
    add(lua, data, object, "get_stats", listener_stats)?;
    Ok(Value::Table(object))
}

/// Gives the command to the world; `name` is what is refused where the world cannot take it.
fn command(
    data: &Shared,
    server: Server,
    command: ServerCommand<'_>,
    name: &str,
    lua: &mut Lua,
) -> Result<Option<Vec<u8>>, LuaError> {
    world(data)
        .command(server.0, server.1, command)
        .ok_or_else(|| lua.error_from_host(not_served(name)))
}

/// `hlua_pushstrippedstring`, or `nil` for no message.
fn message(lua: &mut Lua, message: Option<Vec<u8>>) -> Outcome {
    let Some(message) = message else {
        return returns(lua, Value::Nil);
    };
    let blank = |c: &u8| matches!(c, b' ' | b'\t' | b'\r' | b'\n');
    let text = c_bytes(&message);
    let start = text.iter().position(|c| !blank(c)).unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|c| !blank(c))
        .map_or(start, |at| at + 1);
    string(lua, &text[start..end])
}

/// Gives `outcome`, after what the command has left to be said.
fn warned(data: &Shared, outcome: Outcome) -> Outcome {
    let Some(warning) = world(data).take_warning() else {
        return outcome;
    };
    let result = outcome?;
    Ok(Action::Host(Box::new(move |_, host| {
        host.warning(&warning);
        Ok(result)
    })))
}

/// The setters which answer with a message.
fn set_text(
    lua: &mut Lua,
    data: &Shared,
    name: &str,
    make: impl for<'a> FnOnce(&'a [u8]) -> ServerCommand<'a>,
) -> Outcome {
    let Some((server, _)) = present(lua, data)? else {
        return returns(lua, Value::Nil);
    };
    let text = super::core::c_string(lua, 2)?;
    let answer = command(data, server, make(&text), name, lua)?;
    message(lua, answer)
}

fn set_maxconn(lua: &mut Lua, data: &Shared) -> Outcome {
    set_text(lua, data, "Server:set_maxconn", |text| {
        ServerCommand::MaxConn(text)
    })
}

fn set_weight(lua: &mut Lua, data: &Shared) -> Outcome {
    set_text(lua, data, "Server:set_weight", |text| {
        ServerCommand::Weight(text)
    })
}

fn set_addr(lua: &mut Lua, data: &Shared) -> Outcome {
    let Some((server, _)) = present(lua, data)? else {
        return returns(lua, Value::Nil);
    };
    let address = super::core::c_string(lua, 2)?;
    let port = match lua.top() {
        0..=2 => None,
        _ => Some(super::core::c_string(lua, 3)?),
    };
    let set = ServerCommand::Address(&address, port.as_deref());
    let answer = command(data, server, set, "Server:set_addr", lua)?;
    message(lua, answer)
}

fn get_addr(lua: &mut Lua, data: &Shared) -> Outcome {
    let Some((server, _)) = present(lua, data)? else {
        return returns(lua, Value::Nil);
    };
    match world(data).server_address(server.0, server.1) {
        Some(address) => string(lua, c_bytes(&address)),
        None => Err(lua.error_from_host(not_served("Server:get_addr"))),
    }
}

/// The commands which give nothing back.
macro_rules! server_commands {
    ($($function:ident => ($command:expr, $name:literal)),*) => {
        $(fn $function(lua: &mut Lua, data: &Shared) -> Outcome {
            if let Some((server, _)) = present(lua, data)? {
                command(data, server, $command, $name, lua)?;
            }
            warned(data, nothing())
        })*
    };
}

server_commands!(
    shut_sess => (ServerCommand::ShutSessions, "Server:shut_sess"),
    set_drain => (ServerCommand::Drain, "Server:set_drain"),
    set_maint => (ServerCommand::Maintenance, "Server:set_maint"),
    set_ready => (ServerCommand::Ready, "Server:set_ready"),
    check_enable => (ServerCommand::CheckEnable(true), "Server:check_enable"),
    check_disable => (ServerCommand::CheckEnable(false), "Server:check_disable"),
    check_up => (ServerCommand::CheckForce(Forced::Up), "Server:check_force_up"),
    check_nolb => (ServerCommand::CheckForce(Forced::NoLb), "Server:check_force_nolb"),
    check_down => (ServerCommand::CheckForce(Forced::Down), "Server:check_force_down"),
    agent_enable => (ServerCommand::AgentEnable(true), "Server:agent_enable"),
    agent_disable => (ServerCommand::AgentEnable(false), "Server:agent_disable"),
    agent_up => (ServerCommand::AgentForce(true), "Server:agent_force_up"),
    agent_down => (ServerCommand::AgentForce(false), "Server:agent_force_down")
);

fn proxy_index(lua: &mut Lua, data: &Shared) -> Outcome {
    static NAME: AtomicBool = AtomicBool::new(false);
    static UUID: AtomicBool = AtomicBool::new(false);
    match lua.bytes(lua.arg(2)) {
        Some(b"name") => {
            let what = ("proxy", "name", "get_name");
            deprecated(lua, data, &NAME, what, proxy_name)
        }
        Some(b"uuid") => {
            let what = ("proxy", "uuid", "get_uuid");
            deprecated(lua, data, &UUID, what, proxy_uuid)
        }
        _ => nothing(),
    }
}

/// `hlua_fcn_new_proxy`
pub(super) fn new_proxy(lua: &mut Lua, data: &Shared, proxy: usize) -> Result<Value, LuaError> {
    let class = class(lua, "Proxy", |lua, class| {
        add(lua, data, class, "__index", proxy_index)?;
        // `hlua_proxy_gc` drops a reference, which is nothing to see.
        collector(lua, class, |lua| held::<Proxy>(lua, "Proxy").map(drop))
    })?;
    let object = object(lua, class, Proxy(proxy))?;
    let methods: [(&str, Method); 13] = [
        ("get_name", proxy_name),
        ("get_uuid", proxy_uuid),
        ("pause", pause),
        ("resume", resume),
        ("stop", stop),
        ("shut_bcksess", shut_bcksess),
        ("get_cap", proxy_cap),
        ("get_mode", proxy_mode),
        ("get_srv_act", proxy_active),
        ("get_srv_bck", proxy_backups),
        ("get_stats", proxy_stats),
        ("get_mailers", proxy_mailers),
        ("event_sub", proxy_event_sub),
    ];
    for (name, method) in methods {
        add(lua, data, object, name, method)?;
    }
    let servers = server_list(lua, data, proxy)?;
    lua.set_field(object, "servers", servers)?;
    let listeners = lua.create_table(0, 0)?;
    for (name, number) in world(data).listeners(proxy) {
        let name = lua.new_string(c_bytes(&name))?;
        let listener = new_listener(lua, data, proxy, number)?;
        lua.raw_set(listeners, name, listener)?;
    }
    lua.set_field(object, "listeners", Value::Table(listeners))?;
    if world(data).stick_table(proxy).is_some() {
        let table = stktable::new(lua, data, proxy)?;
        lua.set_field(object, "stktable", table)?;
    }
    Ok(Value::Table(object))
}

/// `hlua_check_server`: a server which has been removed is none.
fn present(lua: &mut Lua, data: &Shared) -> Result<Option<(Server, ServerInfo)>, LuaError> {
    let server: Server = held(lua, "Server")?;
    let info = world(data).server(server.0, server.1);
    Ok(info.filter(|info| info.present).map(|info| (server, info)))
}

fn server_info(lua: &mut Lua, data: &Shared) -> Result<Option<ServerInfo>, LuaError> {
    Ok(present(lua, data)?.map(|(_, info)| info))
}

fn server_name(lua: &mut Lua, data: &Shared) -> Outcome {
    let info = server_info(lua, data)?;
    match info {
        Some(info) => string(lua, &info.name),
        None => returns(lua, Value::Nil),
    }
}

macro_rules! server_getters {
    ($($function:ident => |$info:ident| $push:ident($value:expr)),*) => {
        $(fn $function(lua: &mut Lua, data: &Shared) -> Outcome {
            match server_info(lua, data)? {
                Some($info) => $push(lua, $value),
                None => returns(lua, Value::Nil),
            }
        })*
    };
}

fn number(lua: &mut Lua, value: u32) -> Outcome {
    string(lua, value.to_string().as_bytes())
}

server_getters!(
    server_puid => |info| number(info.puid),
    server_rid => |info| number(info.rid),
    is_draining => |info| boolean(info.draining),
    is_backup => |info| boolean(info.backup),
    is_dynamic => |info| boolean(info.dynamic),
    cur_sess => |info| integer(info.sessions),
    pend_conn => |info| integer(info.queued),
    get_maxconn => |info| integer(info.max_conn),
    get_weight => |info| integer(info.weight)
);

fn server_proxy(lua: &mut Lua, data: &Shared) -> Outcome {
    let Some((server, _)) = present(lua, data)? else {
        return returns(lua, Value::Nil);
    };
    let proxy = new_proxy(lua, data, server.0)?;
    returns(lua, proxy)
}

fn tracking(lua: &mut Lua, data: &Shared) -> Outcome {
    let Some(info) = server_info(lua, data)? else {
        return nothing();
    };
    match info.tracking {
        Some((proxy, server)) => {
            let tracked = new_server(lua, data, proxy, server)?;
            returns(lua, tracked)
        }
        None => returns(lua, Value::Nil),
    }
}

fn get_trackers(lua: &mut Lua, data: &Shared) -> Outcome {
    let Some((server, _)) = present(lua, data)? else {
        return nothing();
    };
    let world = world(data);
    let mut trackers = Vec::new();
    for proxy in world.proxies() {
        for number in world.servers(proxy) {
            let info = world.server(proxy, number);
            if info.is_some_and(|i| i.tracking == Some((server.0, server.1))) {
                trackers.push((proxy, number));
            }
        }
    }
    let table = lua.create_table(0, 0)?;
    // The one declared last is linked first.
    for (index, (proxy, number)) in trackers.into_iter().rev().enumerate() {
        let tracker = new_server(lua, data, proxy, number)?;
        lua.raw_set(table, Value::Int(index as i64 + 1), tracker)?;
    }
    returns(lua, Value::Table(table))
}

fn server_event_sub(lua: &mut Lua, data: &Shared) -> Outcome {
    let Some((server, _)) = present(lua, data)? else {
        return nothing();
    };
    let target = events::Target::Server(server.0, server.1);
    events::subscribe(lua, data, target, true)
}

fn server_index(lua: &mut Lua, data: &Shared) -> Outcome {
    static NAME: AtomicBool = AtomicBool::new(false);
    static PUID: AtomicBool = AtomicBool::new(false);
    match lua.bytes(lua.arg(2)) {
        Some(b"name") => {
            let what = ("server", "name", "get_name");
            deprecated(lua, data, &NAME, what, server_name)
        }
        Some(b"puid") => {
            let what = ("server", "puid", "get_puid");
            deprecated(lua, data, &PUID, what, server_puid)
        }
        _ => nothing(),
    }
}

/// `hlua_fcn_new_server`
pub(super) fn new_server(
    lua: &mut Lua,
    data: &Shared,
    proxy: usize,
    server: usize,
) -> Result<Value, LuaError> {
    let class = class(lua, "Server", |lua, class| {
        add(lua, data, class, "__index", server_index)?;
        collector(lua, class, |lua| held::<Server>(lua, "Server").map(drop))
    })?;
    let object = object(lua, class, Server(proxy, server))?;
    let methods: [(&str, Method); 32] = [
        ("get_name", server_name),
        ("get_puid", server_puid),
        ("get_rid", server_rid),
        ("is_draining", is_draining),
        ("is_backup", is_backup),
        ("is_dynamic", is_dynamic),
        ("get_cur_sess", cur_sess),
        ("get_pend_conn", pend_conn),
        ("set_maxconn", set_maxconn),
        ("get_maxconn", get_maxconn),
        ("set_weight", set_weight),
        ("get_weight", get_weight),
        ("set_addr", set_addr),
        ("get_addr", get_addr),
        ("get_stats", server_stats),
        ("get_proxy", server_proxy),
        ("shut_sess", shut_sess),
        ("set_drain", set_drain),
        ("set_maint", set_maint),
        ("set_ready", set_ready),
        ("check_enable", check_enable),
        ("check_disable", check_disable),
        ("check_force_up", check_up),
        ("check_force_nolb", check_nolb),
        ("check_force_down", check_down),
        ("agent_enable", agent_enable),
        ("agent_disable", agent_disable),
        ("agent_force_up", agent_up),
        ("agent_force_down", agent_down),
        ("tracking", tracking),
        ("get_trackers", get_trackers),
        ("event_sub", server_event_sub),
    ];
    for (name, method) in methods {
        add(lua, data, object, name, method)?;
    }
    Ok(Value::Table(object))
}

fn server_list(lua: &mut Lua, data: &Shared, proxy: usize) -> Result<Value, LuaError> {
    let class = class(lua, "ServerList", |lua, class| {
        add(lua, data, class, "__index", server_of_list)?;
        add(lua, data, class, "__newindex", ignore)?;
        add(lua, data, class, "__pairs", server_pairs)
    })?;
    object(lua, class, Servers(proxy)).map(Value::Table)
}

fn ignore(_: &mut Lua, _: &Shared) -> Outcome {
    nothing()
}

fn server_of_list(lua: &mut Lua, data: &Shared) -> Outcome {
    let list: Servers = held(lua, "ServerList")?;
    let name = super::core::c_string(lua, 2)?;
    let world = world(data);
    let found = world.servers(list.0).into_iter().find(|&number| {
        let info = world.server(list.0, number);
        info.is_some_and(|i| i.name == name)
    });
    match found {
        Some(number) => {
            let server = new_server(lua, data, list.0, number)?;
            returns(lua, server)
        }
        None => returns(lua, Value::Nil),
    }
}

/// The function `pairs` gets: each call gives the next name and object.
fn iterator(
    lua: &mut Lua,
    data: &Shared,
    entries: Vec<(usize, usize)>,
    make: impl Fn(&mut Lua, &Shared, (usize, usize)) -> Result<Option<(Value, Value)>, LuaError>
    + Send
    + Sync
    + 'static,
) -> Outcome {
    let data = data.clone();
    let at = std::sync::atomic::AtomicUsize::new(0);
    let next = lua.create_function(Vec::new(), move |lua| {
        loop {
            let Some(&entry) = entries.get(at.fetch_add(1, Ordering::Relaxed)) else {
                return returns(lua, Value::Nil);
            };
            if let Some((name, value)) = make(lua, &data, entry)? {
                lua.push(name)?;
                lua.push(value)?;
                return Ok(Action::Return(2));
            }
        }
    })?;
    returns(lua, next)
}

fn server_pairs(lua: &mut Lua, data: &Shared) -> Outcome {
    let list: Servers = held(lua, "ServerList")?;
    let numbers = world(data).servers(list.0);
    let entries = numbers.into_iter().map(|number| (list.0, number)).collect();
    iterator(lua, data, entries, |lua, data, (proxy, number)| {
        let Some(info) = world(data).server(proxy, number) else {
            return Ok(None);
        };
        let name = lua.new_string(&info.name)?;
        Ok(Some((name, new_server(lua, data, proxy, number)?)))
    })
}

fn listed(list: Proxies, info: &ProxyInfo) -> bool {
    list.frontends && info.frontend || list.backends && info.backend
}

fn proxy_of_list(lua: &mut Lua, data: &Shared) -> Outcome {
    let list: Proxies = held(lua, "ProxyList")?;
    let name = super::core::c_string(lua, 2)?;
    let world = world(data);
    // A frontend of that name comes before a backend.
    let kinds = [(list.frontends, true), (list.backends, false)];
    for (wanted, frontend) in kinds {
        if !wanted {
            continue;
        }
        let found = world.proxies().into_iter().find(|&at| {
            world.proxy(at).is_some_and(|info| {
                info.name == name
                    && if frontend {
                        info.frontend
                    } else {
                        info.backend
                    }
            })
        });
        if let Some(at) = found {
            let proxy = new_proxy(lua, data, at)?;
            return returns(lua, proxy);
        }
    }
    returns(lua, Value::Nil)
}

fn proxy_pairs(lua: &mut Lua, data: &Shared) -> Outcome {
    let list: Proxies = held(lua, "ProxyList")?;
    let world = world(data);
    let entries = world.proxies().into_iter().map(|at| (at, 0)).collect();
    iterator(lua, data, entries, move |lua, data, (at, _)| {
        let info = world.proxy(at);
        let Some(info) = info.filter(|info| listed(list, info)) else {
            return Ok(None);
        };
        let name = lua.new_string(&info.name)?;
        Ok(Some((name, new_proxy(lua, data, at)?)))
    })
}

/// `core.proxies`, `core.frontends` and `core.backends`.
pub(super) fn open(lua: &mut Lua, data: &Shared, core: TableRef) -> Result<(), LuaError> {
    let class = class(lua, "ProxyList", |lua, class| {
        add(lua, data, class, "__index", proxy_of_list)?;
        add(lua, data, class, "__newindex", ignore)?;
        add(lua, data, class, "__pairs", proxy_pairs)
    })?;
    for (name, frontends, backends) in [
        ("proxies", true, true),
        ("frontends", true, false),
        ("backends", false, true),
    ] {
        let held = Proxies {
            frontends,
            backends,
        };
        let list = object(lua, class, held)?;
        lua.set_field(core, name, Value::Table(list))?;
    }
    Ok(())
}
