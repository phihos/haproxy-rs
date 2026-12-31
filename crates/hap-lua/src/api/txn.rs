//! The TXN class and the reply object of `txn:done` (`hlua_txn_*`).

use hap_sample::Keywords;

use super::core::{self, Method, Outcome, add, c_string, check_args, nothing};
use super::proxy::set_tostring;
use super::{
    Reply, Scalar, Shared, applet, c_bytes, channel, filter, http, lock, run::act, samples,
};
use crate::error::LuaError;
use crate::value::{TableRef, Type, Value};
use crate::vm::{Action, Lua, Ref};

/// What txn objects are made of.
pub(crate) struct Classes {
    txn: Ref,
    reply: Ref,
    pub(super) http: Ref,
    pub(super) channel: Ref,
    pub(super) message: Ref,
    pub(super) applet_tcp: Ref,
    pub(super) applet_http: Ref,
    fetches: Ref,
    converters: Ref,
}

/// The tables of [`Classes`], while a txn is built.
pub(crate) struct Values {
    txn: TableRef,
    http: TableRef,
    fetches: TableRef,
    converters: TableRef,
    channel: TableRef,
    message: TableRef,
}

impl Classes {
    pub fn applets(&self, lua: &Lua) -> applet::Classes {
        let table = |reference: &Ref| match lua.deref_ref(reference) {
            Value::Table(t) => t,
            _ => lua.globals(),
        };
        applet::Classes {
            tcp: table(&self.applet_tcp),
            http: table(&self.applet_http),
        }
    }

    pub fn values(&self, lua: &Lua) -> Values {
        let table = |reference: &Ref| match lua.deref_ref(reference) {
            Value::Table(t) => t,
            _ => lua.globals(),
        };
        Values {
            txn: table(&self.txn),
            http: table(&self.http),
            fetches: table(&self.fetches),
            converters: table(&self.converters),
            channel: table(&self.channel),
            message: table(&self.message),
        }
    }
}

/// What a txn object, and `txn.http`, say of their stream.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stream {
    pub http: bool,
    /// The function runs for the rules of the response.
    pub response: bool,
    /// The function cannot end the stream (`HLUA_TXN_NOTERM`): a fetch.
    pub noterm: bool,
    /// The function is a callback of a filter.
    pub filter: bool,
    /// The object is the channel or message the callback is given, which shows the filter's own window.
    pub own: bool,
}

impl Stream {
    /// What the channel and message objects hold, which in C is a light userdata, the address of the
    /// channel or message: no object for the collector. Never 0, which is NULL.
    pub(super) fn light(self) -> Value {
        let flags = [self.http, self.response, self.noterm, self.filter, self.own];
        let bits = flags
            .iter()
            .rev()
            .fold(0, |bits, &f| bits << 1 | usize::from(f));
        Value::LightUserData(bits << 1 | 1)
    }

    /// What `data`, the value at index 0 of an object, says of its stream.
    pub(super) fn of(lua: &Lua, data: Value) -> Option<Stream> {
        if let Value::LightUserData(value) = data {
            let flag = |at: usize| value & (2_usize << at) != 0;
            return Some(Stream {
                http: flag(0),
                response: flag(1),
                noterm: flag(2),
                filter: flag(3),
                own: flag(4),
            });
        }
        lua.userdata::<Stream>(data).copied()
    }
}

/// A table of the class `class` which holds `data`, with room for `fields` fields besides.
fn holder(
    lua: &mut Lua,
    class: TableRef,
    data: Value,
    fields: usize,
) -> Result<TableRef, LuaError> {
    let object = lua.create_table(0, fields + 1)?;
    lua.raw_set(object, Value::Int(0), data)?;
    lua.set_metatable(Value::Table(object), Some(class));
    Ok(object)
}

/// An HTTPMessage object, with its `channel`.
pub(crate) fn message(lua: &mut Lua, classes: &Values, stream: Stream) -> Result<Value, LuaError> {
    let object = holder(lua, classes.message, stream.light(), 1)?;
    let channel = Stream {
        own: false,
        ..stream
    };
    let channel = holder(lua, classes.channel, channel.light(), 0)?;
    lua.set_field(object, "channel", Value::Table(channel))?;
    Ok(Value::Table(object))
}

/// The fields `f`, `sf`, `c` and `sc` of `object`; those of a service cannot fetch from the buffers.
pub(super) fn add_samples(
    lua: &mut Lua,
    classes: &Values,
    object: TableRef,
    response: bool,
    service: bool,
) -> Result<(), LuaError> {
    for (name, as_string) in [("f", false), ("sf", true)] {
        let value = samples::object(lua, classes.fetches, as_string, response, service)?;
        lua.set_field(object, name, value)?;
    }
    for (name, as_string) in [("c", false), ("sc", true)] {
        let value = samples::object(lua, classes.converters, as_string, response, service)?;
        lua.set_field(object, name, value)?;
    }
    Ok(())
}

/// A txn object for a stream.
pub(crate) fn new(lua: &mut Lua, classes: &Values, stream: Stream) -> Result<Value, LuaError> {
    // `f`, `sf`, `c`, `sc`, `req`, `res`, `http` and, for a filter, `http_req` and `http_res`.
    let data = lua.create_userdata(stream, 0)?;
    let object = holder(lua, classes.txn, data, if stream.filter { 9 } else { 7 })?;
    add_samples(lua, classes, object, stream.response, false)?;
    for (name, response) in [("req", false), ("res", true)] {
        let data = Stream { response, ..stream }.light();
        let value = holder(lua, classes.channel, data, 0)?;
        lua.set_field(object, name, Value::Table(value))?;
    }
    if stream.http {
        let data = lua.create_userdata(stream, 0)?;
        let http = holder(lua, classes.http, data, 0)?;
        lua.set_field(object, "http", Value::Table(http))?;
    }
    Ok(Value::Table(object))
}

/// Argument 1 is an object of the class `class` picks.
pub(super) fn check_stream(
    lua: &mut Lua,
    data: &Shared,
    class: fn(&Classes) -> &Ref,
) -> Result<Stream, LuaError> {
    let class = lock(data).classes.as_ref().map(|c| lua.deref_ref(class(c)));
    let object = lua.arg(1);
    if let (Value::Table(table), Some(Value::Table(class))) = (object, class)
        && lua.metatable(object) == Some(class)
    {
        let data = lua.raw_get(table, Value::Int(0));
        if let Some(stream) = Stream::of(lua, data) {
            return Ok(stream);
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

/// `hlua_checktxn`: argument 1 is a txn object.
fn check_txn(lua: &mut Lua, data: &Shared) -> Result<Stream, LuaError> {
    check_stream(lua, data, |classes| &classes.txn)
}

/// Why a method cannot reach its stream: the txn outlived it.
pub(super) const NO_STREAM: &str = "txn object is used outside of its stream";

/// `hlua_lua2smp`
fn scalar(lua: &Lua, value: Value) -> Scalar {
    match value {
        Value::Int(i) => Scalar::Int(i),
        Value::Float(f) => Scalar::Int(crate::number::float_to_int(f).unwrap_or(0)),
        Value::Bool(b) => Scalar::Bool(b),
        Value::Str(_) => Scalar::Bytes(lua.bytes(value).unwrap_or_default().to_vec()),
        _ => Scalar::Bool(false),
    }
}

fn boolean(value: bool) -> Outcome {
    Ok(Action::Host(Box::new(move |lua, _| {
        lua.push(Value::Bool(value))?;
        Ok(Action::Return(1))
    })))
}

/// Runs `f` on the stream of the call.
pub(super) fn on_txn(
    f: impl FnOnce(&mut Lua, &mut dyn super::Txn) -> Outcome + Send + 'static,
) -> Outcome {
    Ok(Action::Host(Box::new(move |lua, host| match host.txn() {
        Some(txn) => f(lua, txn),
        None => Err(lua.error_from_host(NO_STREAM)),
    })))
}

fn give_bool(lua: &mut Lua, value: bool) -> Outcome {
    lua.push(Value::Bool(value))?;
    Ok(Action::Return(1))
}

fn set_var(lua: &mut Lua, data: &Shared) -> Outcome {
    if !(3..=4).contains(&lua.top()) {
        return Err(lua.error_from_host("'set_var' needs between 3 and 4 arguments"));
    }
    check_txn(lua, data)?;
    store_var(lua)
}

/// `set_var` once the object is checked.
pub(super) fn store_var(lua: &mut Lua) -> Outcome {
    lua.check_text(2)?;
    Ok(Action::Hosted(|lua, host| {
        let value = scalar(lua, lua.arg(3));
        let ifexist = lua.top() == 4 && !matches!(lua.arg(4), Value::Nil | Value::Bool(false));
        let Some(txn) = host.txn() else {
            return Err(lua.error_from_host(NO_STREAM));
        };
        let set = txn.set_var(lua.text(2), value, ifexist);
        give_bool(lua, set)
    }))
}

fn unset_var(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 2, "unset_var")?;
    check_txn(lua, data)?;
    drop_var(lua)
}

pub(super) fn drop_var(lua: &mut Lua) -> Outcome {
    lua.check_text(2)?;
    Ok(Action::Hosted(|lua, host| {
        let Some(txn) = host.txn() else {
            return Err(lua.error_from_host(NO_STREAM));
        };
        let unset = txn.unset_var(lua.text(2));
        give_bool(lua, unset)
    }))
}

fn get_var(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 2, "get_var")?;
    check_txn(lua, data)?;
    read_var(lua)
}

pub(super) fn read_var(lua: &mut Lua) -> Outcome {
    lua.check_text(2)?;
    Ok(Action::Hosted(|lua, host| {
        let Some(txn) = host.txn() else {
            return Err(lua.error_from_host(NO_STREAM));
        };
        let value = txn.get_var(lua.text(2)).unwrap_or(Scalar::Nil);
        core::push_scalar(lua, value)?;
        Ok(Action::Return(1))
    }))
}

fn set_priv(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 2, "set_priv")?;
    check_txn(lua, data)?;
    keep_priv(lua, data)
}

pub(super) fn keep_priv(lua: &mut Lua, data: &Shared) -> Outcome {
    if lock(data).running.as_ref().is_none_or(|r| r.command) {
        return nothing();
    }
    let value = lua.arg(2);
    let value = lua.create_ref(value)?;
    let old = lock(data)
        .running
        .as_mut()
        .and_then(|r| r.private.replace(value));
    if let Some(old) = old {
        lua.release(old);
    }
    nothing()
}

fn get_priv(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 1, "get_priv")?;
    check_txn(lua, data)?;
    read_priv(lua, data)
}

pub(super) fn read_priv(lua: &mut Lua, data: &Shared) -> Outcome {
    let value = lock(data)
        .running
        .as_ref()
        .and_then(|r| r.private.as_ref())
        .map_or(Value::Nil, |r| lua.deref_ref(r));
    lua.push(value)?;
    Ok(Action::Return(1))
}

/// Ends the function with `action`, as `hlua_done` does.
fn exit(lua: &mut Lua, data: &Shared, action: i64) -> LuaError {
    if let Some(running) = &mut lock(data).running {
        running.exit = true;
    }
    lua.raise(Value::Int(action))
}

/// The bytes of a string or a number.
fn string_of(lua: &Lua, value: Value) -> Option<Vec<u8>> {
    match value {
        Value::Str(_) => lua.bytes(value).map(<[u8]>::to_vec),
        Value::Int(_) | Value::Float(_) => Some(lua.number_text(value).into_bytes()),
        _ => None,
    }
}

/// Reads the reply table as `hlua_txn_forward_reply` does.
fn read_reply(lua: &mut Lua, table: TableRef) -> Result<Reply, LuaError> {
    let status = match lua.get_field(table, "status")? {
        Value::Int(i) => i as i32,
        Value::Float(f) => crate::number::float_to_int(f).unwrap_or(0) as i32,
        _ => 200,
    };
    let status = u16::try_from(status).unwrap_or(0);
    let mut reason = hap_http::status::reason(status).as_bytes().to_vec();
    let value = lua.get_field(table, "reason")?;
    if let Value::Str(_) = value {
        reason = lua.bytes(value).unwrap_or_default().to_vec();
    }
    let value = lua.get_field(table, "body")?;
    let body = match value {
        Value::Str(_) => lua.bytes(value).map(<[u8]>::to_vec),
        _ => None,
    };
    let mut headers = Vec::new();
    if let Value::Table(list) = lua.get_field(table, "headers")? {
        let mut key = Value::Nil;
        while let Some((next, values)) = lua.next_entry(list, key)? {
            key = next;
            let (Some(name), Value::Table(values)) = (string_of(lua, next), values) else {
                continue;
            };
            if name.eq_ignore_ascii_case(b"content-length") {
                continue;
            }
            let mut index = Value::Nil;
            while let Some((next, value)) = lua.next_entry(values, index)? {
                index = next;
                if let Some(value) = string_of(lua, value) {
                    headers.push((name.clone(), value));
                }
            }
        }
    }
    Ok(Reply {
        status,
        reason,
        body,
        headers,
    })
}

fn done(lua: &mut Lua, data: &Shared) -> Outcome {
    let stream = check_txn(lua, data)?;
    let data = data.clone();
    if stream.noterm {
        return Err(exit(lua, &data, act::CONTINUE));
    }
    // A filter's callback returns `filter.ERROR` to end the stream.
    let in_filter = stream.filter;
    let reply = match lua.arg(2) {
        Value::Table(table) if lua.top() >= 2 => Some(read_reply(lua, table)?),
        _ => None,
    };
    Ok(Action::Host(Box::new(move |lua, host| {
        let Some(txn) = host.txn() else {
            return Err(lua.error_from_host(NO_STREAM));
        };
        let reply = reply.filter(|_| txn.is_http());
        let sent = txn.done(reply);
        let action = match sent {
            true if in_filter => -1,
            true => act::ABORT,
            false => act::ERROR,
        };
        Err(exit(lua, &data, action))
    })))
}

/// Copies the headers given to `txn:reply`: each name gets an array of values.
fn copy_headers(lua: &mut Lua, from: TableRef, to: TableRef) -> Result<(), LuaError> {
    let mut key = Value::Nil;
    while let Some((next, value)) = lua.next_entry(from, key)? {
        key = next;
        if !matches!(
            value,
            Value::Str(_) | Value::Int(_) | Value::Float(_) | Value::Table(_)
        ) {
            continue;
        }
        let list = lua.create_table(1, 0)?;
        match value {
            Value::Table(values) => {
                let mut index = Value::Nil;
                while let Some((next, value)) = lua.next_entry(values, index)? {
                    index = next;
                    if matches!(value, Value::Str(_) | Value::Int(_) | Value::Float(_)) {
                        let end = lua.raw_len(list) + 1;
                        lua.raw_set(list, Value::Int(end), value)?;
                    }
                }
            }
            value => lua.raw_set(list, Value::Int(1), value)?,
        }
        lua.raw_set(to, next, Value::Table(list))?;
    }
    Ok(())
}

fn build_reply(lua: &mut Lua, class: TableRef) -> Outcome {
    let mut status: i32 = 200;
    let mut body = None;
    let mut given = None;
    if let Value::Table(table) = lua.arg(2) {
        given = Some(table);
        match lua.get_field(table, "status")? {
            Value::Nil => {}
            Value::Int(i) => status = i as i32,
            Value::Float(f) => status = crate::number::float_to_int(f).unwrap_or(0) as i32,
            _ => {}
        }
        // C: the reason given is replaced below, whatever it says.
        let value = lua.get_field(table, "body")?;
        if let Value::Str(_) = value {
            body = lua.bytes(value).map(|b| c_bytes(b).to_vec());
        }
    }
    let reply = lua.create_table(0, 4)?;
    lua.set_field(reply, "status", Value::Int(status.into()))?;
    let reason = hap_http::status::reason(u16::try_from(status).unwrap_or(0));
    let reason = lua.new_string(reason)?;
    lua.set_field(reply, "reason", reason)?;
    if let Some(body) = body {
        let body = lua.new_string(body)?;
        lua.set_field(reply, "body", body)?;
    }
    let headers = lua.create_table(0, 0)?;
    lua.set_field(reply, "headers", Value::Table(headers))?;
    if let Some(table) = given
        && let Value::Table(from) = lua.get_field(table, "headers")?
    {
        copy_headers(lua, from, headers)?;
    }
    lua.set_metatable(Value::Table(reply), Some(class));
    lua.push(Value::Table(reply))?;
    Ok(Action::Return(1))
}

fn reply(lua: &mut Lua, data: &Shared) -> Outcome {
    check_txn(lua, data)?;
    let data = data.clone();
    Ok(Action::Host(Box::new(move |lua, host| {
        if !host.txn().is_some_and(|t| t.is_http()) {
            return Err(lua.error_from_host("txn object is not an HTTP transaction."));
        }
        let class = lock(&data)
            .classes
            .as_ref()
            .map(|c| lua.deref_ref(&c.reply));
        let Some(Value::Table(class)) = class else {
            return nothing();
        };
        build_reply(lua, class)
    })))
}

/// The `headers` table of the reply in argument 1.
fn headers(lua: &mut Lua, expected: &str) -> Result<TableRef, LuaError> {
    let Value::Table(reply) = lua.check_type(1, Type::Table)? else {
        return Err(lua.arg_type_error(1, "table"));
    };
    match lua.get_field(reply, "headers")? {
        Value::Table(headers) => Ok(headers),
        other => Err(lua.error_from_host(format!(
            "Reply['headers'] is expected to {expected}. {} found",
            other.type_name()
        ))),
    }
}

fn set_status(lua: &mut Lua, _: &Shared) -> Outcome {
    let status = lua.check_integer(2)? as i32;
    let reason = if lua.arg(3).is_nil() {
        None
    } else {
        Some(c_string(lua, 3)?)
    };
    let Value::Table(reply) = lua.check_type(1, Type::Table)? else {
        return boolean(false);
    };
    let Some(status) = u16::try_from(status)
        .ok()
        .filter(|s| (100..=599).contains(s))
    else {
        return boolean(false);
    };
    let reason = reason.unwrap_or_else(|| hap_http::status::reason(status).into());
    let reason = lua.new_string(reason)?;
    lua.set_field(reply, "status", Value::Int(status.into()))?;
    lua.set_field(reply, "reason", reason)?;
    boolean(true)
}

fn add_header(lua: &mut Lua, _: &Shared) -> Outcome {
    let name = c_string(lua, 2)?;
    let value = c_string(lua, 3)?;
    let headers = headers(lua, "a an array")?;
    let key = lua.new_string(&name)?;
    let list = match lua.raw_get(headers, key) {
        Value::Table(list) => list,
        Value::Nil => {
            let list = lua.create_table(1, 0)?;
            lua.raw_set(headers, key, Value::Table(list))?;
            list
        }
        other => {
            let message = format!(
                "Reply['headers']['{}'] is expected to be an array. {} found",
                String::from_utf8_lossy(&name),
                other.type_name()
            );
            return Err(lua.error_from_host(message));
        }
    };
    let value = lua.new_string(value)?;
    let end = lua.raw_len(list) + 1;
    lua.raw_set(list, Value::Int(end), value)?;
    boolean(true)
}

fn del_header(lua: &mut Lua, _: &Shared) -> Outcome {
    let name = c_string(lua, 2)?;
    let headers = headers(lua, "be an array")?;
    let key = lua.new_string(name)?;
    lua.raw_set(headers, key, Value::Nil)?;
    boolean(true)
}

fn set_body(lua: &mut Lua, _: &Shared) -> Outcome {
    let body = c_string(lua, 2)?;
    let Value::Table(reply) = lua.check_type(1, Type::Table)? else {
        return boolean(false);
    };
    let body = lua.new_string(body)?;
    lua.set_field(reply, "body", body)?;
    boolean(true)
}

/// A line for the logs of the stream's backend.
fn log_line(host: &mut dyn super::Host, level: u8, message: &[u8]) -> Outcome {
    host.log(true, level, &core::printable(message));
    nothing()
}

fn deflog(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 2, "deflog")?;
    check_txn(lua, data)?;
    lua.check_text(2)?;
    Ok(Action::Hosted(|lua, host| {
        let level = host.txn().and_then(|txn| txn.default_log_level());
        // Nothing is said of a stream which `set-log-level silent` hushed.
        match level {
            Some(level) => log_line(host, level, lua.text(2)),
            None => nothing(),
        }
    }))
}

fn txn_log(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 3, "log")?;
    check_txn(lua, data)?;
    let level = core::level(lua, 2)?;
    lua.check_text(3)?;
    if u8::try_from(level).is_ok_and(|level| level <= 7) {
        return Ok(Action::Hosted(|lua, host| {
            // The level has been checked.
            let level = lua.check_integer(2)? as u8;
            log_line(host, level, lua.text(3))
        }));
    }
    Err(lua.arg_error(1, "Invalid loglevel."))
}

fn fixed_level<const LEVEL: u8>(lua: &mut Lua, data: &Shared, name: &str) -> Outcome {
    check_args(lua, 2, name)?;
    check_txn(lua, data)?;
    lua.check_text(2)?;
    Ok(Action::Hosted(|lua, host| {
        log_line(host, LEVEL, lua.text(2))
    }))
}

fn debug(lua: &mut Lua, data: &Shared) -> Outcome {
    fixed_level::<7>(lua, data, "Debug")
}

fn info(lua: &mut Lua, data: &Shared) -> Outcome {
    fixed_level::<6>(lua, data, "Info")
}

fn warning(lua: &mut Lua, data: &Shared) -> Outcome {
    fixed_level::<4>(lua, data, "Warning")
}

fn alert(lua: &mut Lua, data: &Shared) -> Outcome {
    fixed_level::<1>(lua, data, "Alert")
}

/// The integer of a method which sets something of the stream, as C's `int`.
fn setting(lua: &mut Lua, data: &Shared, method: &str) -> Result<i32, LuaError> {
    check_args(lua, 2, method)?;
    check_txn(lua, data)?;
    Ok(lua.check_integer(2)? as i32)
}

fn set_fc_mark(lua: &mut Lua, data: &Shared) -> Outcome {
    let mark = setting(lua, data, "set_fc_mark")?;
    on_txn(move |_, txn| {
        txn.set_mark(mark as u32);
        nothing()
    })
}

fn set_fc_tos(lua: &mut Lua, data: &Shared) -> Outcome {
    let tos = setting(lua, data, "set_fc_tos")?;
    on_txn(move |_, txn| {
        txn.set_tos(tos);
        nothing()
    })
}

fn set_loglevel(lua: &mut Lua, data: &Shared) -> Outcome {
    let level = setting(lua, data, "set_loglevel")?;
    // C takes 8 too, a level no logger takes.
    if !(-1..=8).contains(&level) {
        let message = "Bad log level. It must be one of the following value: core.silent(-1), \
                       core.emerg(0), core.alert(1), core.crit(2), core.error(3), core.warning(4), \
                       core.notice(5), core.info(6) or core.debug(7)";
        return Err(lua.arg_error(2, message));
    }
    on_txn(move |_, txn| {
        txn.set_log_level(u8::try_from(level).ok());
        nothing()
    })
}

/// `txn:set_priority_class` and `:set_priority_offset`, by which the queues order.
fn set_priority(lua: &mut Lua, data: &Shared, class: bool, name: &str) -> Outcome {
    check_args(lua, 2, name)?;
    check_txn(lua, data)?;
    let value = i64::from(lua.check_integer(2)? as i32);
    on_txn(move |_, txn| {
        txn.set_priority(class, value);
        nothing()
    })
}

fn set_priority_class(lua: &mut Lua, data: &Shared) -> Outcome {
    set_priority(lua, data, true, "set_priority_class")
}

fn set_priority_offset(lua: &mut Lua, data: &Shared) -> Outcome {
    set_priority(lua, data, false, "set_priority_offset")
}

fn class(lua: &mut Lua, data: &Shared, methods: &[(&str, Method)]) -> Result<TableRef, LuaError> {
    let class = lua.create_table(0, 1)?;
    let index = lua.create_table(0, methods.len())?;
    lua.set_field(class, "__index", Value::Table(index))?;
    for &(name, method) in methods {
        add(lua, data, index, name, method)?;
    }
    Ok(class)
}

pub(crate) fn open(lua: &mut Lua, data: &Shared, keywords: &Keywords) -> Result<Classes, LuaError> {
    let methods: [(&str, Method); 20] = [
        ("set_priv", set_priv),
        ("get_priv", get_priv),
        ("set_var", set_var),
        ("unset_var", unset_var),
        ("get_var", get_var),
        ("done", done),
        ("reply", reply),
        ("set_fc_mark", set_fc_mark),
        ("set_fc_tos", set_fc_tos),
        ("set_loglevel", set_loglevel),
        ("set_mark", set_fc_mark),
        ("set_tos", set_fc_tos),
        ("set_priority_class", set_priority_class),
        ("set_priority_offset", set_priority_offset),
        ("deflog", deflog),
        ("log", txn_log),
        ("Debug", debug),
        ("Info", info),
        ("Warning", warning),
        ("Alert", alert),
    ];
    let txn = class(lua, data, &methods)?;
    set_tostring(lua, txn, "TXN")?;
    let txn = lua.create_ref(Value::Table(txn))?;
    let reply_methods: [(&str, Method); 4] = [
        ("set_status", set_status),
        ("add_header", add_header),
        ("del_header", del_header),
        ("set_body", set_body),
    ];
    let reply = class(lua, data, &reply_methods)?;
    let reply = lua.create_ref(Value::Table(reply))?;
    let http = class(lua, data, &http::METHODS)?;
    set_tostring(lua, http, "HTTP")?;
    let http = lua.create_ref(Value::Table(http))?;
    let (fetches, converters) = samples::classes(lua, data, keywords)?;
    set_tostring(lua, fetches, "Fetches")?;
    let fetches = lua.create_ref(Value::Table(fetches))?;
    set_tostring(lua, converters, "Converters")?;
    let converters = lua.create_ref(Value::Table(converters))?;
    let channel = class(lua, data, &channel::METHODS)?;
    set_tostring(lua, channel, "Channel")?;
    let channel = lua.create_ref(Value::Table(channel))?;
    let message = class(lua, data, &filter::METHODS)?;
    set_tostring(lua, message, "HTTPMessage")?;
    let message = lua.create_ref(Value::Table(message))?;
    let applets = applet::classes(lua, data)?;
    set_tostring(lua, applets.tcp, "AppletTCP")?;
    set_tostring(lua, applets.http, "AppletHTTP")?;
    let applet_tcp = lua.create_ref(Value::Table(applets.tcp))?;
    let applet_http = lua.create_ref(Value::Table(applets.http))?;
    Ok(Classes {
        applet_tcp,
        applet_http,
        txn,
        reply,
        http,
        fetches,
        converters,
        channel,
        message,
    })
}
