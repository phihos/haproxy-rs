//! Stream filters written in Lua: the `filter` table, `core.register_filter`, the class HTTPMessage and running
//! the callbacks of a filter's instance (`hlua_filter_*`, `hlua_http_msg_*`).
//!
//! A callback never waits: what it asks of the proxy is to be called again, by returning `filter.WAIT` or by
//! forwarding less than it was given, with `filter.wake_time` or without.

use super::core::{self, Method, Outcome as Step, add, c_string, check_args, nothing};
use super::run::Callback;
use super::txn::{self, check_stream, on_txn};
use super::{Host, NoHost, Shared, State, StreamContext, c_bytes, http, lock};
use crate::api::{Edit, Outcome, Part};

use crate::error::{ErrorKind, LuaError};
use crate::value::{TableRef, Type, Value};
use crate::vm::{Action, Lua, Ref};

/// `FLT_CFG_FL_HTX`: the filter works on streams of HTTP messages.
const FLT_CFG_FL_HTX: i64 = 1;

/// What a script has registered with `core.register_filter`.
#[derive(Debug)]
pub(crate) struct Registered {
    pub name: Vec<u8>,
    class: Ref,
    parse: Ref,
}

/// The callbacks of a filter, in the order of [`Callback::ALL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Callbacks(u8);

impl Callbacks {
    pub fn has(self, callback: Callback) -> bool {
        self.0 & (1 << callback as u8) != 0
    }
}

/// What the class of a registered filter says of it, when a proxy declares one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterClassInfo {
    /// `flags` has `filter.FLT_CFG_FL_HTX`.
    pub htx: bool,
    pub callbacks: Callbacks,
}

/// The copy of a filter's class which one `filter` line of a proxy has.
#[derive(Debug)]
pub struct FilterConf {
    class: Ref,
    /// The `id` the class has, if it is a string (`FLT_ID`).
    id: Option<Vec<u8>>,
}

impl FilterConf {
    pub fn id(&self) -> Option<&[u8]> {
        self.id.as_deref()
    }
}

/// The instance of one stream.
#[derive(Debug)]
pub struct FilterObject(Ref);

/// What a call of a callback came to.
#[derive(Debug, Default)]
pub struct FilterReturn {
    /// What it returned, as `lua_tointeger` reads it; nothing if it returned nothing.
    pub value: Option<i64>,
    /// The milliseconds of `filter.wake_time`.
    pub wake: Option<u64>,
    /// `filter.register_data_filter` and `unregister_data_filter`, for requests and responses.
    pub data: [Option<bool>; 2],
}

/// Why a callback or `new` could not be run to its end.
#[derive(Debug, PartialEq, Eq)]
pub enum FilterError {
    /// The text of an error raised by the script.
    Error(Vec<u8>),
    Timeout,
    BurstTimeout,
    OutOfMemory,
    Yield,
}

impl From<Outcome> for FilterError {
    fn from(outcome: Outcome) -> FilterError {
        match outcome {
            Outcome::Error(text) | Outcome::Panic(text) => FilterError::Error(text),
            Outcome::Timeout => FilterError::Timeout,
            Outcome::BurstTimeout => FilterError::BurstTimeout,
            Outcome::OutOfMemory => FilterError::OutOfMemory,
            _ => FilterError::Yield,
        }
    }
}

/// How one side's message looks to the callback which runs.
#[derive(Debug, Clone, Copy, Default)]
pub struct MessageState {
    /// The body is being forwarded: the start line and headers cannot be changed any more.
    pub in_body: bool,
    /// The bytes the callback's filter has in front of it (`flt_ctx->cur_len`).
    pub input: usize,
    /// Those before them which are still here (`flt_ctx->cur_off`).
    pub output: usize,
    /// The filter sees all that has come.
    pub visible: bool,
    /// The end of the message has come.
    pub ended: bool,
    /// The connection it comes from has been closed.
    pub closed: bool,
    pub may_recv: bool,
    pub full: bool,
    pub output_closed: bool,
    /// The buffer can still take this much.
    pub room: usize,
}

/// A change to the body a filter has in front of it.
#[derive(Debug)]
pub enum BodyEdit {
    /// Removes `remove` bytes of data at `at` of the window, then puts `insert` there, or behind the data if
    /// `at` is not inside it.
    Splice {
        at: usize,
        remove: usize,
        insert: Vec<u8>,
    },
    /// Takes this much out of what the filter still has to look at (`send`, `forward`).
    Pass(usize),
    Ended(bool),
}

impl State {
    /// The class of the filter `name`, if a script has registered it here.
    pub fn filter_class(&mut self, name: &[u8]) -> Option<FilterClassInfo> {
        let class = {
            let data = lock(&self.data);
            let found = data.filters.iter().find(|f| f.name == name)?;
            self.lua.deref_ref(&found.class)
        };
        let Value::Table(class) = class else {
            return None;
        };
        let mut callbacks = 0;
        for callback in Callback::ALL {
            let name = callback.name();
            let value = self.lua.index_field(class, name, &mut NoHost).ok()?;
            if value.type_name() == "function" {
                callbacks |= 1 << callback as u8;
            }
        }
        let flags = self.lua.index_field(class, "flags", &mut NoHost).ok()?;
        let flags = match flags {
            Value::Int(i) => i,
            Value::Float(f) => crate::number::float_to_int(f).unwrap_or(0),
            _ => 0,
        };
        Some(FilterClassInfo {
            htx: flags & FLT_CFG_FL_HTX != 0,
            callbacks: Callbacks(callbacks),
        })
    }

    /// The filters registered here, without `lua.`.
    pub fn filter_names(&self) -> Vec<Vec<u8>> {
        let data = lock(&self.data);
        data.filters.iter().map(|f| f.name.clone()).collect()
    }

    /// Calls the parsing function of the filter `name` with a copy of its class and the words of the `filter`
    /// line (`hlua_filter_init_per_thread`). The error is the message of the alert, without the filter.
    pub fn init_filter(
        &mut self,
        name: &[u8],
        args: &[Vec<u8>],
        host: &mut dyn Host,
    ) -> Result<FilterConf, Vec<u8>> {
        self.with_memory(|state| state.init_filter_limited(name, args, host))
    }

    fn init_filter_limited(
        &mut self,
        name: &[u8],
        args: &[Vec<u8>],
        host: &mut dyn Host,
    ) -> Result<FilterConf, Vec<u8>> {
        let memory = |_| b"out of memory error".to_vec();
        let (class, parse) = {
            let data = lock(&self.data);
            let Some(found) = data.filters.iter().find(|f| f.name == name) else {
                return Err(b"unknown error".to_vec());
            };
            (
                self.lua.deref_ref(&found.class),
                self.lua.deref_ref(&found.parse),
            )
        };
        let copy = self.lua.create_table(0, 8).map_err(memory)?;
        if let Value::Table(class) = class {
            let mut key = Value::Nil;
            while let Some((next, value)) = self.lua.next_entry(class, key).map_err(memory)? {
                key = next;
                self.lua.raw_set(copy, next, value).map_err(memory)?;
            }
        }
        let anchor = self.lua.create_ref(Value::Table(copy)).map_err(memory)?;
        let list = self.lua.create_table(args.len(), 0).map_err(memory)?;
        for (at, arg) in args.iter().enumerate() {
            let value = self.lua.new_string(c_bytes(arg)).map_err(memory)?;
            self.lua
                .raw_set(list, Value::Int(at as i64 + 1), value)
                .map_err(memory)?;
        }
        match self
            .lua
            .call_hosted(parse, &[Value::Table(copy), Value::Table(list)], host)
        {
            Ok(_) => {
                let id = self.lua.index_field(copy, "id", host);
                let id = match id {
                    Ok(id @ Value::Str(_)) => self.lua.bytes(id).map(<[u8]>::to_vec),
                    _ => None,
                };
                Ok(FilterConf { class: anchor, id })
            }
            Err(error) => {
                self.lua.release(anchor);
                let what: &[u8] = match error.kind {
                    ErrorKind::Memory => return Err(b"out of memory error".to_vec()),
                    ErrorKind::Handler => b"message handler error : ",
                    ErrorKind::Runtime | ErrorKind::Syntax | ErrorKind::Panic => {
                        b"runtime error : "
                    }
                };
                let text = self.text_of(error.value);
                Err([what, &text.unwrap_or_else(|| b"(null)".to_vec())].concat())
            }
        }
    }

    /// `new`: the instance of a stream, or nothing if the filter is to be left out (`hlua_filter_new`).
    pub fn new_filter(
        &mut self,
        conf: &FilterConf,
        context: &mut StreamContext,
        host: &mut dyn Host,
    ) -> Result<Option<FilterObject>, FilterError> {
        self.with_memory(|state| {
            let Value::Table(class) = state.lua.deref_ref(&conf.class) else {
                return Ok(None);
            };
            let new = state
                .lua
                .index_field(class, "new", host)
                .map_err(|_| FilterError::OutOfMemory)?;
            if new.type_name() != "function" {
                return Err(FilterError::Error(
                    b"'new' field is not a function".to_vec(),
                ));
            }
            let end = state.run_callback(new, vec![Value::Table(class)], context, host, false)?;
            let Some(Value::Table(object)) = end.value else {
                return Ok(None);
            };
            // C marks the instance with its filter, which `register_data_filter` looks for.
            let mark = state
                .lua
                .create_userdata(Mark, 0)
                .map_err(|_| FilterError::OutOfMemory)?;
            state
                .lua
                .set_field(object, "__filter", mark)
                .map_err(|_| FilterError::OutOfMemory)?;
            let anchor = state
                .lua
                .create_ref(Value::Table(object))
                .map_err(|_| FilterError::OutOfMemory)?;
            Ok(Some(FilterObject(anchor)))
        })
    }

    /// Runs one callback of the instance for the messages or channel of `response`; `None` if the instance has
    /// no such function.
    pub fn call_filter(
        &mut self,
        object: &FilterObject,
        callback: Callback,
        (http, response): (bool, bool),
        context: &mut StreamContext,
        host: &mut dyn Host,
    ) -> Option<Result<FilterReturn, FilterError>> {
        self.with_memory(|state| {
            let Value::Table(instance) = state.lua.deref_ref(&object.0) else {
                return None;
            };
            let Ok(function) = state.lua.index_field(instance, callback.name(), host) else {
                return Some(Err(FilterError::OutOfMemory));
            };
            if function.type_name() != "function" {
                return None;
            }
            let arguments = state.callback_arguments(instance, callback, http, response);
            let Ok(arguments) = arguments else {
                return Some(Err(FilterError::OutOfMemory));
            };
            Some(
                state
                    .run_callback(function, arguments, context, host, true)
                    .map(|end| FilterReturn {
                        value: end.value.map(|value| state.to_integer(value)),
                        wake: end.wake,
                        data: end.data,
                    })
                    .map_err(FilterError::from),
            )
        })
    }

    /// The instance, the txn object and the channel or message the callback is for.
    fn callback_arguments(
        &mut self,
        instance: TableRef,
        callback: Callback,
        http: bool,
        response: bool,
    ) -> Result<Vec<Value>, LuaError> {
        let stream = txn::Stream {
            http,
            response,
            noterm: false,
            filter: true,
            own: false,
        };
        let Some(classes) = self.class_values() else {
            return Ok(Vec::new());
        };
        let txn = txn::new(&mut self.lua, &classes, stream)?;
        let Value::Table(txn) = txn else {
            return Ok(Vec::new());
        };
        if http {
            for (name, response) in [("http_req", false), ("http_res", true)] {
                let stream = txn::Stream { response, ..stream };
                let message = txn::message(&mut self.lua, &classes, stream)?;
                self.lua.set_field(txn, name, message)?;
            }
        }
        let field = match (callback.takes_channel(), response) {
            (true, false) => "req",
            (true, true) => "res",
            (false, false) => "http_req",
            (false, true) => "http_res",
        };
        // The object the callback is given is the one which shows the filter's own window.
        let argument = self.lua.get_field(txn, field)?;
        if let Value::Table(table) = argument {
            let data = self.lua.raw_get(table, Value::Int(0));
            if let Some(mut marked) = txn::Stream::of(&self.lua, data) {
                marked.own = true;
                self.lua.raw_set(table, Value::Int(0), marked.light())?;
            }
        }
        Ok(vec![Value::Table(instance), Value::Table(txn), argument])
    }

    pub fn release_filter(&mut self, object: FilterObject) {
        self.with_memory(|state| state.lua.release(object.0));
    }
}

/// The value of `__filter`.
struct Mark;

/// `hlua_register_data_filter` and `hlua_unregister_data_filter`
fn data_filter(lua: &mut Lua, data: &Shared, register: bool) -> Step {
    let name = if register {
        "register_data_filter"
    } else {
        "unregister_data_filter"
    };
    check_args(lua, 2, name)?;
    let Value::Table(filter) = lua.check_type(1, Type::Table)? else {
        return nothing();
    };
    let response = channel_side(lua, data, 2)?;
    let mark = lua.get_field(filter, "__filter")?;
    if lua.userdata::<Mark>(mark).is_none() {
        return Err(lua.error_from_host("light userdata expected"));
    }
    if let Some(running) = &mut lock(data).running {
        running.data[usize::from(response)] = Some(register);
    }
    Ok(Action::Return(1))
}

/// The side of the channel object at `index`.
fn channel_side(lua: &mut Lua, data: &Shared, index: usize) -> Result<bool, LuaError> {
    let class = lock(data)
        .classes
        .as_ref()
        .map(|c| lua.deref_ref(&c.channel));
    let object = lua.arg(index);
    if let (Value::Table(table), Some(Value::Table(class))) = (object, class)
        && lua.metatable(object) == Some(class)
    {
        let data = lua.raw_get(table, Value::Int(0));
        if let Some(stream) = txn::Stream::of(lua, data) {
            return Ok(stream.response);
        }
    }
    Err(lua.arg_error(index, "(null)"))
}

fn register_data_filter(lua: &mut Lua, data: &Shared) -> Step {
    data_filter(lua, data, true)
}

fn unregister_data_filter(lua: &mut Lua, data: &Shared) -> Step {
    data_filter(lua, data, false)
}

/// `hlua_register_filter`
pub(super) fn register_filter(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 3, "register_filter")?;
    if lock(data).running.is_some() {
        let message = "register_filter: not available outside of body context";
        return Err(lua.error_from_host(message));
    }
    let name = c_string(lua, 1)?;
    let Value::Table(class) = lua.arg(2) else {
        let message = format!("table expected, got {}", lua.arg(2).type_name());
        return Err(lua.arg_error(2, &message));
    };
    let parse = lua.check_type(3, Type::Function)?;
    let class = lua.create_ref(Value::Table(class))?;
    let parse = lua.create_ref(parse)?;
    let mut registry = lock(data);
    let again = registry.filters.iter().position(|f| f.name == name);
    let registered = Registered {
        name: name.clone(),
        class,
        parse,
    };
    let Some(at) = again else {
        registry.filters.push(registered);
        registry.functions.push((super::Function::Filter, name));
        return nothing();
    };
    let old = std::mem::replace(&mut registry.filters[at], registered);
    drop(registry);
    lua.release(old.class);
    lua.release(old.parse);
    let message = [
        b"Trying to register filter 'lua.",
        &name[..],
        b"' more than once. This will become a hard error in version 2.5.",
    ]
    .concat();
    Ok(Action::Host(Box::new(move |_, host| {
        host.warning(&message);
        nothing()
    })))
}

/// The global `filter`.
pub(super) fn open(lua: &mut Lua, data: &Shared) -> Result<(), LuaError> {
    let table = lua.create_table(0, 8)?;
    lua.set_global("filter", Value::Table(table))?;
    for (name, value) in [
        ("CONTINUE", 1),
        ("WAIT", 0),
        ("ERROR", -1),
        ("FLT_CFG_FL_HTX", FLT_CFG_FL_HTX),
    ] {
        lua.set_field(table, name, Value::Int(value))?;
    }
    add(lua, data, table, "wake_time", core::wake_time)?;
    add(
        lua,
        data,
        table,
        "register_data_filter",
        register_data_filter,
    )?;
    add(
        lua,
        data,
        table,
        "unregister_data_filter",
        unregister_data_filter,
    )
}

/// What an HTTPMessage object is of.
#[derive(Clone, Copy)]
struct Msg {
    response: bool,
    own: bool,
}

/// `hlua_checkhttpmsg`
fn check(lua: &mut Lua, data: &Shared) -> Result<Msg, LuaError> {
    let stream = check_stream(lua, data, |classes| &classes.message)?;
    Ok(Msg {
        response: stream.response,
        own: stream.own,
    })
}

/// C raises whatever is on top of the stack when a method may not be called.
fn refused(lua: &mut Lua) -> LuaError {
    let top = lua.arg(lua.top());
    lua.raise(top)
}

/// `luaL_checkinteger`, as an `int`.
fn integer(lua: &mut Lua, index: usize) -> Result<i64, LuaError> {
    lua.check_integer(index).map(|i| i64::from(i as i32))
}

fn give(lua: &mut Lua, value: Value) -> Step {
    lua.push(value)?;
    Ok(Action::Return(1))
}

/// Runs `then` with the state of the message.
fn on_message(
    msg: Msg,
    then: impl FnOnce(&mut Lua, &mut dyn super::Txn, MessageState) -> Step + Send + 'static,
) -> Step {
    on_txn(move |lua, txn| {
        let state = txn.message_state(msg.response, msg.own);
        then(lua, txn, state)
    })
}

/// A method of the start line or the headers, which only work before the body.
fn before_body(
    lua: &mut Lua,
    msg: Msg,
    then: impl FnOnce(&mut Lua, &mut dyn super::Txn) -> Step + Send + 'static,
) -> Step {
    let top = lua.arg(lua.top());
    on_message(msg, move |lua, txn, state| {
        if state.in_body {
            return Err(lua.raise(top));
        }
        then(lua, txn)
    })
}

/// A method of the body, which only the filter's own callback of the payload may call.
fn in_body(
    lua: &mut Lua,
    msg: Msg,
    then: impl FnOnce(&mut Lua, &mut dyn super::Txn, MessageState) -> Step + Send + 'static,
) -> Step {
    let top = lua.arg(lua.top());
    on_txn(move |lua, txn| {
        if !txn.in_payload(msg.response, msg.own) {
            return Err(lua.raise(top));
        }
        let state = txn.message_state(msg.response, msg.own);
        then(lua, txn, state)
    })
}

fn is_resp(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 1, "is_resp")?;
    let msg = check(lua, data)?;
    give(lua, Value::Bool(msg.response))
}

fn get_stline(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 1, "get_stline")?;
    let msg = check(lua, data)?;
    before_body(lua, msg, move |lua, txn| {
        let Some(parts) = txn.start_line(msg.response) else {
            return nothing();
        };
        let names = if msg.response {
            ["version", "code", "reason"]
        } else {
            ["method", "uri", "version"]
        };
        let table = lua.create_table(0, 3)?;
        for (name, part) in names.into_iter().zip(parts) {
            let value = lua.new_string(part)?;
            lua.set_field(table, name, value)?;
        }
        give(lua, Value::Table(table))
    })
}

fn get_headers(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 1, "get_headers")?;
    let msg = check(lua, data)?;
    before_body(lua, msg, move |lua, txn| {
        let headers = txn.headers(msg.response);
        let table = http::header_table(lua, headers.into_iter())?;
        give(lua, Value::Table(table))
    })
}

/// Gives the message the edit; `answer` says whether the method tells if it was done.
fn change(lua: &mut Lua, msg: Msg, edit: Edit<'static>, answer: bool) -> Step {
    before_body(lua, msg, move |lua, txn| {
        let done = txn.edit(msg.response, edit);
        if !answer {
            return nothing();
        }
        give(lua, Value::Bool(done))
    })
}

fn del_header(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 2, "del_header")?;
    let msg = check(lua, data)?;
    let name = lua.check_string(2)?;
    change(lua, msg, Edit::DelHeaders(name.into()), false)
}

fn add_header(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 3, "add_header")?;
    let msg = check(lua, data)?;
    let (name, value) = http::header_to_add(lua)?;
    change(lua, msg, Edit::AddHeader(name.into(), value.into()), false)
}

fn set_header(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 3, "set_header")?;
    let msg = check(lua, data)?;
    let name = lua.check_string(2)?;
    let added = http::header_to_add(lua);
    before_body(lua, msg, move |_, txn| {
        txn.edit(msg.response, Edit::DelHeaders(name.into()));
        let (name, value) = added?;
        txn.edit(msg.response, Edit::AddHeader(name.into(), value.into()));
        nothing()
    })
}

fn replace(lua: &mut Lua, data: &Shared, name: &str, whole: bool) -> Step {
    check_args(lua, 4, name)?;
    let msg = check(lua, data)?;
    let header = lua.check_string(2)?;
    let pattern = c_string(lua, 3)?;
    let value = c_string(lua, 4)?;
    let Ok(regex) = hap_sample::regex::Regex::new(&pattern, false) else {
        return Err(lua.arg_error(3, "invalid regex"));
    };
    let edit = Edit::ReplaceHeader {
        name: header.into(),
        regex: Box::new(regex),
        value: value.into(),
        whole,
    };
    change(lua, msg, edit, false)
}

fn rep_header(lua: &mut Lua, data: &Shared) -> Step {
    replace(lua, data, "rep_header", true)
}

fn rep_value(lua: &mut Lua, data: &Shared) -> Step {
    replace(lua, data, "rep_value", false)
}

fn set_part(lua: &mut Lua, data: &Shared, name: &str, part: Part) -> Step {
    check_args(lua, 2, name)?;
    let msg = check(lua, data)?;
    let value = lua.check_string(2)?;
    if msg.response {
        return Err(refused(lua));
    }
    change(lua, msg, Edit::Line(part, value.into()), true)
}

fn set_method(lua: &mut Lua, data: &Shared) -> Step {
    set_part(lua, data, "set_method", Part::Method)
}

fn set_path(lua: &mut Lua, data: &Shared) -> Step {
    set_part(lua, data, "set_path", Part::Path)
}

fn set_query(lua: &mut Lua, data: &Shared) -> Step {
    set_part(lua, data, "set_query", Part::Query)
}

fn set_uri(lua: &mut Lua, data: &Shared) -> Step {
    set_part(lua, data, "set_uri", Part::Uri)
}

fn set_status(lua: &mut Lua, data: &Shared) -> Step {
    let msg = check(lua, data)?;
    let status = lua.check_integer(2)? as u32;
    let reason = match lua.arg_type(3) {
        None | Some(Type::Nil) => None,
        Some(_) => Some(c_string(lua, 3)?),
    };
    if !msg.response {
        return Err(refused(lua));
    }
    change(lua, msg, Edit::Status(status, reason.map(Into::into)), true)
}

fn set_body_len(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 2, "set_body_len")?;
    let msg = check(lua, data)?;
    let wrong = "The 'set_body_len' function expects a positive integer or the string 'chunked' as argument.";
    let length = match lua.arg(2) {
        Value::Str(_) if lua.bytes(lua.arg(2)) == Some(b"chunked") => Ok(None),
        Value::Int(i) => u64::try_from(i).map(Some).map_err(|_| wrong),
        Value::Float(f) => u64::try_from(crate::number::float_to_int(f).unwrap_or(0))
            .map(Some)
            .map_err(|_| wrong),
        _ => Err(wrong),
    };
    on_message(msg, move |lua, txn, state| {
        if state.in_body {
            let message =
                "The 'set_body_len' function cannot be called during the message forwarding";
            return Err(lua.error_from_host(message));
        }
        let length = length.map_err(|message| lua.error_from_host(message))?;
        let done = txn.set_body_len(msg.response, length);
        give(lua, Value::Bool(done))
    })
}

/// A method which only tells something of the message, at any time.
fn figure(lua: &mut Lua, data: &Shared, name: &str, of: fn(&MessageState) -> Value) -> Step {
    check_args(lua, 1, name)?;
    let msg = check(lua, data)?;
    on_message(msg, move |lua, _, state| give(lua, of(&state)))
}

macro_rules! figures {
    ($($function:ident => ($name:literal, $of:expr)),*) => {
        $(fn $function(lua: &mut Lua, data: &Shared) -> Step {
            figure(lua, data, $name, $of)
        })*
    };
}

figures!(
    is_full => ("is_full", |s| Value::Bool(s.full)),
    may_recv => ("may_recv", |s| Value::Bool(!s.visible || (!s.ended && !s.closed && s.may_recv))),
    closed => ("closed", |s| Value::Bool(s.visible && s.closed)),
    eom => ("eom", |s| Value::Bool(s.visible && s.ended)),
    input => ("input", |s| Value::Int(s.input as i64)),
    output => ("output", |s| Value::Int(s.output as i64))
);

fn arity(
    lua: &mut Lua,
    range: std::ops::RangeInclusive<usize>,
    message: &str,
) -> Result<(), LuaError> {
    if range.contains(&lua.top()) {
        return Ok(());
    }
    Err(lua.error_from_host(message))
}

/// The offset in a window of `input` bytes; `None` if outside of it.
fn offset_in(offset: i64, input: usize) -> Option<usize> {
    let offset = if offset < 0 {
        (input as i64 + offset).max(0)
    } else {
        offset
    };
    usize::try_from(offset).ok().filter(|&o| o <= input)
}

/// The offset argument at `index`, checked against the window: the message C raises if it is outside.
fn offset_at(lua: &mut Lua, index: usize) -> Result<Option<i64>, LuaError> {
    if lua.top() < index {
        return Ok(None);
    }
    integer(lua, index).map(Some)
}

/// The length argument at `index`, only given when it is the last.
fn length_at(lua: &mut Lua, index: usize) -> Result<Option<i64>, LuaError> {
    if lua.top() != index {
        return Ok(None);
    }
    integer(lua, index).map(Some)
}

fn out_of_range(lua: &mut Lua, what: &str) -> LuaError {
    match lua.new_string(format!("{what} out of range.")) {
        Ok(value) => lua.raise(value),
        Err(error) => error,
    }
}

/// The part of a window of `input` bytes which `offset` and `length` name.
fn part(
    lua: &mut Lua,
    input: usize,
    offset: Option<i64>,
    length: Option<i64>,
) -> Result<(usize, usize), LuaError> {
    let Some(at) = offset_in(offset.unwrap_or(0), input) else {
        return Err(out_of_range(lua, "offset"));
    };
    let rest = input - at;
    match length {
        None | Some(-1) => Ok((at, rest)),
        Some(n) => match usize::try_from(n) {
            Ok(n) if n <= rest => Ok((at, n)),
            _ => Err(out_of_range(lua, "length")),
        },
    }
}

fn body(lua: &mut Lua, data: &Shared) -> Step {
    arity(lua, 1..=3, "'data' expects at most 2 arguments")?;
    let msg = check(lua, data)?;
    let offset = offset_at(lua, 2);
    let length = length_at(lua, 3);
    in_body(lua, msg, move |lua, txn, state| {
        if state.input == 0 && state.closed {
            return give(lua, Value::Nil);
        }
        let Some(at) = offset_in(offset?.unwrap_or(0), state.input) else {
            return Err(out_of_range(lua, "offset"));
        };
        let length = match length? {
            None => state.input - at,
            Some(-1) => usize::MAX,
            Some(n) => usize::try_from(n).map_err(|_| out_of_range(lua, "length"))?,
        };
        let data = txn.body(msg.response);
        let from = at.min(data.len());
        let part = &data[from..from + length.min(data.len() - from)];
        if part.is_empty() {
            return give(lua, Value::Nil);
        }
        let value = lua.new_string(part)?;
        give(lua, value)
    })
}

/// `_hlua_http_msg_insert`: -1 if the text does not fit, once `remove` bytes are out.
fn splice(
    txn: &mut dyn super::Txn,
    msg: Msg,
    state: &MessageState,
    (at, remove): (usize, usize),
    text: Vec<u8>,
) -> i64 {
    // C: htx_free_data_space, which keeps an entry for the data and one more.
    if text.len()
        > state
            .room
            .saturating_sub(2 * hap_http::message::BLOCK_OVERHEAD)
            + remove
    {
        return -1;
    }
    let length = text.len() as i64;
    txn.body_edit(
        msg.response,
        BodyEdit::Splice {
            at,
            remove,
            insert: text,
        },
    );
    length
}

fn put(lua: &mut Lua, data: &Shared, name: &str, at_end: bool) -> Step {
    check_args(lua, 2, name)?;
    let msg = check(lua, data)?;
    let text = lua.check_string(2);
    in_body(lua, msg, move |lua, txn, state| {
        let at = if at_end { state.input } else { 0 };
        let done = splice(txn, msg, &state, (at, 0), text?);
        give(lua, Value::Int(done))
    })
}

fn append(lua: &mut Lua, data: &Shared) -> Step {
    put(lua, data, "append", true)
}

fn prepend(lua: &mut Lua, data: &Shared) -> Step {
    put(lua, data, "prepend", false)
}

fn insert(lua: &mut Lua, data: &Shared) -> Step {
    arity(
        lua,
        2..=3,
        "'insert' expects at least 1 argument and at most 2 arguments",
    )?;
    let msg = check(lua, data)?;
    let text = lua.check_string(2);
    let offset = offset_at(lua, 3);
    in_body(lua, msg, move |lua, txn, state| {
        let text = text?;
        let Some(at) = offset_in(offset?.unwrap_or(0), state.input) else {
            return Err(out_of_range(lua, "offset"));
        };
        let done = splice(txn, msg, &state, (at, 0), text);
        give(lua, Value::Int(done))
    })
}

fn remove(lua: &mut Lua, data: &Shared) -> Step {
    arity(lua, 1..=3, "'remove' expects at most 2 arguments")?;
    let msg = check(lua, data)?;
    let offset = offset_at(lua, 2);
    let length = length_at(lua, 3);
    in_body(lua, msg, move |lua, txn, state| {
        let (at, count) = part(lua, state.input, offset?, length?)?;
        if count > 0 {
            splice(txn, msg, &state, (at, count), Vec::new());
        }
        give(lua, Value::Int(count as i64))
    })
}

fn set(lua: &mut Lua, data: &Shared) -> Step {
    arity(
        lua,
        2..=4,
        "'set' expects at least 1 argument and at most 3 arguments",
    )?;
    let msg = check(lua, data)?;
    let text = lua.check_string(2);
    let offset = offset_at(lua, 3);
    let length = length_at(lua, 4);
    in_body(lua, msg, move |lua, txn, state| {
        let text = text?;
        let (at, count) = part(lua, state.input, offset?, length?)?;
        let done = splice(txn, msg, &state, (at, count), text);
        give(lua, Value::Int(done))
    })
}

fn send(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 2, "send")?;
    let msg = check(lua, data)?;
    let text = lua.check_string(2);
    in_body(lua, msg, move |lua, txn, state| {
        let text = text?;
        if state.output_closed || text.len() > state.room {
            return give(lua, Value::Int(-1));
        }
        let length = splice(txn, msg, &state, (0, 0), text);
        if length > 0 {
            txn.body_edit(msg.response, BodyEdit::Pass(length as usize));
        }
        give(lua, Value::Int(length))
    })
}

fn forward(lua: &mut Lua, data: &Shared) -> Step {
    check_args(lua, 2, "forward")?;
    let msg = check(lua, data)?;
    let wanted = integer(lua, 2);
    in_body(lua, msg, move |lua, txn, state| {
        let wanted = wanted?;
        if wanted == 0 {
            return give(lua, Value::Int(0));
        }
        if state.output_closed {
            return give(lua, Value::Int(-1));
        }
        let count = usize::try_from(wanted).map_or(state.input, |n| n.min(state.input));
        if count > 0 {
            txn.body_edit(msg.response, BodyEdit::Pass(count));
        }
        give(lua, Value::Int(count as i64))
    })
}

fn change_end(lua: &mut Lua, data: &Shared, name: &'static str, ended: bool) -> Step {
    check_args(lua, 1, name)?;
    let msg = check(lua, data)?;
    on_message(msg, move |lua, txn, state| {
        if !state.visible {
            let message =
                format!("The '{name}' function cannot be called when not all data are visible.");
            return Err(lua.error_from_host(message));
        }
        if state.ended != ended {
            txn.body_edit(msg.response, BodyEdit::Ended(ended));
        }
        nothing()
    })
}

fn set_eom(lua: &mut Lua, data: &Shared) -> Step {
    change_end(lua, data, "set_eom", true)
}

fn unset_eom(lua: &mut Lua, data: &Shared) -> Step {
    change_end(lua, data, "unset_eom", false)
}

pub(super) const METHODS: [(&str, Method); 30] = [
    ("is_resp", is_resp),
    ("get_stline", get_stline),
    ("get_headers", get_headers),
    ("del_header", del_header),
    ("rep_header", rep_header),
    ("rep_value", rep_value),
    ("add_header", add_header),
    ("set_header", set_header),
    ("set_method", set_method),
    ("set_path", set_path),
    ("set_query", set_query),
    ("set_uri", set_uri),
    ("set_status", set_status),
    ("set_body_len", set_body_len),
    ("is_full", is_full),
    ("may_recv", may_recv),
    ("closed", closed),
    ("eom", eom),
    ("input", input),
    ("output", output),
    ("body", body),
    ("set", set),
    ("remove", remove),
    ("append", append),
    ("prepend", prepend),
    ("insert", insert),
    ("set_eom", set_eom),
    ("unset_eom", unset_eom),
    ("send", send),
    ("forward", forward),
];
