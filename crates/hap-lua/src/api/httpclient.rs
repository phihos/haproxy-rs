//! `core.httpclient()` and the requests it makes (`hlua_httpclient_*`).
//!
//! The host sends the request ([`Host::start_http`]); what the script and the host share is an [`HttpCall`]:
//! the response as it comes, and whom to wake. The function waits until the whole response is there, and
//! returns it as a table. A call ends with the coroutine which made it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::core::{Outcome, add};
use super::{Host, Shared, Signal, c_bytes, lock};
use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua};

/// A header's name and value.
type Field = (Vec<u8>, Vec<u8>);

/// A request a script asks for.
#[derive(Debug, Default)]
pub struct HttpRequest {
    pub method: &'static str,
    pub url: Vec<u8>,
    /// Where to connect instead of where the URL says, as written.
    pub destination: Option<Vec<u8>>,
    /// `timeout server` in milliseconds, 0 for none.
    pub timeout: u32,
    pub headers: Vec<Field>,
    /// Not empty; it is sent as it comes, without announcing its size.
    pub body: Option<Vec<u8>>,
}

/// Why a request is not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpRefusal {
    Destination,
    /// Its head cannot be built.
    Head,
    Start,
}

/// What a call's two sides know.
#[derive(Default, Debug)]
pub struct HttpState {
    /// 0 for an answer the proxy made of an error, and before there is one.
    pub status: u16,
    pub reason: Vec<u8>,
    pub headers: Vec<Field>,
    /// What has come of the body and the script has not taken.
    pub body: Vec<u8>,
    /// Nothing more comes.
    pub ended: bool,
    /// The script has let go of the call.
    pub closed: bool,
    script: Option<Arc<dyn Signal>>,
    io: Option<Arc<dyn Signal>>,
}

#[derive(Default, Debug)]
pub struct HttpCall {
    state: Mutex<HttpState>,
}

impl HttpCall {
    pub fn lock(&self) -> MutexGuard<'_, HttpState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the function which waits for the response.
    pub fn wake_script(&self) {
        let signal = self.lock().script.clone();
        if let Some(signal) = signal {
            signal.raise();
        }
    }

    /// What wakes the host's side: there is room again, or the call is closed.
    pub fn attend(&self, signal: Arc<dyn Signal>) {
        self.lock().io = Some(signal);
    }

    fn wake_io(&self) {
        let signal = self.lock().io.clone();
        if let Some(signal) = signal {
            signal.raise();
        }
    }
}

/// Closes the call when the coroutine which waits for it is gone.
#[derive(Debug)]
pub(crate) struct Cancel(Arc<HttpCall>);

impl Cancel {
    /// Whether nothing is left to end.
    pub(super) fn done(&self) -> bool {
        self.0.lock().closed
    }
}

impl Drop for Cancel {
    fn drop(&mut self) {
        {
            let mut state = self.0.lock();
            state.closed = true;
            state.body = Vec::new();
            state.script = None;
        }
        self.0.wake_io();
    }
}

/// The userdata of a request.
struct Handle {
    call: Arc<HttpCall>,
    /// The body so far, which counts for the script's memory.
    body: Vec<u8>,
}

const CLASS: &str = "HTTPClient";

type Method = fn(&mut Lua, &Shared) -> Outcome;

fn class(lua: &mut Lua, data: &Shared) -> Result<TableRef, LuaError> {
    let registry = lua.registry;
    if let Value::Table(class) = lua.get_field(registry, CLASS)? {
        return Ok(class);
    }
    let class = lua.create_table(0, 1)?;
    let index = lua.create_table(0, 5)?;
    lua.set_field(class, "__index", Value::Table(index))?;
    super::proxy::set_tostring(lua, class, "HTTPClient")?;
    let methods: [(&str, Method); 5] = [
        ("get", get),
        ("head", head),
        ("put", put),
        ("post", post),
        ("delete", delete),
    ];
    for (name, method) in methods {
        add(lua, data, index, name, method)?;
    }
    lua.set_field(registry, CLASS, Value::Table(class))?;
    Ok(class)
}

/// `core.httpclient()`
pub(super) fn factory(lua: &mut Lua, data: &Shared) -> Outcome {
    let class = class(lua, data)?;
    let object = lua.create_table(0, 0)?;
    lua.set_metatable(Value::Table(object), Some(class));
    lua.push(Value::Table(object))?;
    Ok(Action::Return(1))
}

fn get(lua: &mut Lua, data: &Shared) -> Outcome {
    send(lua, data, "GET")
}

fn head(lua: &mut Lua, data: &Shared) -> Outcome {
    send(lua, data, "HEAD")
}

fn put(lua: &mut Lua, data: &Shared) -> Outcome {
    send(lua, data, "PUT")
}

fn post(lua: &mut Lua, data: &Shared) -> Outcome {
    send(lua, data, "POST")
}

fn delete(lua: &mut Lua, data: &Shared) -> Outcome {
    send(lua, data, "DELETE")
}

fn send(lua: &mut Lua, data: &Shared, method: &'static str) -> Outcome {
    // C names `get` whatever was called.
    if lock(data).running.is_none() {
        let message = "The 'get' function is only allowed in 'frontend', 'backend' or 'task'";
        return Err(lua.error_from_host(message));
    }
    let arguments = match (lua.top(), lua.arg(2)) {
        (2, Value::Table(table)) => table,
        _ => return Err(lua.error_from_host("'get' needs a table as argument")),
    };
    let data = data.clone();
    Ok(Action::Host(Box::new(move |lua, host| {
        let request = request(lua, host, method, arguments)?;
        let call = match host.start_http(request) {
            Ok(call) => call,
            Err(refusal) => {
                let message = match refusal {
                    HttpRefusal::Destination => "Can't use the 'dst' argument",
                    HttpRefusal::Head => "Can't generate the HTTP request",
                    HttpRefusal::Start => "couldn't start the httpclient",
                };
                return Err(lua.error_from_host(message));
            }
        };
        if let Some(running) = &mut lock(&data).running {
            running.calls.push(Cancel(call.clone()));
        }
        let handle = Handle {
            call: call.clone(),
            body: Vec::new(),
        };
        let held = lua.create_userdata(handle, 256)?;
        // It stays on the stack while the function waits.
        lua.push(held)?;
        wait(&data, &call, held, 1)
    })))
}

/// What the table of arguments says.
fn request(
    lua: &mut Lua,
    host: &mut dyn Host,
    method: &'static str,
    arguments: TableRef,
) -> Result<HttpRequest, LuaError> {
    let mut request = HttpRequest {
        method,
        ..HttpRequest::default()
    };
    let mut url = None;
    let mut key = Value::Nil;
    while let Some((next, value)) = lua.next_entry(arguments, key)? {
        key = next;
        let name = lua.string_like(next).map(|n| c_bytes(&n).to_vec());
        let text = lua.string_like(value).map(|v| v.into_owned());
        match name.as_deref() {
            Some(b"dst") => {
                let destination =
                    text.ok_or_else(|| lua.error_from_host("Can't use the 'dst' argument"))?;
                request.destination = Some(c_bytes(&destination).to_vec());
            }
            Some(b"url") => {
                let Value::Str(_) = value else {
                    let message = "invalid parameter in 'url', must be a string";
                    return Err(lua.error_from_host(message));
                };
                url = text.map(|u| c_bytes(&u).to_vec());
            }
            Some(b"timeout") => {
                request.timeout = match value {
                    // One in the past, a number past 31 bits, has passed at once.
                    Value::Int(millis) => millis as u32,
                    // `lua_tointeger` of a number with a fraction is 0.
                    Value::Float(millis) if millis.fract() == 0.0 => millis as i64 as u32,
                    Value::Float(_) => 0,
                    _ => {
                        let message = "invalid parameter in 'timeout', must be a number";
                        return Err(lua.error_from_host(message));
                    }
                };
            }
            Some(b"headers") => {
                let Value::Table(table) = value else {
                    let message = "invalid parameter in 'headers', must be a table";
                    return Err(lua.error_from_host(message));
                };
                request.headers = headers(lua, table, host.max_headers())?;
            }
            Some(b"body") => {
                let Value::Str(_) = value else {
                    let message = "invalid parameter in 'body', must be a string";
                    return Err(lua.error_from_host(message));
                };
                request.body = text.filter(|b| !b.is_empty());
            }
            name => {
                let name = String::from_utf8_lossy(name.unwrap_or(b"(null)"));
                return Err(lua.error_from_host(format!("'{name}' invalid parameter name")));
            }
        }
    }
    let Some(url) = url else {
        return Err(lua.error_from_host("'get' need a 'url' argument"));
    };
    request.url = url;
    Ok(request)
}

/// The headers of a table of name to a table of values.
fn headers(lua: &mut Lua, table: TableRef, most: usize) -> Result<Vec<Field>, LuaError> {
    let mut found = Vec::new();
    let mut key = Value::Nil;
    while let Some((next, value)) = lua.next_entry(table, key)? {
        key = next;
        let name = lua.string_like(next).map(|n| n.into_owned());
        let (Some(name), Value::Table(values)) = (name, value) else {
            continue;
        };
        // C turns the key into a string where it is, which then is not one of the table.
        if !matches!(next, Value::Str(_)) {
            key = lua.new_string(&name)?;
        }
        let mut at = Value::Nil;
        while let Some((place, value)) = lua.next_entry(values, at)? {
            at = place;
            let Some(value) = lua.string_like(value).map(|v| v.into_owned()) else {
                continue;
            };
            if found.len() >= most {
                let message = format!("too many headers (tune.http.maxhdr is {most})");
                return Err(lua.error_from_host(message));
            }
            found.push((name.clone(), value));
        }
    }
    Ok(found)
}

/// Gives up the turn until something has come, then looks again. `pause` is how long it lasts where nothing
/// can wake the function.
fn wait(data: &Shared, call: &Arc<HttpCall>, held: Value, pause: u64) -> Outcome {
    if let Some(running) = &mut lock(data).running {
        match running.signal.clone() {
            Some(signal) => call.lock().script = Some(signal),
            None => running.wake = Some(pause),
        }
    }
    let data = data.clone();
    Ok(Action::Yield {
        values: 0,
        then: Some(Box::new(move |lua, _| received(lua, data, held, pause))),
    })
}

fn received(lua: &mut Lua, data: Shared, held: Value, pause: u64) -> Outcome {
    let Some(handle) = lua.userdata_mut::<Handle>(held) else {
        return Err(lua.error_from_host("httpclient: internal error"));
    };
    let call = handle.call.clone();
    let (piece, ended) = {
        let mut state = call.lock();
        (std::mem::take(&mut state.body), state.ended)
    };
    let came = !piece.is_empty();
    handle.body.extend_from_slice(&piece);
    let size = handle.body.capacity() + 256;
    lua.resize_userdata(held, size)?;
    if came {
        // There is room again.
        call.wake_io();
    }
    if !ended {
        // Looked at soon while it comes, more rarely while it does not.
        let pause = if came { 1 } else { (pause * 2).min(64) };
        return wait(&data, &call, held, pause);
    }
    response(lua, &call, held)
}

fn response(lua: &mut Lua, call: &HttpCall, held: Value) -> Outcome {
    let body = lua
        .userdata_mut::<Handle>(held)
        .map(|h| std::mem::take(&mut h.body))
        .unwrap_or_default();
    let (status, reason, headers) = {
        let mut state = call.lock();
        state.closed = true;
        let reason = std::mem::take(&mut state.reason);
        (state.status, reason, std::mem::take(&mut state.headers))
    };
    let result = lua.create_table(0, 4)?;
    lua.push(Value::Table(result))?;
    let body = lua.new_string(&body)?;
    lua.set_field(result, "body", body)?;
    lua.resize_userdata(held, 256)?;
    lua.set_field(result, "status", Value::Int(status.into()))?;
    let reason = lua.new_string(&reason)?;
    lua.set_field(result, "reason", reason)?;
    let fields = lua.create_table(0, headers.len())?;
    lua.set_field(result, "headers", Value::Table(fields))?;
    for (name, value) in headers {
        let name = lua.new_string(&name)?;
        // The first value is at 0, the next ones from 1.
        let (values, at) = match lua.raw_get(fields, name) {
            Value::Table(values) => (values, lua.raw_len(values) + 1),
            _ => {
                let values = lua.create_table(0, 1)?;
                lua.raw_set(fields, name, Value::Table(values))?;
                (values, 0)
            }
        };
        let value = lua.new_string(&value)?;
        lua.raw_set(values, Value::Int(at), value)?;
    }
    Ok(Action::Return(1))
}
