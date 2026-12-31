//! `AppletHTTP` and `AppletTCP`, what the function of a service gets (`hlua_applet_*`).
//!
//! The class objects hold what C keeps of the response until it is started; the bytes go through [`Applet`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use hap_http::h1::{MsgFlags, parse_transfer_encoding};
use hap_http::header::parse_content_length;

use super::core::{self, Method, Outcome, add, check_args, nothing};
use super::{Shared, lock, txn};
use crate::error::LuaError;
use crate::stdlib::buffer::Buffer;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua};

/// The buffers of a service, which its methods read and fill. A host without a running service has none.
pub trait Applet {
    /// What has come of the request and has not been taken.
    fn input(&self) -> &[u8];
    fn consume(&mut self, count: usize);
    /// Nothing more will come.
    fn input_ended(&self) -> bool;
    /// No more is taken in until some is taken out.
    fn input_full(&self) -> bool;
    /// Whether more of the input is to be taken in (`applet_will_consume`, `applet_wont_consume`): a read of a
    /// TCP service says so as it starts, and the opposite once it has its result.
    fn consuming(&mut self, _on: bool) {}
    /// Takes as much of `data` as there is room for.
    fn write(&mut self, data: &[u8]) -> usize;
    /// Starts the response of an HTTP service; false if its head is too big.
    fn respond(&mut self, response: ResponseHead) -> bool;
    /// Whether [`Applet::respond`] has succeeded.
    fn responded(&self) -> bool;
}

/// A header's name and value.
pub type Line = (Arc<[u8]>, Arc<[u8]>);

/// What `applet:start_response()` sends ahead of the data.
#[derive(Debug, Default)]
pub struct ResponseHead {
    pub status: u16,
    /// `None` for the usual one of the status.
    pub reason: Option<Vec<u8>>,
    /// In the order of the script's table, the `transfer-encoding` which is added included. Shared with the
    /// strings of the script.
    pub headers: Vec<Line>,
    /// The end of the body can be told (`XFER_LEN`).
    pub length_known: bool,
    pub content_length: bool,
    pub chunked: bool,
    pub transfer_encoding: bool,
    /// The announced length is zero.
    pub bodyless: bool,
}

/// What a service is told of its stream when it starts.
#[derive(Debug, Default)]
pub struct ServiceCall {
    /// `<lua.name>`
    pub name: Vec<u8>,
    /// For an HTTP service.
    pub request: Option<RequestHead>,
}

/// The request as `AppletHTTP` shows it.
#[derive(Debug, Default)]
pub struct RequestHead {
    pub method: Vec<u8>,
    pub version: Vec<u8>,
    /// Names in lower case, in order.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The path and the query string, if the target has a path.
    pub target: Option<(Vec<u8>, Vec<u8>)>,
    pub length: u64,
}

/// What the userdata of an applet object holds.
struct Object {
    http: bool,
    name: Vec<u8>,
    version_11: bool,
    status: u16,
    reason: Option<Vec<u8>>,
    /// The end of the request has been given out.
    ended: bool,
}

/// The metatables of the two classes.
pub(crate) struct Classes {
    pub tcp: TableRef,
    pub http: TableRef,
}

const NO_APPLET: &str = "applet object is used outside of its service";

/// The object a service function gets.
pub(crate) fn new(
    lua: &mut Lua,
    classes: &Classes,
    txn: &txn::Values,
    call: &ServiceCall,
) -> Result<Value, LuaError> {
    let http = call.request.is_some();
    let object = lua.create_table(1, 12)?;
    let version_11 = call
        .request
        .as_ref()
        .is_some_and(|r| r.version.as_slice() >= b"HTTP/1.1".as_slice());
    let data = lua.create_userdata(
        Object {
            http,
            name: call.name.clone(),
            version_11,
            status: 200,
            reason: None,
            ended: false,
        },
        0,
    )?;
    lua.raw_set(object, Value::Int(0), data)?;
    txn::add_samples(lua, txn, object, false, true)?;
    if let Some(request) = &call.request {
        let value = lua.new_string(&request.method)?;
        lua.set_field(object, "method", value)?;
        let value = lua.new_string(&request.version)?;
        lua.set_field(object, "version", value)?;
        let fields = request.headers.iter().map(|(name, value)| (name, value));
        let headers = super::http::header_table(lua, fields)?;
        lua.set_field(object, "headers", Value::Table(headers))?;
        if let Some((path, query)) = &request.target {
            let value = lua.new_string(path)?;
            lua.set_field(object, "path", value)?;
            let value = lua.new_string(query)?;
            lua.set_field(object, "qs", value)?;
        }
        lua.set_field(object, "length", Value::Int(request.length as i64))?;
        let response = lua.create_table(0, 0)?;
        lua.set_field(object, "response", Value::Table(response))?;
    }
    let class = if http { classes.http } else { classes.tcp };
    lua.set_metatable(Value::Table(object), Some(class));
    Ok(Value::Table(object))
}

/// `hlua_checkapplet_*`: argument 1 is an applet object of this kind.
fn check(lua: &mut Lua, data: &Shared, http: bool) -> Result<Value, LuaError> {
    let class = lock(data).classes.as_ref().map(|c| {
        let class = if http { &c.applet_http } else { &c.applet_tcp };
        lua.deref_ref(class)
    });
    let object = lua.arg(1);
    if let (Value::Table(table), Some(Value::Table(class))) = (object, class)
        && lua.metatable(object) == Some(class)
    {
        let value = lua.raw_get(table, Value::Int(0));
        if lua
            .userdata::<Object>(value)
            .is_some_and(|o| o.http == http)
        {
            return Ok(value);
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

/// Runs `f` on the buffers of the running service.
fn on_applet(f: impl FnOnce(&mut Lua, &mut dyn Applet) -> Outcome + Send + 'static) -> Outcome {
    Ok(Action::Host(Box::new(move |lua, host| {
        match host.applet() {
            Some(applet) => f(lua, applet),
            None => Err(lua.error_from_host(NO_APPLET)),
        }
    })))
}

/// Suspends until something happens to the stream, or `deadline`; `then` runs when it goes on. `on_write` says
/// that room to write is what is waited for.
fn wait(
    data: &Shared,
    deadline: Option<Instant>,
    on_write: bool,
    then: impl FnOnce() -> Outcome + Send + 'static,
) -> Outcome {
    if let Some(running) = &mut lock(data).running {
        running.on_write = on_write;
        running.wake = deadline.map(|at| {
            let left = at.saturating_duration_since(Instant::now());
            left.as_micros().div_ceil(1000) as u64
        });
    }
    Ok(Action::Yield {
        values: 0,
        then: Some(Box::new(move |_, _| then())),
    })
}

fn give(lua: &mut Lua, bytes: &[u8]) -> Outcome {
    let value = lua.new_string(bytes)?;
    lua.push(value)?;
    Ok(Action::Return(1))
}

/// Takes `count` bytes of the input onto `buffer`, which counts against `tune.lua.maxmem` as it grows.
fn take(
    lua: &mut Lua,
    applet: &mut dyn Applet,
    count: usize,
    buffer: &mut Buffer,
) -> Result<(), LuaError> {
    buffer.push(lua, &applet.input()[..count])?;
    buffer.hold(lua)?;
    applet.consume(count);
    Ok(())
}

/// Through the first newline of `input`, if it has one.
fn line_of(input: &[u8]) -> Option<usize> {
    input.iter().position(|&c| c == b'\n').map(|at| at + 1)
}

/// `AppletHTTP:getline()` and `:receive(len)`: the data is consumed as it comes. `wanted` is how much is still
/// to be read, `None` all of it; `line` stops at a newline.
fn http_read(
    data: Shared,
    object: Value,
    mut wanted: Option<usize>,
    line: bool,
    mut buffer: Buffer,
) -> Outcome {
    on_applet(move |lua, applet| {
        let mut done = lua.userdata::<Object>(object).is_some_and(|o| o.ended);
        if !done {
            let available = applet.input().len();
            let mut count = wanted.map_or(available, |w| w.min(available));
            if line && let Some(end) = line_of(&applet.input()[..count]) {
                count = end;
                done = true;
            }
            take(lua, applet, count, &mut buffer)?;
            if let Some(wanted) = &mut wanted {
                *wanted -= count;
                done |= *wanted == 0;
            }
            if applet.input().is_empty() && applet.input_ended() {
                if let Some(object) = lua.userdata_mut::<Object>(object) {
                    object.ended = true;
                }
                done = true;
            }
        }
        if done {
            return give(lua, buffer.bytes());
        }
        let again = data.clone();
        wait(&data, None, false, move || {
            http_read(again, object, wanted, line, buffer)
        })
    })
}

fn http_getline(lua: &mut Lua, data: &Shared) -> Outcome {
    let object = check(lua, data, true)?;
    let buffer = Buffer::with_slot(lua)?;
    http_read(data.clone(), object, None, true, buffer)
}

fn http_receive(lua: &mut Lua, data: &Shared) -> Outcome {
    let object = check(lua, data, true)?;
    if lua.top() > 2 {
        return Err(lua.error_from_host("The 'recv' function requires between 1 and 2 arguments."));
    }
    let wanted = if lua.top() >= 2 {
        // Anything below zero reads all there is.
        usize::try_from(lua.check_integer(2)? as i32).ok()
    } else {
        None
    };
    let buffer = Buffer::with_slot(lua)?;
    http_read(data.clone(), object, wanted, false, buffer)
}

fn tcp_getline_step(data: Shared) -> Outcome {
    on_applet(move |lua, applet| {
        applet.consuming(true);
        let input = applet.input();
        let count = match line_of(input) {
            Some(count) => Some(count),
            None if applet.input_ended() || applet.input_full() => Some(input.len()),
            None => None,
        };
        if let Some(count) = count {
            // One look takes what it gives: no more than the channel holds.
            let line = input[..count].to_vec();
            applet.consume(count);
            applet.consuming(false);
            return give(lua, &line);
        }
        let again = data.clone();
        wait(&data, None, false, move || tcp_getline_step(again))
    })
}

fn tcp_getline(lua: &mut Lua, data: &Shared) -> Outcome {
    check(lua, data, false)?;
    tcp_getline_step(data.clone())
}

/// `hlua_applet_tcp_recv_try`: `wanted` is `None` for all there is until the end or `deadline`. What has been
/// gathered is dropped if the time runs out while nothing more has come.
fn tcp_read(
    data: Shared,
    mut wanted: Option<usize>,
    deadline: Option<Instant>,
    mut buffer: Buffer,
) -> Outcome {
    on_applet(move |lua, applet| {
        applet.consuming(true);
        let expired = deadline.is_some_and(|at| at <= Instant::now());
        let available = applet.input().len();
        if available == 0 {
            if applet.input_ended() {
                applet.consuming(false);
                return give(lua, buffer.bytes());
            }
            if expired {
                applet.consuming(false);
                lua.push(Value::Nil)?;
                return Ok(Action::Return(1));
            }
        } else {
            let count = wanted.map_or(available, |w| w.min(available));
            take(lua, applet, count, &mut buffer)?;
            if let Some(wanted) = &mut wanted {
                *wanted -= count;
            }
            let over = applet.input().is_empty() && applet.input_ended();
            if expired || over || wanted == Some(0) {
                applet.consuming(false);
                return give(lua, buffer.bytes());
            }
        }
        let again = data.clone();
        wait(&data, deadline, false, move || {
            tcp_read(again, wanted, deadline, buffer)
        })
    })
}

fn tcp_receive(lua: &mut Lua, data: &Shared) -> Outcome {
    check(lua, data, false)?;
    if lua.top() > 3 {
        return Err(lua.error_from_host("The 'recv' function requires between 1 and 3 arguments."));
    }
    let delay = if lua.top() >= 3 {
        lua.check_integer(3)? as i32
    } else {
        0
    };
    let length = if lua.top() >= 2 {
        lua.check_integer(2)? as i32
    } else {
        -1
    };
    let wanted = (length != -1).then_some(length as usize);
    let deadline = (delay != 0)
        .then(|| super::tick_now() + Duration::from_millis(u64::try_from(delay).unwrap_or(0)));
    let buffer = Buffer::with_slot(lua)?;
    tcp_read(data.clone(), wanted, deadline, buffer)
}

fn tcp_try_receive(lua: &mut Lua, data: &Shared) -> Outcome {
    check(lua, data, false)?;
    if lua.top() > 1 {
        return Err(lua.error_from_host("The 'try_recv' function only expects applet argument."));
    }
    // The time of this read is over as it starts.
    let buffer = Buffer::with_slot(lua)?;
    tcp_read(data.clone(), None, Some(Instant::now()), buffer)
}

/// Writes the rest of `bytes` from `sent` on, and gives their number. `bytes` is shared with the string of the
/// script, which waits as long as there is no room for it (`hlua_applet_tcp_send_yield`).
fn send_step(data: Shared, bytes: Arc<[u8]>, mut sent: usize) -> Outcome {
    on_applet(move |lua, applet| {
        sent += applet.write(&bytes[sent..]);
        if sent >= bytes.len() {
            lua.push(Value::Int(sent as i64))?;
            return Ok(Action::Return(1));
        }
        let again = data.clone();
        wait(&data, None, true, move || send_step(again, bytes, sent))
    })
}

fn tcp_send(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 2, "send")?;
    check(lua, data, false)?;
    let bytes = lua.check_bytes(2)?;
    send_step(data.clone(), bytes, 0)
}

fn http_send(lua: &mut Lua, data: &Shared) -> Outcome {
    check(lua, data, true)?;
    let data = data.clone();
    on_applet(move |lua, applet| {
        if !applet.responded() {
            return Err(lua.error_from_host(
                "Lua: 'send' you must call start_response() before sending data.",
            ));
        }
        let bytes = lua.check_bytes(2)?;
        send_step(data, bytes, 0)
    })
}

/// The `response` table of the object, where `add_header` keeps the headers.
fn response_table(lua: &mut Lua, what: &str) -> Result<TableRef, LuaError> {
    let Value::Table(object) = lua.arg(1) else {
        return Err(lua.arg_error(1, "(null)"));
    };
    match lua.get_field(object, "response")? {
        Value::Table(table) => Ok(table),
        other => {
            let message = format!(
                "Lua: '{what}' internal error: AppletHTTP['response'] is expected as an array. {} found",
                other.type_of().name()
            );
            Err(lua.error_from_host(message))
        }
    }
}

fn add_header(lua: &mut Lua, data: &Shared) -> Outcome {
    check(lua, data, true)?;
    // Both are checked as strings, which turns a number into one in its place.
    let name = lua.check_bytes(2)?;
    lua.check_bytes(3)?;
    let value = lua.arg(3);
    let response = response_table(lua, "add_header")?;
    // C looks for the name up to its first NUL (`lua_getfield`), and keeps a new one whole.
    let looked_for = match name.iter().position(|&c| c == 0) {
        Some(end) => lua.new_string(&name[..end])?,
        None => lua.arg(2),
    };
    let values = match lua.raw_get(response, looked_for) {
        Value::Nil => {
            let values = lua.create_table(1, 0)?;
            lua.raw_set(response, lua.arg(2), Value::Table(values))?;
            values
        }
        Value::Table(values) => values,
        other => {
            let message = [
                b"Lua: 'add_header' internal error: AppletHTTP['response']['",
                super::c_bytes(&name),
                b"'] is expected as an array. ",
                other.type_of().name().as_bytes(),
                b" found",
            ]
            .concat();
            return Err(lua.error_from_host(message));
        }
    };
    let end = lua.raw_len(values) + 1;
    lua.raw_set(values, Value::Int(end), value)?;
    lua.push(Value::Bool(true))?;
    Ok(Action::Return(1))
}

fn set_status(lua: &mut Lua, data: &Shared) -> Outcome {
    let object = check(lua, data, true)?;
    let status = lua.check_integer(2)? as i32;
    let reason = match lua.arg(3) {
        Value::Nil => None,
        _ => Some(core::c_string(lua, 3)?),
    };
    let valid = (100..=599).contains(&status);
    if valid && let Some(object) = lua.userdata_mut::<Object>(object) {
        object.status = status as u16;
        object.reason = reason;
    }
    lua.push(Value::Bool(valid))?;
    Ok(Action::Return(1))
}

/// Reads the headers of the `response` table and settles how the body is framed, as
/// `hlua_applet_http_send_response` does.
fn response_head(lua: &mut Lua, object: Value) -> Result<ResponseHead, LuaError> {
    let Some(Object {
        status,
        reason,
        version_11,
        ..
    }) = lua.userdata::<Object>(object)
    else {
        return Err(lua.arg_error(1, "(null)"));
    };
    let (status, reason, version_11) = (*status, reason.clone(), *version_11);
    let fail = |lua: &mut Lua, parts: &[&[u8]]| {
        let name = lua.userdata::<Object>(object).map(|o| &o.name[..]);
        let name = name.unwrap_or_default();
        let message = [b"Lua applet http '", name, b"': ", &parts.concat()].concat();
        lua.error_from_host(message)
    };
    if status < 200 && status != 101 {
        return Err(fail(lua, &[b"interim responses are not supported.\n"]));
    }
    let Value::Table(table) = lua.arg(1) else {
        return Err(lua.arg_error(1, "(null)"));
    };
    let Value::Table(response) = lua.get_field(table, "response")? else {
        return Err(fail(lua, &[b"AppletHTTP['response'] missing.\n"]));
    };
    let mut head = ResponseHead {
        status,
        reason,
        ..ResponseHead::default()
    };
    // Room for what a response usually has.
    head.headers.reserve(4);
    let mut flags = MsgFlags(MsgFlags::RESP);
    let mut length = None;
    let mut key = Value::Nil;
    while let Some((next, values)) = lua.next_entry(response, key)? {
        key = next;
        let Value::Str(_) = next else {
            let kind = next.type_of().name().as_bytes();
            return Err(fail(
                lua,
                &[
                    b"AppletHTTP['response'][] element must be a string. got ",
                    kind,
                    b".\n",
                ],
            ));
        };
        let name = lua.check_shared(next);
        let shown = super::c_bytes(&name);
        let Value::Table(values) = values else {
            let kind = values.type_of().name().as_bytes();
            return Err(fail(
                lua,
                &[
                    b"AppletHTTP['response']['",
                    shown,
                    b"'] element must be an table. got ",
                    kind,
                    b".\n",
                ],
            ));
        };
        let mut index = Value::Nil;
        while let Some((next, value)) = lua.next_entry(values, index)? {
            index = next;
            let id = match next {
                Value::Int(i) => i,
                Value::Float(f) => crate::number::float_to_int(f).unwrap_or(0),
                _ => {
                    let kind = next.type_of().name().as_bytes();
                    return Err(fail(
                        lua,
                        &[
                            b"AppletHTTP['response']['",
                            shown,
                            b"'][] element must be a number. got ",
                            kind,
                            b".\n",
                        ],
                    ));
                }
            };
            let Value::Str(_) = value else {
                let kind = value.type_of().name().as_bytes();
                let id = id.to_string();
                return Err(fail(
                    lua,
                    &[
                        b"AppletHTTP['response']['",
                        shown,
                        b"'][",
                        id.as_bytes(),
                        b"] element must be a string. got ",
                        kind,
                        b".\n",
                    ],
                ));
            };
            let value = lua.check_shared(value);
            let invalid: [&[u8]; 3] = [b"Invalid '", shown, b"' header.\n"];
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                if parse_transfer_encoding(&mut flags, &value).is_err() {
                    return Err(fail(lua, &invalid));
                }
            } else if name.eq_ignore_ascii_case(b"content-length") {
                let previous = length;
                let Ok((found, _)) = parse_content_length(&value, previous, |_| false) else {
                    return Err(fail(lua, &invalid));
                };
                if previous == Some(found) {
                    continue;
                }
                length = Some(found);
            }
            head.headers.push((name.clone(), value));
        }
    }
    head.chunked = flags.has(MsgFlags::CHNK);
    head.transfer_encoding = flags.has(MsgFlags::XFER_ENC);
    head.content_length = length.is_some() && !head.chunked;
    head.length_known = head.content_length || head.chunked;
    head.bodyless = head.length_known && length.unwrap_or(0) == 0;
    // The mux does the chunking, which this announces.
    if version_11 && !head.length_known && status >= 200 && status != 204 && status != 304 {
        head.transfer_encoding = true;
        head.length_known = true;
        head.headers.push((
            Arc::from(&b"transfer-encoding"[..]),
            Arc::from(&b"chunked"[..]),
        ));
    }
    Ok(head)
}

fn start_response(lua: &mut Lua, data: &Shared) -> Outcome {
    let object = check(lua, data, true)?;
    let head = response_head(lua, object)?;
    on_applet(move |lua, applet| {
        // A second head would follow the data of the first.
        if !applet.responded() && !applet.respond(head) {
            return Err(lua.error_from_host("Lua: 'start_response': response header block too big"));
        }
        nothing()
    })
}

fn set_var(lua: &mut Lua, data: &Shared, http: bool) -> Outcome {
    if !(3..=4).contains(&lua.top()) {
        return Err(lua.error_from_host("'set_var' needs between 3 and 4 arguments"));
    }
    check(lua, data, http)?;
    txn::store_var(lua)
}

fn unset_var(lua: &mut Lua, data: &Shared, http: bool) -> Outcome {
    check_args(lua, 2, "unset_var")?;
    check(lua, data, http)?;
    txn::drop_var(lua)
}

fn get_var(lua: &mut Lua, data: &Shared, http: bool) -> Outcome {
    check_args(lua, 2, "get_var")?;
    check(lua, data, http)?;
    txn::read_var(lua)
}

fn set_priv(lua: &mut Lua, data: &Shared, http: bool) -> Outcome {
    check(lua, data, http)?;
    check_args(lua, 2, "set_priv")?;
    txn::keep_priv(lua, data)
}

fn get_priv(lua: &mut Lua, data: &Shared, http: bool) -> Outcome {
    check(lua, data, http)?;
    txn::read_priv(lua, data)
}

macro_rules! of_both {
    ($($function:ident => ($tcp:ident, $http:ident)),*) => {
        $(
            fn $tcp(lua: &mut Lua, data: &Shared) -> Outcome {
                $function(lua, data, false)
            }
            fn $http(lua: &mut Lua, data: &Shared) -> Outcome {
                $function(lua, data, true)
            }
        )*
    };
}

of_both!(
    set_var => (tcp_set_var, http_set_var),
    unset_var => (tcp_unset_var, http_unset_var),
    get_var => (tcp_get_var, http_get_var),
    set_priv => (tcp_set_priv, http_set_priv),
    get_priv => (tcp_get_priv, http_get_priv)
);

fn class(lua: &mut Lua, data: &Shared, methods: &[(&str, Method)]) -> Result<TableRef, LuaError> {
    let class = lua.create_table(0, 1)?;
    let index = lua.create_table(0, methods.len())?;
    lua.set_field(class, "__index", Value::Table(index))?;
    for &(name, method) in methods {
        add(lua, data, index, name, method)?;
    }
    Ok(class)
}

pub(crate) fn classes(lua: &mut Lua, data: &Shared) -> Result<Classes, LuaError> {
    let tcp: [(&str, Method); 9] = [
        ("getline", tcp_getline),
        ("receive", tcp_receive),
        ("try_receive", tcp_try_receive),
        ("send", tcp_send),
        ("set_priv", tcp_set_priv),
        ("get_priv", tcp_get_priv),
        ("set_var", tcp_set_var),
        ("unset_var", tcp_unset_var),
        ("get_var", tcp_get_var),
    ];
    let http: [(&str, Method); 11] = [
        ("set_priv", http_set_priv),
        ("get_priv", http_get_priv),
        ("set_var", http_set_var),
        ("unset_var", http_unset_var),
        ("get_var", http_get_var),
        ("getline", http_getline),
        ("receive", http_receive),
        ("send", http_send),
        ("add_header", add_header),
        ("set_status", set_status),
        ("start_response", start_response),
    ];
    Ok(Classes {
        tcp: class(lua, data, &tcp)?,
        http: class(lua, data, &http)?,
    })
}
