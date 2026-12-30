//! `core.tcp()` and the Socket class (`hlua_socket_*`), for tasks and event handlers.
//!
//! The connection is made and driven by the host ([`Host::connect_socket`]); what the script and the host share
//! is a [`Socket`]: what is to be sent, what has come, and whom to wake. Each direction holds at most the
//! buffer size the host names, as the buffers of C's stream do.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::ThreadId;

use hap_core::addr::{AddrEnv, AddrOpts, AddrRequest, Address, IpFamily, SocketInfo};

use super::core::{Outcome, add, c_string, check_args, nothing};
use super::{Shared, Signal, lock};
use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua};

/// The most one `receive` gathers.
pub const RECEIVE_LIMIT: usize = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    /// Nothing has been asked for.
    #[default]
    Idle,
    Connecting,
    Connected,
    /// The connection is over, or was never made.
    Gone,
}

/// What a socket's two sides know.
#[derive(Default)]
pub struct SocketState {
    pub phase: Phase,
    /// The script has closed it, or let go of it.
    pub closed: bool,
    /// What has come and no `receive` has taken.
    pub input: VecDeque<u8>,
    /// Nothing more comes.
    pub input_over: bool,
    /// What is still to be sent.
    pub output: VecDeque<u8>,
    /// Nothing more can be sent.
    pub output_over: bool,
    /// The room of each direction.
    pub room: usize,
    /// `settimeout`, in milliseconds.
    pub timeout: Option<u32>,
    /// `connect_ssl` was called: the connection, when there is one, is one of TLS.
    pub tls: bool,
    /// The ends, as `getpeername` and `getsockname` give them.
    pub peer: Option<String>,
    pub local: Option<String>,
    /// What the running `receive` has so far (`socket->b`).
    gathered: Vec<u8>,
    /// The functions which wait for something of the socket (`wake_on_read` and `wake_on_write`). Held
    /// weakly: one which has ended is forgotten.
    waiting: Vec<Weak<dyn Signal>>,
    io: Option<Arc<dyn Signal>>,
}

#[derive(Default)]
pub struct Socket {
    state: Mutex<SocketState>,
}

impl Socket {
    pub fn lock(&self) -> MutexGuard<'_, SocketState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes the functions which wait for the socket.
    pub fn wake_script(&self) {
        let waiting = std::mem::take(&mut self.lock().waiting);
        for signal in waiting.iter().filter_map(Weak::upgrade) {
            signal.raise();
        }
    }

    /// What wakes the host's side.
    pub fn attend(&self, signal: Arc<dyn Signal>) {
        self.lock().io = Some(signal);
    }

    fn wake_io(&self) {
        let signal = self.lock().io.clone();
        if let Some(signal) = signal {
            signal.raise();
        }
    }

    fn close(&self) {
        {
            let mut state = self.lock();
            state.closed = true;
            state.input = VecDeque::new();
            state.input_over = true;
        }
        self.wake_io();
        // Those which wait find it gone.
        self.wake_script();
    }
}

impl SocketState {
    /// Has `signal` raised at the next [`Socket::wake_script`].
    fn attend_script(&mut self, signal: &Arc<dyn Signal>) {
        let signal = Arc::downgrade(signal);
        self.waiting
            .retain(|w| w.strong_count() != 0 && !w.ptr_eq(&signal));
        self.waiting.push(signal);
    }

    /// `peer` of C's xref is gone: closed, or over without having been made.
    fn is_gone(&self) -> bool {
        self.closed || self.phase == Phase::Gone && self.peer.is_none()
    }
}

/// The userdata: the socket is closed with the object.
struct Handle {
    socket: Arc<Socket>,
    /// The thread of `core.tcp()`, the only one which may use it.
    thread: ThreadId,
    /// The sockets of the state nobody has closed (`gc_count`), of which this one still is one.
    open: Option<Arc<AtomicUsize>>,
}

impl Handle {
    fn close(&mut self) {
        if let Some(open) = self.open.take() {
            open.fetch_sub(1, Ordering::Relaxed);
        }
        self.socket.close();
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.close();
    }
}

const CLASS: &str = "Socket";

type Method = fn(&mut Lua, &Shared) -> Outcome;

fn class(lua: &mut Lua, data: &Shared) -> Result<TableRef, LuaError> {
    let registry = lua.registry;
    if let Value::Table(class) = lua.get_field(registry, CLASS)? {
        return Ok(class);
    }
    let class = lua.create_table(0, 2)?;
    let index = lua.create_table(0, 8)?;
    lua.set_field(class, "__index", Value::Table(index))?;
    let methods: [(&str, Method); 8] = [
        ("connect_ssl", connect_ssl),
        ("connect", connect),
        ("send", send),
        ("receive", receive),
        ("close", close),
        ("getpeername", getpeername),
        ("getsockname", getsockname),
        ("settimeout", settimeout),
    ];
    for (name, method) in methods {
        add(lua, data, index, name, method)?;
    }
    add(lua, data, index, "setoption", setoption)?;
    add(lua, data, class, "__gc", collect)?;
    let tostring = lua.create_function(Vec::new(), |lua| {
        let text = lua.new_string("HAProxy class Socket")?;
        lua.push(text)?;
        Ok(Action::Return(1))
    })?;
    lua.set_field(class, "__tostring", tostring)?;
    lua.set_field(registry, CLASS, Value::Table(class))?;
    Ok(class)
}

/// `core.tcp()`: nothing outside of a function which runs.
pub(super) fn tcp(_: &mut Lua, data: &Shared) -> Outcome {
    if lock(data).running.is_none() {
        return nothing();
    }
    let data = data.clone();
    Ok(Action::Host(Box::new(move |lua, host| {
        if !host.sockets() {
            return nothing();
        }
        let open = lock(&data).sockets.clone();
        open.fetch_add(1, Ordering::Relaxed);
        if let Some(running) = &mut lock(&data).running {
            running.sockets = true;
        }
        let handle = Handle {
            socket: Arc::default(),
            thread: std::thread::current().id(),
            open: Some(open),
        };
        let class = class(lua, &data)?;
        let object = lua.create_table(0, 0)?;
        lua.set_metatable(Value::Table(object), Some(class));
        let held = lua.create_userdata(handle, 256)?;
        lua.raw_set(object, Value::Int(0), held)?;
        returns(lua, Value::Table(object))
    })))
}

/// `hlua_checksocket`
fn check(lua: &mut Lua) -> Result<(Arc<Socket>, ThreadId), LuaError> {
    let object = lua.arg(1);
    let registry = lua.registry;
    let class = lua.get_field(registry, CLASS)?;
    if let (Value::Table(table), Value::Table(class)) = (object, class)
        && lua.metatable(object) == Some(class)
    {
        let held = lua.raw_get(table, Value::Int(0));
        if let Some(handle) = lua.userdata::<Handle>(held) {
            return Ok((handle.socket.clone(), handle.thread));
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

/// The test each method makes of the thread it is called on.
fn same_thread(lua: &mut Lua, thread: ThreadId) -> Result<(), LuaError> {
    if thread == std::thread::current().id() {
        return Ok(());
    }
    Err(lua.error_from_host("connect: cannot use socket on other thread"))
}

/// The socket of a method which looks at nothing else in between.
fn own(lua: &mut Lua) -> Result<Arc<Socket>, LuaError> {
    let (socket, thread) = check(lua)?;
    same_thread(lua, thread)?;
    Ok(socket)
}

fn returns(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn returns_failure(lua: &mut Lua, message: &str) -> Outcome {
    lua.push(Value::Nil)?;
    let message = lua.new_string(message)?;
    lua.push(message)?;
    Ok(Action::Return(2))
}

/// Gives up the turn until the host's side wakes the function, then goes on with `then`.
fn wait(
    lua: &mut Lua,
    data: &Shared,
    socket: &Socket,
    then: impl FnOnce(&mut Lua) -> Outcome + Send + 'static,
) -> Outcome {
    let (signal, may_yield) = match &lock(data).running {
        Some(running) => (running.signal.clone(), running.may_yield),
        None => (None, false),
    };
    // One which may not wait yields too, and is ended for it.
    if may_yield {
        let Some(signal) = signal else {
            return Err(lua.error_from_host("socket: this function cannot wait"));
        };
        socket.lock().attend_script(&signal);
    }
    Ok(Action::Yield {
        values: 0,
        then: Some(Box::new(move |lua, _| then(lua))),
    })
}

/// What `str2sa_range` asks of the process for the address of a `connect`.
struct Environment(Vec<(Vec<u8>, Vec<u8>)>);

impl AddrEnv for Environment {
    fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
        let found = self.0.iter().find(|(n, _)| n == name);
        found.map(|(_, value)| value.clone())
    }

    fn resolve(&self, _: &[u8], _: Option<IpFamily>) -> Option<IpAddr> {
        None
    }

    fn socket(&self, _: i32) -> Result<SocketInfo, String> {
        Err("Bad file descriptor".to_string())
    }
}

/// Where `connect` is to go: `None` for an address nothing can be connected to.
fn destination(lua: &mut Lua, text: &[u8], port: i32) -> Result<Option<SocketAddr>, LuaError> {
    let request = AddrRequest {
        opts: AddrOpts::PORT_OK | AddrOpts::STREAM,
        want_protocol: false,
        want_fqdn: false,
        path_prefix: None,
        experimental: false,
    };
    let Ok(parsed) = hap_core::addr::parse_address(text, &request, &Environment(Vec::new())) else {
        let shown = String::from_utf8_lossy(text);
        let message = format!("connect: cannot parse destination address '{shown}'");
        return Err(lua.error_from_host(message));
    };
    let ip = match parsed.address {
        Address::V4(ip) => IpAddr::V4(ip),
        Address::V6(ip) => IpAddr::V6(ip),
        _ => return Ok(None),
    };
    let port = match parsed.port_low {
        0 if port == -1 => return Err(lua.error_from_host("connect: port missing")),
        0 => port as u16,
        _ => parsed.port as u16,
    };
    Ok(Some(SocketAddr::new(ip, port)))
}

fn connected(lua: &mut Lua, data: Shared, socket: Arc<Socket>) -> Outcome {
    let (phase, closed, made) = {
        let state = socket.lock();
        (state.phase, state.closed, state.peer.is_some())
    };
    match phase {
        _ if closed => returns_failure(lua, "Can't connect"),
        Phase::Connected => returns(lua, Value::Int(1)),
        // One which has ended already was still made.
        Phase::Gone if made => returns(lua, Value::Int(1)),
        Phase::Gone => returns_failure(lua, "Can't connect"),
        Phase::Idle | Phase::Connecting => {
            let (again, held) = (data.clone(), socket.clone());
            wait(lua, &data, &socket, move |lua| connected(lua, again, held))
        }
    }
}

fn connect(lua: &mut Lua, data: &Shared) -> Outcome {
    if lock(data).running.is_none() {
        return nothing();
    }
    if lua.top() < 2 {
        return Err(lua.error_from_host("connect: need at least 2 arguments"));
    }
    let socket = own(lua)?;
    let mut address = c_string(lua, 2)?;
    let mut port = -1;
    if lua.top() >= 3 {
        port = lua.check_integer(3)? as i32;
        // Only a colon is added, so that an IPv6 address needs no brackets.
        if port > 0 {
            address.push(b':');
        }
    }
    if socket.lock().is_gone() {
        return returns(lua, Value::Nil);
    }
    let destination = destination(lua, &address, port)?;
    if socket.lock().phase != Phase::Idle {
        return Err(lua.error_from_host("connect: connect already performed\n"));
    }
    let data = data.clone();
    Ok(Action::Host(Box::new(move |lua, host| {
        {
            let mut state = socket.lock();
            match destination {
                Some(_) => state.phase = Phase::Connecting,
                None => state.phase = Phase::Gone,
            }
        }
        if let Some(to) = destination {
            host.connect_socket(socket.clone(), to);
        }
        connected(lua, data.clone(), socket.clone())
    })))
}

fn connect_ssl(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 3, "connect_ssl")?;
    let (socket, _) = check(lua)?;
    {
        let mut state = socket.lock();
        if state.is_gone() {
            drop(state);
            return returns(lua, Value::Nil);
        }
        state.tls = true;
    }
    connect(lua, data)
}

/// What `receive` is to gather.
#[derive(Clone, Copy)]
enum Wanted {
    Line,
    All,
    /// A count; a negative one takes what is there.
    Count(i32),
}

/// Takes `count` bytes of the input.
fn take(state: &mut SocketState, count: usize) {
    let room = RECEIVE_LIMIT.saturating_sub(state.gathered.len());
    let count = count.min(state.input.len()).min(room);
    state.gathered.extend(state.input.drain(..count));
}

/// One look at what has come: whether `receive` has its result.
fn gather(state: &mut SocketState, wanted: Wanted) -> Option<bool> {
    let over = state.closed || state.phase != Phase::Connected && state.phase != Phase::Gone;
    if over {
        return Some(false);
    }
    let ended = state.input_over || state.phase == Phase::Gone;
    if state.input.is_empty() {
        return ended.then_some(false);
    }
    let got = match wanted {
        Wanted::Line => {
            let newline = state.input.iter().position(|&c| c == b'\n');
            match newline {
                Some(at) => {
                    take(state, at);
                    state.input.pop_front();
                    if at > 0 && state.gathered.last() == Some(&b'\r') {
                        state.gathered.pop();
                    }
                    Some(true)
                }
                // A full buffer, or the last of the data, is given as it is.
                None if ended || state.input.len() >= state.room => {
                    take(state, usize::MAX);
                    Some(true)
                }
                None => None,
            }
        }
        Wanted::All => {
            take(state, usize::MAX);
            (state.gathered.len() >= RECEIVE_LIMIT).then_some(true)
        }
        Wanted::Count(count) => {
            let missing = i64::from(count) - state.gathered.len() as i64;
            take(state, usize::try_from(missing).unwrap_or(usize::MAX));
            let short = count >= 0 && state.gathered.len() < count as usize;
            (!short || state.gathered.len() >= RECEIVE_LIMIT).then_some(true)
        }
    };
    // After the last of the data nobody else comes to say that there is no more.
    got.or((ended && state.input.is_empty()).then_some(false))
}

fn received(lua: &mut Lua, data: Shared, socket: Arc<Socket>, wanted: Wanted) -> Outcome {
    let (result, gathered, taken, held) = {
        let mut state = socket.lock();
        let before = state.input.len();
        let result = gather(&mut state, wanted);
        let held = state.gathered.len();
        let gathered = result.map(|_| std::mem::take(&mut state.gathered));
        (result, gathered, state.input.len() != before, held)
    };
    if taken {
        // There is room again.
        socket.wake_io();
    }
    // What is gathered must fit under `tune.lua.maxmem` while it grows, as C's `luaL_Buffer` must.
    lua.make_room(held, &[])?;
    match (result, gathered) {
        (Some(complete), Some(bytes)) if complete || !bytes.is_empty() => {
            let text = lua.new_string(&bytes)?;
            returns(lua, text)
        }
        (Some(_), _) => returns_failure(lua, "connection closed."),
        _ => {
            let (again, held) = (data.clone(), socket.clone());
            wait(lua, &data, &socket, move |lua| {
                received(lua, again, held, wanted)
            })
        }
    }
}

/// `strtoll` of a whole string, cut to an `int`.
fn whole_number(text: &[u8]) -> Option<i32> {
    if text.is_empty() {
        return Some(0);
    }
    let start = text.iter().position(|c| !b" \t\n\x0b\x0c\r".contains(c))?;
    let rest = &text[start..];
    let (negative, digits) = match rest.first() {
        Some(b'-') => (true, &rest[1..]),
        Some(b'+') => (false, &rest[1..]),
        _ => (false, rest),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = digits.iter().fold(0i64, |v, d| {
        v.saturating_mul(10).saturating_add(i64::from(d - b'0'))
    });
    let value = if negative { -value } else { value };
    Some(value as i32)
}

fn receive(lua: &mut Lua, data: &Shared) -> Outcome {
    let count = lua.top();
    if !(1..=3).contains(&count) {
        let message = "The 'receive' function requires between 1 and 3 arguments.";
        return Err(lua.error_from_host(message));
    }
    let socket = own(lua)?;
    let mut wanted = -1;
    if count >= 2 {
        match lua.arg(2) {
            Value::Str(_) => {
                let pattern = c_string(lua, 2)?;
                wanted = match &pattern[..] {
                    b"*a" => -2,
                    b"*l" => -1,
                    text => match whole_number(text) {
                        Some(number) => number,
                        None => return Err(lua.error_from_host("Unsupported pattern.")),
                    },
                };
            }
            Value::Int(_) | Value::Float(_) => {
                wanted = lua.check_number(2)? as i64 as i32;
                if wanted < 0 {
                    return Err(lua.error_from_host("Unsupported size."));
                }
            }
            _ => {}
        }
    }
    let wanted = match wanted {
        -1 => Wanted::Line,
        -2 => Wanted::All,
        number => Wanted::Count(number),
    };
    let mut prefix = Vec::new();
    if count >= 3 {
        match lua.arg(3) {
            Value::Str(_) => prefix = lua.check_string(3)?.to_vec(),
            _ => return Err(lua.error_from_host("Expect a 'string' for the prefix")),
        }
    }
    if lock(data).running.is_none() {
        let message = "The 'receive' function is only allowed in 'frontend', 'backend' or 'task'";
        return Err(lua.error_from_host(message));
    }
    socket.lock().gathered = prefix;
    received(lua, data.clone(), socket, wanted)
}

/// Puts `bytes[at..end]` into the buffer of the socket, waiting for room, and gives how much the call wrote.
fn sent(
    lua: &mut Lua,
    data: Shared,
    socket: Arc<Socket>,
    bytes: Arc<[u8]>,
    part: Range<usize>,
    mut at: usize,
) -> Outcome {
    let done = {
        let mut state = socket.lock();
        if state.closed || state.phase != Phase::Connected || state.output_over {
            Some(-1)
        } else {
            let room = state.room.saturating_sub(state.output.len());
            let taken = room.min(part.end - at);
            state.output.extend(&bytes[at..at + taken]);
            at += taken;
            (at == part.end).then_some((at - part.start) as i64)
        }
    };
    socket.wake_io();
    match done {
        Some(count) => returns(lua, Value::Int(count)),
        None => {
            let (again, held) = (data.clone(), socket.clone());
            wait(lua, &data, &socket, move |lua| {
                sent(lua, again, held, bytes, part, at)
            })
        }
    }
}

fn send(lua: &mut Lua, data: &Shared) -> Outcome {
    let count = lua.top();
    if !(2..=4).contains(&count) {
        return Err(lua.error_from_host("'send' needs between 2 and 4 arguments"));
    }
    let mut bytes = lua.check_bytes(2)?;
    let length = bytes.len() as i64;
    let bound = |lua: &mut Lua, index: usize| -> Result<i64, LuaError> {
        let mut at = i64::from(lua.check_integer(index)? as i32);
        if at < 0 {
            at += length + 1;
        }
        Ok(at.min(length + 1))
    };
    let mut last = length;
    if count == 4 {
        last = bound(lua, 4)?;
    }
    let mut first = 1;
    if count >= 3 {
        first = bound(lua, 3)?;
    }
    if first > last || first == 0 && last == 0 {
        return returns(lua, Value::Int(0));
    }
    let last = if last == 0 { 1 } else { last };
    // C reads in front of the string for a place before its start: nothing is taken from there.
    let first = first.max(1);
    if last < first {
        return returns(lua, Value::Int(0));
    }
    // The place after the end holds the byte which ends every string.
    if last > length {
        bytes = [&bytes[..], &[0]].concat().into();
    }
    let part = first as usize - 1..last as usize;
    let socket = own(lua)?;
    if lock(data).running.is_none() {
        let message = "The 'write' function is only allowed in 'frontend', 'backend' or 'task'";
        return Err(lua.error_from_host(message));
    }
    let at = part.start;
    sent(lua, data.clone(), socket, bytes, part, at)
}

fn close(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 1, "close")?;
    if lock(data).running.is_none() {
        return nothing();
    }
    own(lua)?;
    if let Value::Table(object) = lua.arg(1) {
        let held = lua.raw_get(object, Value::Int(0));
        if let Some(handle) = lua.userdata_mut::<Handle>(held) {
            handle.close();
        }
    }
    nothing()
}

/// `hlua_socket_gc`: closes from any thread.
fn collect(lua: &mut Lua, _: &Shared) -> Outcome {
    check_args(lua, 1, "__gc")?;
    let (socket, _) = check(lua)?;
    socket.close();
    nothing()
}

fn end_name(lua: &mut Lua, name: &str, pick: fn(&SocketState) -> Option<String>) -> Outcome {
    check_args(lua, 1, name)?;
    let socket = own(lua)?;
    let end = {
        let state = socket.lock();
        pick(&state).filter(|_| state.phase == Phase::Connected && !state.closed)
    };
    match end {
        Some(end) => {
            let text = lua.new_string(&end)?;
            returns(lua, text)
        }
        None => returns(lua, Value::Nil),
    }
}

fn getpeername(lua: &mut Lua, _: &Shared) -> Outcome {
    end_name(lua, "getpeername", |state| state.peer.clone())
}

fn getsockname(lua: &mut Lua, _: &Shared) -> Outcome {
    end_name(lua, "getsockname", |state| state.local.clone())
}

fn setoption(_: &mut Lua, _: &Shared) -> Outcome {
    nothing()
}

fn settimeout(lua: &mut Lua, _: &Shared) -> Outcome {
    check_args(lua, 2, "settimeout")?;
    let (socket, thread) = check(lua)?;
    let millis = lua.check_number(2)? * 1000.0;
    if millis < 0.0 {
        return Err(lua.error_from_host("settimeout: cannot set negatives values"));
    }
    if millis > f64::from(i32::MAX) {
        let message = format!("settimeout: cannot set values larger than {} ms", i32::MAX);
        return Err(lua.error_from_host(message));
    }
    same_thread(lua, thread)?;
    {
        let mut state = socket.lock();
        if state.is_gone() {
            drop(state);
            let message = "socket: not yet initialised, you can't set timeouts.";
            return Err(lua.error_from_host(message));
        }
        state.timeout = Some((millis as u32).max(1));
    }
    socket.wake_io();
    returns(lua, Value::Int(1))
}
