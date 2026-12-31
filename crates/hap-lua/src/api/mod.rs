//! The HAProxy Lua API (`hlua.c`, `hlua_fcn.c`): the `core` and `act` tables, the classes, loading scripts and
//! running the functions they register.
//!
//! A [`State`] is one `lua_State` of HAProxy: the one `lua-load` shares between threads, or one of
//! `lua-load-per-thread`. The crate does no I/O: files, `print` and the clock come from the [`Platform`], and
//! everything a script asks of the proxy goes through the [`Host`] of the call, which is the loader while the
//! configuration is read and the stream while a function runs for one.

mod applet;
mod certcache;
mod channel;
mod concat;
mod core;
mod events;
mod filter;
mod http;
mod httpclient;
mod load;
mod map;
mod patref;
mod proxy;
mod queue;
mod run;
mod samples;
mod socket;
mod states;
mod stktable;
mod trace;
mod txn;
mod util;
mod world;

#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

use hap_sample::pattern::{Map, Match};
use hap_sample::regex::Regex;
use hap_sample::{Context, Keywords, Objects};

use crate::stdlib::Library;
use crate::system::System;
use crate::value::Value;
use crate::vm::{Lua, Ref};

pub use applet::{Applet, RequestHead, ResponseHead, ServiceCall};
pub use certcache::CertificateUpdate;
pub use events::{
    AcmeDeploy, AcmeEvent, CheckResult, Detail, ProxyEvent, QUEUE_LIMIT, Queued, ServerEvent,
    Subscribed, Subscription, Target, admin, kind, proxy_kind,
};
pub use filter::{
    BodyEdit, Callbacks, FilterClassInfo, FilterConf, FilterError, FilterObject, FilterReturn,
    MessageState,
};
pub use httpclient::{HttpCall, HttpRefusal, HttpRequest, HttpState};
pub use load::LoadError;
pub use run::{Call, Callback, Coroutine, KeywordKind, Outcome, StreamContext, Wake, act};
pub(crate) use samples::KeywordCall;
pub use socket::{Phase, RECEIVE_LIMIT, Socket, SocketState};
pub use states::{PostInit, States};
pub use world::{
    Forced, MailersInfo, Object, ProxyCommand, ProxyInfo, ServerCommand, ServerInfo, Stat, World,
};

/// What cuts a time to the millisecond of the clock which the caller's timers
/// count in.
static TICKS: OnceLock<fn(Instant) -> Instant> = OnceLock::new();

/// Has `cut` say which millisecond a time falls into. The first one counts.
pub fn cut_time_with(cut: fn(Instant) -> Instant) {
    let _ = TICKS.set(cut);
}

/// The time which the length of a wait is added to (`now_ms`): a wait ends at a
/// millisecond of the clock, up to one short of its length.
fn tick_now() -> Instant {
    let now = Instant::now();
    TICKS.get().map_or(now, |cut| cut(now))
}

/// What the states need of the process.
pub trait Platform: Send + Sync {
    /// The files, processes and time of the `os`, `io` and `package` libraries.
    fn system(&self) -> Box<dyn System>;
    /// `gethostbyname`, for `core.parse_addr`.
    fn resolve4(&self, _name: &[u8]) -> Option<std::net::Ipv4Addr> {
        None
    }
    /// Where `print` writes.
    fn print(&self, text: &[u8]);
    /// The CPU time of the calling thread in milliseconds, which the timeouts count.
    fn cpu_ms(&self) -> u64;
    /// Whether who watches the process wants to know where the script of the
    /// calling thread is.
    fn traceback_wanted(&self) -> bool {
        false
    }
    /// What it wanted: the calls of the script, a line each.
    fn traceback(&self, _lines: Vec<u8>) {}
}

/// The settings of `tune.lua.*`.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// A bit for each of [`Library::ALL`].
    pub libraries: u8,
    /// Booleans reach scripts as integers (`pre-3.1-bug`).
    pub bool_as_integer: bool,
    /// Instructions between forced yields; 0 chooses.
    pub forced_yield: u32,
    /// Milliseconds; 0 is no limit.
    pub burst_ms: u32,
    pub session_ms: u32,
    /// The same for a service (`tune.lua.service-timeout`).
    pub service_ms: u32,
    /// The same for a task (`tune.lua.task-timeout`).
    pub task_ms: u32,
    /// Bytes for all states together; 0 is no limit.
    pub max_memory: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            libraries: u8::MAX,
            bool_as_integer: true,
            forced_yield: 0,
            burst_ms: 1000,
            session_ms: 4000,
            service_ms: 4000,
            task_ms: 0,
            max_memory: 0,
        }
    }
}

/// A value as it goes between scripts and samples.
#[derive(Clone, Debug, PartialEq)]
pub enum Scalar {
    Nil,
    Bool(bool),
    Int(i64),
    Bytes(Vec<u8>),
}

/// The rule sets an action can be registered for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RuleKind {
    TcpRequest,
    TcpResponse,
    HttpRequest,
    HttpResponse,
    HttpAfterResponse,
}

impl RuleKind {
    pub(crate) fn parse(name: &[u8]) -> Option<RuleKind> {
        Some(match name {
            b"tcp-req" => RuleKind::TcpRequest,
            b"tcp-res" => RuleKind::TcpResponse,
            b"http-req" => RuleKind::HttpRequest,
            b"http-res" => RuleKind::HttpResponse,
            b"http-after-res" => RuleKind::HttpAfterResponse,
            _ => return None,
        })
    }
}

/// What `core.add_acl` and its siblings change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PatternOp {
    AddAcl,
    DelAcl,
    SetMap,
    DelMap,
}

/// Why a pattern file cannot be changed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PatternError {
    /// Nothing has loaded a file of this name.
    Unknown,
    /// This host cannot reach the pattern files.
    Unserved,
}

/// The reply `txn:done(reply)` sends.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub reason: Vec<u8>,
    pub body: Option<Vec<u8>>,
    /// In the order of the reply's table, without `content-length`.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The proxy whose rules run a function.
#[derive(Clone, Debug, Default)]
pub struct OwnProxy<'a> {
    pub name: &'a [u8],
    pub frontend: bool,
    pub backend: bool,
}

/// A part of the request line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    Method,
    Path,
    /// The value comes without the `?`.
    Query,
    Uri,
}

/// A change `txn.http` makes to a message.
#[derive(Debug)]
pub enum Edit<'a> {
    DelHeaders(Cow<'a, [u8]>),
    AddHeader(Cow<'a, [u8]>, Cow<'a, [u8]>),
    /// `whole` rewrites header lines, otherwise each value of the list.
    ReplaceHeader {
        name: Cow<'a, [u8]>,
        regex: Box<Regex>,
        value: Cow<'a, [u8]>,
        whole: bool,
    },
    Line(Part, Cow<'a, [u8]>),
    /// The status, and the reason if not the usual one.
    Status(u32, Option<Cow<'a, [u8]>>),
}

/// What a script can see of one direction of a stream.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChannelState {
    /// The channel is the one a filter's callback is given.
    pub filter: bool,
    /// The stream handles messages, so that only the figures can be asked for.
    pub http: bool,
    /// Bytes which have come and have not been sent on (`ci_data`).
    pub input: usize,
    /// Bytes sent on which are still here (`co_data`).
    pub output: usize,
    /// What the buffer can still take (`c_room`).
    pub room: usize,
    /// The size of the buffer.
    pub size: usize,
    /// More may be received into the buffer.
    pub may_recv: bool,
    pub input_closed: bool,
    pub output_closed: bool,
}

/// A change a script makes to the bytes of a TCP stream.
#[derive(Debug)]
pub enum ChannelEdit {
    /// `remove` bytes of the input at `at` become `insert`.
    Splice {
        at: usize,
        remove: usize,
        insert: Vec<u8>,
    },
    /// Sends this as if it had come from the other side and had been sent on.
    Send(Vec<u8>),
    /// Sends on this much of the input.
    Forward(usize),
}

/// The stream a function runs for. As [`Objects`] it knows what the arguments of a fetch may name.
pub trait Txn: Objects {
    /// Whether the stream speaks HTTP.
    fn is_http(&self) -> bool;
    /// What fetches and converters read; `None` if this host cannot evaluate them.
    fn sample(&mut self) -> Option<&mut dyn Context> {
        None
    }
    /// The proxy of the rules.
    fn proxy(&self) -> OwnProxy<'_> {
        OwnProxy::default()
    }
    /// `own` is the channel a filter's callback was given, which shows what the filter has in front of it.
    fn channel(&mut self, _response: bool, _own: bool) -> ChannelState {
        ChannelState::default()
    }
    /// The bytes of the input of a TCP stream.
    fn channel_input(&mut self, _response: bool, _own: bool) -> Vec<u8> {
        Vec::new()
    }
    fn channel_edit(&mut self, _response: bool, _own: bool, _edit: ChannelEdit) {}
    /// Whether the data of this object may be looked at and changed: it is the one of the filter's payload
    /// callback which runs.
    fn in_payload(&mut self, _response: bool, _own: bool) -> bool {
        false
    }
    /// The message of this side as the running callback sees it.
    fn message_state(&mut self, _response: bool, _own: bool) -> MessageState {
        MessageState::default()
    }
    /// The data of the body the filter has in front of it, without what follows it.
    fn body(&mut self, _response: bool) -> Vec<u8> {
        Vec::new()
    }
    fn body_edit(&mut self, _response: bool, _edit: BodyEdit) {}
    /// The three parts of the start line.
    fn start_line(&mut self, _response: bool) -> Option<[Vec<u8>; 3]> {
        None
    }
    /// `set_body_len`: chunked without a length. False when the headers have no room.
    fn set_body_len(&mut self, _response: bool, _length: Option<u64>) -> bool {
        false
    }
    /// The header lines of the request or the response, in order.
    fn headers(&mut self, _response: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
        Vec::new()
    }
    /// False when it could not be done.
    fn edit(&mut self, _response: bool, _edit: Edit) -> bool {
        false
    }
    fn get_var(&mut self, name: &[u8]) -> Option<Scalar>;
    /// False when the variable is not set (bad name, no room, `ifexist`).
    fn set_var(&mut self, name: &[u8], value: Scalar, ifexist: bool) -> bool;
    fn unset_var(&mut self, name: &[u8]) -> bool;
    /// `vars_check_arg`, of a variable of the process; false when it does not exist and cannot be made.
    fn declare_var(&mut self, _var: &hap_sample::vars::VarDesc) -> bool {
        true
    }
    /// The mark and the type of service of the connection from the client.
    fn set_mark(&mut self, _mark: u32) {}
    fn set_tos(&mut self, _tos: i32) {}
    /// The level of the stream's log line; `None` for none.
    fn set_log_level(&mut self, _level: Option<u8>) {}

    /// The level of `txn:deflog()`, `None` of a stream which is silent.
    fn default_log_level(&mut self) -> Option<u8> {
        Some(0)
    }
    /// The class, or else the offset, by which the stream is queued.
    fn set_priority(&mut self, _class: bool, _value: i64) {}
    /// `txn:done` of an HTTP stream: sends the reply, or closes without one. False when the reply cannot be
    /// sent.
    fn done(&mut self, reply: Option<Reply>) -> bool;
}

/// Wakes a function which waits, from another function or an event.
pub trait Signal: Send + Sync + std::fmt::Debug {
    fn raise(&self);
}

/// What a script asks of the process.
pub trait Host {
    /// What wakes the running function; `None` where nothing but its own events can.
    fn signal(&mut self) -> Option<Arc<dyn Signal>> {
        None
    }
    /// A line of `core.log` and the like, or of the stream's `txn:log`: printable, not yet cut to size.
    fn log(&mut self, of_stream: bool, level: u8, message: &[u8]);
    /// A warning (`ha_warning`).
    fn warning(&mut self, message: &[u8]);
    /// An error of a function run for a stream (`SEND_ERR`).
    fn alert(&mut self, message: &[u8]) {
        self.warning(message);
    }
    /// An alert of the process (`ha_alert`), which no logger gets.
    fn process_alert(&mut self, _message: &[u8]) {}
    /// Seconds since the epoch and microseconds.
    fn now(&mut self) -> (i64, u32);
    fn proc_var(&mut self, _name: &[u8]) -> Option<Scalar> {
        None
    }
    fn pattern(
        &mut self,
        _op: PatternOp,
        _file: &[u8],
        _key: &[u8],
        _value: &[u8],
    ) -> Result<(), PatternError> {
        Err(PatternError::Unserved)
    }
    fn txn(&mut self) -> Option<&mut dyn Txn> {
        None
    }
    /// The pattern file `core.get_patref` names, among those loaded (`pat_ref_lookup`).
    fn pattern_file(&mut self, _name: &[u8]) -> Option<Arc<hap_sample::pattern::File>> {
        None
    }
    /// `CertCache.set`: replaces the parts of a certificate, everywhere it is used or nowhere. The error
    /// is what the script is told.
    fn set_certificate(&mut self, _certificate: &CertificateUpdate) -> Result<(), Vec<u8>> {
        Err(core::not_served("CertCache.set at this point").into_bytes())
    }
    /// `tune.bufsize`, which bounds what a regex of a script looks at.
    fn bufsize(&mut self) -> usize {
        16384
    }
    /// Runs the task a function has registered, on the calling thread.
    fn spawn(&mut self, _task: Coroutine) {}
    /// Takes a subscription a function has made, to handle its events on the calling thread.
    fn subscribe(&mut self, _subscribed: Subscribed) {}
    /// Whether a function may have a `core.tcp()` socket here.
    fn sockets(&mut self) -> bool {
        false
    }
    /// Makes the connection of a socket and drives it until it ends.
    fn connect_socket(&mut self, _socket: Arc<Socket>, _to: std::net::SocketAddr) {}
    /// The most headers a message may have (`tune.http.maxhdr`).
    fn max_headers(&mut self) -> usize {
        101
    }
    /// Sends a request of `core.httpclient` and fills what the call shares with the response.
    fn start_http(&mut self, _request: HttpRequest) -> Result<Arc<HttpCall>, HttpRefusal> {
        Err(HttpRefusal::Start)
    }
    /// The buffers of the service the function is.
    fn applet(&mut self) -> Option<&mut dyn Applet> {
        None
    }
    /// `Map.new`: the file, loaded once, and its index for `method`. Files are only read while the
    /// configuration is.
    fn load_map(
        &mut self,
        _file: &[u8],
        _method: Match,
        _used_at: (&str, u32),
    ) -> Result<Arc<Map>, Vec<u8>> {
        Err("map: cannot load map at runtime".into())
    }
}

/// The host that offers nothing, for [`Lua::resume`].
pub(crate) struct NoHost;

impl Host for NoHost {
    fn log(&mut self, _: bool, _: u8, _: &[u8]) {}
    fn warning(&mut self, _: &[u8]) {}
    fn now(&mut self) -> (i64, u32) {
        (0, 0)
    }
}

/// A function registered as an action.
#[derive(Debug)]
pub(crate) struct Action {
    pub kind: RuleKind,
    /// Without `lua.`.
    pub name: Vec<u8>,
    pub nargs: usize,
    pub function: Ref,
}

/// A fetch or a converter a script has registered.
#[derive(Debug)]
pub(crate) struct Keyword {
    /// Without `lua.`.
    pub name: Vec<u8>,
    pub function: Ref,
}

/// A function registered as a service.
#[derive(Debug)]
pub(crate) struct Service {
    /// Whether it serves HTTP rather than TCP, as first registered.
    pub http: bool,
    /// Without `lua.`.
    pub name: Vec<u8>,
    pub function: Ref,
}

/// A command of the command line a script has registered (`core.register_cli`).
#[derive(Debug)]
pub(crate) struct Cli {
    /// The words which name it, at most 5.
    pub words: Vec<Vec<u8>>,
    /// Its line in `help`.
    pub usage: Vec<u8>,
    pub function: Ref,
}

/// A function which every state of a thread must register if any does.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Function {
    Action(RuleKind),
    Fetch,
    Converter,
    Service,
    Filter,
}

/// What the functions of the API share with their [`State`].
#[derive(Default)]
pub(crate) struct Data {
    /// In the order of registration.
    pub actions: Vec<Action>,
    pub fetches: Vec<Keyword>,
    pub converters: Vec<Keyword>,
    /// Actions, fetches and converters by name, in the order of registration.
    pub functions: Vec<(Function, Vec<u8>)>,
    /// `core.thread`.
    pub state: u32,
    /// Booleans reach scripts as integers.
    pub bool_as_integer: bool,
    /// `register_service`, in the order of registration.
    pub services: Vec<Service>,
    /// `register_cli`, in the order of registration.
    pub commands: Vec<Cli>,
    /// `register_filter`, in the order of registration.
    pub filters: Vec<filter::Registered>,
    /// What else `register_*` has named, to warn of a second time.
    pub names: Vec<(String, Vec<u8>)>,
    /// `core.register_task` while the configuration was read.
    pub tasks: Vec<Coroutine>,
    /// `core.use_native_mailers_config` has been called.
    pub native_mailers: bool,
    /// `hlua_post_init()` has run: C's `hlua_body` is over.
    pub started: bool,
    /// Events subscribed to while the configuration was read.
    pub subscriptions: Vec<events::Subscribed>,
    /// The sockets there are objects for.
    pub sockets: Arc<std::sync::atomic::AtomicUsize>,
    /// The proxies of the process, once they can be asked.
    pub world: Option<Arc<dyn World>>,
    pub inits: Vec<Ref>,
    /// A function is running for a stream or a task: C's `hlua_gethlua()`.
    pub running: Option<run::Running>,
    /// The metatables of the classes.
    pub classes: Option<txn::Classes>,
}

pub(crate) type Shared = Arc<Mutex<Data>>;

pub(crate) fn lock(data: &Shared) -> MutexGuard<'_, Data> {
    data.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One Lua state of the proxy.
pub struct State {
    pub(crate) lua: Lua,
    pub(crate) data: Shared,
    pub(crate) platform: Arc<dyn Platform>,
    pub(crate) settings: Settings,
    /// `core.thread`: 0 for the shared state.
    pub(crate) id: u32,
    /// The threads of the process, which share the state of `lua-load`.
    pub(crate) threads: u32,
    pub(crate) memory: states::Memory,
    /// What the last function has registered of the data of a stream.
    pub(crate) registered: [Option<bool>; 2],
}

/// A string as C functions see it: up to the first NUL.
pub(crate) fn c_bytes(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    &bytes[..end]
}

impl State {
    /// A state with the libraries `tune.lua.openlibs` asks for and the HAProxy API (`hlua_init_state`).
    pub(crate) fn new(
        id: u32,
        settings: Settings,
        platform: Arc<dyn Platform>,
        memory: states::Memory,
        keywords: &Keywords,
    ) -> Result<State, crate::LuaError> {
        let mut lua = Lua::new();
        lua.set_system(PlatformSystem(platform.system()));
        let printer = platform.clone();
        lua.set_print(move |text| printer.print(text));
        for (bit, library) in Library::ALL.into_iter().enumerate() {
            if settings.libraries & (1 << bit) != 0 {
                lua.open(library)?;
            }
        }
        let data = Shared::default();
        {
            let mut shared = lock(&data);
            shared.state = id;
            shared.bool_as_integer = settings.bool_as_integer;
        }
        core::open(&mut lua, &data, id)?;
        util::open_resolving(&mut lua, platform.clone())?;
        map::open(&mut lua, &data)?;
        let classes = txn::open(&mut lua, &data, keywords)?;
        lock(&data).classes = Some(classes);
        Ok(State {
            lua,
            data,
            platform,
            settings,
            id,
            threads: 1,
            memory,
            registered: [None; 2],
        })
    }

    /// Whether a script has registered this action in this state.
    pub fn has_action(&self, kind: RuleKind, name: &[u8]) -> bool {
        lock(&self.data)
            .actions
            .iter()
            .any(|a| a.kind == kind && a.name == name)
    }

    pub(crate) fn text_of(&self, value: Value) -> Option<Vec<u8>> {
        match value {
            Value::Str(_) => self.lua.bytes(value).map(|b| c_bytes(b).to_vec()),
            Value::Int(i) => Some(i.to_string().into_bytes()),
            Value::Float(f) => Some(crate::number::float_to_string(f).into_bytes()),
            _ => None,
        }
    }
}

/// The platform's system, as the state wants to own it.
struct PlatformSystem(Box<dyn System>);

mod system_forward;
