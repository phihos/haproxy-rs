//! The `core` and `act` tables, and what `coroutine` becomes in HAProxy.

use std::borrow::Cow;
use std::time::{Duration, Instant};

use super::{
    Action as Registered, Cli, Coroutine, Function, Keyword, PatternError, PatternOp, RuleKind,
    Scalar, Service, Shared, c_bytes, concat, events, filter, httpclient, lock, proxy, queue,
    run::act, socket,
};
use crate::error::LuaError;
use crate::value::{TableRef, Type, Value};
use crate::vm::{Action, Lua};

pub(super) type Outcome = Result<Action, LuaError>;
/// A function of the API.
pub(super) type Method = fn(&mut Lua, &Shared) -> Outcome;

/// `log_levels[]`
const LEVELS: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

/// Puts a function which works with the registry into `table`.
pub(super) fn add(
    lua: &mut Lua,
    data: &Shared,
    table: TableRef,
    name: &str,
    function: Method,
) -> Result<(), LuaError> {
    let data = data.clone();
    let value = lua.create_function(Vec::new(), move |lua| function(lua, &data))?;
    lua.set_field(table, name, value)
}

fn constant(lua: &mut Lua, table: TableRef, name: &str, value: i64) -> Result<(), LuaError> {
    lua.set_field(table, name, Value::Int(value))
}

/// `check_args`
pub(super) fn check_args(lua: &mut Lua, wanted: usize, name: &str) -> Result<(), LuaError> {
    if lua.top() == wanted {
        return Ok(());
    }
    Err(lua.error_from_host(format!("'{name}' needs {wanted} arguments")))
}

/// `luaL_checkstring`, for code which takes it as a C string.
pub(super) fn c_string(lua: &mut Lua, index: usize) -> Result<Vec<u8>, LuaError> {
    lua.check_string(index).map(|s| c_bytes(&s).to_vec())
}

fn check_function(lua: &mut Lua, index: usize) -> Result<Value, LuaError> {
    lua.check_type(index, Type::Function)
}

fn returns(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

pub(super) fn nothing() -> Outcome {
    Ok(Action::Return(0))
}

/// Refuses a call which only the configuration's Lua may make.
fn body_only(lua: &mut Lua, data: &Shared, name: &str) -> Result<(), LuaError> {
    if lock(data).running.is_none() {
        return Ok(());
    }
    Err(lua.error_from_host(format!("{name}: not available outside of body context")))
}

/// What `hlua_sendlog` makes of a message.
pub(super) fn printable(message: &[u8]) -> Cow<'_, [u8]> {
    let message = c_bytes(message);
    let plain = |c: &u8| (0x20..0x7f).contains(c);
    if message.iter().all(plain) {
        return Cow::Borrowed(message);
    }
    let mapped = message.iter().map(|c| if plain(c) { *c } else { b'.' });
    Cow::Owned(mapped.collect())
}

pub(super) fn level(lua: &mut Lua, index: usize) -> Result<i64, LuaError> {
    let level = lua.check_integer(index)? as i32;
    Ok(level.into())
}

fn core_log(lua: &mut Lua, _: &Shared) -> Outcome {
    check_args(lua, 2, "log")?;
    let level = level(lua, 1)?;
    lua.check_text(2)?;
    if !(0..LEVELS.len() as i64).contains(&level) {
        return Err(lua.arg_error(1, "Invalid loglevel."));
    }
    Ok(Action::Hosted(|lua, host| {
        // The level has been checked.
        let level = lua.check_integer(1)? as u8;
        host.log(false, level, &printable(lua.text(2)));
        nothing()
    }))
}

fn fixed_level<const LEVEL: u8>(lua: &mut Lua, name: &str) -> Outcome {
    check_args(lua, 1, name)?;
    lua.check_text(1)?;
    Ok(Action::Hosted(|lua, host| {
        host.log(false, LEVEL, &printable(lua.text(1)));
        nothing()
    }))
}

fn debug(lua: &mut Lua, _: &Shared) -> Outcome {
    fixed_level::<7>(lua, "debug")
}

fn info(lua: &mut Lua, _: &Shared) -> Outcome {
    fixed_level::<6>(lua, "info")
}

fn warning(lua: &mut Lua, _: &Shared) -> Outcome {
    fixed_level::<4>(lua, "warning")
}

fn alert(lua: &mut Lua, _: &Shared) -> Outcome {
    fixed_level::<1>(lua, "alert")
}

/// Suspends until `deadline`, or returns when it has passed.
fn sleep_until(data: Shared, deadline: Instant) -> Outcome {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return nothing();
    }
    if let Some(running) = &mut lock(&data).running {
        running.wake = Some((left.as_micros().div_ceil(1000)) as u64);
    }
    Ok(Action::Yield {
        values: 0,
        then: Some(Box::new(move |_, _| sleep_until(data, deadline))),
    })
}

/// `sleep` and `msleep`; outside of a stream or a task there is nothing to wait in.
fn sleep_for(lua: &mut Lua, data: &Shared, name: &str, unit: i64) -> Outcome {
    check_args(lua, 1, name)?;
    // C counts milliseconds in an `unsigned int`.
    let millis = (lua.check_integer(1)?.wrapping_mul(unit)) as u32;
    if lock(data).running.is_none() {
        return nothing();
    }
    let deadline = super::tick_now() + Duration::from_millis(millis.into());
    // One turn is given up even without time to wait, as C's sleep always yields once.
    if let Some(running) = &mut lock(data).running {
        running.wake = Some(millis.into());
    }
    let data = data.clone();
    Ok(Action::Yield {
        values: 0,
        then: Some(Box::new(move |_, _| sleep_until(data, deadline))),
    })
}

fn sleep(lua: &mut Lua, data: &Shared) -> Outcome {
    sleep_for(lua, data, "sleep", 1000)
}

fn msleep(lua: &mut Lua, data: &Shared) -> Outcome {
    sleep_for(lua, data, "msleep", 1)
}

fn suspend() -> Outcome {
    Ok(Action::Yield {
        values: 0,
        then: Some(Box::new(|_, _| nothing())),
    })
}

fn core_yield(_: &mut Lua, data: &Shared) -> Outcome {
    match &mut lock(data).running {
        Some(running) => running.immediate = true,
        None => return nothing(),
    }
    suspend()
}

fn wait(lua: &mut Lua, data: &Shared) -> Outcome {
    let millis = if lua.top() >= 1 {
        Some(u64::from(lua.check_integer(1)? as u32))
    } else {
        None
    };
    match &mut lock(data).running {
        Some(running) => running.wake = millis,
        None => return nothing(),
    }
    suspend()
}

fn set_nice(lua: &mut Lua, _: &Shared) -> Outcome {
    check_args(lua, 1, "set_nice")?;
    // Tasks have no priorities here.
    lua.check_integer(1)?;
    nothing()
}

fn done(lua: &mut Lua, data: &Shared) -> Outcome {
    match &mut lock(data).running {
        Some(running) => running.exit = true,
        None => return nothing(),
    }
    let top = lua.arg(lua.top());
    Err(lua.raise(top))
}

pub(super) fn wake_time(lua: &mut Lua, data: &Shared) -> Outcome {
    if lock(data).running.is_none() {
        return nothing();
    }
    check_args(lua, 1, "wake_time")?;
    let millis = u64::from(lua.check_integer(1)? as u32);
    if let Some(running) = &mut lock(data).running {
        running.wake = Some(millis);
    }
    nothing()
}

pub(super) fn push_scalar(lua: &mut Lua, value: Scalar) -> Result<(), LuaError> {
    let value = match value {
        Scalar::Nil => Value::Nil,
        Scalar::Bool(b) => Value::Bool(b),
        Scalar::Int(i) => Value::Int(i),
        Scalar::Bytes(bytes) => lua.new_string(bytes)?,
    };
    lua.push(value)
}

fn get_var(lua: &mut Lua, _: &Shared) -> Outcome {
    check_args(lua, 1, "get_var")?;
    let name = lua.check_string(1)?;
    if name.len() < 5 || !name.starts_with(b"proc.") {
        return Err(lua.error_from_host(
            "'get_var': Only 'proc.' scope allowed to be retrieved in 'core.get_var()'.",
        ));
    }
    Ok(Action::Host(Box::new(move |lua, host| {
        push_scalar(lua, host.proc_var(&name).unwrap_or(Scalar::Nil))?;
        Ok(Action::Return(1))
    })))
}

fn pattern(lua: &mut Lua, op: PatternOp) -> Outcome {
    let (name, wanted) = match op {
        PatternOp::AddAcl => ("add_acl", 2),
        PatternOp::DelAcl => ("del_acl", 2),
        PatternOp::DelMap => ("del_map", 2),
        PatternOp::SetMap => ("set_map", 3),
    };
    check_args(lua, wanted, name)?;
    let file = c_string(lua, 1)?;
    let key = c_string(lua, 2)?;
    let value = if wanted == 3 {
        c_string(lua, 3)?
    } else {
        Vec::new()
    };
    Ok(Action::Host(Box::new(move |lua, host| {
        let kind = if op == PatternOp::SetMap {
            "map"
        } else {
            "acl"
        };
        let file_name = String::from_utf8_lossy(&file).into_owned();
        match host.pattern(op, &file, &key, &value) {
            Ok(()) => nothing(),
            Err(PatternError::Unknown) => {
                Err(lua.error_from_host(format!("'{name}': unknown {kind} file '{file_name}'")))
            }
            Err(PatternError::Unserved) => {
                Err(lua.error_from_host(not_served(&format!("core.{name} at this point"))))
            }
        }
    })))
}

fn add_acl(lua: &mut Lua, _: &Shared) -> Outcome {
    pattern(lua, PatternOp::AddAcl)
}

fn del_acl(lua: &mut Lua, _: &Shared) -> Outcome {
    pattern(lua, PatternOp::DelAcl)
}

fn set_map(lua: &mut Lua, _: &Shared) -> Outcome {
    pattern(lua, PatternOp::SetMap)
}

fn del_map(lua: &mut Lua, _: &Shared) -> Outcome {
    pattern(lua, PatternOp::DelMap)
}

/// The message of what exists in C and not here.
pub(super) fn not_served(what: &str) -> String {
    format!("{what} is not served yet by this implementation")
}

fn now(_: &mut Lua, _: &Shared) -> Outcome {
    Ok(Action::Hosted(|lua, host| {
        let (seconds, micros) = host.now();
        let table = lua.create_table(0, 2)?;
        lua.set_field(table, "sec", Value::Int(seconds))?;
        lua.set_field(table, "usec", Value::Int(micros.into()))?;
        returns(lua, Value::Table(table))
    }))
}

fn tokenize(lua: &mut Lua, _: &Shared) -> Outcome {
    let text = c_string(lua, 1)?;
    let separators = c_string(lua, 2)?;
    let mut skip_empty = false;
    if lua.top() == 3 {
        let Value::Bool(flag) = lua.arg(3) else {
            return Err(lua.arg_type_error(3, "boolean"));
        };
        skip_empty = flag;
    }
    let table = lua.create_table(0, 0)?;
    let mut index = 1;
    for token in text.split(|c| separators.contains(c)) {
        if skip_empty && token.is_empty() {
            continue;
        }
        let token = lua.new_string(token)?;
        lua.raw_set(table, Value::Int(index), token)?;
        index += 1;
    }
    returns(lua, Value::Table(table))
}

fn register_init(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 1, "register_init")?;
    body_only(lua, data, "register_init")?;
    let function = check_function(lua, 1)?;
    let function = lua.create_ref(function)?;
    lock(data).inits.push(function);
    nothing()
}

fn register_action(lua: &mut Lua, data: &Shared) -> Outcome {
    if !(3..=4).contains(&lua.top()) {
        return Err(lua.error_from_host("'register_action' needs between 3 and 4 arguments"));
    }
    body_only(lua, data, "register_action")?;
    let name = c_string(lua, 1)?;
    let wanted = "register_action: second argument must be a table of strings";
    let Value::Table(kinds) = lua.arg(2) else {
        return Err(lua.error_from_host(wanted));
    };
    let function = check_function(lua, 3)?;
    let nargs = if lua.top() >= 4 {
        lua.check_integer(4)?
    } else {
        0
    };
    let nargs = usize::try_from(nargs as i32).unwrap_or(0);
    let mut key = Value::Nil;
    let mut warnings = Vec::new();
    while let Some((next, value)) = lua.next_entry(kinds, key)? {
        key = next;
        let Value::Str(_) = value else {
            return Err(lua.error_from_host(wanted));
        };
        let kind = lua.bytes(value).map(|k| c_bytes(k).to_vec());
        let kind = kind.unwrap_or_default();
        let Some(kind) = RuleKind::parse(&kind) else {
            let mut message = b"Lua action environment '".to_vec();
            message.extend(kind);
            message.extend_from_slice(
                b"' is unknown. 'tcp-req', 'tcp-res', 'http-req', 'http-res' or 'http-after-res' \
                  are expected.",
            );
            return Err(lua.error_from_host(message));
        };
        let function = lua.create_ref(function)?;
        let mut registry = lock(data);
        match registry
            .actions
            .iter_mut()
            .find(|a| a.kind == kind && a.name == name)
        {
            Some(action) => {
                lua.release(std::mem::replace(&mut action.function, function));
                warnings.push(
                    [
                        b"Trying to register action 'lua.",
                        &name[..],
                        b"' more than once. This will become a hard error in version 2.5.",
                    ]
                    .concat(),
                );
            }
            None => {
                registry
                    .functions
                    .push((Function::Action(kind), name.clone()));
                registry.actions.push(Registered {
                    kind,
                    name: name.clone(),
                    nargs,
                    function,
                });
            }
        }
    }
    warn_all(warnings)
}

fn warn_all(warnings: Vec<Vec<u8>>) -> Outcome {
    if warnings.is_empty() {
        return nothing();
    }
    Ok(Action::Host(Box::new(move |_, host| {
        for warning in &warnings {
            host.warning(warning);
        }
        nothing()
    })))
}

fn register_service(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 3, "register_service")?;
    body_only(lua, data, "register_service")?;
    let name = c_string(lua, 1)?;
    let mode = c_string(lua, 2)?;
    let function = check_function(lua, 3)?;
    let function = lua.create_ref(function)?;
    let again = register_name(data, "service", &name);
    let mut registry = lock(data);
    // A name keeps the mode it was first registered with.
    if let Some(service) = registry.services.iter_mut().find(|s| s.name == name) {
        lua.release(std::mem::replace(&mut service.function, function));
        drop(registry);
        return warn_all(again.into_iter().collect());
    }
    let http = match mode.as_slice() {
        b"tcp" => false,
        b"http" => true,
        _ => {
            drop(registry);
            lua.release(function);
            let message = [
                b"Lua service environment '",
                &mode[..],
                b"' is unknown. 'tcp' or 'http' are expected.",
            ]
            .concat();
            return Err(lua.error_from_host(message));
        }
    };
    let shown = [b"<lua.", &name[..], b">"].concat();
    registry.functions.push((Function::Service, shown));
    registry.services.push(Service {
        http,
        name,
        function,
    });
    drop(registry);
    warn_all(again.into_iter().collect())
}

/// Notes a registered name; the warning if it was there already.
fn register_name(data: &Shared, what: &str, name: &[u8]) -> Option<Vec<u8>> {
    let mut registry = lock(data);
    let entry = (what.to_string(), name.to_vec());
    if !registry.names.contains(&entry) {
        registry.names.push(entry);
        return None;
    }
    let head = format!("Trying to register {what} 'lua.");
    let tail = b"' more than once. This will become a hard error in version 2.5.";
    Some([head.as_bytes(), name, tail].concat())
}

/// `register_fetches` and `register_converters`.
fn register_keyword(lua: &mut Lua, data: &Shared, kind: Function) -> Outcome {
    let (name, what) = match kind {
        Function::Fetch => ("register_fetches", "sample-fetch"),
        _ => ("register_converters", "converter"),
    };
    check_args(lua, 2, name)?;
    body_only(lua, data, name)?;
    let registered = c_string(lua, 1)?;
    let function = check_function(lua, 2)?;
    let function = lua.create_ref(function)?;
    let mut registry = lock(data);
    let registry = &mut *registry;
    let list = match kind {
        Function::Fetch => &mut registry.fetches,
        _ => &mut registry.converters,
    };
    match list.iter_mut().find(|k| k.name == registered) {
        Some(keyword) => {
            lua.release(std::mem::replace(&mut keyword.function, function));
            let warning = [
                format!("Trying to register {what} 'lua.").as_bytes(),
                &registered,
                b"' more than once. This will become a hard error in version 2.5.",
            ]
            .concat();
            warn_all(vec![warning])
        }
        None => {
            registry.functions.push((kind, registered.clone()));
            list.push(Keyword {
                name: registered,
                function,
            });
            nothing()
        }
    }
}

fn register_fetches(lua: &mut Lua, data: &Shared) -> Outcome {
    register_keyword(lua, data, Function::Fetch)
}

fn register_converters(lua: &mut Lua, data: &Shared) -> Outcome {
    register_keyword(lua, data, Function::Converter)
}

fn register_cli(lua: &mut Lua, data: &Shared) -> Outcome {
    check_args(lua, 3, "register_cli")?;
    body_only(lua, data, "register_cli")?;
    let Value::Table(table) = lua.arg(1) else {
        return Err(lua.arg_error(1, "1st argument must be a table"));
    };
    let usage = c_string(lua, 2)?;
    let function = check_function(lua, 3)?;
    let mut key = Value::Nil;
    let mut words = Vec::new();
    while let Some((next, value)) = lua.next_entry(table, key)? {
        key = next;
        if words.len() >= 5 {
            let message = "1st argument must be a table with a maximum of 5 entries";
            return Err(lua.arg_error(1, message));
        }
        let Value::Str(_) = value else {
            return Err(lua.arg_error(1, "1st argument must be a table filled with strings"));
        };
        words.push(c_bytes(lua.bytes(value).unwrap_or_default()).to_vec());
    }
    let function = lua.create_ref(function)?;
    let mut registry = lock(data);
    // C: `cli_find_kw_exact`
    if let Some(command) = registry.commands.iter_mut().find(|c| c.words == words) {
        lua.release(std::mem::replace(&mut command.function, function));
        let warning = [
            b"Trying to register CLI keyword 'lua.",
            &words.join(&b' ')[..],
            b"' more than once. This will become a hard error in version 2.5.",
        ]
        .concat();
        drop(registry);
        return warn_all(vec![warning]);
    }
    registry.commands.push(Cli {
        words,
        usage,
        function,
    });
    nothing()
}

fn register_task(lua: &mut Lua, data: &Shared) -> Outcome {
    if lua.top() < 1 {
        return Err(lua.error_from_host("register_task: <func> argument is required"));
    }
    if lua.top() > 5 {
        return Err(
            lua.error_from_host("register_task: no more that 4 optional arguments may be provided")
        );
    }
    let function = check_function(lua, 1)?;
    let mut args = Vec::new();
    for index in 2..=lua.top() {
        let value = lua.arg(index);
        args.push(lua.create_ref(value)?);
    }
    let thread = lua.create_thread(function)?;
    let anchor = lua.create_ref(Value::Thread(thread))?;
    let state = lock(data).state;
    let task = Coroutine::task(state, thread, anchor, args);
    let mut registry = lock(data);
    // One registered while the configuration is read starts with the threads.
    if registry.running.is_none() {
        registry.tasks.push(task);
        return nothing();
    }
    drop(registry);
    Ok(Action::Host(Box::new(move |_, host| {
        host.spawn(task);
        nothing()
    })))
}

/// `coroutine.create` and `.wrap` are refused to functions run for a stream or a task, as their coroutines
/// could outlive it.
fn refuse_coroutine(lua: &mut Lua, data: &Shared) -> Result<(), LuaError> {
    if lock(data).running.is_none() {
        return Ok(());
    }
    Err(lua.error_from_host(
        "Creating coroutine from sub context (that is, outside from init/body) is not supported. \
         Check out core.register_task() instead.",
    ))
}

fn replace_coroutine(lua: &mut Lua, data: &Shared) -> Result<(), LuaError> {
    let Value::Table(coroutine) = lua.global("coroutine")? else {
        return Ok(());
    };
    let create = lua.get_field(coroutine, "create")?;
    let shared = data.clone();
    let checked = lua.create_function(vec![create], move |lua| {
        refuse_coroutine(lua, &shared)?;
        let create = lua.upvalue(1);
        let function = lua.arg(1);
        lua.push(create)?;
        lua.push(function)?;
        Ok(Action::Call {
            args: 1,
            results: Some(1),
            protect: crate::vm::ProtectedBy::Nothing,
            yieldable: false,
            then: Box::new(|_, _| Ok(Action::Return(1))),
        })
    })?;
    lua.set_field(coroutine, "create", checked)?;
    // C's `wrap` makes the coroutine and then returns the function it was given.
    let shared = data.clone();
    let wrap = lua.create_function(Vec::new(), move |lua| {
        refuse_coroutine(lua, &shared)?;
        let function = lua.arg(1);
        returns(lua, function)
    })?;
    lua.set_field(coroutine, "wrap", wrap)
}

pub(super) fn open(lua: &mut Lua, data: &Shared, thread: u32) -> Result<(), LuaError> {
    replace_coroutine(lua, data)?;

    let core = lua.create_table(0, 64)?;
    lua.set_global("core", Value::Table(core))?;
    constant(lua, core, "thread", thread.into())?;
    constant(lua, core, "silent", -1)?;
    for (level, name) in LEVELS.iter().enumerate() {
        constant(lua, core, name, level as i64)?;
    }
    let functions: [(&str, Method); 32] = [
        ("register_init", register_init),
        ("register_task", register_task),
        ("register_fetches", register_fetches),
        ("register_converters", register_converters),
        ("register_action", register_action),
        ("register_service", register_service),
        ("register_cli", register_cli),
        ("register_filter", filter::register_filter),
        ("yield", core_yield),
        ("wait", wait),
        ("set_nice", set_nice),
        ("event_sub", events::global),
        ("sleep", sleep),
        ("msleep", msleep),
        ("add_acl", add_acl),
        ("del_acl", del_acl),
        ("set_map", set_map),
        ("del_map", del_map),
        ("get_var", get_var),
        ("log", core_log),
        ("Debug", debug),
        ("Info", info),
        ("Warning", warning),
        ("Alert", alert),
        ("done", done),
        ("now", now),
        ("tokenize", tokenize),
        ("concat", concat::new),
        ("queue", queue::new),
        ("use_native_mailers_config", use_native_mailers_config),
        ("tcp", socket::tcp),
        ("httpclient", httpclient::factory),
    ];
    for (name, function) in functions {
        add(lua, data, core, name, function)?;
    }
    proxy::open(lua, data, core)?;
    events::open(lua, data)?;
    super::certcache::open(lua, data)?;
    super::util::open(lua, data, core)?;

    let table = lua.create_table(0, 9)?;
    lua.set_global("act", Value::Table(table))?;
    for (name, value) in [
        ("CONTINUE", act::CONTINUE),
        ("STOP", act::STOP),
        ("YIELD", act::YIELD),
        ("ERROR", act::ERROR),
        ("DONE", act::DONE),
        ("DENY", act::DENY),
        ("ABORT", act::ABORT),
        ("INVALID", act::INVALID),
    ] {
        constant(lua, table, name, value)?;
    }
    add(lua, data, table, "wake_time", wake_time)?;
    filter::open(lua, data)
}

fn use_native_mailers_config(lua: &mut Lua, data: &Shared) -> Outcome {
    let over = {
        let data = lock(data);
        data.running.is_some() || data.started
    };
    if over {
        let message = "use_native_mailers_config: not available outside of body context";
        return Err(lua.error_from_host(message));
    }
    lock(data).native_mailers = true;
    nothing()
}
