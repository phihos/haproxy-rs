//! The debug library (`ldblib.c`).

use super::{LibFn, register};
use crate::compiler::chunk_id;
use crate::error::LuaError;
use crate::heap::{Function, Upvalue};
use crate::value::{FuncRef, TableRef, ThreadRef, Type, UpvalRef, Value};
use crate::vm::debug::{FrameInfo, FrameType};
use crate::vm::thread::{FrameKind, Thread};
use crate::vm::{Action, CallStatus, Lua, ProtectedBy, hooks};

type Outcome = Result<Action, LuaError>;

/// Frames a traceback shows at its start and at its end.
const FIRST_LEVELS: i64 = 10;
const LAST_LEVELS: i64 = 11;

fn give(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

fn give_bytes(lua: &mut Lua, bytes: &[u8]) -> Outcome {
    let value = lua.intern_collecting(bytes)?;
    give(lua, value)
}

/// The optional thread argument: the thread and the number of arguments it takes.
fn thread_argument(lua: &Lua) -> (ThreadRef, usize) {
    match lua.arg(1) {
        Value::Thread(t) => (t, 1),
        _ => (lua.current_thread(), 0),
    }
}

fn frames_of(lua: &Lua, thread: ThreadRef) -> Option<&Thread> {
    if thread == lua.current_thread() {
        Some(&lua.thread)
    } else {
        lua.state_of(thread)
    }
}

/// The index of the frame `level` calls up from the running one.
fn frame_index(lua: &Lua, thread: ThreadRef, level: i64) -> Option<usize> {
    let count = frames_of(lua, thread)?.frames.len();
    let level = usize::try_from(level).ok()?;
    count.checked_sub(level.checked_add(1)?)
}

fn set_str(lua: &mut Lua, table: TableRef, key: &str, value: &[u8]) -> Result<(), LuaError> {
    let value = lua.new_string(value)?;
    lua.set_field(table, key, value)
}

fn set_int(lua: &mut Lua, table: TableRef, key: &str, value: i64) -> Result<(), LuaError> {
    lua.set_field(table, key, Value::Int(value))
}

/// What `lua_getinfo` needs to know about a function.
struct About {
    source: Vec<u8>,
    short: String,
    defined: i64,
    last: i64,
    what: &'static str,
    upvalues: i64,
    params: i64,
    vararg: bool,
    lines: Vec<u32>,
}

fn about(lua: &Lua, function: Value) -> About {
    let found = match function {
        Value::Function(f) => lua.function(f),
        _ => None,
    };
    match found {
        Some(Function::Lua { proto, .. }) => About {
            source: proto.source.to_vec(),
            short: chunk_id(&proto.source),
            defined: i64::from(proto.line_defined),
            last: i64::from(proto.last_line_defined),
            what: if proto.line_defined == 0 {
                "main"
            } else {
                "Lua"
            },
            upvalues: proto.upvalues.len() as i64,
            params: i64::from(proto.params),
            vararg: proto.vararg,
            lines: proto.lines[usize::from(proto.vararg).min(proto.lines.len())..].to_vec(),
        },
        other => About {
            source: b"=[C]".to_vec(),
            short: "[C]".to_string(),
            defined: -1,
            last: -1,
            what: "C",
            upvalues: match other {
                Some(Function::Host { upvalues, .. }) => upvalues.len() as i64,
                _ => 0,
            },
            params: 0,
            vararg: true,
            lines: Vec::new(),
        },
    }
}

fn getinfo(lua: &mut Lua) -> Outcome {
    let (thread, skip) = thread_argument(lua);
    let options = lua.opt_bytes(skip + 2, b"flnSrtu")?;
    let options = options.split(|&c| c == 0).next().unwrap_or_default();
    if options.first() == Some(&b'>') {
        return Err(lua.arg_error(skip + 2, "invalid option '>'"));
    }
    let by_function = lua.arg(skip + 1).is_function();
    let mut function = lua.arg(skip + 1);
    let mut info: Option<FrameInfo> = None;
    if !by_function {
        let level = lua.check_integer(skip + 1)?;
        let Some(index) = frame_index(lua, thread, level) else {
            return give(lua, Value::Nil);
        };
        function = match frames_of(lua, thread).map(|t| &t.frames[index].kind) {
            Some(FrameKind::Lua(f)) => Value::Function(f.closure),
            Some(FrameKind::Host(f)) => Value::Function(f.function),
            None => Value::Nil,
        };
        info = lua.traceback(thread).into_iter().nth(level as usize);
    }
    if !options.iter().all(|c| b"SlutnrfL".contains(c)) {
        return Err(lua.arg_error(skip + 2, "invalid option"));
    }
    let about = about(lua, function);
    let table = lua.create_table(0, 8)?;
    // The table stays on the stack while it is filled.
    lua.push(Value::Table(table))?;
    let has = |c: u8| options.contains(&c);
    if has(b'S') {
        set_str(lua, table, "source", &about.source)?;
        set_str(lua, table, "short_src", about.short.as_bytes())?;
        set_int(lua, table, "linedefined", about.defined)?;
        set_int(lua, table, "lastlinedefined", about.last)?;
        set_str(lua, table, "what", about.what.as_bytes())?;
    }
    if has(b'l') {
        let line = info.as_ref().and_then(|i| i.current_line);
        set_int(lua, table, "currentline", line.map_or(-1, i64::from))?;
    }
    if has(b'u') {
        set_int(lua, table, "nups", about.upvalues)?;
        set_int(lua, table, "nparams", about.params)?;
        lua.set_field(table, "isvararg", Value::Bool(about.vararg))?;
    }
    if has(b'n') {
        match info.as_ref().and_then(|i| i.name.as_ref()) {
            Some((what, name)) => {
                set_str(lua, table, "name", name.as_bytes())?;
                set_str(lua, table, "namewhat", what.as_bytes())?;
            }
            None => set_str(lua, table, "namewhat", b"")?,
        }
    }
    if has(b'r') {
        set_int(lua, table, "ftransfer", 0)?;
        set_int(lua, table, "ntransfer", 0)?;
    }
    if has(b't') {
        let tail = info.as_ref().is_some_and(|i| i.tail_call);
        lua.set_field(table, "istailcall", Value::Bool(tail))?;
    }
    if has(b'L') && about.what != "C" {
        let lines = lua.create_table(0, about.lines.len())?;
        lua.set_field(table, "activelines", Value::Table(lines))?;
        for &line in &about.lines {
            lua.raw_set(lines, Value::Int(i64::from(line)), Value::Bool(true))?;
        }
    }
    if has(b'f') {
        lua.set_field(table, "func", function)?;
    }
    Ok(Action::Return(1))
}

/// The name of local `n` of the frame at `index` and the stack slot it lives in (`luaG_findlocal`).
fn find_local(lua: &Lua, thread: ThreadRef, index: usize, n: i64) -> Option<(String, usize)> {
    let t = frames_of(lua, thread)?;
    let frame = t.frames.get(index)?;
    // Where the values of this frame end: at the function of the next one.
    let limit = t
        .frames
        .get(index + 1)
        .map_or(t.live_top(), |next| next.ret);
    let (base, temporary) = match &frame.kind {
        FrameKind::Lua(f) => {
            if n < 0 {
                let extra = n.unsigned_abs() as usize;
                return (extra <= f.varargs)
                    .then(|| ("(vararg)".to_string(), f.base - 1 - f.varargs + extra - 1));
            }
            let pc = f.pc.saturating_sub(1);
            let name = usize::try_from(n - 1)
                .ok()
                .and_then(|r| lua.heap.proto(f.closure)?.local_name(r, pc));
            if let Some(name) = name {
                return Some((name.to_string(), f.base + n as usize - 1));
            }
            (f.base, "(temporary)")
        }
        FrameKind::Host(f) => (f.base, "(C temporary)"),
    };
    let n = usize::try_from(n).ok().filter(|&n| n > 0)?;
    (limit.saturating_sub(base) >= n).then(|| (temporary.to_string(), base + n - 1))
}

fn getlocal(lua: &mut Lua) -> Outcome {
    let (thread, skip) = thread_argument(lua);
    let n = i64::from(lua.check_integer(skip + 2)? as i32);
    if let Value::Function(f) = lua.arg(skip + 1) {
        // Only the names of parameters are known without a call.
        let name = match lua.function(f) {
            Some(Function::Lua { proto, .. }) => usize::try_from(n - 1)
                .ok()
                .and_then(|r| proto.local_name(r, 0))
                .map(str::to_string),
            _ => None,
        };
        return match name {
            Some(name) => give_bytes(lua, name.as_bytes()),
            None => give(lua, Value::Nil),
        };
    }
    let level = lua.check_integer(skip + 1)?;
    let Some(index) = frame_index(lua, thread, level) else {
        return Err(lua.arg_error(skip + 1, "level out of range"));
    };
    let Some((name, slot)) = find_local(lua, thread, index, n) else {
        return give(lua, Value::Nil);
    };
    let value = frames_of(lua, thread)
        .and_then(|t| t.stack.get(slot).copied())
        .unwrap_or_default();
    let name = lua.new_string(name)?;
    lua.push(name)?;
    lua.push(value)?;
    Ok(Action::Return(2))
}

fn setlocal(lua: &mut Lua) -> Outcome {
    let (thread, skip) = thread_argument(lua);
    let level = lua.check_integer(skip + 1)?;
    let n = i64::from(lua.check_integer(skip + 2)? as i32);
    let Some(index) = frame_index(lua, thread, level) else {
        return Err(lua.arg_error(skip + 1, "level out of range"));
    };
    let value = lua.check_any(skip + 3)?;
    let Some((name, slot)) = find_local(lua, thread, index, n) else {
        return give(lua, Value::Nil);
    };
    let t = if thread == lua.current_thread() {
        Some(&mut lua.thread)
    } else {
        lua.heap.threads.get_mut(thread.index())
    };
    if let Some(slot) = t.and_then(|t| t.stack.get_mut(slot)) {
        *slot = value;
    }
    give_bytes(lua, name.as_bytes())
}

enum UpvalueAt {
    Lua(UpvalRef, String),
    Host(FuncRef, usize, Value),
}

/// Upvalue `n` of a function.
fn upvalue_at(lua: &Lua, function: Value, n: i64) -> Option<UpvalueAt> {
    let Value::Function(f) = function else {
        return None;
    };
    let i = usize::try_from(n).ok()?.checked_sub(1)?;
    match lua.function(f)? {
        Function::Lua { proto, upvalues } => {
            let name = proto
                .upvalue_names
                .get(i)
                .map_or_else(|| "(no name)".to_string(), |n| n.to_string());
            Some(UpvalueAt::Lua(*upvalues.get(i)?, name))
        }
        Function::Host { upvalues, .. } => Some(UpvalueAt::Host(f, i, *upvalues.get(i)?)),
    }
}

fn getupvalue(lua: &mut Lua) -> Outcome {
    let n = lua.check_integer(2)?;
    let function = lua.check_type(1, Type::Function)?;
    let (name, value) = match upvalue_at(lua, function, n) {
        Some(UpvalueAt::Lua(cell, name)) => (name, lua.upvalue_value(cell)),
        Some(UpvalueAt::Host(_, _, value)) => (String::new(), value),
        None => return Ok(Action::Return(0)),
    };
    let name = lua.new_string(name)?;
    lua.push(name)?;
    lua.push(value)?;
    Ok(Action::Return(2))
}

fn setupvalue(lua: &mut Lua) -> Outcome {
    let value = lua.check_any(3)?;
    let n = lua.check_integer(2)?;
    let function = lua.check_type(1, Type::Function)?;
    let name = match upvalue_at(lua, function, n) {
        Some(UpvalueAt::Lua(cell, name)) => {
            lua.set_upvalue(cell, value);
            name
        }
        Some(UpvalueAt::Host(f, i, _)) => {
            if let Some(Function::Host { upvalues, .. }) = lua.heap.functions.get_mut(f.index()) {
                upvalues[i] = value;
            }
            String::new()
        }
        None => return Ok(Action::Return(0)),
    };
    give_bytes(lua, name.as_bytes())
}

fn upvalueid(lua: &mut Lua) -> Outcome {
    let n = i64::from(lua.check_integer(2)? as i32);
    let function = lua.check_type(1, Type::Function)?;
    let id = match upvalue_at(lua, function, n) {
        Some(UpvalueAt::Lua(cell, _)) => 0x5600_1000_0000 + u64::from(cell.0) * 16,
        Some(UpvalueAt::Host(f, i, _)) => {
            0x5600_2000_0000 + u64::from(f.0) * 0x1000 + i as u64 * 16
        }
        None => return give(lua, Value::Nil),
    };
    give(lua, Value::LightUserData(id as usize))
}

/// The closure and the index of the upvalue to join.
fn join_end(
    lua: &mut Lua,
    function_at: usize,
    index_at: usize,
) -> Result<(FuncRef, usize), LuaError> {
    let n = i64::from(lua.check_integer(index_at)? as i32);
    let function = lua.check_type(function_at, Type::Function)?;
    let (Value::Function(f), true) = (function, upvalue_at(lua, function, n).is_some()) else {
        return Err(lua.arg_error(index_at, "invalid upvalue index"));
    };
    Ok((f, n as usize - 1))
}

fn upvaluejoin(lua: &mut Lua) -> Outcome {
    let (first, i) = join_end(lua, 1, 2)?;
    let (second, j) = join_end(lua, 3, 4)?;
    if !matches!(lua.function(first), Some(Function::Lua { .. })) {
        return Err(lua.arg_error(1, "Lua function expected"));
    }
    let cell = match lua.function(second) {
        Some(Function::Lua { upvalues, .. }) => upvalues[j],
        _ => return Err(lua.arg_error(3, "Lua function expected")),
    };
    // The cell must not be taken for one only its thread holds.
    if let Some(Upvalue::Open(..) | Upvalue::Closed(_)) = lua.heap.upvalues.get(cell.index())
        && let Some(Function::Lua { upvalues, .. }) = lua.heap.functions.get_mut(first.index())
    {
        upvalues[i] = cell;
    }
    Ok(Action::Return(0))
}

fn getmetatable(lua: &mut Lua) -> Outcome {
    let value = lua.check_any(1)?;
    let metatable = lua.metatable(value).map_or(Value::Nil, Value::Table);
    give(lua, metatable)
}

fn setmetatable(lua: &mut Lua) -> Outcome {
    let metatable = match (lua.arg_type(2), lua.arg(2)) {
        (Some(Type::Table), Value::Table(t)) => Some(t),
        (Some(Type::Nil), _) => None,
        _ => return Err(lua.arg_type_error(2, "nil or table")),
    };
    let value = lua.arg(1);
    lua.set_metatable(value, metatable);
    lua.set_top(1)?;
    Ok(Action::Return(1))
}

fn getuservalue(lua: &mut Lua) -> Outcome {
    let n = lua.opt_integer(2, 1)?;
    let value = lua.arg(1);
    let Value::UserData(u) = value else {
        return give(lua, Value::Nil);
    };
    let found = usize::try_from(n)
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| {
            lua.heap
                .userdata
                .get(u.index())?
                .user_values
                .get(i)
                .copied()
        });
    let Some(found) = found else {
        return give(lua, Value::Nil);
    };
    lua.push(found)?;
    lua.push(Value::Bool(true))?;
    Ok(Action::Return(2))
}

fn setuservalue(lua: &mut Lua) -> Outcome {
    let n = lua.opt_integer(3, 1)?;
    let target = lua.check_type(1, Type::UserData)?;
    let value = lua.check_any(2)?;
    let Value::UserData(u) = target else {
        return Err(lua.arg_type_error(1, "userdata"));
    };
    let have = lua
        .heap
        .userdata
        .get(u.index())
        .map_or(0, |u| u.user_values.len());
    match usize::try_from(n) {
        Ok(n) if n >= 1 && n <= have => {
            lua.set_user_value(target, n - 1, value)?;
            give(lua, target)
        }
        _ => give(lua, Value::Nil),
    }
}

fn getregistry(lua: &mut Lua) -> Outcome {
    let registry = Value::Table(lua.registry);
    give(lua, registry)
}

fn setcstacklimit(lua: &mut Lua) -> Outcome {
    lua.check_integer(1)?;
    // There is no such limit to set: the one in force is reported.
    give(lua, Value::Int(200))
}

/// `pushfuncname`.
fn function_name(frame: &FrameInfo) -> String {
    if let Some(name) = &frame.global_name {
        format!("function '{name}'")
    } else if let Some((what, name)) = &frame.name {
        format!("{what} '{name}'")
    } else {
        match frame.what {
            FrameType::Main => "main chunk".to_string(),
            FrameType::Lua => format!("function <{}:{}>", frame.short_src, frame.line_defined),
            FrameType::Host => "?".to_string(),
        }
    }
}

/// `luaL_traceback`: the frames of `thread` from `level` on, after `message`.
pub(crate) fn traceback_text(
    lua: &Lua,
    thread: ThreadRef,
    message: Option<&[u8]>,
    level: i64,
) -> Vec<u8> {
    let frames = lua.traceback(thread);
    let last = frames.len() as i64 - 1;
    let mut skip_at = if last - level > FIRST_LEVELS + LAST_LEVELS {
        FIRST_LEVELS
    } else {
        -1
    };
    let mut out = Vec::new();
    if let Some(message) = message {
        out.extend_from_slice(message);
        out.push(b'\n');
    }
    out.extend_from_slice(b"stack traceback:");
    let mut level = level;
    while level >= 0
        && let Some(frame) = frames.get(level as usize)
    {
        level += 1;
        let skip = skip_at == 0;
        skip_at -= 1;
        if skip {
            let n = last - level - LAST_LEVELS + 1;
            out.extend_from_slice(format!("\n\t...\t(skipping {n} levels)").as_bytes());
            level += n;
            continue;
        }
        out.extend_from_slice(format!("\n\t{}:", frame.short_src).as_bytes());
        if let Some(line) = frame.current_line.filter(|&l| l > 0) {
            out.extend_from_slice(format!("{line}:").as_bytes());
        }
        out.extend_from_slice(format!(" in {}", function_name(frame)).as_bytes());
        if frame.tail_call {
            out.extend_from_slice(b"\n\t(...tail calls...)");
        }
    }
    out
}

fn traceback(lua: &mut Lua) -> Outcome {
    let (thread, skip) = thread_argument(lua);
    let value = lua.arg(skip + 1);
    let message = lua.string_like(value).map(|m| m.into_owned());
    if message.is_none() && !value.is_nil() {
        return give(lua, value);
    }
    let own = thread == lua.current_thread();
    let level = lua.opt_integer(skip + 2, i64::from(own))?;
    let level = i64::from(level as i32);
    let text = traceback_text(lua, thread, message.as_deref(), level);
    give_bytes(lua, &text)
}

fn warn_console(lua: &mut Lua, text: &[u8]) {
    if let Some(mut file) = lua.system().standard(2) {
        let _ = file.write(text);
        let _ = file.flush();
    }
}

/// `debug.debug`: runs lines from standard input until `cont`.
fn console(lua: &mut Lua) -> Outcome {
    lua.set_top(0)?;
    warn_console(lua, b"lua_debug> ");
    let mut line = Vec::new();
    if let Some(mut input) = lua.system().standard(0) {
        let mut byte = [0u8];
        // `fgets` with a buffer of 250 bytes.
        while line.len() < 249 && matches!(input.read(&mut byte), Ok(1)) {
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
    }
    if line.is_empty() || line == b"cont\n" {
        return Ok(Action::Return(0));
    }
    let chunk = match lua.load_with_env(&line, b"=(debug command)", Value::Table(lua.globals())) {
        Ok(function) => function,
        Err(error) => {
            report(lua, error.value);
            return console(lua);
        }
    };
    lua.push(chunk)?;
    Ok(Action::Call {
        args: 0,
        results: Some(0),
        protect: ProtectedBy::Catch,
        yieldable: false,
        then: Box::new(|lua, status| {
            if let CallStatus::Error(_) = status {
                let error = lua.pop();
                report(lua, error);
            }
            console(lua)
        }),
    })
}

fn report(lua: &mut Lua, error: Value) {
    let mut text = match error {
        Value::Str(_) | Value::Int(_) | Value::Float(_) => lua
            .string_like(error)
            .map(|t| t.into_owned())
            .unwrap_or_default(),
        _ => lua.plain_text(error),
    };
    text.push(b'\n');
    warn_console(lua, &text);
}

fn sethook(lua: &mut Lua) -> Outcome {
    let (thread, base) = thread_argument(lua);
    if lua.arg(base + 1).is_nil() {
        lua.set_script_hook(thread, None, 0, 0);
        return Ok(Action::Return(0));
    }
    let letters = lua.check_string(base + 2)?;
    let function = lua.check_type(base + 1, Type::Function)?;
    let count = lua.opt_integer(base + 3, 0)? as i32;
    let letters = letters.split(|&c| c == 0).next().unwrap_or_default();
    let mut mask = 0;
    for (letter, event) in [
        (b'c', hooks::CALL),
        (b'r', hooks::RETURN),
        (b'l', hooks::LINE),
    ] {
        if letters.contains(&letter) {
            mask |= event;
        }
    }
    if count > 0 {
        mask |= hooks::COUNT;
    }
    lua.set_script_hook(thread, Some(function), mask, count);
    Ok(Action::Return(0))
}

/// The hook of the host is an external one to a script.
fn gethook(lua: &mut Lua) -> Outcome {
    let (thread, _) = thread_argument(lua);
    let Some(t) = frames_of(lua, thread) else {
        return give(lua, Value::Nil);
    };
    let (function, mask, count) = match &t.script {
        Some(script) if script.mask != 0 => (script.function, script.mask, i64::from(script.count)),
        None if t.hook_count != 0 => (None, 0, i64::from(t.hook_count)),
        _ => return give(lua, Value::Nil),
    };
    let external = t.script.is_none();
    let function = match external {
        true => lua.intern_collecting(b"external hook")?,
        false => function.unwrap_or_default(),
    };
    lua.push(function)?;
    let letters: Vec<u8> = [
        (b'c', hooks::CALL),
        (b'r', hooks::RETURN),
        (b'l', hooks::LINE),
    ]
    .iter()
    .filter(|(_, event)| mask & event != 0)
    .map(|&(letter, _)| letter)
    .collect();
    let letters = lua.intern_collecting(&letters)?;
    lua.push(letters)?;
    lua.push(Value::Int(count))?;
    Ok(Action::Return(3))
}

pub(crate) fn open(lua: &mut Lua) -> Result<(), LuaError> {
    let functions: [(&str, LibFn); 17] = [
        ("gethook", gethook),
        ("debug", console),
        ("getuservalue", getuservalue),
        ("getinfo", getinfo),
        ("getlocal", getlocal),
        ("getregistry", getregistry),
        ("getmetatable", getmetatable),
        ("getupvalue", getupvalue),
        ("upvaluejoin", upvaluejoin),
        ("upvalueid", upvalueid),
        ("setuservalue", setuservalue),
        ("sethook", sethook),
        ("setlocal", setlocal),
        ("setmetatable", setmetatable),
        ("setupvalue", setupvalue),
        ("traceback", traceback),
        ("setcstacklimit", setcstacklimit),
    ];
    register(lua, "debug", &functions).map(drop)
}
