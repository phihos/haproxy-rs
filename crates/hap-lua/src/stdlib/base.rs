//! The base library (`lbaselib.c`). `dofile` and `loadfile` are in the `load` module.

use super::{LibFn, register, set_leaves, set_make_leaves};
use crate::error::LuaError;
use crate::number::is_space;
use crate::value::{Type, Value};
use crate::vm::{Action, CallStatus, Event, Leaf, Lua, ProtectedBy};

type Outcome = Result<Action, LuaError>;

fn give(lua: &mut Lua, value: Value) -> Outcome {
    lua.push(value)?;
    Ok(Action::Return(1))
}

/// Writes the arguments from `index` on, each converted by `tostring`.
fn print_from(lua: &mut Lua, index: usize) -> Outcome {
    if index > lua.top() {
        (lua.print)(b"\n");
        return Ok(Action::Return(0));
    }
    let value = lua.arg(index);
    lua.with_string_of(value, move |lua, text| {
        if index > 1 {
            (lua.print)(b"\t");
        }
        let text = lua.bytes(text).map(<[u8]>::to_vec).unwrap_or_default();
        (lua.print)(&text);
        print_from(lua, index + 1)
    })
}

fn print(lua: &mut Lua) -> Outcome {
    print_from(lua, 1)
}

/// The arguments are checked; there is nowhere for warnings to go.
fn warn(lua: &mut Lua) -> Outcome {
    lua.check_string(1)?;
    for i in 2..=lua.top() {
        lua.check_string(i)?;
    }
    Ok(Action::Return(0))
}

fn integer_in_base(s: &[u8], base: u32) -> Option<i64> {
    let mut rest = s;
    while let [c, tail @ ..] = rest
        && is_space(*c)
    {
        rest = tail;
    }
    let negative = rest.first() == Some(&b'-');
    if matches!(rest.first(), Some(b'-' | b'+')) {
        rest = &rest[1..];
    }
    let digits = rest
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric())
        .count();
    if digits == 0 {
        return None;
    }
    let mut n: u64 = 0;
    for &c in &rest[..digits] {
        let digit = (c as char).to_digit(36).filter(|&d| d < base)?;
        n = n
            .wrapping_mul(u64::from(base))
            .wrapping_add(u64::from(digit));
    }
    if !rest[digits..].iter().all(|&c| is_space(c)) {
        return None;
    }
    Some(if negative { n.wrapping_neg() } else { n } as i64)
}

fn tonumber(lua: &mut Lua) -> Outcome {
    if lua.arg(2).is_nil() {
        let value = lua.arg(1);
        let number = match value {
            Value::Int(_) | Value::Float(_) => Some(value),
            _ => lua.to_number(value),
        };
        if number.is_none() {
            lua.check_any(1)?;
        }
        return give(lua, number.unwrap_or(Value::Nil));
    }
    let base = lua.check_integer(2)?;
    lua.check_type(1, Type::String)?;
    let s = lua.check_string(1)?;
    if !(2..=36).contains(&base) {
        return Err(lua.arg_error(2, "base out of range"));
    }
    let n = integer_in_base(&s, base as u32);
    give(lua, n.map_or(Value::Nil, Value::Int))
}

/// `error` with the arguments already on the stack.
fn raise_with_level(lua: &mut Lua, level: i64) -> LuaError {
    let value = lua.arg(1);
    if let Value::Str(s) = value
        && level > 0
    {
        // Level 1 is the function that called `error`.
        let mut text = lua.position(usize::try_from(level).unwrap_or(usize::MAX - 1));
        text.extend_from_slice(lua.heap.str(s));
        return match lua.intern_collecting(&text) {
            Ok(v) => lua.raise(v),
            Err(e) => e,
        };
    }
    lua.raise(value)
}

fn error(lua: &mut Lua) -> Outcome {
    let level = lua.opt_integer(2, 1)?;
    lua.set_top(1)?;
    Err(raise_with_level(lua, level))
}

fn assert(lua: &mut Lua) -> Outcome {
    if lua.arg(1).truthy() {
        return Ok(Action::Return(lua.top()));
    }
    lua.check_any(1)?;
    let message = if lua.top() > 1 {
        lua.arg(2)
    } else {
        lua.new_string("assertion failed!")?
    };
    lua.set_top(1)?;
    lua.set_arg(1, message);
    Err(raise_with_level(lua, 1))
}

fn kind_of(lua: &mut Lua) -> Outcome {
    let value = lua.check_any(1)?;
    let name = lua.new_string(value.type_name())?;
    give(lua, name)
}

fn kind_of_at_once(lua: &Lua, args: &[Value]) -> Option<Value> {
    lua.existing_string(args.first()?.type_name().as_bytes())
}

fn rawequal_at_once(lua: &Lua, args: &[Value]) -> Option<Value> {
    let equal = lua.raw_equal(*args.first()?, *args.get(1)?);
    Some(Value::Bool(equal))
}

fn rawlen_at_once(lua: &Lua, args: &[Value]) -> Option<Value> {
    let length = match *args.first()? {
        Value::Table(t) => lua.raw_len(t),
        value => lua.bytes(value)?.len() as i64,
    };
    Some(Value::Int(length))
}

fn rawget_at_once(lua: &Lua, args: &[Value]) -> Option<Value> {
    match args {
        &[Value::Table(t), key, ..] => Some(lua.raw_get(t, key)),
        _ => None,
    }
}

/// `select('#', ...)`
fn select_at_once(lua: &Lua, args: &[Value]) -> Option<Value> {
    let (&first, rest) = args.split_first()?;
    (lua.bytes(first)?.first() == Some(&b'#')).then_some(Value::Int(rest.len() as i64))
}

fn getmetatable(lua: &mut Lua) -> Outcome {
    let value = lua.check_any(1)?;
    let Some(metatable) = lua.metatable(value) else {
        return give(lua, Value::Nil);
    };
    let protected = lua.metamethod(value, Event::Metatable);
    let result = if protected.is_nil() {
        Value::Table(metatable)
    } else {
        protected
    };
    give(lua, result)
}

fn setmetatable(lua: &mut Lua) -> Outcome {
    let kind = lua.arg_type(2);
    let object = lua.check_type(1, Type::Table)?;
    if !matches!(kind, Some(Type::Nil | Type::Table)) {
        return Err(lua.arg_type_error(2, "nil or table"));
    }
    if !lua.metamethod(object, Event::Metatable).is_nil() {
        return Err(lua.error_from_host("cannot change a protected metatable"));
    }
    let metatable = match lua.arg(2) {
        Value::Table(t) => Some(t),
        _ => None,
    };
    lua.set_metatable(object, metatable);
    give(lua, object)
}

fn rawequal(lua: &mut Lua) -> Outcome {
    let a = lua.check_any(1)?;
    let b = lua.check_any(2)?;
    let equal = lua.raw_equal(a, b);
    give(lua, Value::Bool(equal))
}

fn rawlen(lua: &mut Lua) -> Outcome {
    let length = match lua.arg(1) {
        Value::Table(t) => lua.raw_len(t),
        Value::Str(s) => lua.heap.str(s).len() as i64,
        _ => return Err(lua.arg_type_error(1, "table or string")),
    };
    give(lua, Value::Int(length))
}

fn check_table(lua: &mut Lua) -> Result<crate::value::TableRef, LuaError> {
    match lua.arg(1) {
        Value::Table(t) => Ok(t),
        _ => Err(lua.arg_type_error(1, "table")),
    }
}

fn rawget(lua: &mut Lua) -> Outcome {
    let table = check_table(lua)?;
    let key = lua.check_any(2)?;
    let value = lua.raw_get(table, key);
    give(lua, value)
}

fn rawset(lua: &mut Lua) -> Outcome {
    let table = check_table(lua)?;
    let key = lua.check_any(2)?;
    let value = lua.check_any(3)?;
    // An error here has no position: the running function is not a Lua function.
    lua.raw_set(table, key, value)?;
    give(lua, Value::Table(table))
}

fn next(lua: &mut Lua) -> Outcome {
    let table = check_table(lua)?;
    let key = lua.arg(2);
    match lua.next_entry(table, key)? {
        Some((k, v)) => {
            lua.push(k)?;
            lua.push(v)?;
            Ok(Action::Return(2))
        }
        None => give(lua, Value::Nil),
    }
}

/// Upvalue 1 is `next`.
fn pairs(lua: &mut Lua) -> Outcome {
    let value = lua.check_any(1)?;
    let handler = lua.metamethod(value, Event::Pairs);
    if handler.is_nil() {
        let next = lua.upvalue(1);
        lua.push(next)?;
        lua.push(value)?;
        lua.push(Value::Nil)?;
        return Ok(Action::Return(3));
    }
    lua.push(handler)?;
    lua.push(value)?;
    Ok(Action::Call {
        args: 1,
        results: Some(3),
        protect: ProtectedBy::Nothing,
        yieldable: true,
        then: Box::new(|_, _| Ok(Action::Return(3))),
    })
}

fn ipairs_step(lua: &mut Lua) -> Outcome {
    let i = lua.check_integer(2)?.wrapping_add(1);
    let object = lua.arg(1);
    lua.with_index(object, Value::Int(i), move |lua, value| {
        lua.push(Value::Int(i))?;
        lua.push(value)?;
        Ok(Action::Return(if value.is_nil() { 1 } else { 2 }))
    })
}

/// Upvalue 1 is the step function.
fn ipairs(lua: &mut Lua) -> Outcome {
    let value = lua.check_any(1)?;
    let step = lua.upvalue(1);
    lua.push(step)?;
    lua.push(value)?;
    lua.push(Value::Int(0))?;
    Ok(Action::Return(3))
}

fn select(lua: &mut Lua) -> Outcome {
    let n = lua.top() as i64;
    if let Value::Str(s) = lua.arg(1)
        && lua.heap.str(s).first() == Some(&b'#')
    {
        return give(lua, Value::Int(n - 1));
    }
    let mut i = lua.check_integer(1)?;
    if i < 0 {
        i = n.saturating_add(i);
    } else if i > n {
        i = n;
    }
    if i < 1 {
        return Err(lua.arg_error(1, "index out of range"));
    }
    Ok(Action::Return((n - i) as usize))
}

/// The stack is `true, f, args`: the results replace `f` and what follows.
fn pcall(lua: &mut Lua) -> Outcome {
    lua.check_any(1)?;
    let args = lua.top() - 1;
    lua.insert_below(args + 1, Value::Bool(true))?;
    Ok(Action::Call {
        args,
        results: None,
        protect: ProtectedBy::Catch,
        yieldable: true,
        then: Box::new(|lua, status| finish_pcall(lua, status, 0)),
    })
}

fn finish_pcall(lua: &mut Lua, status: CallStatus, skip: usize) -> Outcome {
    if let CallStatus::Error(_) = status {
        lua.set_arg(skip + 1, Value::Bool(false));
        return Ok(Action::Return(2));
    }
    Ok(Action::Return(lua.top() - skip))
}

/// The stack becomes `f, handler, true, f, args`.
fn xpcall(lua: &mut Lua) -> Outcome {
    let n = lua.top();
    lua.check_type(2, Type::Function)?;
    let function = lua.arg(1);
    let args = n - 2;
    lua.insert_below(args, Value::Bool(true))?;
    lua.insert_below(args, function)?;
    Ok(Action::Call {
        args,
        results: None,
        protect: ProtectedBy::Handler(1),
        yieldable: true,
        then: Box::new(|lua, status| finish_pcall(lua, status, 2)),
    })
}

fn tostring(lua: &mut Lua) -> Outcome {
    let value = lua.check_any(1)?;
    lua.with_string_of(value, give)
}

/// [`tostring`] of a string or a number without `__tostring`, as a [`MakeLeaf`](crate::vm::MakeLeaf).
fn tostring_at_once(lua: &mut Lua, args: &[Value]) -> Option<Value> {
    let value = *args.first()?;
    if !matches!(value, Value::Str(_) | Value::Int(_) | Value::Float(_))
        || !lua.metamethod(value, Event::ToString).is_nil()
    {
        return None;
    }
    if let Value::Str(_) = value {
        return Some(value);
    }
    let text = lua.plain_text(value);
    lua.intern_at_once(&text)
}

/// What `load` does once it has the whole source.
fn load_source(
    lua: &mut Lua,
    source: &[u8],
    name: &[u8],
    mode: &[u8],
    env: Option<Value>,
) -> Outcome {
    let binary = source.first() == Some(&0x1b);
    let kind = if binary { "binary" } else { "text" };
    let failure = if !mode.contains(&kind.as_bytes()[0]) {
        let mode = String::from_utf8_lossy(mode);
        Some(format!("attempt to load a {kind} chunk (mode is '{mode}')"))
    } else if binary {
        let name = crate::compiler::chunk_id(name);
        Some(format!("{name}: binary chunks are not supported"))
    } else {
        None
    };
    let loaded = match failure {
        Some(message) => Err(lua.new_string(message)?),
        None => {
            let env = env.unwrap_or(Value::Table(lua.globals()));
            match lua.load_with_env(source, name, env) {
                Ok(function) => Ok(function),
                Err(e) => Err(e.value),
            }
        }
    };
    match loaded {
        Ok(function) => give(lua, function),
        Err(message) => {
            lua.push(Value::Nil)?;
            lua.push(message)?;
            Ok(Action::Return(2))
        }
    }
}

/// Collects the pieces a reader function returns. The arguments stay at the bottom of the stack.
fn read_chunk(lua: &mut Lua, mut source: Vec<u8>, args: usize) -> Outcome {
    let reader = lua.arg(1);
    lua.push(reader)?;
    Ok(Action::Call {
        args: 0,
        results: Some(1),
        protect: ProtectedBy::Catch,
        yieldable: false,
        then: Box::new(move |lua, status| {
            let piece = lua.pop();
            let failed = |lua: &mut Lua, message: Value| {
                lua.push(Value::Nil)?;
                lua.push(message)?;
                Ok(Action::Return(2))
            };
            if let CallStatus::Error(_) = status {
                return failed(lua, piece);
            }
            let text = match piece {
                Value::Nil => Vec::new(),
                _ => match lua.string_like(piece) {
                    Some(s) => s.into_owned(),
                    None => {
                        let e = lua.error_from_host("reader function must return a string");
                        return failed(lua, e.value);
                    }
                },
            };
            if !text.is_empty() {
                if source.len() + text.len() > lua.heap.limit && lua.heap.limit != 0 {
                    let message = lua.memory_message;
                    return failed(lua, message);
                }
                source.extend_from_slice(&text);
                return read_chunk(lua, source, args);
            }
            let name = if lua.arg(2).is_nil() {
                b"=(load)".to_vec()
            } else {
                lua.check_string(2)?
            };
            let mode = lua.opt_string(3, b"bt")?;
            let env = (args >= 4).then(|| lua.arg(4));
            load_source(lua, &source, &name, &mode, env)
        }),
    })
}

fn load(lua: &mut Lua) -> Outcome {
    let args = lua.top();
    let mode = lua.opt_string(3, b"bt")?;
    let env = (args >= 4).then(|| lua.arg(4));
    match lua.arg(1) {
        Value::Str(_) | Value::Int(_) | Value::Float(_) => {
            let source = lua.check_string(1)?;
            let name = lua.opt_string(2, &source)?;
            load_source(lua, &source, &name, &mode, env)
        }
        _ => {
            if !lua.arg(2).is_nil() {
                lua.check_string(2)?;
            }
            lua.check_type(1, Type::Function)?;
            read_chunk(lua, Vec::new(), args)
        }
    }
}

/// Runs the finalizers that are due, ignoring their errors, then returns 0.
fn run_finalizers(lua: &mut Lua) -> Outcome {
    while let Some(object) = lua.heap.to_finalize.pop_front() {
        let finalizer = lua.metamethod(object, Event::Gc);
        if !finalizer.is_function() {
            continue;
        }
        lua.push(finalizer)?;
        lua.push(object)?;
        lua.finalizing += 1;
        return Ok(Action::Call {
            args: 1,
            results: Some(0),
            protect: ProtectedBy::Catch,
            yieldable: false,
            then: Box::new(|lua, status| {
                lua.finalizing -= 1;
                if let CallStatus::Error(_) = status {
                    lua.pop();
                }
                run_finalizers(lua)
            }),
        });
    }
    give(lua, Value::Int(0))
}

const COLLECTOR_OPTIONS: [&[u8]; 10] = [
    b"collect",
    b"count",
    b"stop",
    b"restart",
    b"step",
    b"setpause",
    b"setstepmul",
    b"isrunning",
    b"incremental",
    b"generational",
];

/// What `collectgarbage` keeps of the collector's parameters.
pub(crate) struct GcParams {
    pause: GcParam,
    stepmul: GcParam,
    generational: bool,
}

impl Default for GcParams {
    fn default() -> GcParams {
        GcParams {
            pause: GcParam::of(200),
            stepmul: GcParam::of(100),
            generational: false,
        }
    }
}

/// A percentage as `setgcparam` stores it: a quarter of it, in one byte.
#[derive(Clone, Copy)]
struct GcParam(u8);

impl GcParam {
    fn of(value: i32) -> GcParam {
        GcParam((value / 4) as u8)
    }

    fn get(self) -> i64 {
        i64::from(self.0) * 4
    }
}

fn collectgarbage(lua: &mut Lua) -> Outcome {
    let option = lua.opt_string(1, b"collect")?;
    // The collector cannot be driven from a finalizer.
    if lua.in_finalizer() && COLLECTOR_OPTIONS.contains(&&option[..]) {
        return give(lua, Value::Bool(false));
    }
    match &option[..] {
        b"collect" => {
            lua.collect_garbage();
            run_finalizers(lua)
        }
        b"stop" | b"restart" => {
            lua.gc_stopped = option == b"stop";
            give(lua, Value::Int(0))
        }
        b"count" => {
            let kilobytes = lua.memory_used() as f64 / 1024.0;
            give(lua, Value::Float(kilobytes))
        }
        b"step" => {
            lua.opt_integer(2, 0)?;
            lua.collect_garbage();
            lua.push(Value::Bool(true))?;
            Ok(Action::Return(1))
        }
        b"isrunning" => {
            let running = !lua.gc_stopped;
            give(lua, Value::Bool(running))
        }
        // Our pace does not go by these: a script is only told what it has set.
        b"setpause" | b"setstepmul" => {
            // `(int)luaL_optinteger`
            let data = lua.opt_integer(2, 0)? as i32;
            let pause = option == b"setpause";
            let param = if pause {
                &mut lua.gc_params.pause
            } else {
                &mut lua.gc_params.stepmul
            };
            let before = param.get();
            *param = GcParam::of(data);
            give(lua, Value::Int(before))
        }
        b"incremental" | b"generational" => {
            let generational = option == b"generational";
            let mut given = [0; 3];
            let taken = if generational { 2 } else { 3 };
            for (n, value) in given.iter_mut().take(taken).enumerate() {
                *value = lua.opt_integer(n + 2, 0)? as i32;
            }
            let before = lua.gc_params.generational;
            // 0 leaves a parameter as it is. Those of the generational mode, and the step size, are not read back.
            if !generational {
                if given[0] != 0 {
                    lua.gc_params.pause = GcParam::of(given[0]);
                }
                if given[1] != 0 {
                    lua.gc_params.stepmul = GcParam::of(given[1]);
                }
            }
            lua.gc_params.generational = generational;
            let mode = if before {
                "generational"
            } else {
                "incremental"
            };
            let mode = lua.new_string(mode)?;
            give(lua, mode)
        }
        _ => {
            let option = crate::vm::debug::c_text(&option);
            Err(lua.arg_error(1, format!("invalid option '{option}'")))
        }
    }
}

pub(crate) fn open_base(lua: &mut Lua) {
    let functions: [(&str, LibFn); 21] = [
        ("dofile", super::load::dofile),
        ("loadfile", super::load::loadfile),
        ("assert", assert),
        ("collectgarbage", collectgarbage),
        ("error", error),
        ("getmetatable", getmetatable),
        ("load", load),
        ("next", next),
        ("pcall", pcall),
        ("print", print),
        ("warn", warn),
        ("rawequal", rawequal),
        ("rawlen", rawlen),
        ("rawget", rawget),
        ("rawset", rawset),
        ("select", select),
        ("setmetatable", setmetatable),
        ("tonumber", tonumber),
        ("tostring", tostring),
        ("type", kind_of),
        ("xpcall", xpcall),
    ];
    // A state without a memory limit cannot fail to open a library.
    let open = |lua: &mut Lua| -> Result<(), LuaError> {
        let globals = register(lua, "_G", &functions)?;
        let leaves: [(&str, Leaf); 5] = [
            ("rawequal", rawequal_at_once),
            ("rawget", rawget_at_once),
            ("rawlen", rawlen_at_once),
            ("select", select_at_once),
            ("type", kind_of_at_once),
        ];
        set_leaves(lua, globals, &leaves)?;
        set_make_leaves(lua, globals, &[("tostring", tostring_at_once)])?;
        let next = lua.get_field(globals, "next")?;
        let step = lua.create_function(Vec::new(), ipairs_step)?;
        for (name, f, upvalue) in [("pairs", pairs as LibFn, next), ("ipairs", ipairs, step)] {
            let function = lua.create_function(vec![upvalue], f)?;
            lua.set_field(globals, name, function)?;
        }
        lua.set_field(globals, "_G", Value::Table(globals))?;
        let version = lua.new_string("Lua 5.4")?;
        lua.set_field(globals, "_VERSION", version)
    };
    let _ = open(lua);
}
