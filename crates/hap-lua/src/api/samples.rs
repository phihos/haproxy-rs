//! `txn.f`, `txn.sf`, `txn.c`, `txn.sc` and the fetches and converters scripts register (`hlua_run_sample_fetch`,
//! `hlua_run_sample_conv`, `hlua_sample_fetch_wrapper`).

use std::cell::Cell;

use hap_sample::args::{Arg, Spec};
use hap_sample::expr::ParseEnv;
use hap_sample::place::use_;
use hap_sample::registry::{self, Conv, Fetch, Keywords, LUA_PREFIX};
use hap_sample::{Data, Proxy, Sample, SmpType, opt};

use super::core::{Outcome, not_served};
use super::{Host, Shared, lock, txn};
use crate::error::LuaError;
use crate::value::{TableRef, Value};
use crate::vm::{Action, Lua, ProtectedBy};

/// The arguments a keyword can be given (`ARGM_NBARGS`).
const MAX_ARGS: usize = 12;

/// What the userdata of `f`, `sf`, `c` and `sc` holds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fetches {
    /// Whether the value is wanted as a string.
    as_string: bool,
    /// Whether the rules of the object are the response's.
    response: bool,
    /// Of a service, which has no buffer to fetch from.
    service: bool,
}

/// `hlua_smp2lua`, and with `as_string` `hlua_smp2lua_str`.
pub(super) fn push_data(
    lua: &mut Lua,
    data: Option<Data>,
    as_string: bool,
    bool_as_integer: bool,
) -> Result<(), LuaError> {
    let value = match data {
        None if as_string => lua.new_string("")?,
        None => Value::Nil,
        Some(mut data) => match data {
            Data::Sint(i) if !as_string => Value::Int(i),
            Data::Bool(i) if !as_string && bool_as_integer => Value::Int(i),
            Data::Bool(i) if !as_string => Value::Bool(i != 0),
            Data::Str(bytes) | Data::Bin(bytes) => lua.new_string(bytes)?,
            Data::Meth(ref method) => lua.new_string(method.name())?,
            _ => {
                if data.convert(SmpType::Str) {
                    lua.new_string(data.bytes())?
                } else if as_string {
                    lua.new_string("")?
                } else {
                    Value::Nil
                }
            }
        },
    };
    lua.push(value)
}

/// `hlua_lua2smp`
pub(super) fn data_of(lua: &Lua, value: Value) -> Data {
    match value {
        Value::Int(i) => Data::Sint(i),
        Value::Float(f) => Data::Sint(crate::number::float_to_int(f).unwrap_or(0)),
        Value::Bool(b) => Data::Bool(b.into()),
        Value::Str(_) => Data::Str(lua.bytes(value).unwrap_or_default().to_vec()),
        _ => Data::Bool(0),
    }
}

/// `hlua_arg2lua`
pub(super) fn push_arg(lua: &mut Lua, arg: &Arg) -> Result<Value, LuaError> {
    Ok(match arg {
        Arg::Sint(i) => Value::Int(*i),
        Arg::Str(bytes) => lua.new_string(bytes)?,
        _ => Value::Nil,
    })
}

thread_local! {
    /// The argument list of the last call, whose room the next one uses: most keywords cost less than
    /// the allocations would.
    static SPARE: Cell<Vec<Arg>> = const { Cell::new(Vec::new()) };
}

/// The longest string whose buffer is kept for the next call.
const KEPT_STRING: usize = 64;

/// The values from position `first` on, as arguments (`hlua_lua2arg`).
fn given(lua: &Lua, first: usize) -> Vec<Arg> {
    let count = (lua.top() + 1).saturating_sub(first).min(MAX_ARGS);
    if count == 0 {
        return Vec::new();
    }
    let mut args = SPARE.take();
    args.truncate(count);
    args.reserve_exact(count - args.len());
    for (at, value) in (first..first + count).map(|at| lua.arg(at)).enumerate() {
        if at == args.len() {
            args.push(Arg::Empty);
        }
        match value {
            Value::Int(i) => args[at] = Arg::Sint(i),
            Value::Float(f) => {
                args[at] = Arg::Sint(crate::number::float_to_int(f).unwrap_or(0));
            }
            Value::Str(_) => {
                let bytes = lua.bytes(value).unwrap_or_default();
                match &mut args[at] {
                    Arg::Str(kept) => {
                        kept.clear();
                        kept.extend_from_slice(bytes);
                    }
                    slot => *slot = Arg::Str(bytes.to_vec()),
                }
            }
            _ => args[at] = Arg::Sint(0),
        }
    }
    args
}

/// Keeps the list of a call which is over for the next one, and none of what it holds but short strings.
fn reuse(mut args: Vec<Arg>) {
    if args.capacity() == 0 || args.capacity() > MAX_ARGS {
        return;
    }
    for arg in &mut args {
        if !matches!(arg, Arg::Str(text) if text.capacity() <= KEPT_STRING) {
            *arg = Arg::Empty;
        }
    }
    SPARE.set(args);
}

/// What argument 1 has to be, and what it says.
fn check_self(lua: &mut Lua, class: TableRef) -> Result<Fetches, LuaError> {
    let object = lua.arg(1);
    if let Value::Table(table) = object
        && lua.metatable(object) == Some(class)
    {
        let data = lua.raw_get(table, Value::Int(0));
        if let Some(found) = lua.userdata::<Fetches>(data) {
            return Ok(*found);
        }
    }
    Err(lua.arg_error(1, "(null)"))
}

/// A table which stands for the fetches or converters of a stream.
pub(super) fn object(
    lua: &mut Lua,
    class: TableRef,
    as_string: bool,
    response: bool,
    service: bool,
) -> Result<Value, LuaError> {
    let object = lua.create_table(0, 1)?;
    let data = lua.create_userdata(
        Fetches {
            as_string,
            response,
            service,
        },
        0,
    )?;
    lua.raw_set(object, Value::Int(0), data)?;
    lua.set_metatable(Value::Table(object), Some(class));
    Ok(Value::Table(object))
}

/// An error whose text stands alone, without the position of the script.
fn bare_error(lua: &mut Lua, message: &[u8]) -> LuaError {
    match lua.new_string(message) {
        Ok(value) => lua.raise(value),
        Err(error) => error,
    }
}

/// Checks the values given to a keyword as its own check does (`val_args`), and makes of them what the keyword
/// expects. `first` is the position of the first of them.
fn arguments(
    lua: &mut Lua,
    txn: &mut dyn super::Txn,
    (name, spec): (&'static str, Spec),
    check: Option<registry::CheckFn>,
    given: Vec<Arg>,
    first: usize,
) -> Result<Vec<Arg>, LuaError> {
    // Nothing to check and nothing to make up.
    let mut args = if given.is_empty() && spec.min == 0 {
        given
    } else {
        let own = txn.proxy();
        let proxy = Proxy {
            name: own.name,
            defaults: false,
            frontend: own.frontend,
            backend: own.backend,
        };
        registry::args_from_values(spec, given, proxy, txn)
            .map_err(|fault| lua.arg_error(first + fault.at, &fault.message))?
    };
    // C: a map is only loaded while the configuration is read.
    if name == "map" || name.starts_with("map_") {
        return Err(bare_error(
            lua,
            b"error in arguments: map: cannot load map at runtime",
        ));
    }
    if let Some(check) = check {
        let resolve = |_: &[u8]| None;
        let read = |_: &[u8]| Err(std::io::ErrorKind::NotFound.into());
        let mut env = ParseEnv::new(&resolve, &read);
        // `env.own` stays unset: only the names in an expression which is parsed are made up from it, and no
        // check of a keyword parses one.
        env.bufsize = txn.sample().map_or(16384, |c| c.bufsize());
        let mut process = |var: &hap_sample::vars::VarDesc| txn.declare_var(var);
        env.process = Some(&mut process);
        let checked = check(&mut args, &mut env);
        checked.map_err(|e| {
            // C: the message is a string of its functions, which ends at a NUL.
            let e = e.split(|&c| c == 0).next().unwrap_or_default();
            bare_error(lua, &[&b"error in arguments: "[..], e].concat())
        })?;
        if let Some(keyword) = env.unanswered.first() {
            return Err(lua.error_from_host(not_served(keyword)));
        }
    }
    Ok(args)
}

const NO_STREAM: &str = "txn object is used outside of its stream";

fn options(response: bool) -> u32 {
    if response { opt::DIR_RES } else { opt::DIR_REQ }
}

/// The second half of a method of `f`, `sf`, `c` or `sc`, run with the host.
pub struct KeywordCall {
    keyword: Keyword,
    this: Fetches,
    bool_as_integer: bool,
}

#[derive(Clone, Copy)]
enum Keyword {
    Fetch(&'static Fetch),
    Conv(&'static Conv),
}

impl KeywordCall {
    pub(crate) fn run(self, lua: &mut Lua, host: &mut dyn Host) -> Outcome {
        match self.keyword {
            Keyword::Fetch(fetch) => self.fetch(fetch, lua, host),
            Keyword::Conv(conv) => self.conv(conv, lua, host, None),
        }
    }

    fn fetch(&self, fetch: &'static Fetch, lua: &mut Lua, host: &mut dyn Host) -> Outcome {
        let given = given(lua, 2);
        let Some(txn) = host.txn() else {
            return Err(lua.error_from_host(NO_STREAM));
        };
        let args = arguments(lua, txn, (fetch.name, fetch.args), fetch.check, given, 2)?;
        let Some(context) = txn.sample() else {
            return Err(lua.error_from_host(NO_STREAM));
        };
        let mut sample = Sample::new(options(self.this.response));
        let found = match fetch.raw.strip_prefix(LUA_PREFIX.as_bytes()) {
            Some(name) => context.lua_fetch(name, &args, &mut sample),
            None => (fetch.run)(&args, &mut sample, context),
        };
        reuse(args);
        let found = found.then_some(sample.data);
        push_data(lua, found, self.this.as_string, self.bool_as_integer)?;
        Ok(Action::Return(1))
    }

    /// `function` is that of a converter of this state, which runs on top of the running function.
    fn conv(
        &self,
        conv: &'static Conv,
        lua: &mut Lua,
        host: &mut dyn Host,
        function: Option<Value>,
    ) -> Outcome {
        let given = given(lua, 3);
        let mut input = data_of(lua, lua.arg(2));
        let (as_string, bool_as_integer) = (self.this.as_string, self.bool_as_integer);
        let Some(txn) = host.txn() else {
            return Err(lua.error_from_host(NO_STREAM));
        };
        let args = arguments(lua, txn, (conv.name, conv.args), conv.check, given, 3)?;
        let from = input.kind();
        if from.cast_to(conv.input) == hap_sample::Cast::No {
            let message = format!(
                "invalid input argument: cannot cast '{}' to '{}'",
                from.name(),
                conv.input.name()
            );
            return Err(lua.error_from_host(message));
        }
        if !input.convert(conv.input) {
            return Err(lua.error_from_host("error during the input argument casting"));
        }
        if let Some(function) = function {
            lua.push(function)?;
            push_data(lua, Some(input), false, bool_as_integer)?;
            for arg in &args {
                let value = push_arg(lua, arg)?;
                lua.push(value)?;
            }
            return Ok(Action::Call {
                args: 1 + args.len(),
                results: Some(1),
                protect: ProtectedBy::Nothing,
                yieldable: false,
                then: Box::new(move |lua, _| {
                    let value = lua.arg(lua.top());
                    let result = data_of(lua, value);
                    push_data(lua, Some(result), as_string, bool_as_integer)?;
                    Ok(Action::Return(1))
                }),
            });
        }
        let Some(context) = txn.sample() else {
            return Err(lua.error_from_host(NO_STREAM));
        };
        let mut sample = Sample::new(options(self.this.response));
        sample.data = input;
        let done = match conv.raw.strip_prefix(LUA_PREFIX.as_bytes()) {
            Some(name) => context.lua_conv(name, &args, &mut sample),
            None => (conv.run)(&args, &mut sample, context),
        };
        reuse(args);
        push_data(lua, done.then_some(sample.data), as_string, bool_as_integer)?;
        Ok(Action::Return(1))
    }
}

/// What the methods of a state have to know of it.
#[derive(Clone, Copy)]
struct Made {
    class: TableRef,
    /// `core.thread`.
    state: u32,
    bool_as_integer: bool,
}

/// `txn.f:<name>(...)`
fn run_fetch(lua: &mut Lua, data: &Shared, made: Made, fetch: &'static Fetch) -> Outcome {
    let this = check_self(lua, made.class)?;
    let buffers = use_::L6REQ | use_::L6RES | use_::HTTP_ANY;
    if this.service && fetch.use_bits & buffers != 0 {
        let message = format!(
            "the sample-fetch '{}' needs to access data from channel's buffer which is not available \
             in Lua services",
            fetch.name
        );
        return Err(bare_error(lua, message.as_bytes()));
    }
    let own = fetch
        .raw
        .strip_prefix(LUA_PREFIX.as_bytes())
        .filter(|name| {
            let registry = lock(data);
            registry.fetches.iter().any(|f| f.name == *name)
        });
    let Some(name) = own else {
        return Ok(Action::Keyword(KeywordCall {
            keyword: Keyword::Fetch(fetch),
            this,
            bool_as_integer: made.bool_as_integer,
        }));
    };
    Ok(Action::Host(Box::new(move |lua, host| {
        let given = given(lua, 2);
        let Some(txn) = host.txn() else {
            return Err(lua.error_from_host(NO_STREAM));
        };
        arguments(lua, txn, (fetch.name, fetch.args), fetch.check, given, 2)?;
        // C resumes the coroutine which is running, which Lua refuses.
        let message = [
            b"Lua sample-fetch '",
            name,
            format!(
                "': [state-id {}] runtime error: cannot resume non-suspended coroutine.",
                made.state
            )
            .as_bytes(),
        ]
        .concat();
        host.alert(&message);
        push_data(lua, None, this.as_string, made.bool_as_integer)?;
        Ok(Action::Return(1))
    })))
}

/// `txn.c:<name>(value, ...)`
fn run_conv(lua: &mut Lua, data: &Shared, made: Made, conv: &'static Conv) -> Outcome {
    let this = check_self(lua, made.class)?;
    let call = KeywordCall {
        keyword: Keyword::Conv(conv),
        this,
        bool_as_integer: made.bool_as_integer,
    };
    let own = conv
        .raw
        .strip_prefix(LUA_PREFIX.as_bytes())
        .and_then(|name| {
            let registry = lock(data);
            let found = registry.converters.iter().find(|c| c.name == name);
            found.map(|c| lua.deref_ref(&c.function))
        });
    match own {
        None => Ok(Action::Keyword(call)),
        Some(function) => Ok(Action::Host(Box::new(move |lua, host| {
            call.conv(conv, lua, host, Some(function))
        }))),
    }
}

/// A keyword as a method: Lua has no dots, dashes or plus signs in names.
fn method_name(name: &[u8]) -> Vec<u8> {
    let plain = |&c: &u8| {
        if matches!(c, b'.' | b'-' | b'+') {
            b'_'
        } else {
            c
        }
    };
    name.iter().map(plain).collect()
}

/// The metatables of the fetch and converter objects, holding the keywords known when the state is made.
pub(super) fn classes(
    lua: &mut Lua,
    data: &Shared,
    keywords: &Keywords,
) -> Result<(TableRef, TableRef), LuaError> {
    let fetches: Vec<&'static Fetch> = registry::fetches()
        .chain(keywords.fetches().iter().copied())
        .collect();
    let convs: Vec<&'static Conv> = registry::converters()
        .chain(keywords.converters().iter().copied())
        .collect();
    let (state, bool_as_integer) = {
        let data = lock(data);
        (data.state, data.bool_as_integer)
    };
    let made = |class| Made {
        class,
        state,
        bool_as_integer,
    };

    let fetch_class = lua.create_table(0, 1)?;
    let index = lua.create_table(0, fetches.len())?;
    lua.set_field(fetch_class, "__index", Value::Table(index))?;
    for fetch in fetches {
        let data = data.clone();
        let made = made(fetch_class);
        let function =
            lua.create_function(Vec::new(), move |lua| run_fetch(lua, &data, made, fetch))?;
        let key = lua.new_string(method_name(fetch.raw))?;
        lua.raw_set(index, key, function)?;
    }

    let conv_class = lua.create_table(0, 1)?;
    let index = lua.create_table(0, convs.len())?;
    lua.set_field(conv_class, "__index", Value::Table(index))?;
    for conv in convs {
        let data = data.clone();
        let made = made(conv_class);
        let function =
            lua.create_function(Vec::new(), move |lua| run_conv(lua, &data, made, conv))?;
        let key = lua.new_string(method_name(conv.raw))?;
        lua.raw_set(index, key, function)?;
    }
    Ok((fetch_class, conv_class))
}

/// The arguments of a registered fetch: the transaction and the words of the configuration.
pub(super) fn fetch_arguments(
    lua: &mut Lua,
    classes: &txn::Values,
    stream: txn::Stream,
    args: &[Arg],
) -> Result<Vec<Value>, LuaError> {
    let mut values = vec![txn::new(lua, classes, stream)?];
    for arg in args {
        values.push(push_arg(lua, arg)?);
    }
    Ok(values)
}

/// The arguments of a registered converter: the value and the words of the configuration.
pub(super) fn conv_arguments(
    lua: &mut Lua,
    bool_as_integer: bool,
    value: Data,
    args: &[Arg],
) -> Result<Vec<Value>, LuaError> {
    push_data(lua, Some(value), false, bool_as_integer)?;
    let mut values = vec![lua.pop()];
    for arg in args {
        values.push(push_arg(lua, arg)?);
    }
    Ok(values)
}
