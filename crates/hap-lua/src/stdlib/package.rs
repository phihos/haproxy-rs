//! `package` and `require` (`loadlib.c`). C modules cannot be loaded: everything answers as a Lua built without
//! dynamic loading does, though `package.cpath` is searched.

use std::sync::Arc;

use super::load::load_file;
use super::task::{self, Request, Task};
use super::{LibFn, register};
use crate::error::LuaError;
use crate::value::{TableRef, Type, Value};
use crate::vm::{Action, Lua};

type Outcome = Result<Action, LuaError>;

const PATH_DEFAULT: &[u8] = b"/usr/local/share/lua/5.4/?.lua;/usr/local/share/lua/5.4/?/init.lua;\
/usr/local/lib/lua/5.4/?.lua;/usr/local/lib/lua/5.4/?/init.lua;/usr/share/lua/5.4/?.lua;\
/usr/share/lua/5.4/?/init.lua;./?.lua;./?/init.lua";
const CPATH_DEFAULT: &[u8] = b"/usr/local/lib/lua/5.4/?.so;/usr/lib/x86_64-linux-gnu/lua/5.4/?.so;\
/usr/lib/lua/5.4/?.so;/usr/local/lib/lua/5.4/loadall.so;./?.so";
const NO_DYNAMIC: &str = "dynamic libraries not enabled; check your Lua installation";

fn replace(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.first().copied() {
        match rest.strip_prefix(from) {
            Some(tail) if !from.is_empty() => {
                out.extend_from_slice(to);
                rest = tail;
            }
            _ => {
                out.push(c);
                rest = &rest[1..];
            }
        }
    }
    out
}

fn c_bytes(s: &[u8]) -> &[u8] {
    s.split(|&c| c == 0).next().unwrap_or_default()
}

/// The first readable file of `path` for `name`, or the message listing what was tried (`searchpath`).
fn search(
    lua: &mut Lua,
    name: &[u8],
    path: &[u8],
    separator: &[u8],
    directory: &[u8],
) -> Result<Result<Vec<u8>, Vec<u8>>, LuaError> {
    let name = if !separator.is_empty() {
        replace(name, separator, directory)
    } else {
        name.to_vec()
    };
    // The replacements must fit like any string.
    let marks = path.iter().filter(|&&c| c == b'?').count();
    let needed = path.len().saturating_add(marks.saturating_mul(name.len()));
    if needed > i32::MAX as usize {
        return Err(lua.error_from_host("resulting string too large"));
    }
    lua.make_room(needed, &[])?;
    let expanded = replace(path, b"?", &name);
    lua.work_bytes(expanded.len());
    let mut message = Vec::new();
    for file in expanded.split(|&c| c == b';') {
        lua.work(64);
        if let Ok(open) = lua.system().open(file, b"r") {
            let _ = open.close();
            return Ok(Ok(file.to_vec()));
        }
        if message.len() + file.len() > lua.heap.room() {
            return Err(lua.memory_error());
        }
        message.extend_from_slice(if message.is_empty() {
            b"no file '"
        } else {
            b"\n\tno file '"
        });
        message.extend_from_slice(file);
        message.push(b'\'');
    }
    Ok(Err(message))
}

fn searchpath(lua: &mut Lua) -> Outcome {
    let name = lua.check_bytes(1)?;
    let path = lua.check_bytes(2)?;
    let separator = lua.opt_bytes(3, b".")?;
    let directory = lua.opt_bytes(4, b"/")?;
    let found = search(
        lua,
        c_bytes(&name),
        c_bytes(&path),
        c_bytes(&separator),
        c_bytes(&directory),
    )?;
    match found {
        Ok(file) => {
            let file = lua.intern_collecting(&file)?;
            lua.push(file)?;
            Ok(Action::Return(1))
        }
        Err(message) => {
            lua.push(Value::Nil)?;
            let message = lua.intern_collecting(&message)?;
            lua.push(message)?;
            Ok(Action::Return(2))
        }
    }
}

/// `package.loadlib`: there is nothing to load with.
fn loadlib(lua: &mut Lua) -> Outcome {
    lua.check_bytes(1)?;
    lua.check_bytes(2)?;
    lua.push(Value::Nil)?;
    let message = lua.new_string(NO_DYNAMIC)?;
    lua.push(message)?;
    let place = lua.new_string("absent")?;
    lua.push(place)?;
    Ok(Action::Return(3))
}

/// Upvalue 1 is the `package` table. Its field `name` must be a string.
fn path_field(lua: &mut Lua, name: &str) -> Result<Arc<[u8]>, LuaError> {
    let package = match lua.upvalue(1) {
        Value::Table(t) => t,
        _ => return Err(lua.error_from_host("no 'package' table")),
    };
    let value = lua.get_field(package, name)?;
    match lua.string_like(value) {
        Some(s) => Ok(Arc::from(c_bytes(&s))),
        None => Err(lua.error_from_host(format!("'package.{name}' must be a string"))),
    }
}

/// The module's file on `package.<field>`; pushes the message when there is none.
fn find_file(lua: &mut Lua, name: &[u8], field: &str) -> Result<Option<Vec<u8>>, LuaError> {
    let path = path_field(lua, field)?;
    match search(lua, name, &path, b".", b"/")? {
        Ok(file) => Ok(Some(file)),
        Err(message) => {
            let message = lua.intern_collecting(&message)?;
            lua.push(message)?;
            Ok(None)
        }
    }
}

fn load_error(lua: &mut Lua, file: &[u8], reason: &[u8]) -> LuaError {
    let name = lua.arg(1);
    let name = lua.string_like(name).map(|s| s.into_owned());
    let mut message = b"error loading module '".to_vec();
    message.extend_from_slice(c_bytes(&name.unwrap_or_default()));
    message.extend_from_slice(b"' from file '");
    message.extend_from_slice(file);
    message.extend_from_slice(b"':\n\t");
    message.extend_from_slice(c_bytes(reason));
    lua.error_from_host(message)
}

fn module_name(lua: &mut Lua) -> Result<Vec<u8>, LuaError> {
    let name = lua.check_bytes(1)?;
    Ok(c_bytes(&name).to_vec())
}

fn search_preload(lua: &mut Lua) -> Outcome {
    let name = module_name(lua)?;
    let registry = lua.registry;
    let preload = lua.get_field(registry, "_PRELOAD")?;
    let key = lua.intern_collecting(&name)?;
    let loader = match preload {
        Value::Table(t) => lua.raw_get(t, key),
        _ => Value::Nil,
    };
    if loader.is_nil() {
        let message = [b"no field package.preload['", &name[..], b"']"].concat();
        let message = lua.intern_collecting(&message)?;
        lua.push(message)?;
        return Ok(Action::Return(1));
    }
    lua.push(loader)?;
    let data = lua.new_string(":preload:")?;
    lua.push(data)?;
    Ok(Action::Return(2))
}

fn search_lua(lua: &mut Lua) -> Outcome {
    let name = module_name(lua)?;
    let Some(file) = find_file(lua, &name, "path")? else {
        return Ok(Action::Return(1));
    };
    match load_file(lua, Some(&file), b"bt", None)? {
        Ok(function) => {
            lua.push(function)?;
            let file = lua.intern_collecting(&file)?;
            lua.push(file)?;
            Ok(Action::Return(2))
        }
        Err(message) => {
            let reason = lua.string_like(message).map(|s| s.into_owned());
            Err(load_error(lua, &file, &reason.unwrap_or_default()))
        }
    }
}

fn search_c(lua: &mut Lua) -> Outcome {
    let name = module_name(lua)?;
    match find_file(lua, &name, "cpath")? {
        Some(file) => Err(load_error(lua, &file, NO_DYNAMIC.as_bytes())),
        None => Ok(Action::Return(1)),
    }
}

/// The library of the root of `a.b.c`.
fn search_c_root(lua: &mut Lua) -> Outcome {
    let name = module_name(lua)?;
    let Some(dot) = name.iter().position(|&c| c == b'.') else {
        return Ok(Action::Return(0));
    };
    match find_file(lua, &name[..dot], "cpath")? {
        Some(file) => Err(load_error(lua, &file, NO_DYNAMIC.as_bytes())),
        None => Ok(Action::Return(1)),
    }
}

enum Step {
    Loaded,
    Search,
    Searched,
    Run,
    Done,
}

/// `require`. The stack is: name, then `package.searchers`.
struct Require {
    step: Step,
    loaded: TableRef,
    next: i64,
    /// What the searchers said.
    message: Vec<u8>,
}

const SEARCHERS: usize = 2;

impl Task for Require {
    fn step(&mut self, lua: &mut Lua, answer: Value) -> Result<Request, LuaError> {
        let name = lua.arg(1);
        loop {
            match self.step {
                Step::Loaded => {
                    if answer.truthy() {
                        lua.push(answer)?;
                        return Ok(Request::Done(1));
                    }
                    let package = lua.upvalue(1);
                    let Value::Table(package) = package else {
                        return Ok(Request::Done(0));
                    };
                    let searchers = lua.get_field(package, "searchers")?;
                    if searchers.type_of() != Type::Table {
                        return Err(lua.error_from_host("'package.searchers' must be a table"));
                    }
                    lua.set_top(1)?;
                    lua.push(searchers)?;
                    self.step = Step::Search;
                }
                Step::Search => {
                    let Value::Table(searchers) = lua.arg(SEARCHERS) else {
                        return Ok(Request::Done(0));
                    };
                    self.next += 1;
                    let searcher = lua.raw_get(searchers, Value::Int(self.next));
                    if searcher.is_nil() {
                        let text = lua.string_like(name).map(|s| s.into_owned());
                        let mut message = b"module '".to_vec();
                        message.extend_from_slice(c_bytes(&text.unwrap_or_default()));
                        message.extend_from_slice(b"' not found:");
                        message.extend_from_slice(c_bytes(&self.message));
                        return Err(lua.error_from_host(message));
                    }
                    lua.work(16);
                    lua.push(searcher)?;
                    lua.push(name)?;
                    self.step = Step::Searched;
                    return Ok(Request::CallFor {
                        args: 1,
                        results: 2,
                    });
                }
                Step::Searched => {
                    let loader = lua.arg(lua.top() - 1);
                    let data = lua.arg(lua.top());
                    if loader.is_function() {
                        // Keep the data below the call.
                        lua.set_top(lua.top() - 2)?;
                        lua.push(data)?;
                        lua.push(loader)?;
                        lua.push(name)?;
                        lua.push(data)?;
                        self.step = Step::Run;
                        return Ok(Request::Call { args: 2 });
                    }
                    if let Some(said) = lua.string_like(loader) {
                        if self.message.len() + said.len() > lua.heap.room() {
                            return Err(lua.memory_error());
                        }
                        let said = said.into_owned();
                        self.message.extend_from_slice(b"\n\t");
                        self.message.extend_from_slice(&said);
                    }
                    lua.set_top(lua.top() - 2)?;
                    self.step = Step::Search;
                }
                Step::Run => {
                    let loaded = self.loaded;
                    if !answer.is_nil() {
                        lua.raw_set(loaded, name, answer)?;
                    }
                    let mut value = lua.raw_get(loaded, name);
                    if value.is_nil() {
                        value = Value::Bool(true);
                        lua.raw_set(loaded, name, value)?;
                    }
                    // The data stays on top, the value goes below it.
                    lua.insert_below(1, value)?;
                    self.step = Step::Done;
                    return Ok(Request::Done(2));
                }
                Step::Done => return Ok(Request::Done(0)),
            }
        }
    }
}

/// Upvalue 1 is the `package` table.
fn require(lua: &mut Lua) -> Outcome {
    lua.check_bytes(1)?;
    lua.set_top(1)?;
    let loaded = lua.loaded;
    let value = lua.raw_get(loaded, lua.arg(1));
    if value.truthy() {
        lua.push(value)?;
        return Ok(Action::Return(1));
    }
    task::run(
        lua,
        Require {
            step: Step::Loaded,
            loaded,
            next: 0,
            message: Vec::new(),
        },
    )
}

/// `package.path` from the environment, with `;;` standing for the default.
fn path_from_environment(lua: &mut Lua, variable: &str, default: &[u8]) -> Vec<u8> {
    let versioned = format!("{variable}_5_4");
    let value = lua
        .system()
        .getenv(versioned.as_bytes())
        .or_else(|| lua.system().getenv(variable.as_bytes()));
    let Some(path) = value else {
        return default.to_vec();
    };
    let Some(mark) = path.windows(2).position(|w| w == b";;") else {
        return path;
    };
    let mut out = Vec::new();
    if mark > 0 {
        out.extend_from_slice(&path[..mark]);
        out.push(b';');
    }
    out.extend_from_slice(default);
    if mark + 2 < path.len() {
        out.push(b';');
        out.extend_from_slice(&path[mark + 2..]);
    }
    out
}

pub(crate) fn open(lua: &mut Lua) -> Result<(), LuaError> {
    let package = register(
        lua,
        "package",
        &[("loadlib", loadlib as LibFn), ("searchpath", searchpath)],
    )?;
    let searchers = lua.create_table(4, 0)?;
    lua.set_field(package, "searchers", Value::Table(searchers))?;
    let functions: [LibFn; 4] = [search_preload, search_lua, search_c, search_c_root];
    for (i, f) in (1..).zip(functions) {
        let searcher = lua.create_function(vec![Value::Table(package)], f)?;
        lua.raw_set(searchers, Value::Int(i), searcher)?;
    }
    for (field, variable, default) in [
        ("path", "LUA_PATH", PATH_DEFAULT),
        ("cpath", "LUA_CPATH", CPATH_DEFAULT),
    ] {
        let path = path_from_environment(lua, variable, default);
        let path = lua.new_string(path)?;
        lua.set_field(package, field, path)?;
    }
    let config = lua.new_string("/\n;\n?\n!\n-\n")?;
    lua.set_field(package, "config", config)?;
    let loaded = lua.loaded;
    lua.set_field(package, "loaded", Value::Table(loaded))?;
    let registry = lua.registry;
    let preload = lua.get_field(registry, "_PRELOAD")?;
    lua.set_field(package, "preload", preload)?;
    let require = lua.create_function(vec![Value::Table(package)], require)?;
    lua.set_global("require", require)
}
