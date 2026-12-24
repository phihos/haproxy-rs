//! Loading code from files (`luaL_loadfilex`), and the base functions `dofile` and `loadfile`.

use crate::error::LuaError;
use crate::system::SysError;
use crate::value::Value;
use crate::vm::{Action, CallStatus, Lua, ProtectedBy};

type Outcome = Result<Action, LuaError>;

/// The whole of a file, which must fit under the memory limit.
fn contents(lua: &mut Lua, name: Option<&[u8]>) -> Result<Vec<u8>, (&'static str, SysError)> {
    let mut file = match name {
        Some(name) => lua.system().open(name, b"r").map_err(|e| ("open", e))?,
        None => lua
            .system()
            .standard(0)
            .ok_or_else(|| ("open", SysError::unsupported()))?,
    };
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = file.read(&mut chunk).map_err(|e| ("read", e))?;
        if n == 0 {
            return Ok(data);
        }
        if data.len() + n > lua.heap.room() {
            return Err(("read", SysError::new(12, "Cannot allocate memory")));
        }
        data.extend_from_slice(&chunk[..n]);
    }
}

/// Compiles a file, or standard input without a name. The function or the message is left as `Err`/`Ok` value.
pub(super) fn load_file(
    lua: &mut Lua,
    name: Option<&[u8]>,
    mode: &[u8],
    env: Option<Value>,
) -> Result<Result<Value, Value>, LuaError> {
    let chunk = match name {
        Some(name) => [b"@", name].concat(),
        None => b"=stdin".to_vec(),
    };
    let data = match contents(lua, name) {
        Ok(data) => data,
        Err((what, error)) => {
            let mut message = format!("cannot {what} ").into_bytes();
            message.extend_from_slice(&chunk[1..]);
            message.extend_from_slice(format!(": {}", error.message).as_bytes());
            return lua.new_string(message).map(Err);
        }
    };
    let text = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&data);
    let text = match text.first() {
        // The newline stays, so that lines keep their numbers.
        Some(b'#') => {
            let end = text.iter().position(|&c| c == b'\n');
            end.map_or(&b""[..], |end| &text[end..])
        }
        _ => text,
    };
    let binary = text.first() == Some(&0x1b);
    let kind = if binary { "binary" } else { "text" };
    if !mode.contains(&kind.as_bytes()[0]) {
        let mode = String::from_utf8_lossy(mode);
        let message = format!("attempt to load a {kind} chunk (mode is '{mode}')");
        return lua.new_string(message).map(Err);
    }
    if binary {
        let chunk = crate::compiler::chunk_id(&chunk);
        let message = format!("{chunk}: binary chunks are not supported");
        return lua.new_string(message).map(Err);
    }
    let env = env.unwrap_or(Value::Table(lua.globals()));
    match lua.load_with_env(text, &chunk, env) {
        Ok(function) => Ok(Ok(function)),
        Err(error) => Ok(Err(error.value)),
    }
}

fn file_name(lua: &mut Lua) -> Result<Option<Vec<u8>>, LuaError> {
    if lua.arg(1).is_nil() {
        return Ok(None);
    }
    let name = lua.check_bytes(1)?;
    Ok(Some(
        name.split(|&c| c == 0).next().unwrap_or_default().to_vec(),
    ))
}

pub(super) fn loadfile(lua: &mut Lua) -> Outcome {
    let name = file_name(lua)?;
    let mode = lua.opt_bytes(2, b"bt")?;
    let env = (lua.top() >= 3).then(|| lua.arg(3));
    match load_file(lua, name.as_deref(), &mode, env)? {
        Ok(function) => {
            lua.push(function)?;
            Ok(Action::Return(1))
        }
        Err(message) => {
            lua.push(Value::Nil)?;
            lua.push(message)?;
            Ok(Action::Return(2))
        }
    }
}

pub(super) fn dofile(lua: &mut Lua) -> Outcome {
    let name = file_name(lua)?;
    lua.set_top(1)?;
    match load_file(lua, name.as_deref(), b"bt", None)? {
        Err(message) => Err(lua.raise(message)),
        Ok(function) => {
            lua.push(function)?;
            Ok(Action::Call {
                args: 0,
                results: None,
                protect: ProtectedBy::Nothing,
                yieldable: true,
                then: Box::new(|lua, status| {
                    let n = match status {
                        CallStatus::Ok(n) => n,
                        _ => lua.top() - 1,
                    };
                    Ok(Action::Return(n))
                }),
            })
        }
    }
}
