//! Runs one script as `.claude/skills/compare-with-liblua/scripts/liblua.py run` runs it with liblua:
//! `lua-run FILE [LIMIT]`, the limit in bytes being `tune.lua.maxmem`.

#[path = "../tests/common/host.rs"]
mod host;

use std::io::Write as _;

use hap_lua::{ErrorKind, Hook, Lua, LuaError, Resume, Value};

fn message(lua: &Lua, error: LuaError) -> Vec<u8> {
    match error.value {
        Value::Str(_) => lua.bytes(error.value).unwrap_or_default().to_vec(),
        Value::Int(i) => i.to_string().into_bytes(),
        Value::Float(f) => hap_lua::float_to_string(f).into_bytes(),
        v => format!("(error object is a {} value)", v.type_name()).into_bytes(),
    }
}

fn say(text: &[u8]) {
    let mut out = std::io::stdout().lock();
    // A closed pipe is not worth reporting.
    let _ = out.write_all(text);
}

/// `LUA_RUN_SLICE=N`: preempted every `N` instructions as haproxy does, printing the global `p`
/// after each time (`scripts/slices.py` of compare-with-liblua).
fn slices(lua: &mut Lua, source: &[u8], count: u64) -> Result<(), LuaError> {
    let function = lua.load(source, b"=case")?;
    let thread = lua.create_thread(function)?;
    lua.create_ref(Value::Thread(thread))?;
    for _ in 0..2000 {
        lua.set_hook(
            count,
            |yieldable| {
                if yieldable { Hook::Yield } else { Hook::Trap }
            },
        );
        let status = match lua.resume(thread, &[]) {
            Resume::Preempted => {
                let globals = lua.globals();
                let p = lua.get_field(globals, "p")?;
                let p = lua.to_number(p).unwrap_or(Value::Int(0));
                if let Value::Int(p) = p {
                    say(format!("{p}\n").as_bytes());
                }
                continue;
            }
            Resume::Done(_) => 0,
            Resume::Yielded(_) => 1,
            Resume::Error(_) => 2,
        };
        say(format!("end {status}\n").as_bytes());
        break;
    }
    Ok(())
}

fn main() {
    let Some(path) = std::env::args_os().nth(1) else {
        eprintln!("usage: lua-run FILE [LIMIT]");
        std::process::exit(2);
    };
    let source = match std::fs::read(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{path:?}: {e}");
            std::process::exit(2);
        }
    };
    let mut lua = Lua::new();
    lua.set_print(say);
    let out = std::sync::Arc::new(std::sync::Mutex::new(std::io::stdout()));
    lua.set_system(host::Host::new(out));
    if let Err(e) = lua.open_all() {
        say(&message(&lua, e));
        return;
    }
    let limit = std::env::args().nth(2).and_then(|l| l.parse().ok());
    lua.set_memory_limit(limit.unwrap_or(256 << 20));
    if let Some(count) = std::env::var("LUA_RUN_SLICE")
        .ok()
        .and_then(|n| n.parse().ok())
    {
        if let Err(e) = slices(&mut lua, &source, count) {
            say(&message(&lua, e));
        }
        return;
    }
    // Stop scripts that loop.
    let mut left = 2000;
    lua.set_hook(100_000, move |_| {
        left -= 1;
        if left == 0 {
            say(b"instruction limit\n");
            std::process::exit(0);
        }
        Hook::Continue
    });
    let end = match lua.load(&source, b"=case") {
        Err(e) => Some([b"syntax: ".to_vec(), message(&lua, e)].concat()),
        Ok(function) => match lua.create_thread(function) {
            Err(e) => Some(message(&lua, e)),
            Ok(thread) => {
                if let Err(e) = lua.create_ref(Value::Thread(thread)) {
                    say(&message(&lua, e));
                }
                match lua.resume(thread, &[]) {
                    Resume::Done(_) | Resume::Preempted => None,
                    Resume::Yielded(values) => {
                        Some(format!("yielded {}", values.len()).into_bytes())
                    }
                    Resume::Error(e) => {
                        let status = match e.kind {
                            ErrorKind::Runtime | ErrorKind::Panic => 2,
                            ErrorKind::Syntax => 3,
                            ErrorKind::Memory => 4,
                            ErrorKind::Handler => 5,
                        };
                        let head = format!("error {status}: ").into_bytes();
                        Some([head, message(&lua, e)].concat())
                    }
                }
            }
        },
    };
    if let Some(end) = end {
        say(&[&end[..], b"\n"].concat());
    }
}
