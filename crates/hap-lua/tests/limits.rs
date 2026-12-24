//! What the libraries owe the host: the memory limit, the instruction count, preemption, libraries opened one by one
//! and no access to anything without a `System`.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hap_lua::{Hook, Library, Lua, Resume, Value};

/// Runs a script that returns one string.
fn run(lua: &mut Lua, source: &str) -> String {
    let function = lua.load(source.as_bytes(), b"=t").unwrap();
    let values = match lua.call(function, &[]) {
        Ok(values) => values,
        Err(e) => return lua.bytes(e.value).map_or_else(String::new, lossy),
    };
    lua.bytes(values[0]).map_or_else(String::new, lossy)
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn with_libraries() -> Lua {
    let mut lua = Lua::new();
    lua.open_all().unwrap();
    lua
}

#[test]
fn builders_stop_at_the_memory_limit() {
    // As liblua answers with an allocator that stops at the same size.
    let cases = [
        "return ('x'):rep(2000000000)",
        "return ('x'):rep(600000)",
        "local t = {} for i = 1, 1000 do t[i] = ('y'):rep(10000) end return table.concat(t)",
        "local s = ('y'):rep(10000) \
         return table.concat(setmetatable({}, {__index = function() return s end}), '', 1, 1000)",
        "local s = ('y'):rep(100000) return string.format(('%s'):rep(10), s, s, s, s, s, s, s, s, s, s)",
        "return string.pack('c2000000000', 'a')",
        "local s = ('y'):rep(10000) return (s:gsub('y', s))",
        "local s = ('y'):rep(10000) return (s:gsub('y', function() return s end))",
        "local s = ('y'):rep(10000) return (s:gsub('y', {y = s}))",
        "return ('y'):rep(400000):reverse()",
    ];
    for source in cases {
        let mut lua = with_libraries();
        lua.set_memory_limit(1_000_000);
        assert_eq!(run(&mut lua, source), "not enough memory", "{source}");
        assert!(lua.memory_used() <= 1_000_000);
    }
}

#[test]
fn library_work_brings_the_hook_sooner() {
    let count = |source: &str| {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut lua = with_libraries();
        let seen = calls.clone();
        lua.set_hook(1000, move |_| {
            seen.fetch_add(1, Ordering::Relaxed);
            Hook::Continue
        });
        run(&mut lua, source);
        calls.load(Ordering::Relaxed)
    };
    // A handful of instructions each; the work is all inside the library.
    let heavy = [
        "local a = ('a'):rep(10000000) a = a a = a return ''",
        "local a = ('a'):rep(300) a:find('.-.-b') a = a return ''",
        "local t = {} table.move(t, 1, 100000, 2) t = t return ''",
    ];
    for source in heavy {
        assert!(count(source) > 0, "{source}");
    }
    assert_eq!(count("return ('a'):rep(10)"), 0);
}

#[test]
fn a_script_is_not_suspended_inside_a_library_call() {
    let mut lua = with_libraries();
    lua.set_hook(10, |_| Hook::Yield);
    let source = "local inside = 0 \
                  local t = {} for i = 1, 50 do t[i] = 50 - i end \
                  table.sort(t, function(a, b) for i = 1, 20 do inside = inside + 1 end return a < b end) \
                  return (('abc'):gsub('.', function(c) for i = 1, 100 do end return c end)) .. t[1]";
    let function = lua.load(source.as_bytes(), b"=t").unwrap();
    let thread = lua.create_thread(function).unwrap();
    lua.create_ref(Value::Thread(thread)).unwrap();
    let mut preempted = 0;
    let values = loop {
        match lua.resume(thread, &[]) {
            Resume::Preempted => preempted += 1,
            Resume::Done(values) => break values,
            other => panic!("{other:?}"),
        }
    };
    assert!(preempted > 0);
    assert_eq!(lua.bytes(values[0]), Some(&b"abc0"[..]));
}

#[test]
fn libraries_open_one_by_one() {
    for library in Library::ALL {
        let mut lua = Lua::new();
        lua.open(library).unwrap();
        for other in Library::ALL {
            let present = !lua.global(other.name()).unwrap().is_nil();
            assert_eq!(present, other == library, "{library:?} {other:?}");
        }
    }
    // Strings have methods only with the string library.
    let mut lua = Lua::new();
    let message = run(&mut lua, "return ('x'):len()");
    assert_eq!(
        message,
        "t:1: attempt to index a string value (constant 'x')"
    );
}

#[test]
fn nothing_outside_without_a_system() {
    let mut lua = with_libraries();
    let source = "local f, e, n = io.open('/nonexistent/hap-lua') \
                  local found = pcall(require, 'x') \
                  return table.concat({tostring(f), e, n, tostring(found), tostring(os.getenv('HOME'))}, '|')";
    assert_eq!(
        run(&mut lua, source),
        "nil|/nonexistent/hap-lua: Function not implemented|38|false|nil"
    );
}

#[test]
fn c_modules_answer_as_without_dynamic_loading() {
    let mut lua = with_libraries();
    let source =
        "local a, b, c = package.loadlib('x', 'y') return tostring(a) .. '|' .. b .. '|' .. c";
    assert_eq!(
        run(&mut lua, source),
        "nil|dynamic libraries not enabled; check your Lua installation|absent"
    );
}
