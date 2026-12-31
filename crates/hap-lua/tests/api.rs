//! What a host sees: functions that yield, the instruction hook, the memory limit, tracebacks.
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use hap_lua::{
    Action, CallStatus, ErrorKind, FrameType, Hook, Lua, LuaError, Resume, ThreadRef, Value,
};

fn thread_of(lua: &mut Lua, source: &str) -> ThreadRef {
    let function = lua.load(source.as_bytes(), b"=host").unwrap();
    let thread = lua.create_thread(function).unwrap();
    lua.create_ref(Value::Thread(thread)).unwrap();
    thread
}

fn text(lua: &Lua, value: Value) -> String {
    String::from_utf8_lossy(lua.bytes(value).unwrap_or_default()).into_owned()
}

fn run(lua: &mut Lua, source: &str) -> Result<Vec<Value>, String> {
    let function = lua.load(source.as_bytes(), b"=host").unwrap();
    lua.call(function, &[])
        .map_err(|e: LuaError| text(lua, e.value))
}

fn global_function(
    lua: &mut Lua,
    name: &str,
    f: impl Fn(&mut Lua) -> Result<Action, LuaError> + Send + Sync + 'static,
) {
    let function = lua.create_function(Vec::new(), f).unwrap();
    lua.set_global(name, function).unwrap();
}

/// A host function that waits for two wakeups, keeping its count on the Lua stack.
fn wait(lua: &mut Lua) -> Result<Action, LuaError> {
    lua.push(Value::Int(1))?;
    Ok(Action::Yield {
        values: 1,
        then: Some(Box::new(|lua, status| {
            assert_eq!(status, CallStatus::Resumed(1));
            let first = lua.pop();
            lua.push(Value::Int(2))?;
            Ok(Action::Yield {
                values: 1,
                then: Some(Box::new(move |lua, _| {
                    let second = lua.pop();
                    let Value::Int(n) = first else { unreachable!() };
                    let Value::Int(m) = second else {
                        unreachable!()
                    };
                    lua.push(Value::Int(n * 10 + m))?;
                    Ok(Action::Return(1))
                })),
            })
        })),
    })
}

#[test]
fn a_state_can_move_between_threads() {
    fn assert_send<T: Send>() {}
    assert_send::<Lua>();
}

#[test]
fn host_functions_yield_from_anywhere() {
    let mut lua = Lua::new();
    global_function(&mut lua, "wait", wait);
    let thread = thread_of(
        &mut lua,
        "local t = setmetatable({}, {__index = function() return wait() end})
         for x in function() return wait() end do
           local ok, v = pcall(function() return t.field end)
           return x, ok, v
         end",
    );
    let mut yields = Vec::new();
    let mut outcome = lua.resume(thread, &[]);
    let mut answer = 0;
    while let Resume::Yielded(values) = &outcome {
        yields.push(values[0]);
        answer += 1;
        outcome = lua.resume(thread, &[Value::Int(answer)]);
    }
    assert_eq!(yields, [1, 2, 1, 2].map(Value::Int));
    assert_eq!(
        outcome,
        Resume::Done(vec![Value::Int(12), Value::Bool(true), Value::Int(34)])
    );
}

/// `debug.sethook` without a mask takes the hook from the thread it is called on, the host's too; the
/// others keep the host's.
#[test]
fn a_removed_hook_leaves_the_host_its_hook_elsewhere() {
    let mut lua = Lua::new();
    lua.open_all().unwrap();
    let ticks = Arc::new(Mutex::new(0));
    let counter = ticks.clone();
    lua.set_hook(100, move |_| {
        *counter.lock().unwrap() += 1;
        Hook::Continue
    });
    global_function(&mut lua, "ticks", {
        let ticks = ticks.clone();
        move |lua: &mut Lua| {
            lua.push(Value::Int(*ticks.lock().unwrap()))?;
            Ok(Action::Return(1))
        }
    });
    let thread = thread_of(
        &mut lua,
        "local function spin() local x = 0 for i = 1, 10000 do x = x + math.abs(i) end end
         local function counted() local before = ticks() spin() return ticks() - before end
         local c = coroutine.wrap(function()
           debug.sethook()
           while true do coroutine.yield(counted()) end
         end)
         local a, b = c(), counted()
         local d = c()
         debug.sethook()
         local inner = coroutine.wrap(function() return counted() end)
         return a, b > 100, d, counted(), inner()",
    );
    // The coroutine made under no hook has none either.
    let outcome = lua.resume(thread, &[]);
    if let Resume::Error(e) = &outcome {
        panic!("{}", text(&lua, e.value));
    }
    assert_eq!(
        outcome,
        Resume::Done(vec![
            Value::Int(0),
            Value::Bool(true),
            Value::Int(0),
            Value::Int(0),
            Value::Int(0),
        ])
    );
    // Another thread has the host's as before.
    let other = thread_of(&mut lua, "for i = 1, 10000 do end");
    let before = *ticks.lock().unwrap();
    assert_eq!(lua.resume(other, &[]), Resume::Done(vec![]));
    assert!(*ticks.lock().unwrap() > before + 50);
}

#[test]
fn a_call_from_the_host_cannot_yield() {
    let mut lua = Lua::new();
    global_function(&mut lua, "wait", wait);
    assert_eq!(
        run(&mut lua, "wait()"),
        Err("attempt to yield from outside a coroutine".to_string())
    );
}

#[test]
fn the_hook_preempts_and_aborts() {
    let mut lua = Lua::new();
    let ticks = Arc::new(Mutex::new(0));
    let counter = ticks.clone();
    lua.set_hook(100, move |yieldable| {
        assert!(yieldable);
        *counter.lock().unwrap() += 1;
        Hook::Yield
    });
    let thread = thread_of(
        &mut lua,
        "local n = 0 for i = 1, 1000 do n = n + i end return n",
    );
    let mut outcome = lua.resume(thread, &[]);
    while outcome == Resume::Preempted {
        outcome = lua.resume(thread, &[]);
    }
    assert_eq!(outcome, Resume::Done(vec![Value::Int(500500)]));
    assert!(*ticks.lock().unwrap() > 5);

    // Inside another coroutine the thread cannot yield to the host.
    let cannot = Arc::new(Mutex::new(false));
    let seen = cannot.clone();
    lua.set_hook(10, move |yieldable| {
        if yieldable {
            Hook::Continue
        } else {
            *seen.lock().unwrap() = true;
            Hook::Yield
        }
    });
    let thread = thread_of(
        &mut lua,
        "return coroutine.wrap(function() for i = 1, 100 do end return 1 end)()",
    );
    assert_eq!(lua.resume(thread, &[]), Resume::Done(vec![Value::Int(1)]));
    assert!(*cannot.lock().unwrap());

    lua.set_hook(1000, |_| Hook::Abort(b"execution timeout".to_vec()));
    let thread = thread_of(&mut lua, "while true do end");
    let Resume::Error(e) = lua.resume(thread, &[]) else {
        panic!("not aborted");
    };
    assert_eq!(text(&lua, e.value), "execution timeout");
    assert_eq!(e.kind, ErrorKind::Runtime);
}

#[test]
fn the_memory_limit_is_an_error_scripts_can_catch() {
    let mut lua = Lua::new();
    lua.set_memory_limit(2 * 1024 * 1024);
    for source in [
        "local t = {} while true do t[#t + 1] = {} end",
        "local s = 'x' while true do s = s .. s end",
        "local t = {} for i = 1, 1e8 do t[i] = i end",
        "local t = {} for i = 1, 1e8 do t['k' .. i] = i end",
        "local t = {} while true do local n = #t t[n + 1] = function() return n end end",
        "local t = {} while true do t[#t + 1] = coroutine.create(print) end",
    ] {
        assert_eq!(
            run(&mut lua, source),
            Err("not enough memory".to_string()),
            "{source}"
        );
    }
    // Garbage does not count against the limit.
    let kept = "for i = 1, 200000 do local t = {i, tostring(i), function() return i end} end
                local s = '' for i = 1, 3000 do s = s .. 'x' end return #s";
    assert_eq!(run(&mut lua, kept), Ok(vec![Value::Int(3000)]));
    let caught = "local ok, e = pcall(function() local s = 'x' while true do s = s .. s end end)
                  return ok, e";
    let values = run(&mut lua, caught).unwrap();
    assert_eq!(values[0], Value::Bool(false));
    assert_eq!(text(&lua, values[1]), "not enough memory");
}

#[test]
fn deep_recursion_is_an_error() {
    let mut lua = Lua::new();
    let message = run(&mut lua, "local function f() return 1 + f() end return f()").unwrap_err();
    assert_eq!(message, "host:1: stack overflow");
    assert_eq!(
        run(
            &mut lua,
            "local t = setmetatable({}, {}) getmetatable(t).__call = t t()"
        ),
        Err("host:1: stack overflow".to_string())
    );
}

#[test]
fn files_are_read_as_lua_reads_them() {
    let mut lua = Lua::new();
    let f = lua
        .load_file(b"\xef\xbb\xbf#!/usr/bin/lua\nerror('x')", b"@f.lua")
        .unwrap();
    let e = lua.call(f, &[]).unwrap_err();
    assert_eq!(text(&lua, e.value), "f.lua:2: x");
}

#[test]
fn a_dead_coroutine_keeps_its_frames() {
    let mut lua = Lua::new();
    let thread = thread_of(
        &mut lua,
        "local t = {}\nfunction t.inner() error('x') end\nfunction outer() t.inner() end\nouter()",
    );
    assert!(matches!(lua.resume(thread, &[]), Resume::Error(_)));
    let frames = lua.traceback(thread);
    let shown: Vec<_> = frames
        .iter()
        .map(|f| {
            let name = f.name.as_ref().map(|(kind, n)| format!("{kind} {n}"));
            (f.what, f.current_line, name.unwrap_or_default())
        })
        .collect();
    assert_eq!(
        shown,
        [
            (FrameType::Host, None, "global error".to_string()),
            (FrameType::Lua, Some(2), "field inner".to_string()),
            (FrameType::Lua, Some(3), "global outer".to_string()),
            (FrameType::Main, Some(4), String::new()),
        ]
    );
}

#[test]
fn references_and_userdata_keep_values_alive() {
    let mut lua = Lua::new();
    let data = lua.create_userdata(41u32, 4).unwrap();
    let reference = lua.create_ref(data).unwrap();
    let table = lua.create_table(0, 0).unwrap();
    lua.set_user_value(data, 0, Value::Table(table)).unwrap();
    lua.set_field(table, "n", Value::Int(1)).unwrap();
    run(&mut lua, "collectgarbage() collectgarbage()").unwrap();
    assert_eq!(lua.userdata::<u32>(lua.deref_ref(&reference)), Some(&41));
    assert_eq!(lua.get_field(table, "n"), Ok(Value::Int(1)));
    lua.release(reference);
    run(&mut lua, "collectgarbage()").unwrap();
    assert_eq!(lua.userdata::<u32>(data), None);
}

#[test]
fn closing_runs_finalizers() {
    let mut lua = Lua::new();
    let out = Arc::new(Mutex::new(Vec::new()));
    let sink = out.clone();
    lua.set_print(move |s| sink.lock().unwrap().extend_from_slice(s));
    run(
        &mut lua,
        "a = setmetatable({}, {__gc = function() print('a') end})
         b = setmetatable({}, {__gc = function() print('b') end})",
    )
    .unwrap();
    lua.close();
    assert_eq!(*out.lock().unwrap(), b"b\na\n");
}

#[test]
fn every_script_of_the_reference_compiles() {
    let Some(root) = reference() else {
        eprintln!("skipped: no reference tree");
        return;
    };
    let mut lua = Lua::new();
    let mut found = 0;
    let mut dirs = vec![root.join("reg-tests"), root.join("examples/lua")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "lua") {
                let source = std::fs::read(&path).unwrap();
                if let Err(e) = lua.load(&source, b"=script") {
                    panic!("{path:?}: {}", text(&lua, e.value));
                }
                found += 1;
            }
        }
    }
    assert!(found > 20, "{found}");
}

/// `../upstream/ref` next to the main checkout.
fn reference() -> Option<std::path::PathBuf> {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .map(|d| d.join("upstream/ref"))
        .find(|p| p.join("reg-tests").is_dir())
}

/// Runs `source` under a memory limit; it has to get there, survive it and go on.
fn survives(limit: usize, source: &str) {
    let mut lua = Lua::new();
    lua.set_memory_limit(limit);
    let out = Arc::new(Mutex::new(Vec::new()));
    let sink = out.clone();
    lua.set_print(move |s| sink.lock().unwrap().extend_from_slice(s));
    // A script at its limit gets the error; it must not spin on collections that free nothing.
    lua.set_hook(3_000_000, |_| Hook::Abort(b"spinning".to_vec()));
    let thread = thread_of(&mut lua, source);
    let outcome = lua.resume(thread, &[]);
    let printed = String::from_utf8_lossy(&out.lock().unwrap()).into_owned();
    match outcome {
        Resume::Done(_) => {}
        Resume::Error(e) => panic!("{source}: {} after {printed:?}", text(&lua, e.value)),
        other => panic!("{source}: {other:?}"),
    }
    assert_eq!(
        printed, "false\tnot enough memory\nalive\t1000\n",
        "{source}"
    );
    assert!(lua.memory_used() <= limit, "{source}");
}

#[test]
fn a_script_goes_on_after_the_memory_limit() {
    // Each fills memory in another way, drops it and uses the state again.
    let fill = [
        "local t = {} print(pcall(function() for i = 1, 1e9 do t[i] = i end end)) t = nil",
        "local t = {} print(pcall(function() for i = 1, 1e9 do t['k' .. i] = {} end end)) t = nil",
        "local t = {} print(pcall(function() for i = 1, 1e9 do t[i * 7] = true end end)) t = nil",
        "local t = {} print(pcall(function() while true do t[#t+1] = {1, 2, 3, x = 4} end end)) t = nil",
        "local s = 'x' print(pcall(function() while true do s = s .. s end end)) s = nil",
        "local t = {} print(pcall(function() for i = 1, 1e9 do t[i] = tostring(i) .. 'y' end end)) t = nil",
        "local t = {} print(pcall(function() while true do local n = #t t[n+1] = function() return n, t end end end)) t = nil",
        "local t = {} print(pcall(function() while true do t[#t+1] = coroutine.wrap(function() end) end end)) t = nil",
        "local t = {} print(pcall(function() while true do local c = coroutine.create(function(a) coroutine.yield(a) end) coroutine.resume(c, 1) t[#t+1] = c end end)) t = nil",
        "print(pcall(function() local function f() local a, b, c, d = 1, 2, 3, 4 f() return a end f() end))",
        "print(pcall(function() local function f(...) return (f(1, ...)) end f() end))",
        "print(pcall(coroutine.wrap(function() local t = {} while true do t = {t} end end)))",
        "local co = coroutine.create(function() local t = {} while true do t[#t+1] = {} end end)
         local ok, e = coroutine.resume(co) co = nil print(ok, e)",
        "local t = {} print(pcall(function() while true do local f, e = load('return ' .. #t) if not f then error(e, 0) end t[#t+1] = f end end)) t = nil",
    ];
    for limit in [96 << 10, 160 << 10, 384 << 10] {
        for filler in fill {
            let source = format!(
                "{filler}
                 collectgarbage()
                 local u = {{}} for i = 1, 1000 do u[i] = tostring(i) end
                 print('alive', #u)"
            );
            survives(limit, &source);
        }
    }
}

#[test]
fn a_refused_table_keeps_its_size() {
    let mut lua = Lua::new();
    lua.set_memory_limit(1 << 20);
    let values = run(
        &mut lua,
        "local t = {} local ok = pcall(function() for i = 1, 1e9 do t[i] = i end end)
         local n = #t
         local ok2 = pcall(function() t[n + 1] = 1 end)
         return ok, n, ok2, #t, pcall(function() local u = {} for i = 1, 100 do u[i] = {} end end)",
    )
    .unwrap();
    let n = values[1];
    assert_eq!(values[..1], [Value::Bool(false)]);
    assert_eq!(values[2..], [Value::Bool(false), n, Value::Bool(true)]);
}

#[test]
fn what_the_host_builds_is_refused_or_kept() {
    let mut lua = Lua::new();
    lua.set_memory_limit(128 << 10);
    let table = lua.create_table(0, 0).unwrap();
    let anchor = lua.create_ref(Value::Table(table)).unwrap();
    let mut i = 0;
    let error = loop {
        // A string and a table that nothing reaches until they are stored.
        let made = lua.new_string(format!("value {i}")).and_then(|name| {
            let entry = Value::Table(lua.create_table(0, 1)?);
            lua.raw_set(table, name, entry)
        });
        match made {
            Ok(()) => i += 1,
            Err(e) => break e,
        }
    };
    assert_eq!(error.kind, ErrorKind::Memory);
    assert!(i > 100 && lua.memory_used() <= 128 << 10);
    assert!(lua.create_userdata((), 1 << 20).is_err());
    assert!(lua.create_table(1 << 20, 0).is_err());
    lua.release(anchor);
    lua.load(b"collectgarbage()", b"=x")
        .and_then(|f| lua.call(f, &[]))
        .unwrap();
    assert!(lua.create_userdata(1u8, 1).is_ok());
}

#[test]
fn a_function_asking_to_yield_soon_preempts_where_its_caller_can() {
    let mut lua = Lua::new();
    global_function(&mut lua, "soon", |lua| {
        lua.yield_soon();
        Ok(Action::Return(0))
    });
    lua.set_hook(1_000_000, |yieldable| match yieldable {
        true => Hook::Yield,
        false => Hook::Continue,
    });
    // Asked for in a coroutine of the script's own, it happens once that one has ended.
    let thread = thread_of(
        &mut lua,
        "local n = 0 coroutine.wrap(function() soon() n = 1 end)() n = n + 1 return n",
    );
    assert_eq!(lua.resume(thread, &[]), Resume::Preempted);
    assert_eq!(lua.resume(thread, &[]), Resume::Done(vec![Value::Int(2)]));
}

#[test]
fn an_error_which_leaves_a_call_closes_what_it_has_open() {
    let mut lua = Lua::new();
    let failed = run(
        &mut lua,
        "closed = {} \
         local a <close> = setmetatable({}, {__close = function(_, e) closed[#closed + 1] = e end}) \
         local b <close> = setmetatable({}, {__close = function() error('in close', 0) end}) \
         error('out', 0)",
    );
    assert_eq!(failed, Err("in close".to_string()));
    let seen = run(&mut lua, "return closed[1]").unwrap();
    assert_eq!(text(&lua, seen[0]), "in close");
}

#[test]
fn a_function_which_allocates_nothing_leaves_no_growing_heap() {
    let mut lua = Lua::new();
    let function = lua.load(b"local object = ... return 1", b"=host").unwrap();
    lua.create_ref(function).unwrap();
    for _ in 0..10_000 {
        // What a host makes for a call, as the `txn` object of a fetch.
        let thread = lua.create_thread(function).unwrap();
        let anchor = lua.create_ref(Value::Thread(thread)).unwrap();
        let object = lua.create_table(64, 0).unwrap();
        assert!(matches!(
            lua.resume(thread, &[Value::Table(object)]),
            Resume::Done(_)
        ));
        lua.release(anchor);
    }
    let used = run(&mut lua, "return collectgarbage('count')").unwrap();
    assert!(
        matches!(used[0], Value::Float(kib) if kib < 2048.0),
        "{used:?}"
    );
}

#[test]
fn a_panic_of_a_host_function_ends_its_coroutine_only() {
    let mut lua = Lua::new();
    lua.open_all().unwrap();
    global_function(&mut lua, "boom", |_| panic!("on purpose"));
    run(&mut lua, "n = 0 function count() n = n + 1 return n end").unwrap();
    for source in [
        "boom()",
        "return pcall(boom)",
        "local co = coroutine.wrap(function() local x = 7 kept = function() return x end boom() end) co()",
        "table.sort({3, 2, 1}, function(a, b) boom() return a < b end)",
        "return ('x'):gsub('x', function() boom() end)",
    ] {
        let thread = thread_of(&mut lua, source);
        let Resume::Error(e) = lua.resume(thread, &[]) else {
            panic!("no error: {source}");
        };
        assert_eq!(e.kind, ErrorKind::Panic, "{source}");
        assert_eq!(text(&lua, e.value), "internal error: on purpose");
        assert!(matches!(lua.resume(thread, &[]), Resume::Error(_)));
        assert_eq!(
            run(&mut lua, "return count() > 0"),
            Ok(vec![Value::Bool(true)])
        );
    }
    // What a closure saw stays, and the state collects and runs as before.
    assert_eq!(
        run(&mut lua, "collectgarbage() return kept()"),
        Ok(vec![Value::Int(7)])
    );
    let thread = thread_of(
        &mut lua,
        "local t = {3, 2, 1} table.sort(t, function(a, b) return a < b end) return t[1]",
    );
    assert_eq!(lua.resume(thread, &[]), Resume::Done(vec![Value::Int(1)]));
}

/// A heap of some MB is collected in steps while the script goes on writing to what was looked at already.
#[test]
fn a_large_heap_collected_in_steps_keeps_what_is_reachable() {
    let mut lua = Lua::new();
    let script = br#"
        local keep = {}
        for i = 1, 30000 do keep[i] = { name = "entry " .. i } end
        local old = setmetatable({}, { __mode = "v" })
        for round = 1, 12 do
            for i = 1, 30000, 7 do
                local entry = keep[i]
                entry.seen = { round, "round " .. round .. " of " .. i }
                if i % 3 == 0 then entry.get = function() return entry.seen[1] end end
                old[i] = { entry }
                local garbage = { { "g" .. i }, { "h" .. round } }
            end
            local co = coroutine.wrap(function(x) local held = { x } held[2] = coroutine.yield() return held[1].v end)
            co({ v = round })
            for i = 1, 30000 do
                local entry = keep[i]
                assert(entry.name == "entry " .. i, i)
                if entry.seen then assert(entry.seen[2] == "round " .. entry.seen[1] .. " of " .. i, i) end
                if entry.get then assert(entry.get() == entry.seen[1], i) end
            end
            assert(co({}) == round)
        end
        collectgarbage()
        assert(next(old) == nil)
        return collectgarbage("count")
    "#;
    let function = lua.load(script, b"=steps").unwrap();
    let held = lua.call(function, &[]).unwrap();
    let Value::Float(kilobytes) = held[0] else {
        panic!("{held:?}");
    };
    assert!((4_000.0..30_000.0).contains(&kilobytes), "{kilobytes}");
}
