#!/usr/bin/env python3
"""Where a script is preempted by the host's hook, in liblua and in hap-lua.

    slices.py SCRIPT N            run SCRIPT as a coroutine with liblua under haproxy's hook (hlua_hook with
                                  `tune.lua.forced-yield N`, without the time limits) and print the global `p`
                                  after each forced yield
    slices.py fuzz [COUNT [SEED]] random scripts through this and `lua-run` (LUA_RUN=, LUA_RUN_SLICE is set)

The script sets `p` as it goes; where it is when preempted says how the instructions are counted. Library
functions which loop count work against the instruction count in ours (`Lua::work`), which C does not: build
`lua-run` with the body of `work` empty for scripts which call them. Still different from C: a coroutine has a
count of its own there, and loops over `do local u <close> = x end` or over a coroutine are preempted at other
points (cause not established)."""
import ctypes, itertools, os, random, subprocess, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
OURS = os.environ.get("LUA_RUN", os.path.join(ROOT, "target/release/examples/lua-run"))
MASKRET, MASKCOUNT = 2, 8


def reference(source, count):
    lib = ctypes.CDLL("liblua5.4.so.0")
    pointer, number = ctypes.c_void_p, ctypes.c_int
    for name, result, arguments in [
            ("luaL_newstate", pointer, []), ("luaL_openlibs", None, [pointer]),
            ("lua_newthread", pointer, [pointer]), ("luaL_loadstring", number, [pointer, ctypes.c_char_p]),
            ("lua_resume", number, [pointer, pointer, number, ctypes.POINTER(number)]),
            ("lua_sethook", None, [pointer, pointer, number, number]), ("lua_gethookmask", number, [pointer]),
            ("lua_isyieldable", number, [pointer]), ("lua_yieldk", number, [pointer, number, pointer, pointer]),
            ("lua_getglobal", number, [pointer, ctypes.c_char_p]),
            ("lua_tointegerx", ctypes.c_longlong, [pointer, number, pointer]),
            ("lua_settop", None, [pointer, number])]:
        function = getattr(lib, name)
        function.restype, function.argtypes = result, arguments
    state = lib.luaL_newstate()
    lib.luaL_openlibs(state)
    thread = lib.lua_newthread(state)

    def hook(running, _):
        if running == thread:
            if lib.lua_gethookmask(running) & MASKRET:
                lib.lua_sethook(thread, address, MASKCOUNT, 1)
                return
            if lib.lua_isyieldable(running):
                lib.lua_yieldk(running, 0, 0, None, None)
                return
        lib.lua_sethook(thread, address, MASKRET | MASKCOUNT, count)

    callback = ctypes.CFUNCTYPE(None, pointer, pointer)(hook)
    address = ctypes.cast(callback, pointer)
    assert lib.luaL_loadstring(thread, source) == 0, source
    reached, results = [], number()
    while len(reached) < 2000:
        lib.lua_sethook(thread, address, MASKCOUNT, count)
        status = lib.lua_resume(thread, None, 0, ctypes.byref(results))
        if status != 1:
            return reached + ["end %d" % status]
        lib.lua_getglobal(state, b"p")
        reached.append(str(lib.lua_tointegerx(state, -1, None)))
        lib.lua_settop(state, -2)
    return reached


STATEMENTS = [
    "a = a + 1", "if a > 3 and b then a = 0 else b = a end", "for i = 1, 3 do b = i end",
    "for k, v in pairs({1, 2}) do a = k end", "for i, v in ipairs{1} do end", "while a > 2 do a = a - 1 end",
    "repeat b = 1 until true", "f(a)", "g(a, 2)", "r(3)", "s = tostring(a)", "a = select('#', 1, 2)",
    "a = math.abs(a)", "a = m + 1", "a = '1' + 2", "a = m < m and 1 or 2", "a = t.x", "a = idx.y",
    "table.sort({3, 1, 2}, function(x, y) return x < y end)",
    "table.sort({4, 2, 3, 1}, function(x, y) p = p + 1 return x < y end)", "table.sort{2, 3, 1}",
    "('abc'):gsub('.', function(c) a = a + 1 end)", "('ab'):gsub('.', math.type)", "pcall(f, a)",
    "pcall(error, a)", "local co = coroutine.wrap(function() for i = 1, 9 do coroutine.yield(i) end end) co() co()",
    "coroutine.wrap(function() for i = 1, 20 do a = i end end)()", "do local u <close> = closing end",
    "a = a < 1000 and 1 or 2", "a = 1000 - a", "setmetatable({}, m)", "string.rep('x', 3)",
    "table.insert(t, 1) table.remove(t)", "a = #{table.unpack({1, 2, 3})}",
]
HEAD = """p = 0 local a, b, s, t = 1, false, '', {x = 1}
local function f(x) x = x or 1 return x end
local function g(x, y) return f(x) end
local function r(n) if n > 0 then return r(n - 1) end return math.abs(n) end
local m = setmetatable({}, {__add = function() return 1 end, __lt = function(x, y) p = p + 1 return true end})
local idx = setmetatable({}, {__index = function(_, k) local x = k return x end})
local closing = setmetatable({}, {__close = function() p = p + 1 end})
"""


def case(rng):
    body = "".join("p = p + 1 " + rng.choice(STATEMENTS) + "\n" for _ in range(rng.randint(1, 8)))
    if rng.random() < 0.3:
        body = "local function body()\n" + body + "end\nfor i = 1, 5 do body() end\n"
    else:
        body = "for i = 1, %d do\n" % rng.randint(2, 30) + body + "end\n"
    return HEAD + body, rng.choice([2, 3, 5, 7, 11, 20, 20, 33, 50, 101, 500])


def one(seed):
    source, count = case(random.Random(seed))
    want = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "/dev/stdin", str(count)],
                          input=source.encode(), capture_output=True, timeout=60).stdout.split(b"\n")
    with tempfile.NamedTemporaryFile(suffix=".lua") as script:
        script.write(source.encode())
        script.flush()
        got = subprocess.run([OURS, script.name], capture_output=True, timeout=60,
                             env={**os.environ, "LUA_RUN_SLICE": str(count)}).stdout.split(b"\n")
    if want == got:
        return None
    first = next(i for i, (x, y) in enumerate(itertools.zip_longest(want, got)) if x != y)
    return "seed %d count %d at %d: liblua %r ours %r\n%s" % (
        seed, count, first, want[max(first - 2, 0):first + 4], got[max(first - 2, 0):first + 4], source[len(HEAD):])


def main():
    if sys.argv[1] != "fuzz":
        print("\n".join(reference(open(sys.argv[1], "rb").read(), int(sys.argv[2]))))
        return
    total = int(sys.argv[2]) if len(sys.argv) > 2 else 500
    first = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(2) as pool:
        differ = [d for d in pool.map(one, range(first * 100000, first * 100000 + total)) if d]
    print("\n".join(differ[:5]))
    print("%d of %d differ" % (len(differ), total))


if __name__ == "__main__":
    main()
