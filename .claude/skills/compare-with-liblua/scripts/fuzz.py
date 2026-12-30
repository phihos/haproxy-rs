#!/usr/bin/env python3
"""Run random scripts with liblua and with hap-lua and show where they differ.

  fuzz.py MODE [COUNT [SEED]]      MODE: mutate (syntax and runtime errors from damaged test cases),
                                   expr (operators on values of every type), program (statements),
                                   pattern (find, match, gmatch, gsub), format (string.format specifications),
                                   pack (pack, packsize, unpack), table (sort with any order function, table library),
                                   hook (programs under `debug.sethook` for calls, returns and lines)

Needs `cargo build --release -p hap-lua --example lua-run`, or `LUA_RUN=binary`. Differences in table addresses and in the order of string
keys are not differences; scripts must not print them.
"""
import concurrent.futures
import glob
import json
import os
import random
import re
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import liblua  # noqa: E402

OURS = os.environ.get("LUA_RUN", os.path.join(ROOT, "target/release/examples/lua-run"))
TOKENS = ["and", "break", "do", "else", "elseif", "end", "false", "for", "function", "goto", "if", "in", "local",
          "nil", "not", "or", "repeat", "return", "then", "true", "until", "while", "+", "-", "*", "/", "//", "%",
          "^", "#", "&", "~", "|", "<<", ">>", "==", "~=", "<=", ">=", "<", ">", "=", "(", ")", "{", "}", "[", "]",
          "::", ";", ":", ",", ".", "..", "...", "x", "t", "f", "1", "2.5", "'s'", "<const>", "<close>", '"', "'",
          "[[", "]]", "--", "\n", "\\", "0x", "1e"]
VALUES = ["1", "0", "-3", "2.5", "0.0", "-0.0", "1e300", "9223372036854775807", "-9223372036854775808", "2^53",
          "3.0", "'a'", "'10'", "''", "nil", "true", "false", "{}", "print", "t", "u", "v", "t.x", "t[1]", "t.a.b",
          "up", "K", "mt", "g", "g.h", "100000", "255", "256", "-129", "127"]
BINARY = ["+", "-", "*", "/", "//", "%", "^", "&", "|", "~", "<<", ">>", "..", "==", "~=", "<", "<=", ">", ">=",
          "and", "or"]


def expression(rng, depth):
    if depth > 3 or rng.random() < 0.3:
        return rng.choice(VALUES)
    kind = rng.random()
    if kind < 0.6:
        return "%s %s %s" % (expression(rng, depth + 1), rng.choice(BINARY), expression(rng, depth + 1))
    if kind < 0.72:
        return rng.choice(["not ", "- ", "#", "~"]) + expression(rng, depth + 1)
    if kind < 0.8:
        return "(%s)" % expression(rng, depth + 1)
    if kind < 0.86:
        return "%s(%s)" % (rng.choice(["t.f", "t:m", "g", "id", "t.x", "v", "('s')"]), expression(rng, depth + 1))
    if kind < 0.93:
        # Not `up[...]` directly: liblua 5.4.6 reads a stale register for some keys of an upvalue table.
        return "id(%s)[%s]" % (rng.choice(["t", "u", "v", "mt", "up", "K"]), expression(rng, depth + 1))
    return "{%s, x = %s, [%s] = 1}" % tuple(expression(rng, depth + 1) for _ in range(3))


PRELUDE = """local t, u, v = {10, 20, x = 1, a = {}}, nil, 5
local K <const> = 7
local up = 3
g = {}
local function id(...) return ... end
local mt = setmetatable({}, {__add = id, __lt = function() return 1 end, __index = function(_, k) return k end})
local function show(...)
  local out = {}
  for i = 1, select('#', ...) do
    local x = select(i, ...)
    local k = type(x)
    out[i] = (k == 'table' or k == 'function') and k or x
  end
  print(id(out[1], out[2], out[3]))
end
"""


def expr_case(rng):
    lines = [PRELUDE]
    for _ in range(12):
        e = expression(rng, 0)
        shape = rng.choice([
            "show(pcall(function() return %s end))",
            "show(pcall(function() local r = %s; return r end))",
            "show(pcall(function() up = %s; return up end))",
            "show(pcall(function() if %s then return 'y' else return 'n' end end))",
            "show(pcall(function() local a, b = %s; return a, b end))",
            "show(pcall(function() t[#t] = %s end))",
            "show(pcall(function() local z = %s; z.q = 1; return z end))",
            "show(pcall(function() local z = %s; return z() end))",
            "show(pcall(function() for i = 1, %s do return i end end))",
            "show(pcall(function() while %s do return 1 end return 2 end))",
        ])
        lines.append(shape % e)
    return "\n".join(lines)


def block(rng, depth, names, loop):
    out = []
    for _ in range(rng.randint(1, 4)):
        r = rng.random()
        name = rng.choice(names)
        value = rng.choice([str(rng.randint(-5, 300)), name, rng.choice(names) + " + 1", "#" + "list",
                            "list[%d]" % rng.randint(0, 9), "fs[#fs]", "1.5", "'s'"])
        if depth > 3 or r < 0.25:
            out.append("%s = %s" % (name, value))
        elif r < 0.35:
            fresh = "v%d" % rng.randint(0, 5)
            out.append("local %s = %s" % (fresh, value))
            names = names + [fresh]
        elif r < 0.42:
            out.append("if %s %s %s then %s else %s end" % (
                name, rng.choice(["==", "~=", "<", ">="]), value, block(rng, depth + 1, names, loop),
                block(rng, depth + 1, names, loop)))
        elif r < 0.5:
            i = "i%d" % depth
            out.append("for %s = 1, %d do %s end" % (i, rng.randint(0, 4), block(rng, depth + 1, names, True)))
        elif r < 0.56:
            w = "w%d" % depth
            out.append("local %s = 0 while %s < 3 do %s = %s + 1 %s end" % (w, w, w, w,
                                                                       block(rng, depth + 1, names, True)))
        elif r < 0.62:
            w = "r%d" % depth
            out.append("local %s = 0 repeat %s = %s + 1 local q = %s fs[#fs+1] = function() return q end %s until q >= 2"
                       % (w, w, w, w, block(rng, depth + 1, names, True)))
        elif r < 0.68 and loop:
            out.append("if %s == %s then break end" % (name, value))
        elif r < 0.73:
            out.append("list[#list+1] = %s" % value)
        elif r < 0.76:
            out.append("list[%d] = nil print(#list)" % rng.randint(1, 8))
        elif r < 0.8:
            out.append("fs[#fs+1] = function() %s = %s return %s end" % (name, value, name))
        elif r < 0.84:
            out.append("do local c <close> = closer(%s) %s end" % (value, block(rng, depth + 1, names, loop)))
        elif r < 0.88:
            out.append("print(pcall(function() %s if %s then error(%s) end return %s end))" % (
                block(rng, depth + 1, names, False), name, value, value))
        elif r < 0.92:
            out.append("do local co = coroutine.wrap(function(a) %s local b = coroutine.yield(a) %s return b end) "
                       "print(co(%s)) print(co(%s)) end"
                       % (block(rng, depth + 1, names + ["a"], False), block(rng, depth + 1, names + ["a"], False),
                          value, value))
        elif r < 0.95:
            label = "l%d_%d" % (depth, rng.randint(0, 99999))
            g = "n%d" % depth
            out.append("do local %s = 0 ::%s:: local s = %s fs[#fs+1] = function() return s end %s = %s + 1 "
                       "if %s < 3 then goto %s end end" % (g, label, g, g, g, g, label))
        else:
            out.append("print(%s, %s, #list, #fs)" % (name, rng.choice(names)))
    return " ".join(out) if rng.random() < 0.5 else "\n".join(out)


def program_case(rng):
    head = """local x, y, z = 1, 2, 3
local list, fs = {}, {}
local function closer(v) return setmetatable({}, {__close = function() print('closed', type(v) == 'function' or v) end}) end
"""
    body = block(rng, 0, ["x", "y", "z"], False)
    tail = """
for i = 1, #fs do local r = fs[i]() print(type(r) == 'function' or type(r) == 'table' or r) end
print(x, y, z, #list)"""
    return head + body + tail


def mutate_case(rng, seeds):
    source = rng.choice(seeds)
    words = re.findall(r"\s+|\w+|.", source)
    for _ in range(rng.randint(1, 3)):
        if not words:
            break
        i = rng.randrange(len(words))
        r = rng.random()
        if r < 0.25:
            del words[i]
        elif r < 0.5:
            words.insert(i, " " + rng.choice(TOKENS) + " ")
        elif r < 0.75:
            words[i] = rng.choice(TOKENS)
        elif r < 0.85:
            words.insert(i, words[rng.randrange(len(words))])
        else:
            words = words[:i]
    return "".join(words)


PIECES = ["a", "b", "1", " ", ".", "%a", "%d", "%s", "%w", "%A", "%.", "%%", "[", "]", "[^", "-", "*", "+", "?", "(",
          ")", "^", "$", "%b", "%f", "%1", "%2", "%0", "()", "%", "[a-b]", "[%d_]", "\\0", "%z", "x"]
FLAGS = ["-", "+", " ", "#", "0", ".", "1", "2", "9", "12", ".3", "10", ""]
OPTIONS = ["b", "B", "h", "H", "i", "I", "l", "L", "j", "J", "T", "f", "d", "n", "c", "s", "z", "x", "X", " ", "<", ">",
           "=", "!", "i3", "I16", "i17", "s1", "s2", "c3", "c0", "!4", "!3", "Xi4", "0", "q"]
NUMBERS = ["0", "-0.0", "1", "-1", "127", "-128", "255", "256", "65536", "2147483647", "-2147483648",
           "math.maxinteger", "math.mininteger", "1.5", "-2.5", "0.1", "1e100", "1e-7", "123456.75", "1/0", "-1/0",
           "0/0", "2^63", "2^53", "5e-324", "99999.5", "3", "100", "'10'", "'x'", "''", "nil", "true"]


def quoted(rng, pieces, length):
    return "'%s'" % "".join(rng.choice(pieces) for _ in range(rng.randint(0, length))).replace("'", "")


def pattern_case(rng):
    lines = ["local function show(...) print(select('#', ...), ...) end"]
    for _ in range(15):
        subject = quoted(rng, ["a", "b", "1", " ", ".", "(", ")", "-", "x", "[", "]", "%", "_", "\\0", "ab"], 12)
        pattern = quoted(rng, PIECES, 7)
        call = rng.choice([
            "show(pcall(string.find, {s}, {p}))", "show(pcall(string.find, {s}, {p}, {n}))",
            "show(pcall(string.match, {s}, {p}))", "show(pcall(string.match, {s}, {p}, {n}))",
            "show(pcall(string.gsub, {s}, {p}, '<%0>'))", "show(pcall(string.gsub, {s}, {p}, '%1%%', {n}))",
            "show(pcall(string.gsub, {s}, {p}, function(...) show(...) return (...) end))",
            "show(pcall(string.gsub, {s}, {p}, {{a = 'A', ['1'] = false, ab = 3}}))",
            "show(pcall(function() for a, b, c in string.gmatch({s}, {p}, {n}) do show(a, b, c) end end))",
        ])
        lines.append(call.format(s=subject, p=pattern, n=rng.randint(-5, 6)))
    return "\n".join(lines)


def format_case(rng):
    lines = []
    for _ in range(30):
        spec = "%" + "".join(rng.choice(FLAGS) for _ in range(rng.randint(0, 3))) + rng.choice("diuoxXcsaAfeEgGqpy%")
        value = rng.choice(NUMBERS + ["'a\\0b\\n\\1272\\200'", "(' long'):rep(30)", "%d" % rng.randint(-10 ** 6, 10 ** 6),
                                      "%r" % rng.uniform(-1e6, 1e6), "%r * 2^%d" % (rng.random(), rng.randint(-1070, 1000))])
        if spec.endswith("p"):
            value = rng.choice(["1", "nil", "true", "false"])
        lines.append("print(pcall(string.format, '[%s]', %s))" % (spec, value))
    return "\n".join(lines)


def pack_case(rng):
    lines = ["local function hex(s) if type(s) ~= 'string' then return s end return (s:gsub('.', function(c) "
             "return string.format('%02x', c:byte()) end)) end",
             "local function show(ok, ...) local r = {...} for i = 1, #r do r[i] = hex(r[i]) end "
             "print(ok, table.unpack(r)) end"]
    for _ in range(20):
        fmt = "'%s'" % "".join(rng.choice(OPTIONS) for _ in range(rng.randint(0, 5)))
        values = ", ".join(rng.choice(NUMBERS) for _ in range(rng.randint(0, 5)))
        lines.append("show(pcall(string.pack, %s%s))" % (fmt, ", " + values if values else ""))
        lines.append("show(pcall(string.packsize, %s))" % fmt)
        data = quoted(rng, ["\\0", "\\1", "\\255", "\\128", "a", "\\3", "\\0\\0\\0\\0"], 8)
        lines.append("show(pcall(string.unpack, %s, %s, %d))" % (fmt, data, rng.randint(-6, 8)))
    return "\n".join(lines)


def table_case(rng):
    lines = []
    for _ in range(6):
        n = rng.choice([0, 1, 2, 3, 4, 5, 8, 17, 40, 120, 300])
        values = ", ".join(str(rng.randint(0, rng.choice([2, 10, 1000]))) for _ in range(n))
        order = rng.choice(["nil", "function(a, b) return a > b end", "function(a, b) return a <= b end",
                            "function(a, b) calls = calls + 1 return calls %% %d == 0 end" % rng.randint(1, 5),
                            "function(a, b) calls = calls + 1 return (a * 7 + b + calls) %% 3 == 0 end",
                            "function(a, b) if a == nil or b == nil then return false end return a < b end"])
        lines.append("do local calls, t = 0, {%s} print(pcall(table.sort, t, %s)) print(calls, table.concat(t, ' ')) end"
                     % (values, order))
    for _ in range(12):
        t = "{%s}" % ", ".join(str(rng.randint(0, 9)) for _ in range(rng.randint(0, 6)))
        a, b, c = (rng.randint(-3, 8) for _ in range(3))
        call = rng.choice(["table.insert(t, {a})", "table.insert(t, {a}, {b})", "r = {{table.remove(t)}}",
                           "r = {{table.remove(t, {a})}}", "table.move(t, {a}, {b}, {c})", "r = {{table.unpack(t, {a}, {b})}}",
                           "r = {{table.concat(t, ',', {a}, {b})}}"]).format(a=a, b=b, c=c)
        lines.append("do local t, r = %s, {} print(pcall(function() %s end)) local k = {} "
                     "for i = -12, 24 do k[#k+1] = tostring(t[i]) end print(table.concat(k, ' '), #r, table.unpack(r)) end"
                     % (t, call))
    return "\n".join(lines)


# A damaged script runs against the real file system: cases that can reach it are never damaged.
OUTSIDE = re.compile(r"\bos\b|\bio\b(?!\.write\b)|\bpackage\b|\brequire\b|\bdofile\b|\bloadfile\b|\bdebug\.debug\b")


HOOK = """local _ev = {}
local function _h(e, l)
  local i = debug.getinfo(2, "nSl")
  _ev[#_ev+1] = e .. " " .. tostring(l) .. " " .. tostring(i and i.currentline) .. " " .. tostring(i and i.what) .. " " .. tostring(i and i.namewhat)
end
debug.sethook(_h, "%s", %d)%s"""


# What a `count` hook may watch: one statement of each kind for which C fetches other instructions than a plain
# reading of the source suggests.
COUNTED = [
    "b = 10 - a", "a = a - 1000", "b = a / 2.5", "b = 1000 < a", "if a < 2.5 then b = 1 end", "b = a >= 200",
    "a = 1 << a", "b = a & 1.0", "a = c - 1", "a = a + 1", "a = a * b", "b = b - 1", "a = -a", "b = #t", "a, b = b, a", "t[#t+1] = a", "t[1] = nil",
    "t.x = a", "a = t.x or 2", "a = a == 1 and 2 or 3", "b = not a", "c = a .. 'x'", "a = c + 1", "a = mt + 1",
    "a = 1 + mt", "a = mt == mt", "if a < 3 then b = 2 end", "if a > 100 then b = 3 else b = 4 end",
    "if t.x then b = 5 elseif b then a = 6 end", "while a > 3 do a = a - 2 end", "repeat b = b + 1 until b >= 3",
    "for i = 1, 3 do a = a + i end", "for i = 1, 0 do a = 0 end", "for k, v in pairs(t) do a = k end",
    "for k in next, {}, nil do end", "for i, v in ipairs{1, 2} do b = v end", "_s(a)", "_s(_s(1))", "_v(1, 2, 3)",
    "a = _t(a)", "_r(3)", "a = select('#', 1, 2)", "b = type(a)", "pcall(_s, a)", "pcall(error, a)",
    "local function f(...) return select(1, ...) end f(a)", "do local u <close> = closable end",
    "o:m(a)", "a = o.m(o, 1)", "a = math.max(1, 2)", "local co = coroutine.wrap(function() coroutine.yield(1) end) co()",
]
COUNTED_HEAD = """local a, b, c, t = 1, 2, 'x', {x = 1}
local function _s(x) x = x or 1 return x end
local function _v(...) local x = ... return x, ... end
local function _t(x) return _s(x) end
local function _r(n) if n > 0 then return _r(n - 1) end return n end
local mt = setmetatable({}, {__add = function() return 1 end, __eq = function() return true end})
local closable = setmetatable({}, {__close = function() end})
local o = {m = function(self, x) return x end}
"""


def hook_case(rng):
    """A program under `debug.sethook`, which prints its events at the end. With a count, the events show the
    phase of the count, which the hook's own instructions move, and the line which follows each. The program
    may go on on the line of `sethook`, whose line the hook has not traced yet."""
    mask = rng.choice(["l", "cr", "crl", "c", "r", "lc"])
    count = rng.choice([0, 0, 1, 2, 3, 3, 5, 7, 100])
    same_line = rng.choice(["\n", " ", " "])
    if count:
        program = COUNTED_HEAD + "".join(rng.choice(COUNTED) + rng.choice(["\n", " "]) for _ in range(rng.randint(1, 12)))
    else:
        program = program_case(rng)
    return (HOOK % (mask, count, same_line) + program
            + '\ndebug.sethook()\nfor i = 1, #_ev do io.write(_ev[i], "\\n") end\n')


def seeds():
    out = []
    for path in sorted(glob.glob(os.path.join(ROOT, "crates/hap-lua/tests/data/*.lua"))):
        out += [s.decode("latin-1") for _, s in liblua.cases(path)]
    return [s for s in out if not OUTSIDE.search(s)]


def normalize(out):
    out = re.sub(rb"(table|function|thread|userdata|builtin): 0x[0-9a-f]+", rb"\1: ADDR", out)
    return out


REACHED, CRASHED = set(), set()


def check(source):
    data = source.encode("latin-1", "replace")
    try:
        want = liblua.output(data)
    except subprocess.TimeoutExpired:
        return None
    if b"exit " in want[-12:]:
        CRASHED.add(source)
        return None
    REACHED.add(source)
    with tempfile.NamedTemporaryFile(suffix=".lua") as f:
        f.write(data)
        f.flush()
        try:
            done = subprocess.run([OURS, f.name], capture_output=True, timeout=20)
        except subprocess.TimeoutExpired:
            return (source, want, b"TIMEOUT")
    got = done.stdout + (b"exit %d %s" % (done.returncode, done.stderr) if done.returncode else b"")
    if got.endswith(b"instruction limit\n") or normalize(got) == normalize(want):
        return None
    return (source, want, got)


def main():
    mode = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 1000
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    if mode == "mutate":
        pool = seeds()
        # Damaged loops must end: skip the seeds that are built to run long.
        pool = [s for s in pool if "1e8" not in s and "1000000" not in s and "100000" not in s]
        sources = [mutate_case(rng, pool) for _ in range(count)]
    else:
        make = {"expr": expr_case, "program": program_case, "pattern": pattern_case, "format": format_case,
                "pack": pack_case, "table": table_case, "hook": hook_case}[mode]
        sources = [make(rng) for _ in range(count)]
    liblua.LIMIT = 5
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        results = list(pool.map(check, sources))
    differences = [d for d in results if d]
    seen = set()
    for source, want, got in sorted(differences, key=lambda d: len(d[0])):
        # One smallest case for each pair of first differing lines.
        a, b = want.split(b"\n"), got.split(b"\n")
        first = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
        kind = tuple(re.sub(rb"[0-9]+|'[^']*'", b"#", (x + [b""] * (first + 1))[first])[:60] for x in (a, b))
        if kind in seen:
            continue
        seen.add(kind)
        print("=" * 60)
        print(source[-1500:] if len(source) < 1500 else source)
        print("--- liblua, line %d:" % first, (a + [b""])[first][:300])
        print("--- ours:", (b + [b""])[first][:300])
        if len(seen) >= 12:
            break
    print(f"{len(differences)} of {count} differ, {len(seen)} kinds shown")
    # The point: liblua ran the script to its end.
    print("SAMPLE " + json.dumps({"cases": list(range(count)), "reached": [n for n, s in enumerate(sources) if s in REACHED],
                                  "differ": [n for n, r in enumerate(results) if r],
                                  "crashed": [n for n, s in enumerate(sources) if s in CRASHED]}))


if __name__ == "__main__":
    main()
