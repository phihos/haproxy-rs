#!/usr/bin/env python3
"""Run random scripts with liblua and with hap-lua and show where they differ.

  fuzz.py MODE [COUNT [SEED]]      MODE: mutate (syntax and runtime errors from damaged test cases),
                                   expr (operators on values of every type), program (statements)

Needs `cargo build --release -p hap-lua --example lua-run`. Differences in table addresses and in the order of string
keys are not differences; scripts must not print them.
"""
import concurrent.futures
import glob
import os
import random
import re
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import liblua  # noqa: E402

OURS = os.path.join(ROOT, "target/release/examples/lua-run")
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


def seeds():
    out = []
    for path in sorted(glob.glob(os.path.join(ROOT, "crates/hap-lua/tests/data/*.lua"))):
        out += [s.decode("latin-1") for _, s in liblua.cases(path)]
    return out


def normalize(out):
    out = re.sub(rb"(table|function|thread|userdata|builtin): 0x[0-9a-f]+", rb"\1: ADDR", out)
    return out


def check(source):
    data = source.encode("latin-1", "replace")
    try:
        want = liblua.output(data)
    except subprocess.TimeoutExpired:
        return None
    if b"exit " in want[-12:]:
        return None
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
        make = {"expr": expr_case, "program": program_case}[mode]
        sources = [make(rng) for _ in range(count)]
    liblua.LIMIT = 5
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        differences = [d for d in pool.map(check, sources) if d]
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


if __name__ == "__main__":
    main()
