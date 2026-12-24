#!/usr/bin/env python3
"""Run Lua with the system's liblua5.4, to get what hap-lua has to reproduce.

  liblua.py run FILE                  run one script, print what it prints and how it ended
  liblua.py record DATA.lua...        write DATA.out from the cases in each DATA.lua

A case file holds scripts, each introduced by a line `--- name`. The libraries opened are those in LIBS; extend it
when more of the standard library is compared. The script runs in a coroutine as chunk `=case`, as the Rust test
`tests/corpus.rs` of hap-lua runs it.
"""
import ctypes as C
import os
import subprocess
import sys

LIBS = [("_G", "luaopen_base"), ("coroutine", "luaopen_coroutine")]
LIMIT = 60


def run(source):
    lib = C.CDLL("liblua5.4.so.0")
    libc = C.CDLL(None)
    P, I, Z = C.c_void_p, C.c_int, C.c_size_t
    for name, res, args in [
        ("luaL_newstate", P, []), ("lua_newthread", P, [P]), ("luaL_requiref", None, [P, C.c_char_p, P, I]),
        ("luaL_loadbufferx", I, [P, C.c_char_p, Z, C.c_char_p, C.c_char_p]),
        ("lua_resume", I, [P, P, I, C.POINTER(I)]), ("lua_tolstring", P, [P, I, C.POINTER(Z)]),
        ("lua_type", I, [P, I]), ("lua_typename", C.c_char_p, [P, I]), ("lua_settop", None, [P, I]),
    ]:
        f = getattr(lib, name)
        f.restype, f.argtypes = res, args
    state = lib.luaL_newstate()
    for name, opener in LIBS:
        lib.luaL_requiref(state, name.encode(), C.cast(getattr(lib, opener), P), 1)
        lib.lua_settop(state, -2)
    thread = lib.lua_newthread(state)

    def message():
        kind = lib.lua_type(thread, -1)
        if kind not in (3, 4):
            return b"(error object is a %s value)" % lib.lua_typename(thread, kind)
        size = Z()
        text = lib.lua_tolstring(thread, -1, C.byref(size))
        return C.string_at(text, size.value)

    def say(*parts):
        libc.fflush(None)
        os.write(1, b"".join(parts) + b"\n")

    if lib.luaL_loadbufferx(thread, source, len(source), b"=case", None) != 0:
        say(b"syntax: ", message())
        return
    results = I()
    status = lib.lua_resume(thread, None, 0, C.byref(results))
    if status == 1:
        say(b"yielded %d" % results.value)
    elif status != 0:
        say(b"error %d: " % status, message())
    libc.fflush(None)


def cases(path):
    name, lines, out = None, [], []
    for line in open(path, "rb").read().split(b"\n"):
        if line.startswith(b"--- "):
            if name is not None:
                out.append((name, b"\n".join(lines)))
            name, lines = line, []
        else:
            lines.append(line)
    if name is not None:
        out.append((name, b"\n".join(lines).rstrip(b"\n")))
    return out


def output(source):
    done = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "one"], input=source,
                          capture_output=True, timeout=LIMIT)
    out = done.stdout
    if done.returncode != 0:
        out += b"exit %d\n" % done.returncode
    return out


def main():
    command, args = sys.argv[1], sys.argv[2:]
    if command == "one":
        run(sys.stdin.buffer.read())
    elif command == "run":
        os.write(1, output(open(args[0], "rb").read()))
    elif command == "record":
        for path in args:
            found = cases(path)
            with open(os.path.splitext(path)[0] + ".out", "wb") as f:
                for name, source in found:
                    f.write(name + b"\n" + output(source))
            print(f"{path}: {len(found)} cases")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
