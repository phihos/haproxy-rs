#!/usr/bin/env python3
"""Run Lua with the system's liblua5.4, to get what hap-lua has to reproduce.

  liblua.py run FILE [LIMIT]          run one script, print what it prints and how it ended; with LIMIT, the state's
                                      allocator refuses to go past that many bytes (tune.lua.maxmem)
  liblua.py record DATA.lua...        write DATA.out from the cases in each DATA.lua

A case file holds scripts, each introduced by a line `--- name`. The libraries opened are those in LIBS; extend it
when more of the standard library is compared. The script runs in a coroutine as chunk `=case`, as the Rust test
`tests/corpus.rs` of hap-lua runs it.
"""
import ctypes as C
import os
import subprocess
import sys

# The order of luaL_openlibs().
LIBS = [("_G", "luaopen_base"), ("package", "luaopen_package"), ("coroutine", "luaopen_coroutine"),
        ("table", "luaopen_table"), ("io", "luaopen_io"), ("os", "luaopen_os"), ("string", "luaopen_string"),
        ("math", "luaopen_math"), ("utf8", "luaopen_utf8"), ("debug", "luaopen_debug")]
LIMIT = 60


def limited_state(lib, limit):
    """A state whose allocator fails requests that would pass `limit` bytes, as hlua_alloc() does."""
    libc = C.CDLL(None)
    libc.realloc.restype, libc.realloc.argtypes = C.c_void_p, [C.c_void_p, C.c_size_t]
    libc.free.argtypes = [C.c_void_p]
    alloc_type = C.CFUNCTYPE(C.c_void_p, C.c_void_p, C.c_void_p, C.c_size_t, C.c_size_t)
    used = [0]

    def alloc(_, pointer, old, new):
        old = old if pointer else 0
        if new == 0:
            libc.free(pointer)
            used[0] -= old
            return None
        if new > old and used[0] + new - old > limit:
            return None
        result = libc.realloc(pointer, new)
        if result:
            used[0] += new - old
        return result

    callback = alloc_type(alloc)
    lib.lua_newstate.restype, lib.lua_newstate.argtypes = C.c_void_p, [alloc_type, C.c_void_p]
    # The callback must live as long as the state.
    limited_state.callback = callback
    return lib.lua_newstate(callback, None)


def run(source, limit=0):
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
    state = limited_state(lib, limit) if limit else lib.luaL_newstate()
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


def output(source, limit=0):
    done = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "one", str(limit)], input=source,
                          capture_output=True, timeout=LIMIT, env={**os.environ, "TZ": "UTC"})
    out = done.stdout
    if done.returncode != 0:
        out += b"exit %d\n" % done.returncode
    return out


def main():
    command, args = sys.argv[1], sys.argv[2:]
    if command == "one":
        run(sys.stdin.buffer.read(), int(args[0]))
    elif command == "run":
        limit = int(args[1]) if len(args) > 1 else 0
        os.write(1, output(open(args[0], "rb").read(), limit))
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
