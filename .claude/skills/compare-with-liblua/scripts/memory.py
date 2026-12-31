#!/usr/bin/env python3
"""Where the memory of Lua goes, beside the reference: run it for `C` and for each build in turn.

    memory.py kinds C|LUA_RUN             bytes of resident memory and of `collectgarbage("count")` per object
    memory.py rest HAPROXY PORT           VmRSS with nbthread 8: no script, an empty one and a usual one, `lua-load`
                                          and `lua-load-per-thread`, at start and after 4000 requests
    memory.py dump HAPROXY PORT ENTRIES ROUNDS [MAXMEM]
                                          VmRSS and its peak around repeated `stktable:dump()` of a full table

A debug build does for these (the heap is the same), and builds in a tenth of the time."""
import os, shutil, socket, subprocess, sys, tempfile, time

LIBLUA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "liblua.py")

KINDS = r'''
local function rss()
  for l in io.lines("/proc/self/status") do
    local v = l:match("^VmRSS:%s*(%d+)")
    if v then return tonumber(v) end
  end
end
local N = 200000
local keep = {}
for i = 1, N do keep[i] = false end
local function measure(name, make)
  collectgarbage(); collectgarbage()
  local r, c = rss(), collectgarbage("count")
  for i = 1, N do keep[i] = make(i) end
  collectgarbage()
  print(string.format("%-22s rss %7.1f B  count %7.1f B", name, (rss() - r) * 1024 / N, (collectgarbage("count") - c) * 1024 / N))
  for i = 1, N do keep[i] = false end
  collectgarbage()
end
local which = "%s"
if which == "table" then measure("empty table", function() return {} end)
elseif which == "table2" then measure("table {i, i}", function(i) return { i, i } end)
elseif which == "record" then measure("table {a=,b=}", function(i) return { a = i, b = true } end)
elseif which == "record4" then measure("table 4 fields", function(i) return { a = i, b = true, c = 1, d = 2 } end)
elseif which == "string" then measure("string 12 bytes", function(i) return "k" .. (1000000000 + i) end)
elseif which == "long" then measure("string 60 bytes", function(i) return string.format("%060d", i) end)
elseif which == "closure" then measure("closure 1 upvalue", function(i) return function() return i end end)
elseif which == "closure0" then measure("closure no upvalue", function(i) return function(x) return x end end)
elseif which == "thread" then N = 20000; measure("coroutine suspended", function(i) local c = coroutine.create(function() coroutine.yield() end); coroutine.resume(c); return c end)
elseif which == "thread0" then N = 20000; measure("coroutine new", function(i) return coroutine.create(function() end) end)
end
'''
# `%` of the Lua patterns and formats must not be taken for the place of the name.
KINDS = KINDS.replace('local which = "%s"', "local which = WHICH")

USUAL = r'''
local routes = { api = "be_api", static = "be_static" }
local hits = {}
core.register_converters("routeof", function(path) return routes[path:match("^/([^/]*)")] or "be_default" end)
core.register_fetches("client_tag", function(txn)
  return string.format("%s:%s", txn.f:src(), txn.sf:req_hdr("user-agent"))
end)
core.register_action("count", { "http-req" }, function(txn)
  local p = txn.sf:path()
  hits[p] = (hits[p] or 0) + 1
  txn:set_var("txn.hits", hits[p])
  local parts = {}
  for w in p:gmatch("[^/]+") do parts[#parts + 1] = w end
  txn.http:req_set_header("x-parts", table.concat(parts, ","))
end)
core.register_service("hello", "http", function(applet)
  local body = "hello " .. applet.path .. "\n"
  applet:set_status(200)
  applet:add_header("content-length", #body)
  applet:add_header("content-type", "text/plain")
  applet:start_response()
  applet:send(body)
end)
core.register_task(function()
  while true do core.msleep(1000) end
end)
'''


def kinds(who, where):
    for name in ("table", "table2", "record", "record4", "string", "long", "closure", "closure0", "thread", "thread0"):
        with open(f"{where}/k.lua", "w") as f:
            f.write(KINDS.replace("local which = WHICH", f'local which = "{name}"'))
        command = ["python3", "-B", LIBLUA, "run"] if who == "C" else [who]
        subprocess.run([*command, f"{where}/k.lua"], timeout=120)


def status(process, *names):
    with open(f"/proc/{process.pid}/status") as f:
        fields = dict(line.split(":", 1) for line in f)
    return [int(fields[n].split()[0]) for n in names]


def start(binary, where, config):
    with open(f"{where}/c.cfg", "w") as f:
        f.write(config)
    process = subprocess.Popen([binary, "-db", "-f", f"{where}/c.cfg"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    time.sleep(1)
    assert process.poll() is None, f"{binary} did not start"
    return process


def exchange(port, request):
    with socket.create_connection(("127.0.0.1", port), 10) as c:
        c.settimeout(100)
        c.sendall(request)
        got = b""
        while data := c.recv(65536):
            got += data
    return got


DEFAULTS = """defaults
  mode http
  timeout client 60s
  timeout server 60s
  timeout connect 5s
"""


def rest(binary, port, where):
    with open(f"{where}/usual.lua", "w") as f:
        f.write(USUAL)
    for name in ("empty.lua", "empty2.lua"):
        open(f"{where}/{name}", "w").close()
    for case in ("none", "one-empty", "per-empty", "both-empty", "one-usual", "per-usual", "both-usual"):
        load, _, script = case.partition("-")
        lines = ""
        if load in ("one", "both"):
            lines += f"  lua-load {where}/{script}.lua\n"
        if load == "per":
            lines += f"  lua-load-per-thread {where}/{script}.lua\n"
        if load == "both":
            lines += f"  lua-load-per-thread {where}/empty2.lua\n"
        rules = """  http-request lua.count if { path_beg /api }
  http-request set-header x-tag %[lua.client_tag]
  http-request set-header x-route %[path,lua.routeof]
  http-request use-service lua.hello
""" if script == "usual" else '  http-request return status 200 content-type text/plain string "hello"\n'
        process = start(binary, where, f"global\n  nbthread 8\n  maxconn 2000\n{lines}{DEFAULTS}"
                        f"frontend f\n  bind 127.0.0.1:{port}\n{rules}")
        try:
            before = status(process, "VmRSS", "RssAnon")
            bad = sum(b"200 OK" not in exchange(port, b"GET /api/a/%d HTTP/1.1\r\nhost: x\r\nuser-agent: t\r\n"
                                                b"connection: close\r\n\r\n" % (i % 50)) for i in range(4000))
            after = status(process, "VmRSS", "RssAnon")
            print(f"{case:12} start rss {before[0]:6} anon {before[1]:6}   after rss {after[0]:6} "
                  f"anon {after[1]:6}  bad {bad}")
        finally:
            process.kill()
            process.wait()


def dump(binary, port, where, entries, rounds, maxmem=None):
    with open(f"{where}/s.lua", "w") as f:
        f.write('''core.register_action("dump", { "http-req" }, function(txn)
  local t = core.backends["st"].stktable:dump()
  local n = 0
  for k, v in pairs(t) do n = n + 1 end
  txn:set_var("txn.n", n .. " " .. math.floor(collectgarbage("count") / 1024))
end)
''')
    limit = f"  tune.lua.maxmem {maxmem}\n" if maxmem else ""
    process = start(binary, where, f"""global
  nbthread 1
  maxconn 100
  stats socket {where}/sock mode 600 level admin
  stats timeout 60s
  tune.lua.burst-timeout 30s
  tune.lua.session-timeout 60s
{limit}global
  lua-load {where}/s.lua
{DEFAULTS}frontend f
  bind 127.0.0.1:{port}
  http-request lua.dump
  http-request return status 200 content-type text/plain lf-string "%[var(txn.n)]"
backend st
  stick-table type string len 32 size 2m expire 1h store gpc0,conn_cnt,http_req_rate(10s)
""")
    def memory():
        now, peak = status(process, "VmRSS", "VmHWM")
        return f"rss {now // 1024} MB, peak {peak // 1024} MB"
    try:
        c = socket.socket(socket.AF_UNIX)
        c.connect(f"{where}/sock")

        def prompt():
            got = b""
            while not got.endswith(b"> "):
                got += c.recv(65536)

        c.sendall(b"prompt\n")
        prompt()
        for i in range(0, entries, 200):
            line = ";".join(f"set table st key key{j:08} data.gpc0 {j}" for j in range(i, min(i + 200, entries)))
            c.sendall(line.encode() + b"\n")
            prompt()
        print("filled:", memory())
        c.close()
        for round in range(rounds):
            begun = time.time()
            got = exchange(port, b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
            print(f"dump {round + 1}: {got.split()[1:2]} {got.split(b'\r\n\r\n')[-1]} "
                  f"{time.time() - begun:.1f}s", memory())
    finally:
        process.kill()
        process.wait()


def main():
    command, who = sys.argv[1], sys.argv[2]
    where = tempfile.mkdtemp(prefix="lua-memory-")
    try:
        if command == "kinds":
            kinds(who, where)
        elif command == "rest":
            rest(who, int(sys.argv[3]), where)
        else:
            dump(who, int(sys.argv[3]), where, int(sys.argv[4]), int(sys.argv[5]), *sys.argv[6:])
    finally:
        shutil.rmtree(where)


if __name__ == "__main__":
    main()
