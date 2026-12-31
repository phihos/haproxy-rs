#!/usr/bin/env python3
"""Random calls from Lua into the running proxy - `txn.f`, `sf`, `c`, `sc` with every keyword and odd arguments,
the variables, the logs, the header methods - in the reference and in other binaries, with every result and error.

    fetch_calls.py REF NAME=BINARY.. [--seed N] [--batches 60] [--calls 40] [--port 29700]

Every batch is one request whose action (of the request or the response rules) makes `calls` calls and returns
what each gave. REF runs twice: a call whose two answers differ (clocks, random numbers, counts) is left out. Of
the others each which a binary answers differently is printed. A process which ends on the way is started again
and its batch left out. The names are what REF's `f` and `c` have."""
import argparse, os, random, socket, subprocess, sys, tempfile, time

# Answers which depend on the moment or the machine, or which wait.
SKIP = {"rand", "uuid", "date", "date_us", "http_date", "uptime", "stopping", "thread", "quic_enabled", "wait_end",
        "waiting_entity", "last_entity", "accept_date", "request_date", "last_rule_file", "last_rule_line", "bytes_in", "bytes_out"}
SKIP_PREFIX = ("cur_", "res_timer", "txn_timer", "idle", "cpu_", "act_", "loadavg", "srv_", "be_", "fe_", "queue",
               "avg_", "connslots", "nbsrv", "sc_", "sc0_", "sc1_", "sc2_", "src_", "table_", "fc_", "bc_", "ssl_",
               "quic_", "h3_", "ssl")
KEEP = {"src_port", "src_is_local", "fc_err", "fc_err_str", "fc_http_major", "be_name", "be_id", "fe_name", "fe_id",
        "srv_name", "fe_defbe", "nbsrv", "be_server_timeout", "cur_server_timeout", "ssl_fc", "ssl_c_used"}

NAMES_LUA = """core.register_action('names', {'http-req'}, function(t)
  local out = {}
  for _, which in ipairs({'f', 'c'}) do
    local r = {}
    for k in pairs(getmetatable(t[which]).__index) do r[#r+1] = k end
    table.sort(r)
    out[#out+1] = table.concat(r, ' ')
  end
  t:set_var('txn.out', table.concat(out, '\\n'))
end)
"""

SERIALIZE = r"""
local function ser(v, depth)
  local t = type(v)
  if t == 'string' then
    return 's' .. #v .. ':' .. (v:sub(1, 48):gsub('[^%w%-%./ :=_,;]', function(c) return string.format('\\%02x', c:byte()) end))
  elseif t == 'number' then return math.type(v) .. ' ' .. tostring(v)
  elseif t == 'table' and (depth or 0) < 2 then
    local keys = {}
    for k in pairs(v) do keys[#keys+1] = k end
    table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
    local out = {}
    for _, k in ipairs(keys) do
      if k ~= 'date' then out[#out+1] = tostring(k) .. '=' .. ser(v[k], (depth or 0) + 1) end
    end
    return '{' .. table.concat(out, ',') .. '}'
  end
  return t == 'boolean' and tostring(v) or t
end
local function one(out, n, fn)
  local r = table.pack(pcall(fn))
  local parts = {tostring(n), r[1] and 'ok' or 'error', tostring(r.n - 1)}
  for i = 2, r.n do
    local v = r[i]
    if not r[1] and type(v) == 'string' then v = v:gsub('^.-%.lua:%d+: ', '@ '):gsub('0x%x+', 'PTR') end
    parts[#parts+1] = ser(v)
  end
  out[#out+1] = table.concat(parts, ' ')
end
"""

STRINGS = ["", "a", "A b", "abc/def/ghi", "10.1.2.3", "::1", "1,2,3", "12", "-5", "0x10", "host", "user-agent",
           "cookie", "x-list", "q", "n", "GMT", "%Y-%m-%d", "sha256", "md5", "aes", "txn.a", "sess.b", "proc.c",
           "req.d", "res.e", "txn.none", "bad name", "f", "bck", "bck/s1", "1.5", "{\"a\":{\"b\":[1,2]}}", "$.a.b",
           "a=1&b=2", "Zm9v", "deadbeef", "\\0\\1\\255x", "x\\0y", "%[path]", "utf-8 é", "a.b.c", "be", "24"]


def lua_string(text):
    return "'" + text.replace("'", "\\'") + "'"


def value(rng):
    kind = rng.randrange(20)
    if kind < 9:
        return lua_string(rng.choice(STRINGS))
    if kind < 13:
        return str(rng.choice([0, 1, -1, 2, 4, 7, 8, 16, 24, 32, 64, 100, 255, 1000, 65536, 2**31, -2**31, 2**62]))
    if kind == 13:
        return rng.choice(["1.5", "3.0", "-0.0", "1e300"])
    if kind == 14:
        return rng.choice(["true", "false"])
    if kind == 15:
        return "nil"
    if kind == 16:
        return "{}"
    if kind == 17:
        return "('x'):rep(%d)" % rng.choice([39, 40, 41, 300, 5000])
    return lua_string(str(rng.randrange(-9, 300)))


def values(rng, most=4):
    count = rng.choices(range(most), weights=[5, 4, 2, 1][:most])[0]
    return [value(rng) for _ in range(count)]


RESERVED = {"and", "break", "do", "else", "elseif", "end", "false", "for", "function", "goto", "if", "in", "local", "nil",
            "not", "or", "repeat", "return", "then", "true", "until", "while"}


def invoke(obj, name, args):
    if name not in RESERVED:
        return "return t.%s:%s(%s)" % (obj, name, ", ".join(args))
    return "return t.%s['%s'](%s)" % (obj, name, ", ".join(["t." + obj] + args))


def call(rng, fetches, converters):
    kind = rng.randrange(100)
    if kind < 40:
        return invoke(rng.choice(["f", "sf"]), rng.choice(fetches), values(rng))
    if kind < 72:
        args = [value(rng)] + values(rng) if rng.randrange(12) else []
        return invoke(rng.choice(["c", "sc"]), rng.choice(converters), args)
    if kind < 74:
        obj, name = rng.choice(["f", "c"]), rng.choice(["path", "src", "lower", "method"])
        if obj == "f" and name == "lower" or obj == "c" and name != "lower":
            obj = "c" if name == "lower" else "f"
        return "return t.%s.%s(%s)" % (obj, name, rng.choice(["", "t", "t.c", "t.sf", "1", "'x'", "{}"]))
    method = rng.choice(["get_var", "set_var", "unset_var", "get_var", "set_var", "get_priv", "set_priv", "log",
                         "Info", "Debug", "Warning", "Alert", "deflog", "clog", "cInfo", "cDebug", "now",
                         "set_header", "add_header", "del_header", "get_headers", "rep_header", "set_path",
                         "set_query", "set_method", "set_uri"])
    name = lua_string(rng.choice(["txn.a", "sess.b", "proc.c", "req.d", "res.e", "txn.f", "bad name", "txn.", "a",
                                  "txn.A_1.x", "check.x"]))
    if rng.randrange(8) == 0:
        name = value(rng)
    if method == "set_var":
        args = [name, value(rng)] + (values(rng, 2) if rng.randrange(3) == 0 else [])
    elif method in ("get_var", "unset_var"):
        args = [name] if rng.randrange(10) else values(rng, 3)
    elif method == "set_priv":
        args = [value(rng)]
    elif method == "get_priv":
        args = []
    elif method in ("log", "clog"):
        args = [rng.choice(["0", "3", "6", "7", "8", "-1", "'6'", "1.0", "1.5", "'x'", "core.info"]), value(rng)]
        if rng.randrange(10) == 0:
            args = values(rng, 3)
    elif method in ("Info", "Debug", "Warning", "Alert", "deflog", "cInfo", "cDebug"):
        args = [value(rng)] if rng.randrange(10) else values(rng, 3)
    elif method == "now":
        args = []
    if method in ("clog", "cInfo", "cDebug"):
        return "return core.%s(%s)" % (method[1:], ", ".join(args))
    if method == "now":
        return "local n = core.now() return math.type(n.sec), math.type(n.usec), n.sec > 0"
    if method.endswith(("_header", "_headers", "_path", "_query", "_method", "_uri")):
        side = rng.choice(["req", "req", "res"]) if method.endswith(("header", "headers")) else "req"
        header = lua_string(rng.choice(["x-a", "X-List", "host", "cookie", "", "bad name", "x-b"]))
        if rng.randrange(8) == 0:
            header = value(rng)
        fine = [lua_string(s) for s in ["v", "a, b", "c\\r\\nd", "n\\0l", " sp ", ""]] + ["5", "nil", "{}"]
        if method == "get_headers":
            args = values(rng, 2) if rng.randrange(6) == 0 else []
        elif method == "del_header":
            args = [header]
        elif method == "rep_header":
            args = [header, lua_string(rng.choice(["(.*)", "a", "(", "^$"])), lua_string(rng.choice(["\\\\1z", "q"]))]
        elif method in ("set_header", "add_header"):
            args = [header, rng.choice(fine)][:rng.choice([2, 2, 2, 2, 1, 0])]
        else:
            args = [lua_string(rng.choice(["/p", "a=b", "GET", "POST", "http://h/x", "/a b", ""]))]
            if rng.randrange(8) == 0:
                args = [value(rng)]
        return "return t.http:%s_%s(%s)" % (side, method, ", ".join(args))
    return "return t:%s(%s)" % (method, ", ".join(args))


def script(seed, batches, calls, fetches, converters):
    rng = random.Random(seed)
    out, sides = [SERIALIZE], []
    for batch in range(batches):
        side = rng.choice(["req", "req", "req", "res"])
        sides.append(side)
        out.append("core.register_action('b%d', {'http-%s'}, function(t) local out = {}" % (batch, side))
        for n in range(calls):
            out.append("  one(out, %d, function() %s end)" % (n, call(rng, fetches, converters)))
        out.append("  t:set_var('txn.out', table.concat(out, '\\n'))\nend)")
    return "\n".join(out) + "\n", sides


def config(where, lua, port, sides, sink):
    rules = []
    for batch, side in enumerate(sides):
        rules.append("    http-%s lua.b%d if { var(txn.b) -m int %d }" % (
            "request" if side == "req" else "response", batch, batch))
    request = [r for r in rules if "http-request" in r]
    response = [r for r in rules if "http-response" in r]
    answer = 'return status 200 content-type text/plain lf-string "%[var(txn.out)]"'
    return "\n".join([
        "global", "    nbthread 1", "    tune.bufsize 131072", "    maxconn 100",
        f"    log 127.0.0.1:{sink} local0", "    tune.lua.burst-timeout 20s", "    tune.lua.session-timeout 30s",
        f"    lua-load {where}/{lua}",
        "defaults", "    mode http", "    log global", "    timeout client 30s", "    timeout connect 5s",
        "    timeout server 30s",
        "frontend f", f"    bind 127.0.0.1:{port}",
        "    http-request set-var(txn.b) url_param(b),add(0)",
        *request,
        "    http-request %s if { var(txn.out) -m found } !{ url_param(r) -m found }" % answer,
        "    default_backend bck",
        "backend bck", "    http-response set-var(txn.keep) status", *response,
        "    http-response %s" % answer,
        f"    server s1 127.0.0.1:{port + 1}",
        "frontend g", f"    bind 127.0.0.1:{port + 1}",
        '    http-request return status 200 hdr x-list "a, b" hdr x-a one hdr set-cookie "s=1" content-type text/plain string body',
    ]) + "\n"


def request(port, batch, side):
    text = (f"POST /p/a%20b/c.txt?b={batch}{'&r=1' if side == 'res' else ''}&q=1&n=x+y HTTP/1.1\r\n"
            "Host: example.com:80\r\nUser-Agent: fc/1.0\r\nX-List: a, b,c\r\nX-List: d\r\n"
            "Cookie: s=1; t=2\r\nAuthorization: Basic dXNlcjpwYXNz\r\nContent-Length: 7\r\n"
            "Connection: close\r\n\r\na=1&b=2")
    with socket.create_connection(("127.0.0.1", port), 10) as c:
        c.sendall(text.encode())
        data = b""
        while got := c.recv(65536):
            data += got
    head, _, body = data.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200"):
        return [head.split(b"\r\n")[0]]
    return body.split(b"\n")


class Proxy:
    def __init__(self, binary, path, port):
        self.binary, self.path, self.port = binary, path, port
        self.process = None

    def start(self):
        self.process = subprocess.Popen([self.binary, "-db", "-f", self.path], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL)
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return
            except OSError:
                if self.process.poll() is not None:
                    break
                time.sleep(0.05)
        sys.exit(f"{self.binary} did not start: {self.path}")

    def stop(self):
        if self.process:
            self.process.kill()
            self.process.wait()

    def batch(self, batch, side):
        if not self.process or self.process.poll() is not None:
            self.start()
        try:
            return request(self.port, batch, side)
        except OSError:
            self.stop()
            return None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("reference")
    parser.add_argument("binaries", nargs="+", metavar="NAME=BINARY")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--batches", type=int, default=60)
    parser.add_argument("--calls", type=int, default=40)
    parser.add_argument("--port", type=int, default=29700)
    parser.add_argument("--show", type=int, default=30)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as made:
        where = os.environ.get("FC_DIR", made)
        with open(f"{where}/names.lua", "w") as f:
            f.write(NAMES_LUA)
        with open(f"{where}/names.cfg", "w") as f:
            f.write(config(where, "names.lua", args.port, [], 9).replace(
                "    default_backend", "    http-request lua.names\n    http-request return status 200 "
                'content-type text/plain lf-string "%[var(txn.out)]"\n    default_backend'))
        names = Proxy(args.reference, f"{where}/names.cfg", args.port)
        lines = names.batch(0, "req")
        names.stop()
        fetches, converters = (line.decode().split() for line in lines[:2])
        fetches = [n for n in fetches if n in KEEP or not (n in SKIP or n.startswith(SKIP_PREFIX))]
        converters = [n for n in converters if n not in ("wait_end",)]
        text, sides = script(args.seed, args.batches, args.calls, fetches, converters)
        with open(f"{where}/s.lua", "w") as f:
            f.write(text)
        runs = [("ref", args.reference), ("again", args.reference)] + [tuple(b.split("=", 1)) for b in args.binaries]
        proxies = []
        for i, (_, binary) in enumerate(runs):
            path = f"{where}/{i}.cfg"
            port = args.port + 2 * i + 2
            with open(path, "w") as f:
                f.write(config(where, "s.lua", port, sides, 9))
            proxies.append(Proxy(os.path.abspath(binary), path, port))
        answers = [[None] * args.batches for _ in proxies]
        for b in range(args.batches):
            for i, proxy in enumerate(proxies):
                answers[i][b] = proxy.batch(b, sides[b])
            # A batch the reference does not finish leaves it, and only it, without what the process had gathered
            # (variables, counts, converted dates): all start again, or the later batches differ for that.
            if any(got is None or len(got) != args.calls for got in (answers[0][b], answers[1][b])):
                for proxy in proxies:
                    proxy.stop()
        for proxy in proxies:
            proxy.stop()
        lines = text.split("\n")
        compared = left = 0
        differ = {name: 0 for name, _ in runs[2:]}
        shown = 0
        for batch in range(args.batches):
            ref, again = answers[0][batch], answers[1][batch]
            if ref is None or again is None or len(ref) != args.calls or len(again) != args.calls:
                left += args.calls
                if ref is not None and len(ref) != args.calls:
                    print(f"batch {batch} ({sides[batch]}): ref answers {ref[:1]}")
                continue
            start = next(i for i, line in enumerate(lines) if line.startswith(f"core.register_action('b{batch}'"))
            for n in range(args.calls):
                if ref[n] != again[n]:
                    left += 1
                    continue
                compared += 1
                for (name, _), got in zip(runs[2:], answers[2:]):
                    mine = got[batch]
                    mine = None if mine is None else mine[n] if len(mine) == args.calls else mine[0]
                    if mine != ref[n]:
                        differ[name] += 1
                        if shown < args.show:
                            shown += 1
                            print(f"batch {batch} {sides[batch]} call {n}: {lines[start + 1 + n].strip()[:200]}")
                            print(f"    ref  {ref[n][:200]!r}\n    {name:4} {mine and mine[:200]!r}")
        print(f"seed {args.seed}: {compared} calls compared, {left} left out; differ: {differ}")
        sys.exit(1 if any(differ.values()) else 0)


if __name__ == "__main__":
    main()
