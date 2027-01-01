#!/usr/bin/env python3
"""What a call from Lua into the running proxy costs, in one or more haproxy binaries.

    host_calls.py NAME=BINARY.. [--only sf_path,get_var] [--rounds 5] [--requests 2000] [--port 29600]
    host_calls.py --instructions NAME=BINARY.. [--only ..]

Each case is an action (or a service) which makes a call 100 times. Prints the CPU time of one call in us: the
difference from the same loop without the call. `start` is an action which returns at once against no action, and
`base` the empty loop of 100, both per request. The least of `rounds` rounds, binaries in turns (run it under
quiet.sh). With `--instructions` it counts instructions of one call under callgrind instead (slow: a minute or two
for each binary; binaries with symbols then say where they go with `--keep DIR`, which leaves the callgrind files for
`cg_parts.py`, and `--lines` by source line too)."""
import argparse, glob, os, shutil, socket, subprocess, sys, tempfile, time

N = 100

# name: (statement of the loop body, what comes before the loop)
ACTIONS = {
    "lua_call": ("noop()", "local noop = noop"),
    "sf_path": ("t.sf:path()", ""),
    "f_path": ("t.f:path()", ""),
    "f_int": ("t.f:src_port()", ""),
    "f_bool": ("t.f:always_true()", ""),
    "f_addr": ("t.f:src()", ""),
    "f_nil": ("t.f:req_hdr('nothing')", ""),
    "f_arg": ("t.f:req_hdr('host')", ""),
    "sc_lower": ("t.sc:lower('ABCdef')", ""),
    "c_add": ("t.c:add(1, '2')", ""),
    "c_ipmask": ("t.c:ipmask('10.1.2.3', '24')", ""),
    "c_crc32": ("t.c:crc32('abc')", ""),
    "get_var": ("t:get_var('txn.v')", "t:set_var('txn.v', 'abcdef')"),
    "get_var_nil": ("t:get_var('txn.none')", ""),
    "set_var": ("t:set_var('txn.v', 'abcdef')", ""),
    "set_var_int": ("t:set_var('txn.v', i)", ""),
    "unset_var": ("t:unset_var('txn.v')", ""),
    "get_headers": ("t.http:req_get_headers()", ""),
    "set_header": ("t.http:req_set_header('x-a', 'abcdef')", ""),
    "add_del_header": ("h:req_add_header('x-b', 'c') h:req_del_header('x-b')", "local h = t.http"),
    "set_path": ("t.http:req_set_path('/a/b')", ""),
    "log": ("core.log(core.info, 'abcdef')", ""),
    "txn_log": ("t:log(core.info, 'abcdef')", ""),
    "now": ("core.now()", ""),
    "map": ("m:lookup('abc')", ""),
    "map_miss": ("m:lookup('nothing')", ""),
    "priv": ("t:set_priv(t:get_priv())", ""),
    "field": ("local x = t.f", ""),
}
# Services: (statement, before the loop, after it, length of the body)
SERVICES = {
    "svc_send": ("a:send('x')", "a:set_status(200) a:add_header('content-length', '100') a:start_response()", "", 100),
    "svc_header": ("a:add_header('x-a', 'b')", "a:set_status(200)", "a:add_header('content-length', '0') "
                   "a:start_response()", 0),
    "svc_get_var": ("a:get_var('txn.v')", "a:set_var('txn.v', 'abc')",
                    "a:set_status(200) a:add_header('content-length', '0') a:start_response()", 0),
    "svc_headers": ("local x = a.headers['host'][0]", "",
                    "a:set_status(200) a:add_header('content-length', '0') a:start_response()", 0),
    "svc_base": ("", "", "a:set_status(200) a:add_header('content-length', '0') a:start_response()", 0),
}


def script():
    out = ["m = Map.new(MAP, Map._str)", "function noop() end",
           "core.register_action('empty', {'http-req'}, function(t) end)",
           "core.register_action('base', {'http-req'}, function(t) for i = 1, %d do end end)" % N]
    for name, (body, before) in ACTIONS.items():
        out.append("core.register_action('%s', {'http-req'}, function(t) %s for i = 1, %d do %s end end)"
                   % (name, before, N, body))
    for name, (body, before, after, _) in SERVICES.items():
        out.append("core.register_service('%s', 'http', function(a) %s for i = 1, %d do %s end %s end)"
                   % (name, before, N, body, after))
    return "\n".join(out) + "\n"


def config(where, port, sink):
    rules = ["    http-request lua.%s if { path /%s }" % (n, n) for n in ["empty", "base", *ACTIONS]]
    services = ["    http-request use-service lua.%s if { path /%s }" % (n, n) for n in SERVICES]
    return f"""global
    nbthread 1
    chroot /
    maxconn 100
    log 127.0.0.1:{sink} local0
    lua-prepend-path {where}/?.lua
    lua-load {where}/s.lua
defaults
    mode http
    log global
    option dontlog-normal
    timeout client 30s
    timeout connect 5s
    timeout server 30s
frontend f
    bind 127.0.0.1:{port}
""" + "\n".join(rules + services) + "\n    http-request return status 200\n"


def cpu(pid):
    """Seconds of CPU of all threads."""
    total = 0
    for task in os.listdir(f"/proc/{pid}/task"):
        total += int(open(f"/proc/{pid}/task/{task}/schedstat").read().split()[0])
    return total / 1e9


class Proxy:
    def __init__(self, binary, where, port, wrap=()):
        self.where = where
        path = f"{where}/c{port}.cfg"
        self.sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sink.bind(("127.0.0.1", 0))
        with open(path, "w") as f:
            f.write(config(where, port, self.sink.getsockname()[1]))
        self.process = subprocess.Popen([*wrap, binary, "-db", "-f", path], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.PIPE if os.environ.get("HC_STDERR") else subprocess.DEVNULL)
        for _ in range(1200):
            try:
                self.conn = socket.create_connection(("127.0.0.1", port), 1)
                break
            except OSError:
                if self.process.poll() is not None:
                    sys.exit(f"{binary} did not start: {path}")
                time.sleep(0.05)
        self.conn.settimeout(120)
        self.sink.setblocking(False)
        self.failed = set()

    def drain(self):
        """A case whose action fails has not been measured."""
        try:
            while True:
                line = self.sink.recv(4096)
                if b"Lua function" in line:
                    self.failed.add(line.split(b"Lua function")[1][:200])
        except BlockingIOError:
            pass

    def send(self, name, count, batch=16):
        request = f"GET /{name} HTTP/1.1\r\nHost: example\r\nUser-Agent: hc\r\nAccept: */*\r\n\r\n".encode()
        body = SERVICES[name][3] if name in SERVICES else 0
        left = count
        while left:
            n = min(batch, left)
            left -= n
            self.conn.sendall(request * n)
            data = b""
            while data.count(b"\r\n\r\n") < n or len(data) - data.rfind(b"\r\n\r\n") - 4 < body:
                got = self.conn.recv(65536)
                if not got:
                    sys.exit(f"{name}: closed after {data[-200:]}")
                data += got
            if data.count(b"HTTP/1.1 200") != n:
                sys.exit(f"{name}: {data[:300]}")
            self.drain()

    def stop(self):
        self.drain()
        for line in sorted(self.failed)[:5]:
            print("FAILED", line.decode(errors="replace"), file=sys.stderr)
        self.conn.close()
        self.process.terminate()
        try:
            self.process.wait(30)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.sink.close()


def timed(args, binaries, names, where):
    proxies = [Proxy(path, where, args.port + i) for i, (_, path) in enumerate(binaries)]
    least = {}
    try:
        for proxy in proxies:
            for name in names:
                proxy.send(name, 100)
        for _ in range(args.rounds):
            for name in names:
                for i, proxy in enumerate(proxies):
                    start = cpu(proxy.process.pid)
                    proxy.send(name, args.requests)
                    taken = (cpu(proxy.process.pid) - start) / args.requests * 1e6
                    least[name, i] = min(taken, least.get((name, i), taken))
    finally:
        for proxy in proxies:
            proxy.stop()
    return least


def counted(args, binaries, names, where):
    """Instructions a request, from two runs of different length."""
    least = {}
    requests = 100
    for i, (label, path) in enumerate(binaries):
        out = f"{where}/cg{i}"
        os.mkdir(out)
        wrap = ["valgrind", "--tool=callgrind", f"--callgrind-out-file={out}/out", f"--dump-instr={'yes' if args.lines else 'no'}"]
        proxy = Proxy(path, where, args.port + i, wrap)
        control = ["callgrind_control"]
        try:
            for name in names:
                proxy.send(name, 20)
            for name in names:
                subprocess.run([*control, "--zero", str(proxy.process.pid)], capture_output=True, check=True)
                proxy.send(name, requests)
                subprocess.run([*control, f"--dump={name}", str(proxy.process.pid)], capture_output=True, check=True)
        finally:
            proxy.stop()
        for file in glob.glob(f"{out}/out.*"):
            name = total = None
            for line in open(file, errors="replace"):
                if line.startswith("desc: Trigger:"):
                    name = line.split()[-1]
                elif line.startswith("totals:") or line.startswith("summary:"):
                    total = int(line.split()[1])
            if name in names:
                least[name, i] = total / requests
                if args.keep:
                    os.makedirs(args.keep, exist_ok=True)
                    shutil.copy(file, f"{args.keep}/{label}.{name}.callgrind")
    return least


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binaries", nargs="+", metavar="NAME=BINARY")
    parser.add_argument("--only")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--port", type=int, default=29600)
    parser.add_argument("--instructions", action="store_true")
    parser.add_argument("--keep")
    parser.add_argument("--lines", action="store_true")
    args = parser.parse_args()
    binaries = [(n, os.path.abspath(p)) for n, p in (b.split("=", 1) for b in args.binaries)]
    cases = args.only.split(",") if args.only else [*ACTIONS, *[s for s in SERVICES if s != "svc_base"]]
    names = ["none", "empty", "base"] + cases
    if any(c in SERVICES for c in cases):
        names.append("svc_base")
    with tempfile.TemporaryDirectory() as where:
        with open(f"{where}/m.map", "w") as f:
            f.write("abc value\n" + "".join(f"k{i} v{i}\n" for i in range(100)))
        with open(f"{where}/s.lua", "w") as f:
            f.write(script().replace("MAP", f"'{where}/m.map'"))
        least = (counted if args.instructions else timed)(args, binaries, names, where)
    unit = "instructions" if args.instructions else "us"
    digits = 0 if args.instructions else 3
    print(f"{unit:16}" + "".join(f"{n:>12}" for n, _ in binaries))

    def row(label, values):
        print(f"{label:16}" + "".join(f"{v:12.{digits}f}" for v in values))

    every = range(len(binaries))
    row("request", [least["none", i] for i in every])
    row("start", [least["empty", i] - least["none", i] for i in every])
    row("base", [least["base", i] - least["empty", i] for i in every])
    for name in cases:
        other = "svc_base" if name in SERVICES else "base"
        row(name, [(least[name, i] - least[other, i]) / N for i in every])


if __name__ == "__main__":
    main()
