#!/usr/bin/env python3
"""How long quick requests wait while Lua scripts count, in one or more haproxy binaries.

    yield_latency.py NAME=BINARY.. [--busy 0,1,3,10] [--forced-yield 100,10000,1000000] [--threads 1,4]
                     [--seconds 4] [--port 29400]

For each setting and binary: BUSY clients ask a Lua service which counts for a while, one request after the other, 4
others send small requests which run a short action, all on kept connections. Prints the median and p99 of the
small ones in ms, how many were answered, and how many of the long ones. Run it after any change of who runs when a
function yields, or of what wakes a stream: the order of turns can be right while the sockets wait for every slice.
One binary runs at a time; start it under `.claude/skills/catch-up/quiet.sh`, with the reference and the build from
before beside yours. The clients are threads of this process: figures say which is slower, not how fast a proxy is."""
import argparse, os, socket, subprocess, tempfile, threading, time

SCRIPT = """core.register_service("spin", "http", function(a)
  local n, x = tonumber(a.path:match("%d+")), 0
  for i = 1, n do x = (x * 31 + i) % 1000003 end
  local b = "x" .. x
  a:set_status(200) a:add_header("content-length", #b) a:start_response() a:send(b)
end)
core.register_action("act", {"http-req"}, function(t)
  local x = 0
  for i = 1, 300 do x = x + #t.sf:path() end
  t:set_var("txn.x", x)
end)
"""


def measure(binary, where, port, threads, forced_yield, busy, seconds):
    config = f"{where}/c.cfg"
    with open(config, "w") as f:
        f.write(f"""global
    nbthread {threads}
    tune.lua.forced-yield {forced_yield}
    lua-load {where}/s.lua
defaults
    mode http
    timeout client 9s
    timeout connect 5s
    timeout server 9s
frontend f
    bind 127.0.0.1:{port}
    http-request use-service lua.spin if {{ path_beg /s }}
    http-request lua.act
    http-request return status 200 hdr x %[var(txn.x)]
""")
    process = subprocess.Popen([binary, "-db", "-f", config], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    times, long_done, bad = [], [], []
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        end = time.time() + seconds

        def client(path, quick):
            with socket.create_connection(("127.0.0.1", port), 10) as c:
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                while time.time() < end:
                    start = time.perf_counter()
                    c.sendall(f"GET {path} HTTP/1.1\r\nHost: a\r\n\r\n".encode())
                    if b" 200 " not in c.recv(9999):
                        bad.append(path)
                        break
                    (times if quick else long_done).append((time.perf_counter() - start) * 1e3)

        clients = [threading.Thread(target=client, args=a) for a in [("/s/200000", False)] * busy + [("/q", True)] * 4]
        for t in clients:
            t.start()
        for t in clients:
            t.join()
    finally:
        process.kill()
        process.wait()
    times.sort()
    if not times:
        return "no answer"
    p50, p99 = times[len(times) // 2], times[int(len(times) * 0.99)]
    return f"{p50:7.2f} {p99:7.2f} {len(times):6d} {len(long_done):5d}" + (f" bad {len(bad)}" if bad else "")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binaries", nargs="+", metavar="NAME=BINARY")
    parser.add_argument("--busy", default="0,1,3,10")
    parser.add_argument("--forced-yield", default="100,10000,1000000")
    parser.add_argument("--threads", default="1,4")
    parser.add_argument("--seconds", type=float, default=4)
    parser.add_argument("--port", type=int, default=29400)
    args = parser.parse_args()
    numbers = lambda text: [int(n) for n in text.split(",")]
    binaries = [b.split("=", 1) for b in args.binaries]
    print("threads yield busy  " + " | ".join(f"{name:>7}: p50     p99  quick  long" for name, _ in binaries))
    port = args.port
    with tempfile.TemporaryDirectory() as where:
        with open(f"{where}/s.lua", "w") as f:
            f.write(SCRIPT)
        for threads in numbers(args.threads):
            for forced_yield in numbers(args.forced_yield):
                for busy in numbers(args.busy):
                    row = []
                    for _, binary in binaries:
                        port += 1
                        row.append(measure(os.path.abspath(binary), where, port, threads, forced_yield, busy, args.seconds))
                    print(f"{threads:7d} {forced_yield:7d} {busy:3d}  " + " | ".join(row), flush=True)


if __name__ == "__main__":
    main()
