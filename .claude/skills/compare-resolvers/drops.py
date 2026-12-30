#!/usr/bin/env python3
"""Where the answers to 5000 names go: how full each side's socket is and what it has dropped, about every 100 ms.

    drops.py BINARY

`haproxy` is the socket of the proxy, `script` that of the name server, `(bytes waiting, datagrams dropped)` from
/proc/net/udp. `cpu` is what the proxy has used.
"""
import os, sys, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cost  # noqa: E402


def inodes(pid):
    out = set()
    for f in os.listdir(f"/proc/{pid}/fd"):
        try:
            link = os.readlink(f"/proc/{pid}/fd/{f}")
        except OSError:
            continue
        if link.startswith("socket:["):
            out.add(link[8:-1])
    return out


def udp():
    for line in open("/proc/net/udp").read().split("\n")[1:]:
        f = line.split()
        if f:
            yield f[9], int(f[1].split(":")[1], 16), int(f[4].split(":")[1], 16), int(f[-1])


server = cost.Names()
backend = "".join(f" server s{i} h{i}.test:80 resolvers dns init-addr none\n" for i in range(cost.SERVERS))
start = time.time()
proxy = cost.Proxy(os.path.abspath(sys.argv[1]), backend, server)
try:
    got = 0
    while got < cost.SERVERS and time.time() - start < 12:
        mine = inodes(proxy.proc.pid)
        haproxy = [(rx, d) for i, _, rx, d in udp() if i in mine]
        script = [(rx, d) for _, port, rx, d in udp() if port == server.port]
        got = proxy.addressed()
        print(f"t={time.time() - start:.2f} cpu={proxy.cpu():.2f} asked={server.asked} addressed={got} "
              f"haproxy={haproxy} script={script}", flush=True)
        time.sleep(0.1)
finally:
    proxy.close()
