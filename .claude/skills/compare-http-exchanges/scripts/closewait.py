#!/usr/bin/env python3
"""Connections which never end: many clients close, half-close, reset or stall at every phase of an exchange,
and afterwards no socket of a client or a server may be left.

    closewait.py [BINARY...] [--seconds 20] [--seed 1] [--only PART] [--threads 4] [--clients 16] [--reuse always]

Without a binary: the reference, then target/debug/haproxy. The proxy has one frontend per pair of client
(h1, h2, tcp) and server (h1, h2, h3, a closed port, a port which never answers); --only keeps the pairs
whose name holds PART (`h2-dead`, `tcp-`). Printed per pair: connections made, clients which half-closed
and saw no end within 5 s, and sockets left in each state on the proxy's side after the timeouts.
"""
import argparse
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
REF = os.environ.get("HAPROXY_REF") or "/home/user/upstream/ref/haproxy"

SERVERS = ["h1", "h2", "h3", "dead", "deadh2", "hang", "hangh2"]
CLIENTS = ["h1", "h2", "tcp"]
# mode tcp passes bytes on: what the server speaks is all the same to it.
TCP_SERVERS = ["h1", "dead", "hang"]
STATES = {"01": "ESTAB", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
          "08": "CLOSE_WAIT", "09": "LAST_ACK", "0B": "CLOSING"}


def ports(n, kind=socket.SOCK_STREAM):
    held = [socket.socket(socket.AF_INET, kind) for _ in range(n)]
    for s in held:
        s.bind(("127.0.0.1", 0))
    out = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return out


def blackhole():
    """A port whose connects hang: nothing accepts, and the queue is full."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(0)
    port = listener.getsockname()[1]
    held = [listener]
    for _ in range(3):
        c = socket.socket()
        c.setblocking(False)
        c.connect_ex(("127.0.0.1", port))
        held.append(c)
    return port, held


def pairs(only):
    out = []
    for client in CLIENTS:
        for server in TCP_SERVERS if client == "tcp" else SERVERS:
            name = f"{client}-{server}"
            if only is None or only in name:
                out.append((name, client, server))
    return out


def configs(tmp, chosen, threads, reuse_mode):
    o1, o2 = ports(2)
    o3, = ports(1, socket.SOCK_DGRAM)
    dead, = ports(1)
    hang, held = blackhole()
    fronts = dict(zip([p[0] for p in chosen], ports(len(chosen))))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                    "/CN=localhost", "-keyout", f"{tmp}/k", "-out", f"{tmp}/c"], check=True, capture_output=True)
    with open(f"{tmp}/s.pem", "w") as f:
        f.write(open(f"{tmp}/c").read() + open(f"{tmp}/k").read())
    with open(f"{tmp}/big", "w") as f:
        f.write("b" * 200000)
    answer = f"""
 http-request pause 100ms if {{ path_beg /slow }}
 http-request return status 200 content-type text/plain file {tmp}/big if {{ path_beg /big }}
 http-request return status 200 content-type text/plain lf-string x if !{{ path_beg /rst }}
 http-request reject
"""
    origin = f"""global
 nbthread 2
 tune.bufsize 262144
defaults
 mode http
 timeout client 3s
 timeout server 3s
 timeout connect 1s
frontend o1
 bind 127.0.0.1:{o1}{answer}frontend o2
 bind 127.0.0.1:{o2} proto h2{answer}frontend o3
 bind quic4@127.0.0.1:{o3} ssl crt {tmp}/s.pem alpn h3{answer}"""
    lines = {
        "h1": f"127.0.0.1:{o1}",
        "h2": f"127.0.0.1:{o2} proto h2",
        "h3": f"quic4@127.0.0.1:{o3} ssl verify none alpn h3",
        "dead": f"127.0.0.1:{dead}",
        "deadh2": f"127.0.0.1:{dead} proto h2",
        "hang": f"127.0.0.1:{hang}",
        "hangh2": f"127.0.0.1:{hang} proto h2",
    }
    proxy = f"""global
 nbthread {threads}
 expose-experimental-directives
defaults
 mode http
 timeout client 1s
 timeout server 1s
 timeout connect 300ms
 default-server pool-purge-delay 1s
"""
    for name, client, server in chosen:
        mode = " mode tcp\n" if client == "tcp" else ""
        proto = " proto h2" if client == "h2" else ""
        reuse = f" http-reuse {reuse_mode}\n" if client != "tcp" else ""
        proxy += (f"listen {name}\n{mode} bind 127.0.0.1:{fronts[name]}{proto}\n{reuse}"
                  f" server s {lines[server]}\n")
    open(f"{tmp}/origin.cfg", "w").write(origin)
    open(f"{tmp}/proxy.cfg", "w").write(proxy)
    return fronts, (o1, o2, hang), held


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def h1_request(rng, path, body):
    if body:
        return f"POST {path} HTTP/1.1\r\nhost: a\r\ncontent-length: 9\r\n\r\nabcdefghi".encode()
    return f"GET {path} HTTP/1.1\r\nhost: a\r\n\r\n".encode()


def h2_request(sid, path, body):
    # Static table entries, the path and the authority literal and not indexed.
    block = (b"\x83" if body else b"\x82") + b"\x86" + b"\x04" + bytes([len(path)]) + path.encode() + b"\x01\x01a"
    if not body:
        return frame(1, 5, sid, block)
    return frame(1, 4, sid, block) + frame(0, 1, sid, b"abcdefghi")


def request_bytes(rng, client):
    count = rng.choice([1, 2, 4, 4])
    out = b""
    if client == "h2":
        out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0)
    for i in range(count):
        path = rng.choice(["/", "/", "/slow", "/big", "/rst"])
        body = rng.random() < 0.2
        out += h2_request(2 * i + 1, path, body) if client == "h2" else h1_request(rng, path, body)
    return out


def one(rng, client, port, noend):
    data = request_bytes(rng, client)
    # How much goes out before the client does what it does, and what it waits for first.
    phase = rng.choice(["nothing", "cut", "cut", "sent", "sent", "sent", "first", "first", "all"])
    action = rng.choice(["close", "close", "fin", "fin", "rst", "stall", "cancel"])
    c = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        if phase == "cut":
            data = data[:rng.randrange(1, len(data))]
        if phase != "nothing":
            at = rng.randrange(len(data) + 1)
            c.sendall(data[:at])
            if rng.random() < 0.3:
                time.sleep(rng.random() * 0.01)
            c.sendall(data[at:])
        if phase == "sent" and rng.random() < 0.5:
            time.sleep(rng.choice([0.001, 0.01, 0.05, 0.12, 0.4]))
        if phase in ("first", "all"):
            c.settimeout(0.5 if phase == "first" else 0.3)
            try:
                while c.recv(65536) and phase == "all":
                    pass
            except OSError:
                pass
        if action == "cancel" and client == "h2":
            # The streams are given up and the connection stays for a moment.
            c.sendall(b"".join(frame(3, 0, sid, struct.pack(">I", 8)) for sid in (1, 3, 5, 7)))
            time.sleep(rng.random() * 0.05)
        elif action == "rst":
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif action in ("fin", "stall"):
            if action == "fin":
                c.shutdown(socket.SHUT_WR)
            c.settimeout(5)
            until = time.time() + 6
            try:
                while c.recv(65536):
                    if time.time() > until:
                        noend["slow"] += 1
                        break
            except socket.timeout:
                noend["end"] += 1
            except OSError:
                pass
    finally:
        c.close()


def rss(pid):
    return next(int(l.split()[1]) for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS"))


def left(fronts, remotes):
    """Sockets of the proxy: those on a frontend port, and those to a server."""
    by_port = {port: name for name, port in fronts.items()}
    out = {name: Counter() for name in fronts}
    servers = Counter()
    for line in open("/proc/net/tcp").readlines()[1:]:
        words = line.split()
        local, remote, state = int(words[1].split(":")[1], 16), int(words[2].split(":")[1], 16), words[3]
        if state in ("0A", "06", "05"):
            continue
        if local in by_port:
            out[by_port[local]][STATES.get(state, state)] += 1
        elif remote in remotes:
            servers[STATES.get(state, state)] += 1
    return out, servers


def run(binary, args):
    tmp = tempfile.mkdtemp(prefix="closewait-")
    chosen = pairs(args.only)
    fronts, remotes, held = configs(tmp, chosen, args.threads, args.reuse)
    quiet = subprocess.DEVNULL
    origin = subprocess.Popen([REF, "-db", "-f", f"{tmp}/origin.cfg"], stdout=quiet, stderr=quiet)
    errors = open(f"{tmp}/errors", "w")
    proxy = subprocess.Popen([binary, "-db", "-f", f"{tmp}/proxy.cfg"], stdout=errors, stderr=errors)
    try:
        time.sleep(0.5)
        if proxy.poll() is not None or origin.poll() is not None:
            sys.exit(f"did not start: {open(f'{tmp}/errors').read()}")
        memory = [rss(proxy.pid)]
        idle = len(os.listdir(f"/proc/{proxy.pid}/fd"))
        made = Counter()
        noend = {name: Counter() for name in fronts}
        stop = time.time() + args.seconds

        def client(i):
            rng = random.Random(args.seed * 1000 + i)
            while time.time() < stop:
                name, kind, _ = rng.choice(chosen)
                try:
                    one(rng, kind, fronts[name], noend[name])
                    made[name] += 1
                except OSError:
                    made[name + " failed"] += 1

        threads = [threading.Thread(target=client, args=(i,)) for i in range(args.clients)]
        for t in threads:
            t.start()
        time.sleep(args.seconds / 4)
        memory.append(rss(proxy.pid))
        for t in threads:
            t.join()
        time.sleep(args.wait)
        memory.append(rss(proxy.pid))
        sockets, servers = left(fronts, remotes)
        print(f"== {binary}: {sum(made.values())} connections, alive {proxy.poll() is None}")
        for name, _, _ in chosen:
            print(f"  {name:12} {made[name]:6} failed {made[name + ' failed']} no-end {noend[name]['end']}"
                  f" left {dict(sockets[name]) or ''}")
        # A connect which hangs is left to the system where no `timeout connect` runs.
        print(f"  to servers: {dict(servers)}")
        kinds = Counter()
        inodes = {l.split()[9]: (n, int(l.split()[2].split(":")[1], 16), l.split()[3])
                  for n in ("tcp", "udp") for l in open(f"/proc/net/{n}").readlines()[1:]}
        for fd in os.listdir(f"/proc/{proxy.pid}/fd"):
            link = os.readlink(f"/proc/{proxy.pid}/fd/{fd}")
            found = inodes.get(link[8:-1]) if link.startswith("socket:") else None
            if not found and link.startswith("socket:"):
                unix = any(l.split()[6] == link[8:-1] for l in open("/proc/net/unix").readlines()[1:])
                link = "unix" if unix else "socket"
            if found:
                kinds[f"{found[0]} " + ("listener" if found[2] == "0A" else f"{found[1]} {found[2]}")] += 1
            else:
                kinds[link.split(":")[0]] += 1
        print(f"  descriptors: {idle} at first, {sum(kinds.values())} now {dict(kinds)}")
        print(f"  VmRSS kB: {memory[0]} at first, {memory[1]} a quarter in, {memory[2]} at the end")
    finally:
        for p in (proxy, origin):
            p.terminate()
        for p in (proxy, origin):
            p.wait()
        import shutil
        shutil.rmtree(tmp)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="*")
    parser.add_argument("--seconds", type=float, default=20)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--only")
    parser.add_argument("--reuse", default="always", help="http-reuse of every proxy")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--clients", type=int, default=16)
    parser.add_argument("--wait", type=float, default=6)
    args = parser.parse_args()
    for binary in args.binary or [REF, os.path.join(ROOT, "target/debug/haproxy")]:
        run(binary, args)


if __name__ == "__main__":
    main()
