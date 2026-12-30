#!/usr/bin/env python3
"""Many clients over the idle pools at once: purges, servers that close, die
or send junk, four threads. No answer may go to the wrong request, and the
counts must come back to nothing.

    python3 -B reuseload.py BINARY [mode] [clients] [requests]

NOLINGER=1 adds `option nolinger`.
"""

import collections, os, random, socket, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(__file__))
import reuse


def cpu(pid):
    fields = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def main():
    binary = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "always"
    clients = int(sys.argv[3]) if len(sys.argv) > 3 else 60
    requests = int(sys.argv[4]) if len(sys.argv) > 4 else 100
    server = reuse.Server()
    port = reuse.free_port()
    tmp = tempfile.mkdtemp()
    sock = os.path.join(tmp, "cli")
    path = os.path.join(tmp, "h.cfg")
    open(path, "w").write(f"""global
    nbthread 4
    thread-groups 1
    stats socket {sock} level admin
defaults
    mode http
    timeout client 10s
    timeout server 10s
    timeout connect 1s
listen l
    bind 127.0.0.1:{port}
    http-reuse {mode}
    {"option nolinger" if os.environ.get("NOLINGER") else ""}
    server s 127.0.0.1:{server.port} pool-purge-delay 100 pool-max-conn 20
""")
    proxy = subprocess.Popen([binary, "-db", "-f", path], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    seen = collections.Counter()
    bad = []
    lock = threading.Lock()

    def one(number):
        rng = random.Random(number)
        client = None
        for i in range(requests):
            if client is None or rng.random() < 0.1:
                if client:
                    client.sock.close()
                client = reuse.Client(port)
            what = rng.choices(
                ["/", "/slow5", "/bye", "/later3", "/die", "/junk"],
                [60, 20, 5, 5, 5, 5])[0]
            client.send(what)
            answer = client.answer()
            kind = "ok" if answer.startswith("c") and "r" in answer else answer.split()[0]
            with lock:
                seen[kind] += 1
                if kind == "ok":
                    if answer in seen_bodies:
                        bad.append("twice " + answer)
                    seen_bodies.add(answer)
                elif kind != "closed":
                    bad.append(f"{what}: {answer}")
            if kind != "ok":
                client.sock.close()
                client = None
            if rng.random() < 0.02:
                time.sleep(0.15)

    seen_bodies = set()
    threads = [threading.Thread(target=one, args=(n,)) for n in range(clients)]
    began = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    took = time.time() - began
    time.sleep(1.5)
    before = cpu(proxy.pid)
    time.sleep(1.0)
    idle = cpu(proxy.pid) - before
    print(f"{clients * requests} requests in {took:.1f}s: {dict(seen)}")
    print("server connections", server.count)
    print(reuse.stats(sock, "l"))
    print(f"CPU in an idle second {idle:.2f}s, alive {proxy.poll() is None}")
    print("wrong:", len(bad), bad[:5])
    proxy.kill()


main()
