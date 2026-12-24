#!/usr/bin/env python3
"""Keep-alive traffic while clients change states, weights and addresses, then
clients which do not read, and a huge line.

    python3 -B load.py <haproxy binary>

Expect no errors, the same count of requests for each server afterwards, 50
served beside the stuck clients, and `alive True`. Run it for ours, and for the
reference when a number looks odd."""

import collections
import random
import socket
import sys
import threading
import time

import cli_compare

SECONDS = 5


def main():
    servers = {"s1": cli_compare.backend(b"s1"), "s2": cli_compare.backend(b"s2")}
    fe, li = cli_compare.free_ports(2)
    ports = dict(servers, fe=fe, li=li)
    run = cli_compare.Run(sys.argv[1], ports, 16384)
    stop = time.time() + SECONDS
    served, errors = collections.Counter(), collections.Counter()

    def command(text):
        return run.talk("adm", [text.encode() + b"\n"]).decode("latin1")

    def get(c, extra=b""):
        c.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n" + extra + b"\r\n")
        data = b""
        while not data.endswith(b"\r\n\r\nok"):
            more = c.recv(4096)
            if not more:
                raise OSError("eof " + data[9:12].decode())
            data += more
        return data.split(b"srv: ")[1][:2].decode()

    def connect():
        return socket.create_connection(("127.0.0.1", fe), 3)

    def load():
        while time.time() < stop:
            try:
                with connect() as c:
                    for _ in range(5):
                        served[get(c)] += 1
            except OSError as e:
                errors[str(e)[:40]] += 1

    def admin(seed):
        r = random.Random(seed)
        while time.time() < stop:
            i = r.choice(["s1", "s2"])
            text = command(
                r.choice(
                    [
                        f"disable server be/{i}",
                        f"enable server be/{i}",
                        f"set weight be/{i} {r.randrange(0, 20)}",
                        f"set server be/{i} state drain",
                        f"set server be/{i} state ready",
                        f"set server be/{i} addr 127.0.0.1 port {servers[i]}",
                        "clear counters",
                        "show stat;show info;help",
                    ]
                )
            )
            if "Error>" in text:
                errors["cli " + text[-30:]] += 1

    threads = [threading.Thread(target=load) for _ in range(24)]
    threads += [threading.Thread(target=admin, args=(k,)) for k in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print("requests", sum(served.values()), dict(served), "errors", dict(errors))
    for i in ("s1", "s2"):
        command(f"set server be/{i} state ready;set weight be/{i} 100%")
    after = collections.Counter()
    for _ in range(30):
        with connect() as c:
            after[get(c, b"connection: close\r\n")] += 1
    print("after", dict(after))

    stuck = []
    for _ in range(8):
        s = run.connect("adm")
        s.settimeout(2)
        try:
            s.sendall(b"prompt\n" + b"show stat typed;show info typed;help\n" * 3000)
        except OSError:
            pass
        stuck.append(s)
    started, ok = time.time(), 0
    for _ in range(50):
        with connect() as c:
            ok += bool(get(c))
    print("beside stuck clients", ok, "in", round(time.time() - started, 2), "s")
    for s in stuck:
        s.close()
    with run.connect("adm") as s:
        try:
            s.sendall(b"x" * 3_000_000)
        except OSError as e:
            print("long line:", type(e).__name__)
    time.sleep(0.3)
    print("alive", run.process.poll() is None and "Name:" in command("show info"))
    run.stop()


if __name__ == "__main__":
    main()
