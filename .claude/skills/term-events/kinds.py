#!/usr/bin/env python3
"""term_events of connect timeouts, queues, `option abortonclose` and FastCGI applications.

    python3 -B kinds.py BINARY [name-part...]      prints the log lines; run with both and diff"""
import os, socket, struct, subprocess, sys, tempfile, threading, time

BIN = sys.argv[1]
WANT = sys.argv[2:]


def listener(serve, backlog=50):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(backlog)

    def run():
        while True:
            c, _ = s.accept()
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    if serve:
        threading.Thread(target=run, daemon=True).start()
    return s


def full():
    """A listener whose queue is full: a connection to it gets no answer."""
    s = listener(None, 0)
    kept = [s]
    for _ in range(3):
        c = socket.socket()
        c.setblocking(False)
        c.connect_ex(s.getsockname())
        kept.append(c)
    time.sleep(0.1)
    return kept


def rec(kind, data, rid=1):
    return struct.pack("!BBHHBB", 1, kind, rid, len(data), 0, 0) + data


def fcgi(behaviour):
    def serve(c):
        try:
            c.settimeout(3)
            c.recv(65536)
            ok = rec(6, b"Status: 200\r\nContent-Length: 2\r\n\r\nhi")
            if behaviour == "ok":
                c.sendall(ok + rec(6, b"") + rec(3, b"\0" * 8))
                time.sleep(0.5)
            elif behaviour == "noend":
                c.sendall(ok)
                time.sleep(0.2)
            elif behaviour == "part":
                c.sendall(rec(6, b"Status: 200\r\nContent-Length: 9\r\n\r\nabc"))
                time.sleep(0.2)
            elif behaviour == "stall":
                c.sendall(rec(6, b"Status: 200\r\nContent-Length: 9\r\n\r\nabc"))
                time.sleep(3)
            elif behaviour == "junk":
                c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                time.sleep(0.2)
            elif behaviour == "silent":
                time.sleep(3)
            elif behaviour == "rst":
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()
        except OSError:
            pass
    return serve


def slow(c):
    try:
        c.settimeout(3)
        c.recv(65536)
        time.sleep(1.5)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
        time.sleep(0.3)
        c.close()
    except OSError:
        pass


FCGI = ["ok", "noend", "part", "stall", "junk", "silent", "rst", "close"]
GET = "GET /%s HTTP/1.1\r\nHost: a\r\n\r\n"
# name, path, what the client does, `option abortonclose`
CASES = [("connect timeout", "full", None), ("connect timeout, client leaves", "full", "close"),
         ("connect timeout, client resets", "full", "rst"), ("connect refused", "dead", None),
         ("connect refused, client leaves", "dead", "close"), ("queue timeout", "queue", None),
         ("queued client leaves", "queue", "close"), ("queued client resets", "queue", "rst"),
         ("slow server, client leaves", "slow", "close"), ("slow server, client resets", "slow", "rst"),
         ("slow server, client half closes", "slow", "shut"), ("no server", "none", None)]
CASES += [("fcgi " + b, "f_" + b, None) for b in FCGI]
CASES += [("fcgi silent, client leaves", "f_silent", "close"), ("fcgi stall, client leaves", "f_stall", "close")]


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(name, path, leave, abort, d):
    black = full()
    servers = {"full": black[0].getsockname()[1], "dead": free(), "slow": listener(slow).getsockname()[1],
               "queue": listener(slow).getsockname()[1]}
    apps = {b: listener(fcgi(b)).getsockname()[1] for b in FCGI}
    fe = free()
    cfg = "global\n log stdout format raw daemon\n nbthread 1\ndefaults\n mode http\n log global\n" \
          " log-format \"%%ST %%tsc te=%%[term_events]\"\n timeout connect 800ms\n timeout client 3s\n" \
          " timeout server 2s\n timeout queue 500ms\n retries 1\n %s option abortonclose\n" \
          "frontend f\n bind 127.0.0.1:%d\n" % ("" if abort else "no", fe)
    names = list(servers) + ["none"] + ["f_" + b for b in FCGI]
    cfg += "".join(" use_backend b_%s if { path /%s }\n" % (n, n) for n in names)
    cfg += "".join("backend b_%s\n server s 127.0.0.1:%d%s\n" % (n, p, " maxconn 1" if n == "queue" else "")
                   for n, p in servers.items())
    cfg += "backend b_none\n"
    cfg += "".join("fcgi-app a_%s\n docroot %s\nbackend b_f_%s\n use-fcgi-app a_%s\n server s 127.0.0.1:%d proto fcgi\n"
                   % (b, d, b, b, apps[b]) for b in FCGI)
    open(d + "/c.cfg", "w").write(cfg)
    log = open(d + "/log", "w")
    p = subprocess.Popen([BIN, "-db", "-f", d + "/c.cfg"], stdout=log, stderr=log)
    try:
        time.sleep(0.4)
        first = None
        if path == "queue":
            first = socket.create_connection(("127.0.0.1", fe), timeout=3)
            first.sendall((GET % path).encode())
            time.sleep(0.2)
        c = socket.create_connection(("127.0.0.1", fe), timeout=4)
        c.sendall((GET % path).encode())
        if leave:
            time.sleep(0.3)
            if leave == "rst":
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            if leave == "shut":
                c.shutdown(socket.SHUT_WR)
                time.sleep(2)
            c.close()
        else:
            try:
                c.recv(65536)
            except OSError:
                pass
        time.sleep(2.2)
    finally:
        p.kill()
        p.wait()
        if first:
            first.close()
        for s in black:
            s.close()
    lines = [x for x in open(d + "/log").read().splitlines() if "te=" in x or "ALERT" in x]
    return lines[:1] if path == "queue" else lines


def main():
    d = tempfile.mkdtemp()
    try:
        for name, path, leave in CASES:
            for abort in (False, True):
                label = name + (" (abortonclose)" if abort else "")
                if not WANT or any(w in label for w in WANT):
                    print(label, " | ".join(run(name, path, leave, abort, d)), flush=True)
    finally:
        subprocess.run(["rm", "-rf", d])


main()
