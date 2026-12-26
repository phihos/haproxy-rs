#!/usr/bin/env python3
"""`do-resolve` in request and content rules: what clients get, what is logged,
how often the name server is asked, on the reference and on ours.

    doresolve.py <reference> <ours> [--show]"""
import os, shutil, socket, struct, sys, tempfile, threading, time, difflib, re

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dns import *
from run import Proxy, free_port


def answer(query, tcp, times):
    name, kind = query.name.lower(), query.kind
    delay = 0.3 if name.startswith("slow") else 0
    if name.startswith("mute"):
        return []
    if name.startswith("nx"):
        return [(delay, reply(query, rcode=3))]
    if name.startswith("refused"):
        return [(delay, reply(query, rcode=5))]
    if name.startswith("six"):
        found = [aaaa(query.name, "fd00::6")] if kind == AAAA else []
    elif name.startswith("four"):
        found = [a(query.name, "127.0.0.4")] if kind == A else []
    elif name.startswith("alias"):
        found = [cname(query.name, "real.test"), a("real.test", "127.0.0.9")]
    elif name.startswith("both"):
        found = [a(query.name, "127.0.0.5")] if kind == A else [aaaa(query.name, "fd00::5")]
    else:
        found = [a(query.name, "127.0.0.%d" % (1 + times % 200))] if kind == A else []
    return [(delay, reply(query, found))]


NAMES = ["ok1.test", "OK1.test", "six.test", "four.test", "alias.test", "both.test", "nx.test",
         "refused.test", "mute.test", "slow1.test", "a..test", "." , "trailing.test.",
         "x" * 70 + ".test", "ok1.test", "both.test", "nx.test"]


def config(dns, ports):
    return """global
    stats socket @cli@ level admin
    stats timeout 1m
    log stderr format raw local0
defaults
    mode http
    log global
    timeout client 5s
    timeout server 5s
    timeout connect 5s
resolvers dns
    nameserver ns 127.0.0.1:%d
    resolve_retries 2
    timeout resolve 200ms
    timeout retry 200ms
    hold valid 5s
    hold nx 5s
resolvers brief
    nameserver ns 127.0.0.1:%d
    timeout retry 200ms
    hold valid 0
frontend h
    bind 127.0.0.1:%d
    log-format "%%ci h %%ST %%ts %%[var(txn.ip)] %%{+Q}r"
    http-request do-resolve(txn.ip,dns) hdr(x-name) if { path_beg /d }
    http-request do-resolve(txn.ip,dns,ipv4) hdr(x-name) if { path_beg /four }
    http-request do-resolve(txn.ip,dns,ipv6) hdr(x-name) if { path_beg /six }
    http-request do-resolve(txn.ip,brief) hdr(x-name) if { path_beg /brief }
    http-request do-resolve(txn.ip,dns) hdr(x-name),lower if { path_beg /twice }
    http-request do-resolve(txn.other,dns) str(other.test) if { path_beg /twice }
    http-request return status 200 hdr x-ip "%%[var(txn.ip)]" hdr x-other "%%[var(txn.other)]"
frontend delayed
    bind 127.0.0.1:%d
    log-format "%%ci delayed %%ST %%ts %%[var(txn.ip)]"
    tcp-request inspect-delay 2s
    tcp-request content do-resolve(txn.ip,dns) hdr(x-name) if { req.hdr(x-name) -m found }
    http-request return status 200 hdr x-ip "%%[var(txn.ip)]"
frontend hasty
    bind 127.0.0.1:%d
    log-format "%%ci hasty %%ST %%ts %%[var(txn.ip)]"
    tcp-request content do-resolve(txn.ip,dns) str(slow9.test)
    http-request return status 200 hdr x-ip "%%[var(txn.ip)]"
listen raw
    mode tcp
    bind 127.0.0.1:%d
    log-format "%%ci raw %%ts %%[var(sess.ip)]"
    tcp-request inspect-delay 2s
    tcp-request content do-resolve(sess.ip,dns) req.payload(0,0),word(1,";") if { req.payload(0,0) -m sub ";" }
    tcp-request content reject if { req.payload(0,0) -m sub ";" }
""" % (dns, dns, *ports)


def exchange(port, data, after=None, wait=3.0, answers=1):
    """Sends, maybe half-closes or resets, and returns what comes back."""
    s = socket.create_connection(("127.0.0.1", port), timeout=wait)
    s.sendall(data)
    if after == "shut":
        time.sleep(0.05)
        s.shutdown(socket.SHUT_WR)
    elif after == "reset":
        time.sleep(0.05)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        return b""
    out = b""
    try:
        while True:
            more = s.recv(65536)
            if not more:
                break
            out += more
            if out.count(b"content-length: 0\r\n\r\n") >= answers:
                break
    except OSError as e:
        out += b"<%s>" % type(e).__name__.encode()
    s.close()
    return out


def request(path, name):
    return ("GET %s HTTP/1.1\r\nhost: x\r\nx-name: %s\r\n\r\n" % (path, name)).encode()


def side(binary, directory):
    server = Server(answer)
    ports = [free_port() for _ in range(4)]
    proxy = Proxy(binary, directory, config(server.port, ports))
    http, delayed, hasty, raw = ports
    seen = []

    def note(what, *args, **kwargs):
        started = time.time()
        got = exchange(*args, **kwargs)
        headers = [l for l in got.split(b"\r\n") if l.startswith((b"HTTP", b"x-", b"<"))]
        seen.append("%s: %s%s" % (what, headers, " (waited)" if time.time() - started > 0.25 else ""))

    time.sleep(0.3)
    for path in ["/d", "/four", "/six", "/brief"]:
        for name in NAMES:
            note("%s %s" % (path, name[:20]), http, request(path, name))
    note("no header", http, b"GET /d HTTP/1.1\r\nhost: x\r\n\r\n")
    note("twice", http, request("/twice", "OK2.test"))
    note("keep-alive", http, request("/d", "ok3.test") + request("/d", "ok4.test"), answers=2)
    for name in ["ok5.test", "slow2.test", "mute2.test", "nx5.test"]:
        note("delayed " + name, delayed, request("/", name))
    note("hasty", hasty, request("/", "x"))
    time.sleep(0.6)
    note("hasty again", hasty, request("/", "x"))
    for how in ["shut", "reset"]:
        for name in ["slow3", "mute3"]:
            note("%s %s" % (how, name), http, request("/d", "%s%s.test" % (name, how)), after=how)
            note("%s %s delayed" % (how, name), delayed, request("/", "%sd%s.test" % (name, how)), after=how)
            time.sleep(1.5)
    for data in [b"ok6.test;x", b"slow4.test;x", b"mute4.test;x", b"a..b;x", b";x"]:
        note("raw %s" % data.decode(), raw, data)
    note("raw shut", raw, b"slow5.test;x", after="shut")

    # Many at once which share a resolution, and as many of their own.
    def many(prefix, count):
        got = []
        def one(i):
            out = exchange(http, request("/d", prefix.replace("#", str(i))))
            got.append(tuple(l for l in out.split(b"\r\n") if l.startswith((b"HTTP", b"x-ip"))))
        threads = [threading.Thread(target=one, args=(i,)) for i in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        kinds = sorted({(k[0], bool(len(k) > 1 and k[1] != b"x-ip: ")) for k in got if k})
        seen.append("%s: %d answers %s" % (prefix, len(got), kinds))

    many("slowshared.test", 100)
    many("own#.test", 100)
    time.sleep(1)
    counters = proxy.cli("show resolvers")
    info = [l for l in proxy.cli("show info").split("\n") if l.startswith(("FailedRes", "CurrConns"))]
    proxy.stop()
    server.stop()
    asked = {}
    for _, name, kind, _, _ in server.log:
        key = re.sub(r"own\d+", "own#", name)
        asked[key, kind] = asked.get((key, kind), 0) + 1
    logs = sorted(re.sub(r"^127\.0\.0\.1 ", "", l) for l in proxy.errors().split("\n")
                  if l.startswith("127.0.0.1 "))
    return seen + counters.split("\n") + info + ["asked %s %d" % (k, n) for k, n in sorted(asked.items())] + logs


def main():
    directory = tempfile.mkdtemp(prefix="compare-doresolve-")
    try:
        out = [None, None]
        def go(i):
            out[i] = side(sys.argv[1 + i], os.path.join(directory, str(i)))
        threads = [threading.Thread(target=go, args=(i,)) for i in (0, 1)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        diff = list(difflib.unified_diff(out[0], out[1], "reference", "ours", lineterm="", n=1))
        if "--show" in sys.argv:
            print("\n".join(out[0]))
        print("\n".join(diff) if diff else "same (%d lines)" % len(out[0]))
    finally:
        shutil.rmtree(directory, ignore_errors=True)


if __name__ == "__main__":
    main()
