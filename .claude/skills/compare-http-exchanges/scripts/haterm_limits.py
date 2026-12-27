#!/usr/bin/env python3
"""`mode haterm` counters and limits: the reference and ours, one scenario after the other.

    python3 -B haterm_limits.py [name-substring ...]

Each scenario starts one process of each, lets the same clients at it and prints what differs of what they saw and of
`show stat`. `counters` sends the requests of haterm_random.py and cases_haterm_h2_random.py one at a time.
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SEED", "1")
os.environ.setdefault("N", "60")
import h2frames  # noqa: E402
import haterm_random  # noqa: E402
from exchange import free_port, REF, OURS  # noqa: E402

COLUMNS = ["scur", "smax", "slim", "stot", "bin", "bout", "dreq", "ereq", "status", "rate_lim", "hrsp_1xx", "hrsp_2xx",
           "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other", "req_tot", "conn_tot", "h1sess", "h2sess", "h1req", "h2req",
           "h1_open_streams", "h2_open_connections", "h2_total_connections", "h2_backend_total_streams"]


def ask(path, command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(path)
    s.sendall(command + b"\n")
    out = b""
    while True:
        part = s.recv(65536)
        if not part:
            return out.decode()
        out += part


def stats(path):
    rows = ask(path, b"show stat").splitlines()
    names = rows[0].lstrip("# ").split(",")
    return [{k: v for k, v in zip(names, row.split(",")) if k in COLUMNS and v} for row in rows[1:] if row]


def info(path):
    keep = ("CurrConns", "CumConns", "CumReq", "MaxConnReached", "Maxconn", "CurrSslConns")
    return [x for x in ask(path, b"show info").splitlines() if x.split(":")[0] in keep]


def h1(port, data, pause=0.0, timeout=4):
    """One connection: `data` at once, or byte by byte."""
    conn = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    out, end = b"", "eof"
    try:
        for part in [bytes([b]) for b in data] if pause else [data]:
            conn.sendall(part)
            time.sleep(pause)
    except OSError:
        end = "send failed"
    try:
        while True:
            part = conn.recv(65536)
            if not part:
                break
            out += part
    except socket.timeout:
        end = "open"
    except OSError:
        end = "reset"
    conn.close()
    # Whether the write or the read finds the closing is timing.
    return haterm_random.normal(out), "eof" if end == "send failed" else end


def get(uri, extra=""):
    return ("GET %s HTTP/1.1\r\n%sConnection: close\r\n\r\n" % (uri, extra)).encode()


def counters(ports, proc):
    seen = [h1(ports["h1"], b"".join(h + b for h, b in haterm_random.case(100000 + n)[0])) for n in range(40)]
    seen = [(len(out), end) for out, end in seen]
    import cases_haterm_h2_random as random_h2
    for case in random_h2.CASES:
        seen.append(h2frames.client(ports["h2"], dict(case, quiet=0.3), proc))
    time.sleep(1.5)
    return seen


def bytewise(ports, proc):
    requests = [get("/?s=10"), get("/?r=404&s=3"), b"POST /?s=5 HTTP/1.1\r\nContent-Length: 3\r\nExpect: x\r\n\r\nabc"
                b"GET /?k=1&s=4 HTTP/1.1\r\nConnection: close\r\n\r\n",
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\na\r\n0\r\nX: y\r\n\r\n",
                b"GET /?s=1 HTTP/1.0\r\n\r\n", b"\r\n\r\nGET /?s=2 HTTP/1.1\r\nConnection: close\r\n\r\n", b"GET / HT",
                b"nonsense\r\n\r\n", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"]
    return [h1(ports["h1"], r, 0.003) for r in requests]


def maxconn(ports, proc):
    """Two places: held connections, then more which wait for one."""
    out = []
    held = [socket.create_connection(("127.0.0.1", ports["h1"]), timeout=3) for _ in range(2)]
    for c in held:
        c.sendall(b"GET /?s=1 HTTP/1.1\r\n\r\n")
    time.sleep(0.2)
    out += [haterm_random.normal(c.recv(4096)) for c in held]
    waiting = socket.create_connection(("127.0.0.1", ports["h1"]), timeout=0.5)
    waiting.sendall(get("/?s=2"))
    try:
        out.append(waiting.recv(4096))
    except socket.timeout:
        out.append(b"waits")
    held[0].close()
    waiting.settimeout(3)
    try:
        out.append(haterm_random.normal(waiting.recv(4096)))
    except socket.timeout:
        out.append(b"still waits")
    waiting.close()
    held[1].close()
    time.sleep(0.2)
    return out


def streams(ports, proc):
    """More HTTP/2 streams than the connection may have."""
    steps = [b"".join(h2frames.headers(sid, method="GET", path="/?s=2&t=200") for sid in (1, 3, 5, 7)), ("wait", 0.6)]
    return h2frames.client(ports["h2"], {"client": steps, "join_data": True}, proc)


def rate(ports, proc):
    start, out = time.time(), []
    for _ in range(8):
        out.append(h1(ports["h1"], get("/?s=1"))[0][:12])
    return out + [round(time.time() - start)]


SCENARIOS = [
    ("counters", counters, "", ""),
    ("bytewise", bytewise, "", ""),
    ("maxconn", maxconn, "  maxconn 2\n", ""),
    ("frontend-maxconn", maxconn, "", "  maxconn 2\n"),
    ("max-streams", streams, "  tune.h2.max-concurrent-streams 2\n", ""),
    ("rate", rate, "", "  rate-limit sessions 4\n"),
]


def side(binary, scenario, home, n):
    _, run, extra, front = scenario
    ports = {"h1": free_port(), "h2": free_port()}
    sock = os.path.join(home, "%d.sock" % n)
    path = os.path.join(home, "%d.cfg" % n)
    with open(path, "w") as f:
        f.write("global\n  nbthread 1\n  node n1\n  stats socket %s level admin\n%sdefaults\n  mode haterm\n"
                "  timeout client 1s\nfrontend f\n%s  bind 127.0.0.1:%d\n  bind 127.0.0.1:%d proto h2\n"
                % (sock, extra, front, ports["h1"], ports["h2"]))
    proc = subprocess.Popen([binary, "-db", "-q", "-f", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.4)
        seen = run(ports, proc)
        counted = stats(sock) + info(sock)
        return seen, counted, proc.poll()
    finally:
        proc.kill()
        proc.wait()


def main():
    for scenario in SCENARIOS:
        if len(sys.argv) > 1 and not any(a in scenario[0] for a in sys.argv[1:]):
            continue
        with tempfile.TemporaryDirectory() as home:
            a = side(REF, scenario, home, 0)
            b = side(REF if os.environ.get("BOTH") == "ref" else OURS, scenario, home, 1)
        print("== " + scenario[0], "same" if a == b else "DIFFER")
        for what, x, y in zip(("client", "counted"), a, b):
            if x != y:
                for i, (p, q) in enumerate(zip(x, y)):
                    if p != q:
                        print("  ", what, i, "\n     ref ", str(p)[:400], "\n     ours", str(q)[:400])
                if len(x) != len(y):
                    print("  ", what, len(x), len(y))
        if a[2] != b[2]:
            print("   ended", a[2], b[2])


if __name__ == "__main__":
    main()
