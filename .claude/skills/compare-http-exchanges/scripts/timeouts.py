#!/usr/bin/env python3
"""What starts a timeout anew: peers which send a message, or part of one, a
little at a time, through the reference and through ours, all at once.

    python3 -B timeouts.py [name-substring ...]     # -v prints every case
    python3 -B timeouts.py random SEED COUNT        # COUNT variants drawn from the cases below

Per case: status, the bytes and the time of the answer, and the log's
termination state and total time. Times within 0.5 s count as the same.
`timeout client` is 4 s, `server` 2 s, `http-request` 3 s, `http-keep-alive`
1.5 s, `tunnel` 3 s.
"""
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time

REF = "/home/user/upstream/ref/haproxy"
OURS = os.path.abspath(os.environ.get("OURS", "target/debug/haproxy"))
HEAD = b"HTTP/1.1 200 OK\r\n"


def steps(conn, parts, pause):
    for i, part in enumerate(parts):
        if i:
            time.sleep(pause)
        if part:
            conn.sendall(part)


def chunked(*parts):
    return [HEAD + b"transfer-encoding: chunked\r\n\r\n"] + list(parts)


def pieces(data, size):
    return [data[i:i + size] for i in range(0, len(data), size)]


def interim(n, last):
    return [b"HTTP/1.1 102 Processing\r\n\r\n"] * n + last


# What the HTTP/1 server sends and the pause between two parts.
H1 = {
    "head-lines": ([HEAD] + [b"x-%d: 1\r\n" % i for i in range(8)] + [b"content-length: 2\r\n\r\nok"], 0.5),
    "head-late": ([b"", HEAD, b"content-length: 2\r\n\r\nok"], 1.5),
    "head-first-bytes": (pieces(b"HTTP/1.1 200", 1) + [b" OK\r\ncontent-length: 0\r\n\r\n"], 0.4),
    "silent": ([b""], 1),
    "body-bytes": ([HEAD + b"content-length: 8\r\n\r\n"] + [b"x"] * 8, 0.7),
    "body-stall": ([HEAD + b"content-length: 8\r\n\r\nx", b"", b"x"], 2.5),
    "interim-then-head": (interim(4, [HEAD + b"content-length: 2\r\n\r\nok"]), 1.2),
    "interim-then-slow-head": (interim(1, [HEAD] + [b"x: 1\r\n"] * 8 + [b"\r\n"]), 0.6),
    "interim-pieces": (pieces(b"HTTP/1.1 102 Processing\r\n\r\n", 3) + [HEAD + b"content-length: 0\r\n\r\n"], 0.4),
    "chunk-size-pieces": (chunked(*pieces(b"1;abcdefgh", 1), b"\r\nx\r\n0\r\n\r\n"), 0.5),
    "chunk-data-pieces": (chunked(b"8\r\n", *[b"x"] * 8, b"\r\n0\r\n\r\n"), 0.5),
    "chunk-crlf-pieces": (chunked(b"1\r\nx", b"\r", b"", b"", b"", b"", b"\n0\r\n\r\n"), 0.5),
    "trailer-lines": (chunked(b"1\r\nx\r\n0\r\n", *[b"t: 1\r\n"] * 8, b"\r\n"), 0.5),
    "last-chunk-pieces": (chunked(b"1\r\nx\r\n", b"0", b"", b"\r", b"", b"\n", b"", b"\r\n"), 0.5),
}


def h1_server(conn):
    buf = b""
    while b"\r\n\r\n" not in buf:
        data = conn.recv(9999)
        if not data:
            return
        buf += data
    path = buf.split()[1].decode()
    name = path[1:].split("?")[0]
    if name == "upload-silent" or name == "upload-answer":
        if name == "upload-answer":
            conn.sendall(HEAD + b"content-length: 8\r\n\r\nx")
        while conn.recv(9999):
            pass
        return
    if name == "upload-then-head":
        while b"0\r\n\r\n" not in buf:
            data = conn.recv(9999)
            if not data:
                return
            buf += data
        steps(conn, [HEAD, b"x: 1\r\n", b"x: 1\r\n", b"x: 1\r\n", b"x: 1\r\n", b"\r\n"], 0.5)
        return
    if name.startswith("tunnel"):
        conn.sendall(b"HTTP/1.1 101 Switching\r\nconnection: upgrade\r\nupgrade: x\r\n\r\n")
        if name == "tunnel-bytes":
            steps(conn, [b"x"] * 7, 1.0)
        while conn.recv(9999):
            pass
        return
    parts, pause = H1.get(name, ([HEAD + b"content-length: 0\r\n\r\n"], 0))
    steps(conn, parts, pause)
    time.sleep(8)


def frame(kind, flags, stream, data):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + data


def literal(name, value):
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


BLOCK = b"\x88" + literal(b"x-a", b"1") * 4

# Over HTTP/2: the frames which answer stream 1, and the pause.
H2 = {
    "h2-headers-pieces": (pieces(frame(1, 5, 1, BLOCK), 5), 0.5),
    "h2-continuation": ([frame(1, 1, 1, b"\x88")] + [frame(9, 0, 1, literal(b"x", b"1"))] * 7 + [frame(9, 4, 1, b"")], 0.5),
    "h2-data-pieces": ([frame(1, 4, 1, b"\x88")] + pieces(frame(0, 1, 1, b"x" * 8), 3), 0.7),
    "h2-ping": ([frame(6, 0, 0, b"12345678")] * 7 + [frame(1, 5, 1, b"\x88")], 0.5),
    "h2-interim": ([frame(1, 4, 1, literal(b":status", b"102"))] * 4 + [frame(1, 5, 1, b"\x88")], 1.2),
    "h2-empty-data": ([frame(1, 4, 1, b"\x88")] + [frame(0, 0, 1, b"")] * 7 + [frame(0, 1, 1, b"x")], 0.5),
}


def exactly(conn, n):
    buf = b""
    while len(buf) < n:
        data = conn.recv(n - len(buf))
        if not data:
            raise OSError
        buf += data
    return buf


def h2_server(conn):
    exactly(conn, 24)
    conn.sendall(frame(4, 0, 0, b""))
    name = None
    while True:
        head = exactly(conn, 9)
        body = exactly(conn, int.from_bytes(head[:3], "big"))
        if head[3] == 4 and not head[4] & 1:
            conn.sendall(frame(4, 1, 0, b""))
        if head[3] == 1:
            name = next(n for n in H2 if n.encode() in body)
            parts, pause = H2[name]
            steps(conn, parts, pause)


def record(kind, data):
    return bytes([1, kind, 0, 1]) + len(data).to_bytes(2, "big") + b"\x00\x00" + data


CGI = b"Status: 200\r\n"
FCGI = {
    "fcgi-head-records": ([record(6, CGI)] + [record(6, b"x: 1\r\n")] * 7 + [record(6, b"\r\nok"), record(3, bytes(8))], 0.5),
    "fcgi-record-pieces": (pieces(record(6, CGI + b"\r\nok"), 4) + [record(3, bytes(8))], 0.5),
    "fcgi-data-pieces": ([record(6, CGI + b"content-length: 8\r\n\r\n")] + pieces(record(6, b"x" * 8), 2) + [record(3, bytes(8))], 0.6),
    "fcgi-stderr": ([record(7, b"e")] * 7 + [record(6, CGI + b"\r\nok"), record(3, bytes(8))], 0.5),
}


def fcgi_server(conn):
    buf = b""
    while True:
        data = conn.recv(9999)
        if not data:
            return
        buf += data
        name = next((n for n in FCGI if n.encode() in buf), None)
        if name and record(5, b"") in buf:
            break
    parts, pause = FCGI[name]
    steps(conn, parts, pause)
    time.sleep(8)


def serve(behaviour):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(100)

    def quietly(conn):
        try:
            behaviour(conn)
        except OSError:
            pass
        conn.close()

    def loop():
        while True:
            conn, _ = s.accept()
            threading.Thread(target=quietly, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def get(name, extra=b""):
    return b"GET /" + name.encode() + b" HTTP/1.1\r\nhost: a\r\n" + extra + b"connection: close\r\n\r\n"


def post(name):
    return b"POST /" + name.encode() + b" HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"


UPGRADE = b" HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: x\r\n\r\n"
END = b"0\r\n\r\n"

# name: the listener, what the client sends and the pause between two parts
CASES = {name: ("h1", [get(name)], 0) for name in H1}
CASES.update({name: ("h2", [get(name)], 0) for name in H2})
CASES.update({name: ("fcgi", [get(name)], 0) for name in FCGI})
for listener in ("h1", "indep"):
    tag = "" if listener == "h1" else "indep-"
    CASES.update({
        tag + "upload-silent": (listener, [post("upload-silent")] + [b"1\r\nx\r\n"] * 5 + [END], 0.7),
        tag + "upload-then-head": (listener, [post("upload-then-head")] + [b"1\r\nx\r\n"] * 5 + [END], 0.7),
        tag + "upload-answer": (listener, [post("upload-answer")] + [b"1\r\nx\r\n"] * 5 + [END], 0.7),
    })
CASES.update({
    "tunnel-silent": ("h1", [b"GET /tunnel-silent" + UPGRADE], 0),
    "tunnel-bytes": ("h1", [b"GET /tunnel-bytes" + UPGRADE], 0),
    "tunnel-client": ("h1", [b"GET /tunnel-silent" + UPGRADE] + [b"x"] * 6, 1.0),
    "req-lines": ("h1", [b"GET /body-bytes HTTP/1.1\r\n"] + [b"x: 1\r\n"] * 10 + [b"\r\n"], 0.5),
    "req-first-line": ("h1", pieces(get("silent")[:12], 1), 0.5),
    "req-late": ("h1", [b"", b"GET / HTTP/1.1\r\n"], 2),
    "req-nothing": ("h1", [b""], 0),
    "keepalive-idle": ("h1", [b"GET /head-late HTTP/1.1\r\nhost: a\r\n\r\n", b"", b"GET /x"], 3.2),
    "keepalive-lines": ("h1", [b"GET /x HTTP/1.1\r\nhost: a\r\n\r\n", b"GET /silent HTTP/1.1\r\n"] + [b"x: 1\r\n"] * 8, 0.6),
    "client-upload-pieces": ("long", [post("upload-silent")] + pieces(b"1;abcdefghijkl", 1), 0.6),
    "client-upload-trailers": ("long", [post("upload-silent") + b"0\r\n"] + [b"t: 1\r\n"] * 10, 0.6),
    "client-upload-bytes": ("long", [post("upload-silent") + b"20\r\n"] + [b"x"] * 9, 0.6),
})

# `set-timeout server` around a head which is in pieces: the listener's rules
# set it from a header of the request.
for name, seconds in (("head-lines", "6000"), ("head-lines", "1000"), ("head-late", "1000"),
                      ("interim-then-slow-head", "9000"), ("body-stall", "1000"), ("silent", "3000")):
    CASES["set%s-%s" % (seconds, name)] = (
        "set", [get(name, b"x-req: %s\r\n" % seconds.encode())], 0)
    CASES["rsp%s-%s" % (seconds, name)] = (
        "set", [get(name, b"x-rsp: %s\r\n" % seconds.encode())], 0)
CASES["set6-upload-then-head"] = (
    "set", [post("upload-then-head").replace(b"\r\n\r\n", b"\r\nx-req: 6001\r\n\r\n")]
    + [b"1\r\nx\r\n"] * 5 + [END], 0.7)
CASES["set6-h2-headers-pieces"] = ("seth2", [get("h2-headers-pieces", b"x-req: 6000\r\n")], 0)
CASES["set1-h2-interim"] = ("seth2", [get("h2-interim", b"x-req: 1000\r\n")], 0)
CASES["set6-fcgi-head-records"] = ("setfcgi", [get("fcgi-head-records", b"x-req: 6000\r\n")], 0)
CASES["set1-fcgi-stderr"] = ("setfcgi", [get("fcgi-stderr", b"x-req: 1000\r\n")], 0)

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"")
# :method GET, :scheme http, :path, :authority
ASK = b"\x82\x86" + literal(b":path", b"/body-bytes") + literal(b":authority", b"a")
CASES.update({
    "c-h2-headers-pieces": ("h2c", [PREFACE] + pieces(frame(1, 5, 1, ASK), 4), 0.5),
    "c-h2-continuation": ("h2c", [PREFACE, frame(1, 1, 1, ASK)] + [frame(9, 0, 1, literal(b"x", b"1"))] * 10, 0.6),
    "c-h2-ping": ("h2c", [PREFACE] + [frame(6, 0, 0, b"12345678")] * 8, 0.6),
    "c-h2-data": ("h2c", [PREFACE, frame(1, 4, 1, b"\x83\x86" + literal(b":path", b"/upload-silent"))]
                  + pieces(frame(0, 0, 1, b"x" * 30), 3), 0.6),
})


def randomize(seed, count):
    """Adds `count` variants of the cases, other parts, splits and pauses, and returns their names."""
    rng = random.Random(seed)
    names = []
    base = list(CASES)
    tables = {"h1": H1, "h2": H2, "fcgi": FCGI}
    pauses = [0.2, 0.4, 0.7, 0.9, 1.2, 2.4, 2.8]

    def vary(parts):
        parts = list(parts)
        if len(parts) > 2 and rng.random() < 0.4:
            del parts[rng.randrange(1, len(parts) - 1)]
        for _ in range(rng.choice([0, 1, 1, 2])):
            at = rng.randrange(len(parts))
            if len(parts[at]) > 1:
                cut = rng.randrange(1, len(parts[at]))
                parts[at:at + 1] = [parts[at][:cut], parts[at][cut:]]
        if rng.random() < 0.25:
            parts = parts[:rng.randrange(1, len(parts) + 1)]
        return parts

    for number in range(count):
        listener, parts, pause = CASES[rng.choice(base)]
        table = tables.get(listener)
        path = parts[0].split()[1][1:].decode() if table and parts[0].startswith(b"GET /") else None
        name = "r%03d" % number
        if path in (table or {}):
            name = {"h1": "r", "h2": "h2r", "fcgi": "fcgir"}[listener] + "%03d" % number
            served, wait = table[path]
            table[name] = (vary(served), rng.choice(pauses))
            CASES[name] = (listener, [get(name)], 0)
        else:
            CASES[name] = (listener, vary(parts), rng.choice(pauses))
        names.append(name)
    return names


def config(ports, back):
    text = f"""global
    log stdout format raw local0
defaults
    mode http
    log global
    log-format "%ci %HP %ST %TR/%Tw/%Tc/%Tr/%Ta %tsc"
    timeout connect 1s
    timeout client 4s
    timeout server 2s
    timeout http-request 3s
    timeout http-keep-alive 1500ms
    timeout tunnel 3s
listen h1
    bind 127.0.0.1:{ports['h1']}
    server s 127.0.0.1:{back['h1']}
listen long
    bind 127.0.0.1:{ports['long']}
    timeout server 9s
    server s 127.0.0.1:{back['h1']}
listen indep
    bind 127.0.0.1:{ports['indep']}
    option independent-streams
    server s 127.0.0.1:{back['h1']}
listen h2c
    bind 127.0.0.1:{ports['h2c']} proto h2
    server s 127.0.0.1:{back['h1']}
listen h2
    bind 127.0.0.1:{ports['h2']}
    server s 127.0.0.1:{back['h2']} proto h2
fcgi-app app
    docroot /
listen fcgi
    bind 127.0.0.1:{ports['fcgi']}
    use-fcgi-app app
    server s 127.0.0.1:{back['fcgi']} proto fcgi
"""
    rules = """    http-request set-var(txn.r) req.hdr(x-rsp)
    http-request set-timeout server req.hdr(x-req) if { req.hdr(x-req) -m found }
    http-response set-timeout server var(txn.r) if { var(txn.r) -m found }
"""
    for name, to, proto in (("set", "h1", ""), ("seth2", "h2", " proto h2"), ("setfcgi", "fcgi", " proto fcgi")):
        app = "    use-fcgi-app app\n" if to == "fcgi" else ""
        text += f"""listen {name}
    bind 127.0.0.1:{ports[name]}
{rules}{app}    server s 127.0.0.1:{back[to]}{proto}
"""
    return text


def client(port, parts, pause, out):
    start = time.time()
    got = b""
    times = []
    conn = socket.create_connection(("127.0.0.1", port))

    def read():
        nonlocal got
        try:
            while data := conn.recv(65536):
                got += data
                times.append(time.time() - start)
        except OSError:
            pass
        times.append(time.time() - start)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        for i, part in enumerate(parts):
            if i:
                time.sleep(pause)
            if not reader.is_alive():
                break
            if part:
                conn.sendall(part)
    except OSError:
        pass
    reader.join(12)
    status = got[9:12].decode() if got.startswith(b"HTTP/") else got[:4].hex()
    out.append((status, len(got), times[0] if times else 99, times[-1] if times else 99))
    conn.close()


def run(binary, names):
    directory = tempfile.mkdtemp(prefix="timeouts-")
    back = {"h1": serve(h1_server), "h2": serve(h2_server), "fcgi": serve(fcgi_server)}
    holders = {n: socket.socket() for n in ("h1", "long", "indep", "h2c", "h2", "fcgi", "set", "seth2", "setfcgi")}
    for s in holders.values():
        s.bind(("127.0.0.1", 0))
    ports = {n: s.getsockname()[1] for n, s in holders.items()}
    for s in holders.values():
        s.close()
    with open(directory + "/cfg", "w") as f:
        f.write(config(ports, back))
    log = open(directory + "/log", "w")
    proc = subprocess.Popen([binary, "-db", "-f", directory + "/cfg"], stdout=log, stderr=subprocess.DEVNULL)
    # Loaded, a debug binary takes seconds to listen, and every case would find the port closed.
    for _ in range(100):
        try:
            real_connect(("127.0.0.1", ports["h1"])).close()
            break
        except OSError:
            time.sleep(0.1)
    time.sleep(0.8)
    results = {}
    threads = []
    # one frontend per case would tell the log lines apart; a client address does too
    for i, name in enumerate(names):
        listener, parts, pause = CASES[name]
        results[name] = []
        threads.append(threading.Thread(target=client_from, args=(i, ports[listener], parts, pause, results[name]), daemon=True))
    for t in threads:
        t.start()
    for t in threads:
        t.join(25)
    time.sleep(0.5)
    if (proc.poll() or 0) < 0:
        CRASHED.add(binary)
    proc.kill()
    proc.wait()
    logs = {}
    for line in open(directory + "/log"):
        words = line.split()
        if len(words) == 5 and words[0].startswith("127.1."):
            high, low = words[0].split(".")[2:]
            logs.setdefault(names[int(high) * 250 + int(low) - 1], []).append(words[2:])
    return {n: (results[n][0] if results[n] else None, logs.get(n, [])) for n in names}


CRASHED = set()
local = threading.local()
real_connect = socket.create_connection


def client_from(index, port, parts, pause, out):
    local.source = ("127.1.%d.%d" % (index // 250, index % 250 + 1), 0)
    client(port, parts, pause, out)


def connect_from(address, *args, **kwargs):
    source = getattr(local, "source", None)
    return real_connect(address, source_address=source) if source else real_connect(address, *args, **kwargs)


def same(a, b):
    ours, theirs = a[0], b[0]
    if ours is None or theirs is None or ours[:2] != theirs[:2]:
        return False
    if abs(ours[2] - theirs[2]) > 0.5 or abs(ours[3] - theirs[3]) > 0.5:
        return False
    if len(a[1]) != len(b[1]):
        return False
    for x, y in zip(a[1], b[1]):
        total = [int(v[1].split("/")[-1]) for v in (x, y)]
        if x[0] != y[0] or x[2] != y[2] or abs(total[0] - total[1]) > 500:
            return False
    return True


def show(value):
    answer, lines = value
    text = "-" if answer is None else "%s %dB %.1f..%.1fs" % answer
    return text + "  " + " | ".join(" ".join(x) for x in lines)


def main():
    socket.create_connection = connect_from
    wanted = [a for a in sys.argv[1:] if a != "-v"]
    drawn = wanted[:1] == ["random"]
    if drawn:
        names = randomize(int(wanted[1]), int(wanted[2]))
    else:
        names = [n for n in CASES if not wanted or any(w in n for w in wanted)]
    out = {}
    threads = [threading.Thread(target=lambda b=b: out.__setitem__(b, run(b, names))) for b in (REF, OURS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    differ = 0
    for name in names:
        equal = same(out[OURS][name], out[REF][name])
        differ += not equal
        if not equal or "-v" in sys.argv:
            print("%s%s\n  ref  %s\n  ours %s" % (name, "" if equal else "  DIFFERS", show(out[REF][name]), show(out[OURS][name])))
    print(f"{len(names)} cases, {differ} differ")
    if drawn:
        # The point: the reference went on for longer than its shortest timeout or ended the stream itself.
        reached = [n for n in names if out[REF][n][0] and (out[REF][n][0][3] >= 1.5 or
                   any(not line[-1].startswith("--") for line in out[REF][n][1]))]
        print("SAMPLE " + json.dumps({"cases": names, "reached": reached,
                                      "differ": [n for n in names if not same(out[OURS][n], out[REF][n])],
                                      "crashed": names if REF in CRASHED else []}))


if __name__ == "__main__":
    main()
