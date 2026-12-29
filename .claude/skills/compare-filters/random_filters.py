#!/usr/bin/env python3
"""Random requests and responses through the Lua filters of bodies.lua and probe.lua, in both binaries.

usage: random_filters.py REFERENCE OURS SEED COUNT
       random_filters.py REFERENCE OURS SEED --show NUMBER...
       random_filters.py BINARY BINARY SEED --one NUMBER

--one prints all that the first binary did in one case, which may be a wrapper script which adds `-dt ...` or runs
strace. --show runs single cases again and prints the request and the diff of all that was compared.

A case is a filter (an operation and a direction), a mode, a request and a response, each cut into pieces. Compared:
what the client and the server got, the log line and, with probe.lua, the callbacks in order (their byte counts left
out: they go by how reads split). The last line is for compare-with-reference/scripts/sample_runtime.py.
"""
import difflib
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent


def pieces(r, data):
    cuts = sorted(r.randrange(len(data) + 1) for _ in range(r.choice([0, 0, 1, 3])))
    return [data[a:b] for a, b in zip([0] + cuts, cuts + [len(data)]) if b > a]


def chunked(r, data, trailer):
    out = b""
    for part in pieces(r, data):
        out += b"%x\r\n%s\r\n" % (len(part), part)
    return out + b"0\r\n" + trailer + b"\r\n"


def message(r, start, headers):
    body = bytes(r.choice(b"abcdefgh ") for _ in range(r.choice([0, 1, 2, 5, 40, 1000, 20000])))
    if r.random() < 0.5:
        return start + headers + b"transfer-encoding: chunked\r\n\r\n" + chunked(r, body, r.choice([b"", b"x-t: 1\r\n"])), body
    return start + headers + b"content-length: %d\r\n\r\n" % len(body) + body, body


def case(seed, number):
    r = random.Random("%d/%d" % (seed, number))
    mode = r.choice(["http", "http", "http", "tcp"])
    script = r.choice(["bodies", "bodies", "bodies", "probe"])
    args = ""
    if script == "bodies":
        ops = ["upper", "append", "prepend", "insert", "set", "remove", "send", "forward", "limit", "upper_hold",
               "wait", "hdr", "endwait"]
        op = r.choice(ops if mode == "http" else ["upper", "append", "prepend", "insert", "remove", "forward", "limit"])
        arg = str(r.choice([1, 3, 7, 100])) if op == "limit" else "-"
        args = "%s %s %s" % (op, arg, r.choice(["req", "res", "both"]))
    request, asked = message(r, b"%s /a HTTP/1.1\r\nhost: x\r\n" % r.choice([b"GET", b"POST", b"PUT", b"HEAD"]),
                             b"connection: close\r\n")
    if r.random() < 0.3:
        request, asked = b"GET /a HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n", b""
    response, answered = message(r, b"HTTP/1.1 %s\r\n" % r.choice([b"200 OK", b"200 OK", b"404 No", b"204 No"]), b"")
    if response.startswith(b"HTTP/1.1 204"):
        response, answered = b"HTTP/1.1 204 No\r\n\r\n", b""
    if mode == "tcp":
        request, response = asked or b"ping", answered or b"pong"
    return {"mode": mode, "script": script, "args": args, "send": pieces(r, request), "answer": pieces(r, response),
            "bodies": bool(asked or answered)}


def config(c, fe, server):
    first, second = ("A", "B") if c["script"] == "probe" else ("m", "m")
    head = """global
    tune.lua.bool-sample-conversion normal
    lua-load %s
    nbthread 1
defaults
    mode %s
    timeout client 1s
    timeout server 1s
    timeout connect 1s
    log stdout format raw local0
    log-format "LOG %s"
""" % (HERE / (c["script"] + ".lua"), c["mode"], "%ST %B %U %ts" if c["mode"] == "http" else "%B %U %ts")
    return head + """frontend fe
    bind 127.0.0.1:%d
    filter lua.%s %s
    default_backend be
backend be
    filter lua.%s %s
    server s 127.0.0.1:%d
""" % (fe, first, c["args"], second, c["args"], server)


def serve(listener, c, seen):
    listener.settimeout(4)
    try:
        conn, _ = listener.accept()
        conn.settimeout(0.4)
        got = b""
        try:
            data = conn.recv(65536)
            while data:
                got += data
                data = conn.recv(65536)
                # The answer goes once the request is quiet.
        except OSError:
            pass
        seen.append(got)
        for part in c["answer"]:
            conn.sendall(part)
            time.sleep(0.02)
        conn.close()
    except OSError:
        pass


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def dechunk(data):
    """A chunked message with its body joined: where chunks end goes by how it was read."""
    head, end, body = data.partition(b"\r\n\r\n")
    if b"chunked" not in head.lower():
        return data
    out = b""
    while True:
        size, _, rest = body.partition(b"\r\n")
        try:
            size = int(size, 16)
        except ValueError:
            return data
        if not size:
            if not rest.endswith(b"\r\n"):  # an end which is cut: shown as it came
                return data
            return head + end + out + rest
        out, body = out + rest[:size], rest[size + 2:]


def run(binary, c, directory):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    fe = free()
    path = Path(directory, "h.cfg")
    path.write_text(config(c, fe, listener.getsockname()[1]))
    seen, got = [], b""
    thread = threading.Thread(target=serve, args=(listener, c, seen), daemon=True)
    thread.start()
    with open(Path(directory, "log"), "wb") as out:
        proxy = subprocess.Popen([binary, "-db", "-f", path], stdout=out, stderr=out)
    try:
        for _ in range(200):
            try:
                client = socket.create_connection(("127.0.0.1", fe), timeout=2)
                break
            except OSError:
                time.sleep(0.02)
        else:
            return ["no listener"], False
        try:
            for part in c["send"]:
                client.sendall(part)
                # Long enough for the pieces to arrive one by one: with 20 ms the reference has at times
                # two of them at its first read, and the callbacks' number differs from itself.
                time.sleep(0.1)
            while data := client.recv(65536):
                got += data
        except socket.timeout:
            got += b"<open>"
        except OSError:
            got += b"<reset>"
        client.close()
        thread.join(2)
        time.sleep(0.1)
        crashed = (proxy.poll() or 0) < 0
    finally:
        proxy.kill()
        proxy.wait()
        listener.close()
    lines = []
    for line in Path(directory, "log").read_text(errors="replace").splitlines():
        if "NOTICE" in line or "WARNING" in line:
            continue
        line = re.sub(r"\b(in|out)=\d+| (may|full)=\w+| data=.*| body=.*", "", line.split(") : ", 1)[-1])
        # Payload callbacks come once per read.
        if c["script"] != "probe" or not lines or lines[-1] != line:
            lines.append(line)
    return [repr(dechunk(got)), repr([dechunk(x) for x in seen])] + lines, crashed


def show(reference, ours, seed, numbers):
    for number in numbers:
        c = case(seed, number)
        with tempfile.TemporaryDirectory() as directory:
            a = run(reference, c, directory)[0]
        with tempfile.TemporaryDirectory() as directory:
            b = run(ours, c, directory)[0]
        print("== case", number, c["mode"], c["script"], c["args"], "request", [len(x) for x in c["send"]],
              repr(b"".join(c["send"]))[:200], "response", [len(x) for x in c["answer"]])
        for line in list(difflib.unified_diff(a, b, "ref", "ours", lineterm=""))[:60]:
            print("  " + line[:220])


def main():
    reference, ours = (os.path.abspath(b) for b in sys.argv[1:3])
    seed = int(sys.argv[3])
    if sys.argv[4] == "--show":
        return show(reference, ours, seed, [int(n) for n in sys.argv[5:]])
    if sys.argv[4] == "--one":
        with tempfile.TemporaryDirectory() as directory:
            return print("\n".join(run(reference, case(seed, int(sys.argv[5])), directory)[0]))
    count = int(sys.argv[4])
    result = {"cases": list(range(count)), "reached": [], "differ": [], "crashed": []}

    def one(number):
        c = case(seed, number)
        outs = []
        for binary in (reference, ours):
            with tempfile.TemporaryDirectory() as directory:
                outs.append(run(binary, c, directory))
        return c, outs

    with ThreadPoolExecutor(2) as pool:
        for number, (c, ((a, crashed), (b, _))) in enumerate(pool.map(one, range(count))):
            # The point: bytes of a body went through a filter.
            if c["bodies"] and a[0] not in ("b''", "b'<open>'"):
                result["reached"].append(number)
            if crashed:
                result["crashed"].append(number)
            if a != b:
                result["differ"].append(number)
                if len(result["differ"]) <= 3:
                    print("== case", number, c["mode"], c["script"], c["args"], repr(c["send"])[:200])
                    for x, y in zip(a, b):
                        if x != y:
                            print("  ref ", x[:300])
                            print("  ours", y[:300])
                            break
                    else:
                        print("  lines:", len(a), len(b))
    print(count, "cases,", len(result["differ"]), "differ")
    print("SAMPLE " + json.dumps(result))


if __name__ == "__main__":
    main()
