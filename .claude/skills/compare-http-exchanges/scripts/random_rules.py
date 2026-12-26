#!/usr/bin/env python3
"""Random requests and responses, cut into random packets, to the reference and
ours: how much `wait-for-body` holds, the body sizes and the rewrites.

    python3 -B random_rules.py [seed]

Run from the worktree, after `cargo build`.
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
from concurrent.futures import ThreadPoolExecutor

from exchange import OURS, REF, free_port

r = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1)


def config(b, server):
    return f"""global
 nbthread 2
defaults
 mode http
 timeout client 1500ms
 timeout server 1500ms
 timeout connect 1s
frontend w
 bind 127.0.0.1:{b}
 http-request wait-for-body time 700ms
 http-request return status 200 hdr l %[req.body_len] hdr s %[req.body_size]
frontend a
 bind 127.0.0.1:{b+1}
 http-request wait-for-body time 700ms at-least 9000
 http-request return status 200 hdr big %[req.body_len,div(9000),bool]
frontend x
 bind 127.0.0.1:{b+2}
 http-request set-var(txn.v) url_param(v)
 http-request replace-header x-a (.*)o(.*) \\2-\\1
 http-request replace-value x-l ^(a|b)(.*)$ \\1\\1%[var(txn.v)]
 http-request replace-path /p/(.*) /q/\\1/\\1 if {{ path_beg /p/ }}
 http-request replace-uri ^/u(.*) http://h2\\1 if {{ path_beg /u }}
 http-request set-query %[query,regsub(b,B,g)]&z=1 if {{ query -m found }}
 http-request set-path /s%[path] if {{ path_beg /s }}
 http-request add-header x-n %[path,length] unless {{ hdr(x-n) -m found }}
 http-request redirect location %[path]?%[query] code 303 append-slash if {{ path_beg /r }}
 http-request redirect prefix https://%[hdr(host)] drop-query if {{ path_beg /d }}
 http-request deny deny_status 429 hdr v %[var(txn.v)] if {{ url_param(v) -m sub deny }}
 http-after-response set-header after %[status]
 http-request return status 200 content-type t/p lf-string "%[method] %[url] A=%[req.fhdr(x-a)] L=%[req.fhdr(x-l)] N=%[req.fhdr_cnt] %[req.hdr(x-n)]"
frontend res
 bind 127.0.0.1:{b+3}
 http-response wait-for-body time 700ms
 http-response set-header l %[res.body_len]
 http-response set-header s %[res.body_size]
 default_backend be
backend be
 server s1 127.0.0.1:{server}
frontend size
 bind 127.0.0.1:{b+4}
 http-request deny deny_status 413 if {{ req.body_size gt 20000 }}
 http-request return status 200 hdr s %[req.body_size]
frontend refs
 bind 127.0.0.1:{b+5}
 http-request replace-header x-a (.*)-(.*) \\2%[req.hdr(x-b),regsub(q,\\1)]
 http-request replace-path /(.*) /\\1%[req.hdr(x-b),regsub(z,y)]
 http-request return status 200 content-type t/p lf-string "%[url] %[req.fhdr(x-a)]"
"""


def answer(conn):
    """The server: the response is described by the request's path, /<framing>/<size>/<seed>."""
    with conn:
        conn.settimeout(3)
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                more = conn.recv(65536)
                if not more:
                    return
                data += more
            framing, size, seed = data.split()[1].decode().strip("/").split("/")
            size = int(size)
            if framing == "length":
                out = b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % size + b"z" * size
            else:
                out = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" + chunked(size, int(framing))
            for part in split(out, random.Random(int(seed))):
                conn.sendall(part)
                time.sleep(0.003)
            conn.recv(1)
        except OSError:
            pass


def serve(listener):
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=answer, args=(conn,), daemon=True).start()


def chunked(size, chunk):
    return b"".join(b"%x\r\n" % min(chunk, size - i) + b"y" * min(chunk, size - i) + b"\r\n"
                    for i in range(0, size, chunk)) + b"0\r\n\r\n"


def split(data, rng=r):
    n = rng.choice([1, 1, 2, 4])
    cuts = sorted(rng.randrange(len(data) + 1) for _ in range(n - 1))
    return [data[i:j] for i, j in zip([0] + cuts, cuts + [len(data)])]


def ask(port, parts):
    got = b""
    try:
        with socket.create_connection(("127.0.0.1", port), 3) as conn:
            conn.settimeout(3)

            def push():
                try:
                    for part in parts:
                        conn.sendall(part)
                        time.sleep(0.003)
                except OSError:
                    pass

            threading.Thread(target=push, daemon=True).start()
            while True:
                data = conn.recv(65536)
                if not data:
                    return got
                got += data
    except OSError as error:
        return type(error).__name__.encode() + got


def dechunked(response):
    """The response with a chunked body joined up: where chunks end depends on timing."""
    head, end, body = response.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" not in head:
        return response
    data = b""
    while True:
        size, _, rest = body.partition(b"\r\n")
        try:
            size = int(size, 16)
        except ValueError:
            return response
        if size == 0:
            return head + end + data + rest
        data, body = data + rest[:size], rest[size + 2:]


def agree(ref_port, our_port, parts, first_ref, first_ours):
    """Whether both give a common answer when asked again: what has been announced or held when
    rules run depends on how the packets arrive, and neither always answers alike."""
    refs, ours = {dechunked(first_ref)}, {dechunked(first_ours)}
    for _ in range(40):
        if refs & ours:
            return True
        refs.add(dechunked(ask(ref_port, parts)))
        ours.add(dechunked(ask(our_port, parts)))
    return False


def cases():
    """(frontend, packets)"""
    out = []
    sizes = [0, 1, 5000, 8999, 9000, 9001, 14000, 15000, 15200, 15280, 15300, 15320, 15340, 15360,
             15400, 16000, 16300, 16384, 16500, 20000, 40000]
    close = b"host: a\r\nconnection: close\r\n"
    for n in sizes:
        for frontend in (0, 1, 4):
            head = b"POST / HTTP/1.1\r\n" + close
            out.append((frontend, split(head + b"content-length: %d\r\n\r\n" % n + b"x" * n)))
            for chunk in (1, 7, 300, 4000):
                if n // chunk > 6000 or not n:
                    continue
                body = chunked(n, chunk)
                request = head + b"transfer-encoding: chunked\r\n\r\n" + body
                # Without a wait, the chunks announced "so far" are those of the first
                # packet: in pieces that is a matter of timing on both sides.
                out.append((frontend, [request] if frontend == 4 else split(request)))
        for framing in ("length", "300", "4000"):
            path = b"/%s/%d/%d" % (framing.encode(), n, r.randrange(1000))
            out.append((3, [b"GET " + path + b" HTTP/1.1\r\n" + close + b"\r\n"]))
    paths = ["/", "/p/", "/p/abc", "/p/a/b?x=1", "/u", "/u/x?b=bb", "/s/..//x", "/r", "/r/x?q=b",
             "/r?", "/d/x?y", "/p/%2f", "//p/x", "/p/" + "z" * 200, "/u" + "k" * 7000,
             "/p/" + "z" * 7900, "*", "http://h/p/x?b"]
    values = ["a", "foo", "oo", 'a, b , "a,b"', "b1,a2,c", "", "o" * 3000, "\\1", "a\\2", "é",
              "deny", "%0a", "a\tb", "x\\0y"]
    queries = ["", "?v=1", "?v=%0d%0a", "?v=\\1", "?v=a%5c1", "?v=deny%20x", "?v=", "?v=%c3%a9",
               "?v=" + "o" * 500, "?b&v=b"]
    for _ in range(500):
        headers = "".join(f"{r.choice(['x-a', 'X-L', 'x-l', 'x-n', 'Cookie'])}: {r.choice(values)}\r\n"
                          for _ in range(r.randrange(5)))
        line = (f"{r.choice(['GET', 'GET', 'HEAD', 'POST', 'OPTIONS'])} {r.choice(paths)}"
                f"{r.choice(queries)} HTTP/1.{r.choice('110')}\r\n")
        host = f"host: {r.choice(['h', 'h:80', 'a.b'])}\r\n"
        out.append((2, split((line + host + headers + "connection: close\r\n\r\n").encode())))
    for _ in range(100):
        headers = "".join(f"{name}: {r.choice(['a-b', 'aq-zb', 'q', 'z-', '-', 'x', 'a-b-c'])}\r\n"
                          for name in ("x-a", "x-b") if r.random() < 0.8)
        request = f"GET /{r.choice(['', 'a', 'z/q'])} HTTP/1.1\r\nhost: h\r\n{headers}connection: close\r\n\r\n"
        out.append((5, split(request.encode())))
    return out


def start(binary, server, directory, name):
    port = free_port()
    while True:
        taken = []
        try:
            for i in range(6):
                probe = socket.socket()
                probe.bind(("127.0.0.1", port + i))
                taken.append(probe)
            break
        except OSError:
            port = free_port()
        finally:
            for probe in taken:
                probe.close()
    path = os.path.join(directory, name + ".cfg")
    with open(path, "w") as f:
        f.write(config(port, server))
    process = subprocess.Popen([binary, "-db", "-f", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    assert process.poll() is None, name + " did not start"
    return process, port


def main():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    threading.Thread(target=serve, args=(listener,), daemon=True).start()
    server = listener.getsockname()[1]
    all_cases = cases()
    ids = list(range(len(all_cases)))
    count = int(os.environ.get("SAMPLE_CASES", "0"))
    if count:
        # Only requests drawn at random, not the fixed sizes.
        ids = sorted(random.Random(int(sys.argv[1])).sample([i for i in ids if all_cases[i][0] in (2, 5)], count))
        all_cases = [all_cases[i] for i in ids]
    sample = {"cases": ids, "reached": [], "differ": [], "crashed": []}
    differences = 0
    with tempfile.TemporaryDirectory() as directory:
        ref, ref_port = start(REF, server, directory, "ref")
        ours, our_port = start(OURS, server, directory, "ours")
        try:
            def both(case):
                return ask(ref_port + case[0], case[1]), ask(our_port + case[0], case[1])

            with ThreadPoolExecutor(2) as pool:
                for case, (frontend, parts), (a, b) in zip(ids, all_cases, pool.map(both, all_cases)):
                    # The point: the reference answered, so its rules ran.
                    if a.startswith(b"HTTP/1."):
                        sample["reached"].append(case)
                    if ref.poll() is not None:
                        sample["crashed"].append(case)
                    if not agree(ref_port + frontend, our_port + frontend, parts, a, b):
                        sample["differ"].append(case)
                        differences += 1
                        if differences < 20:
                            request = b"".join(parts)
                            print(f"=== frontend {frontend}, {len(request)} bytes: {request[:150]}")
                            print(f"    ref : {a[:300]!r}\n    ours: {b[:300]!r}")
        finally:
            ref.kill()
            ours.kill()
    print(f"{len(all_cases)} cases, {differences} differ")
    print("SAMPLE " + json.dumps(sample))


if __name__ == "__main__":
    main()
