#!/usr/bin/env python3
"""Rules which change how long a message is, under load over pooled server
connections: no request may reach the server which no client sent, and no
client may get another's answer.

    python3 -B resize.py BINARY SECONDS SEED      once per proxy

HTTP/1 and HTTP/2 clients, `http-reuse always`, 4 threads. Rules set and delete
`content-length` and `transfer-encoding` of requests and responses; bodies are
shorter and longer than the rules say, arrive with the head or after it, and
chunked ones have trailers. Every body is made of requests of a client that
does not exist: should one byte of it be read as the next request, the server
says `evil`. Prints what the clients got (compare the two proxies) and exits 1
on a wrong answer.
"""
import collections, os, random, socket, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port  # noqa: E402
from h2frames import PREFACE, DATA, HEADERS, RST, GOAWAY, SETTINGS, frame, settings, field, data  # noqa: E402

EVIL = b"GET /evil HTTP/1.1\r\nHost: e\r\nx-id: evil\r\n\r\n"
evil = []
CLIENTS = 24


def filler(n):
    return (EVIL * (n // len(EVIL) + 1))[:n]


def serve(conn):
    buf = b""

    def until(mark):
        nonlocal buf
        while mark not in buf:
            part = conn.recv(65536)
            if not part:
                raise EOFError
            buf += part
        at = buf.index(mark) + len(mark)
        out, buf = buf[:at], buf[at:]
        return out

    def exactly(n):
        nonlocal buf
        while len(buf) < n:
            part = conn.recv(65536)
            if not part:
                raise EOFError
            buf += part
        out, buf = buf[:n], buf[n:]
        return out

    try:
        while True:
            head = until(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            fields = dict(line.split(b": ", 1) for line in lines[1:] if b": " in line)
            if lines[0].split(b" ")[0] not in (b"GET", b"POST") or b"/evil" in lines[0]:
                evil.append(head[:200])
                return
            if fields.get(b"transfer-encoding") == b"chunked":
                while True:
                    n = int(until(b"\r\n").split(b";")[0], 16)
                    if not n:
                        while until(b"\r\n") != b"\r\n":
                            pass
                        break
                    exactly(n + 2)
            else:
                exactly(int(fields.get(b"content-length", b"0")))
            key = fields.get(b"x-id", b"none")
            out = key + b":" + filler(int(fields.get(b"x-size", b"0")))
            answer = b"HTTP/1.1 200 OK\r\nx-id: %s\r\n" % key
            if b"x-rlen" in fields:
                answer += b"x-rlen: %s\r\n" % fields[b"x-rlen"]
            if fields.get(b"x-chunked") == b"1":
                conn.sendall(answer + b"Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n" % (len(out), out))
                time.sleep(float(fields.get(b"x-pause", b"0")))
                conn.sendall(b"0\r\nx-t: 1\r\n\r\n")
            else:
                answer += b"Content-Length: %d\r\n\r\n" % len(out)
                if float(fields.get(b"x-pause", b"0")):
                    conn.sendall(answer)
                    time.sleep(float(fields[b"x-pause"]))
                    conn.sendall(out)
                else:
                    conn.sendall(answer + out)
    except (EOFError, OSError, ValueError):
        pass
    finally:
        conn.close()


def accept(listener):
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


def plan(rng, key):
    """A request: its fields, body in pieces, and whether it is chunked."""
    fields = [("x-id", key), ("x-size", str(rng.choice([0, 3, 100, 5000])))]
    size = rng.choice([0, 1, 3, 40, 100, 3000, 20000])
    body = filler(size)
    rule = rng.choice(["none", "none", "longer", "shorter", "zero", "del-cl", "del-te", "add-te", "bad"])
    if rule == "longer":
        fields.append(("x-len", str(size + rng.choice([1, 7, 100]))))
    elif rule == "shorter":
        fields.append(("x-len", str(max(size - rng.choice([1, 7, 100]), 0))))
    elif rule == "zero":
        fields.append(("x-len", "0"))
    elif rule == "bad":
        fields.append(("x-len", "abc"))
    elif rule != "none":
        fields.append(("x-rule", rule))
    if rng.random() < 0.3:
        fields.append(("x-rlen", str(rng.choice([0, 1, 7, 100, 6000]))))
    if rng.random() < 0.4:
        fields.append(("x-chunked", "1"))
    if rng.random() < 0.3:
        fields.append(("x-pause", "0.01"))
    cuts = sorted(rng.sample(range(1, size), min(rng.choice([0, 0, 1, 3]), size - 1))) if size > 1 else []
    pieces = [body[a:b] for a, b in zip([0] + cuts, cuts + [size])] if size else []
    return fields, pieces, rng.random() < 0.3, rng.random() < 0.5


def http1(port, rng, number, deadline, got, wrong):
    conn, buf, i = None, b"", 0
    while time.time() < deadline:
        i += 1
        key = "c%dn%d" % (number, i)
        fields, pieces, chunked, together = plan(rng, key)
        if conn is None:
            conn, buf = socket.create_connection(("127.0.0.1", port), timeout=4), b""
        head = "POST / HTTP/1.1\r\nHost: h\r\n" + "".join("%s: %s\r\n" % f for f in fields)
        if chunked:
            head += "Transfer-Encoding: chunked\r\n\r\n"
            parts = [b"%x\r\n%s\r\n" % (len(p), p) for p in pieces]
            parts.append(b"0\r\nx-t: 1\r\n\r\n")
        else:
            head += "Content-Length: %d\r\n\r\n" % sum(map(len, pieces))
            parts = pieces or [b""]
        status = "closed"
        try:
            if together:
                conn.sendall(head.encode() + parts[0])
                parts = parts[1:]
            else:
                conn.sendall(head.encode())
            for part in parts:
                time.sleep(0.003)
                conn.sendall(part)
        except OSError:
            pass
        try:
            status, buf, keep = answer(conn, buf, key, wrong)
        except (OSError, EOFError, ValueError):
            keep = False
        got[status] += 1
        if not keep:
            conn.close()
            conn = None


def answer(conn, buf, key, wrong):
    def more():
        nonlocal buf
        part = conn.recv(65536)
        if not part:
            raise EOFError
        buf += part

    while b"\r\n\r\n" not in buf:
        more()
    at = buf.index(b"\r\n\r\n") + 4
    head, buf = buf[:at].lower(), buf[at:]
    status = head[9:12].decode()
    fields = dict(line.split(b": ", 1) for line in head.split(b"\r\n")[1:] if b": " in line)
    keep = fields.get(b"connection") != b"close"
    if status == "200" and fields.get(b"x-id") != key.encode():
        wrong.append((key, head))
    body = b""
    try:
        if fields.get(b"transfer-encoding") == b"chunked":
            while True:
                while b"\r\n" not in buf:
                    more()
                line, buf = buf.split(b"\r\n", 1)
                n = int(line, 16)
                if not n:
                    while b"\r\n" not in buf or not (buf.startswith(b"\r\n") or b"\r\n\r\n" in buf):
                        more()
                    buf = buf[2:] if buf.startswith(b"\r\n") else buf.split(b"\r\n\r\n", 1)[1]
                    break
                while len(buf) < n + 2:
                    more()
                body, buf = body + buf[:n], buf[n + 2:]
        else:
            n = int(fields.get(b"content-length", b"0"))
            while len(buf) < n:
                more()
            body, buf = buf[:n], buf[n:]
    except (EOFError, OSError):
        return status + " cut", b"", False
    # A rule may have cut the body short; it never changes what is in it.
    whole = key.encode() + b":" + filler(6000)
    if status == "200" and body and not whole.startswith(body):
        wrong.append((key, body[:80]))
    return status, buf, keep


def http2(port, rng, number, deadline, got, wrong):
    conn, sid, buf, i = None, 1, b"", 0
    while time.time() < deadline:
        i += 1
        key = "h%dn%d" % (number, i)
        fields, pieces, _, together = plan(rng, key)
        if conn is None:
            conn, sid, buf = socket.create_connection(("127.0.0.1", port), timeout=4), 1, b""
            conn.sendall(PREFACE + settings((4, 1 << 20)) + frame(8, 0, 0, (1 << 30).to_bytes(4, "big")))
        announce = rng.random() < 0.6
        trailers = rng.random() < 0.2
        blk = b"".join(field(n, v) for n, v in [(":method", "POST"), (":scheme", "http"), (":path", "/"),
                                                (":authority", "h")] + fields)
        if announce:
            blk += field("content-length", str(sum(map(len, pieces))))
        out = [frame(HEADERS, 4 | (0 if pieces or trailers else 1), sid, blk)]
        for n, piece in enumerate(pieces):
            out.append(data(sid, piece, es=not trailers and n == len(pieces) - 1))
        if trailers:
            out.append(frame(HEADERS, 5, sid, field("x-t", "1")))
        status, body, ident = "closed", b"", None
        try:
            if together:
                conn.sendall(b"".join(out))
            else:
                for part in out:
                    conn.sendall(part)
                    time.sleep(0.003)
        except OSError:
            pass
        try:
            done = False
            while not done:
                while len(buf) < 9 or len(buf) < 9 + int.from_bytes(buf[:3], "big"):
                    part = conn.recv(65536)
                    if not part:
                        raise EOFError
                    buf += part
                n = int.from_bytes(buf[:3], "big")
                kind, flags, stream = buf[3], buf[4], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
                payload, buf = buf[9:9 + n], buf[9 + n:]
                if kind == GOAWAY:
                    raise EOFError
                if kind == SETTINGS and not flags & 1:
                    conn.sendall(settings(ack=True))
                if stream != sid:
                    continue
                if kind == HEADERS and status == "closed":
                    # Names and values come with or without Huffman; the id is
                    # checked in the body, which begins with it.
                    status = "headers"
                if kind == DATA:
                    body += payload
                if kind == RST:
                    status, done = "reset", True
                elif flags & 1 and kind in (DATA, HEADERS):
                    status, done = "answered", True
        except (OSError, EOFError):
            conn.close()
            conn = None
        if status == "answered":
            # The proxy's own pages begin with `<`.
            if body.startswith(b"<"):
                status = "error " + body.split(b"<h1>")[1][:3].decode()
            else:
                status = "200"
                whole = key.encode() + b":" + filler(6000)
                if body and not whole.startswith(body):
                    wrong.append((key, body[:80]))
        got["h2 " + status] += 1
        sid += 2


def main():
    binary, seconds, seed = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(512)
    threading.Thread(target=accept, args=(listener,), daemon=True).start()
    ports = free_port(), free_port()
    with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
        f.write("""global
    nbthread 4
    thread-groups 1
defaults
    mode http
    timeout client 2s
    timeout server 300ms
    timeout connect 1s
frontend h1
    bind 127.0.0.1:%d
    default_backend be
frontend h2
    bind 127.0.0.1:%d proto h2
    default_backend be
backend be
    http-reuse always
    http-request set-header content-length %%[req.hdr(x-len)] if { req.hdr(x-len) -m found }
    http-request del-header content-length if { req.hdr(x-rule) del-cl }
    http-request del-header transfer-encoding if { req.hdr(x-rule) del-te }
    http-request add-header transfer-encoding chunked if { req.hdr(x-rule) add-te }
    http-response set-header content-length %%[res.hdr(x-rlen)] if { res.hdr(x-rlen) -m found }
    server s 127.0.0.1:%d
""" % (*ports, listener.getsockname()[1]))
    proxy = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    got, wrong = collections.Counter(), []
    deadline = time.time() + seconds
    threads = [threading.Thread(target=http1 if n % 3 else http2,
                                args=(ports[0 if n % 3 else 1], random.Random(seed * 1000 + n), n, deadline, got, wrong))
               for n in range(CLIENTS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    total = sum(got.values())
    print(total, "requests", {k: "%.1f%%" % (100 * v / total) for k, v in sorted(got.items())})
    print("requests nobody sent:", len(evil), evil[:3])
    print("wrong answers:", len(wrong), wrong[:3])
    alive = proxy.poll() is None
    proxy.kill()
    os.unlink(f.name)
    sys.stdout.flush()
    os._exit(1 if evil or wrong or not alive else 0)


main()
