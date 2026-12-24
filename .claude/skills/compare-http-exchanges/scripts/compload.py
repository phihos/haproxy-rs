#!/usr/bin/env python3
"""Compression under load: many clients on several threads, every answer
decompressed and compared with what the server sent, request bodies checked by
the server. Some clients leave or stop reading half way.

    python3 -B compload.py [BINARY] [SECONDS] [SEED] [EXTRA-LISTEN-LINE ...]

Prints the answers counted by kind, every wrong one, the process's memory
before, at the peak and after, and its open descriptors afterwards.
"""
import gzip
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from collections import Counter

binary = sys.argv[1] if len(sys.argv) > 1 else "target/debug/haproxy"
seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 30
seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
extra = sys.argv[4:]

WORDS = [b"alpha", b"beta", b"gamma", b"delta", b" ", b"\n", b"{\"id\":", b"0123456789"]


def body_of(n):
    """The body of request number n: the same for server and client."""
    r = random.Random(n)
    size = r.choice([0, 1, 10, 100, 1000, 16000, 17000, 70000, r.randrange(0, 200000)])
    if r.random() < 0.3:
        return r.randbytes(size)
    out = bytearray()
    while len(out) < size:
        out += r.choice(WORDS)
    return bytes(out[:size])


class Reader:
    def __init__(self, sock):
        self.sock, self.buf = sock, b""

    def more(self):
        data = self.sock.recv(65536)
        if not data:
            raise EOFError
        self.buf += data

    def until(self, mark):
        while mark not in self.buf:
            self.more()
        head, self.buf = self.buf.split(mark, 1)
        return head

    def exact(self, n):
        while len(self.buf) < n:
            self.more()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def message(self):
        lines = self.until(b"\r\n\r\n").split(b"\r\n")
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(b":")
            headers[name.strip().lower()] = value.strip()
        if headers.get(b"transfer-encoding") == b"chunked":
            body = bytearray()
            while True:
                size = int(self.until(b"\r\n"), 16)
                if not size:
                    while self.until(b"\r\n"):
                        pass
                    break
                body += self.exact(size)
                assert self.exact(2) == b"\r\n"
            return lines[0], headers, bytes(body)
        return lines[0], headers, self.exact(int(headers.get(b"content-length", 0)))


def decode(encoding, data, raw_allowed=True):
    if encoding is None:
        return data
    if encoding == b"gzip":
        return gzip.decompress(data) if data else data
    try:
        return zlib.decompress(data)
    except zlib.error:
        return zlib.decompress(data, -15)


def pieces(r, data):
    at = 0
    while at < len(data):
        step = r.choice([1, 7, 100, 4000, 16384, 100000])
        yield data[at:at + step]
        at += step


counts, wrong = Counter(), []


def serve(conn):
    reader = Reader(conn)
    try:
        while True:
            line, headers, body = reader.message()
            n = int(line.split()[1].rsplit(b"/", 1)[1])
            r = random.Random(n * 7)
            if line.startswith(b"POST"):
                got = decode(headers.get(b"content-encoding"), body)
                if got != body_of(n + 1):
                    wrong.append(f"request {n}: server got {len(got)} bytes, {headers}")
                counts["request " + (headers.get(b"content-encoding") or b"plain").decode()] += 1
            payload = body_of(n)
            head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nETag: \"%d\"\r\n" % n
            if r.random() < 0.5:
                out = head + b"Content-Length: %d\r\n\r\n" % len(payload) + payload
            else:
                out = bytearray(head + b"Transfer-Encoding: chunked\r\n\r\n")
                for piece in pieces(r, payload):
                    out += b"%x\r\n%s\r\n" % (len(piece), piece)
                    if len(out) > 300000:
                        break
                out += b"0\r\n" + (b"X-T: 1\r\n" if r.random() < 0.2 else b"") + b"\r\n"
            if r.random() < 0.1:
                for piece in pieces(r, bytes(out[:4000])):
                    conn.sendall(piece)
                    time.sleep(0.001)
                conn.sendall(out[4000:])
            else:
                conn.sendall(out)
    except (OSError, EOFError):
        pass
    conn.close()


def client(port, worker, deadline):
    r = random.Random(seed * 1000 + worker)
    sock = reader = None
    k = 0
    while time.time() < deadline:
        k += 1
        n = seed * 10_000_000 + worker * 100_000 + k
        accept = r.choice([b"gzip", b"deflate", b"gzip;q=0.5, deflate", b"br", None])
        post = r.random() < 0.3
        request = bytearray((b"POST" if post else b"GET") + b" /%d HTTP/1.1\r\nHost: a\r\n" % n)
        if accept:
            request += b"Accept-Encoding: " + accept + b"\r\n"
        if post:
            sent = body_of(n + 1)[:150000]
            if len(sent) != len(body_of(n + 1)):
                post, request = False, bytearray(b"GET /%d HTTP/1.1\r\nHost: a\r\n" % n)
                accept = None
        if post:
            request += b"Content-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(sent) + sent
        else:
            request += b"\r\n"
        try:
            if sock is None:
                sock = socket.create_connection(("127.0.0.1", port), timeout=20)
                reader = Reader(sock)
            fate = r.random()
            if fate < 0.03:
                # leaves in the middle of the request or of the answer
                sock.sendall(request[:r.randrange(1, len(request) + 1)])
                if r.random() < 0.5:
                    sock.recv(r.randrange(1, 5000))
                sock.close()
                sock = None
                counts["left"] += 1
                continue
            if fate < 0.05:
                for piece in pieces(r, bytes(request[:300])):
                    sock.sendall(piece)
                    time.sleep(0.001)
                sock.sendall(request[300:])
            else:
                sock.sendall(request)
            if fate > 0.97:
                time.sleep(0.3)  # stops reading for a while
            line, headers, body = reader.message()
            if b" 200 " not in line:
                wrong.append(f"{n}: {line}")
                sock.close()
                sock = None
                continue
            encoding = headers.get(b"content-encoding")
            got = decode(encoding, body)
            if got != body_of(n)[:len(got)] or (len(got) != len(body_of(n)) and len(got) < 250000):
                wrong.append(f"{n}: {len(got)} of {len(body_of(n))} bytes differ, {headers}")
            if encoding and headers.get(b"etag") != b'W/"%d"' % n:
                wrong.append(f"{n}: etag {headers.get(b'etag')}")
            counts["response " + (encoding or b"plain").decode()] += 1
        except (OSError, EOFError, zlib.error, ValueError, AssertionError) as e:
            wrong.append(f"{n}: {type(e).__name__} {e}")
            if sock:
                sock.close()
            sock = None


def status(pid, what):
    with open(f"/proc/{pid}/status") as f:
        return next(line.split()[1] for line in f if line.startswith(what))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(512)

    def accept():
        while True:
            conn, _ = server.accept()
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    port = free_port()
    config = f"""
global
    nbthread 4
defaults
    mode http
    timeout client 10s
    timeout server 10s
    timeout connect 2s
listen li
    bind 127.0.0.1:{port}
    http-reuse always
    compression algo gzip deflate
    compression algo-req gzip
    compression direction both
    server s1 127.0.0.1:{server.getsockname()[1]}
""" + "".join(f"    {line}\n" for line in extra)
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as f:
        f.write(config)
        f.flush()
        proc = subprocess.Popen([binary, "-db", "-f", f.name])
        try:
            time.sleep(0.5)
            before = status(proc.pid, "VmRSS")
            fds = lambda: len(__import__("os").listdir(f"/proc/{proc.pid}/fd"))
            fds_before = fds()
            deadline = time.time() + seconds
            workers = [threading.Thread(target=client, args=(port, i, deadline)) for i in range(24)]
            for w in workers:
                w.start()
            for w in workers:
                w.join()
            time.sleep(1)
            print(dict(sorted(counts.items())))
            print(f"{len(wrong)} wrong")
            for line in wrong[:15]:
                print("  " + line[:300])
            print(f"rss kB: before {before}, peak {status(proc.pid, 'VmHWM')}, after {status(proc.pid, 'VmRSS')}")
            print(f"descriptors: before {fds_before}, after {fds()}; alive {proc.poll() is None}")
        finally:
            proc.kill()
            proc.wait()


main()
