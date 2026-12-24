#!/usr/bin/env python3
"""Records the HEADERS frames the reference proxy sends for HTTP/1 messages:
requests to an HTTP/2 server, and responses to an HTTP/2 client. These come from
static functions of mux_h2.c, which no harness reaches.

    python3 -B record_h2_send.py <reference haproxy>          writes h2_send.txt

Uses ports 23100-23103. Lines:
    Q <peer allows extended CONNECT> <HTTP/1 request> <frames>
    S <table size update due> <method> <HTTP/1 response> <frames>
"""
import os, socket, struct, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

CONFIG = """
global
    maxconn 100
    tune.bufsize 40000
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 2s
frontend h1_in
    bind 127.0.0.1:23100
    default_backend h2_out
backend h2_out
    server s 127.0.0.1:23101 proto h2
frontend h2_in
    bind 127.0.0.1:23102 proto h2
    default_backend h1_out
backend h1_out
    server s 127.0.0.1:23103
"""

LONG = b"x-long: " + b"a" * 12000 + b"\r\n" + b"x-more: " + b"b" * 6000 + b"\r\n" + b"x-last: " + b"c" * 1500 + b"\r\n"


def req(line, *fields, body=b""):
    return line + b"\r\n" + b"".join(f + b"\r\n" for f in fields) + b"\r\n" + body


REQUESTS = [
    req(b"GET / HTTP/1.1", b"Host: a"),
    req(b"GET /index.html HTTP/1.1", b"host: example.org:8080", b"Accept: */*", b"User-Agent: x"),
    req(b"POST /p?q=1 HTTP/1.1", b"Host: a", b"Content-Length: 3", body=b"abc"),
    req(b"HEAD /x HTTP/1.1", b"Host: a"),
    req(b"PUT /x HTTP/1.0", b"Content-Length: 0"),
    req(b"OPTIONS * HTTP/1.1", b"Host: a"),
    req(b"OPTIONS http://h.example HTTP/1.1", b"Host: h.example"),
    req(b"GET http://user:pw@h.example:81/a/b?c HTTP/1.1", b"Host: h.example:81"),
    req(b"GET https://h.example?q HTTP/1.1", b"Host: h.example"),
    req(b"GET ftp://h.example/f HTTP/1.1"),
    req(b"GET http://h.example:80 HTTP/1.1"),
    req(b"DELETE / HTTP/1.1", b"Host: a", b"TE: trailers", b"X-A:  v  ", b"Cookie: a=1", b"Cookie: b=2"),
    req(b"GET / HTTP/1.1", b"Host: a", b"TE: gzip, trailers", b"Keep-Alive: 1", b"Proxy-Connection: x"),
    req(b"GET / HTTP/1.1", b"Host: a", b"TE: trailers;q=1"),
    req(b"GET / HTTP/1.1", b"Host: a", b"te: gzip", b"Connection: close, x-h", b"x-h: 1"),
    req(b"GET / HTTP/1.1", b"Host: a", b"Content-Type: t", b"server: s", b"set-cookie: c", b"via: 1.1 v",
        b"accept-encoding: gzip, deflate", b"age: 0", b"x" * 200 + b": " + b"y" * 200),
    req(b"BREW /pot HTTP/1.1", b"Host: a"),
    req(b"GET /" + b"p" * 200 + b" HTTP/1.1", b"Host: " + b"h" * 130),
    req(b"CONNECT h.example:443 HTTP/1.1", b"Host: h.example:443"),
    b"GET / HTTP/1.1\r\nHost: a\r\n" + LONG + b"\r\n",
]
UPGRADES = [
    req(b"GET /chat HTTP/1.1", b"Host: a", b"Connection: Upgrade", b"Upgrade: websocket",
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", b"Sec-WebSocket-Version: 13"),
    req(b"GET http://b/chat HTTP/1.1", b"Host: b", b"Connection: keep-alive, upgrade", b"Upgrade: foo/2, bar"),
    req(b"GET /u HTTP/1.1", b"Connection: upgrade", b"Upgrade: a-very-long-protocol-name"),
]


def resp(line, *fields, body=b""):
    return line + b"\r\n" + b"".join(f + b"\r\n" for f in fields) + b"\r\n" + body


RESPONSES = [
    ("GET", resp(b"HTTP/1.1 200 OK", b"Content-Length: 0")),
    ("GET", resp(b"HTTP/1.1 200 OK", b"Content-Length: 2", b"Content-Type: text/plain", b"Server: s", body=b"ok")),
    ("GET", resp(b"HTTP/1.1 204 No Content", b"X-A: 1")),
    ("GET", resp(b"HTTP/1.1 206 Partial Content", b"Content-Length: 0", b"content-range: bytes 0-0/1")),
    ("GET", resp(b"HTTP/1.1 304 Not Modified", b"Etag: \"x\"")),
    ("GET", resp(b"HTTP/1.1 400 Bad", b"Content-Length: 0")),
    ("GET", resp(b"HTTP/1.1 404 Nope", b"Content-Length: 0", b"Set-Cookie: a=1", b"Set-Cookie: b=2")),
    ("GET", resp(b"HTTP/1.1 500 X", b"Content-Length: 0")),
    ("GET", resp(b"HTTP/1.1 302 Found", b"Location: /x", b"Content-Length: 0", b"Connection: close")),
    ("GET", resp(b"HTTP/1.1 299 ", b"Content-Length: 0", b"Keep-Alive: timeout=1", b"Upgrade: h2c",
                 b"Vary:   a  ", b"Date: d", b"x-empty:")),
    ("HEAD", resp(b"HTTP/1.1 200 OK", b"Content-Length: 10")),
    ("GET", resp(b"HTTP/1.0 200 OK", body=b"until close")),
    ("GET", resp(b"HTTP/1.1 200 OK", b"Transfer-Encoding: chunked", body=b"0\r\n\r\n")),
    ("GET", resp(b"HTTP/1.1 200 OK", b"Transfer-Encoding: chunked", b"Trailer: x-t",
                 body=b"2\r\nok\r\n0\r\nX-T: 1\r\nx-u:  2 \r\n\r\n")),
    ("GET", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" + LONG + b"\r\n"),
]


def frame(ft, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ft, flags]) + struct.pack(">I", sid) + payload


class Reader:
    def __init__(self, sock):
        self.sock, self.buf = sock, b""

    def take(self, n):
        while len(self.buf) < n:
            data = self.sock.recv(65536)
            if not data:
                raise EOFError
            self.buf += data
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def frame(self):
        head = self.take(9)
        payload = self.take(int.from_bytes(head[:3], "big"))
        return head + payload, head[3], head[4], int.from_bytes(head[5:9], "big")


def listener(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    s.settimeout(5)
    return s


def record_request(server, data, connect):
    got = []

    def serve():
        conn, _ = server.accept()
        conn.settimeout(3)
        rd = Reader(conn)
        conn.sendall(frame(4, 0, 0, struct.pack(">HI", 8, 1) if connect else b""))
        rd.take(len(PREFACE))
        try:
            while True:
                raw, ft, flags, sid = rd.frame()
                if ft == 4 and not flags & 1:
                    conn.sendall(frame(4, 1, 0))
                if ft in (1, 9):
                    got.append(raw)
                    if flags & 4:
                        break
            conn.sendall(frame(1, 5, 1, b"\x88"))
            time.sleep(0.05)
        finally:
            conn.close()

    thread = threading.Thread(target=serve)
    thread.start()
    client = socket.create_connection(("127.0.0.1", 23100), timeout=3)
    client.sendall(data)
    thread.join()
    client.close()
    return b"".join(got)


def record_response(server, method, data, update):
    def serve():
        conn, _ = server.accept()
        conn.settimeout(3)
        head = b""
        while b"\r\n\r\n" not in head:
            head += conn.recv(65536)
        conn.sendall(data)
        conn.close()

    thread = threading.Thread(target=serve)
    thread.start()
    client = socket.create_connection(("127.0.0.1", 23102), timeout=3)
    rd = Reader(client)
    settings = struct.pack(">HI", 1, 8192) if update else b""
    # :method, :scheme http, :path /, :authority a
    path = b"\x86\x84\x41\x01a"
    first = b"\x82" if method == "GET" else b"\x02\x04HEAD"
    client.sendall(PREFACE + frame(4, 0, 0, settings) + frame(1, 5, 1, first + path))
    got, ended = [], False
    while True:
        raw, ft, flags, sid = rd.frame()
        if sid == 1 and ft in (1, 9):
            got.append(raw)
        elif sid == 1 and ft == 0 and flags & 1 and len(raw) == 9 and got and b"chunked" in data:
            got.append(raw)
        ended |= sid == 1 and ft in (0, 1) and bool(flags & 1)
        # a header block may go on after the frame that ends the stream
        if ended and (ft == 0 or flags & 4):
            break
        if sid == 1 and ft == 3 or ft == 7:
            break
    thread.join()
    client.close()
    return b"".join(got)


def main(haproxy):
    servers = listener(23101), listener(23103)
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as cfg:
        cfg.write(CONFIG)
        cfg.flush()
        proc = subprocess.Popen([haproxy, "-q", "-db", "-f", cfg.name])
        try:
            time.sleep(0.5)
            with open(os.path.join(HERE, "h2_send.txt"), "w") as out:
                for connect, cases in ((0, REQUESTS), (1, UPGRADES)):
                    for data in cases:
                        frames = record_request(servers[0], data, connect)
                        out.write("Q %d %s %s\n" % (connect, data.hex(), frames.hex() or "-"))
                for update in (0, 1):
                    for method, data in RESPONSES if not update else RESPONSES[:3] + RESPONSES[-2:-1]:
                        frames = record_response(servers[1], method, data, update)
                        out.write("S %d %s %s %s\n" % (update, method, data.hex(), frames.hex() or "-"))
        finally:
            proc.terminate()
            proc.wait()


if __name__ == "__main__":
    main(sys.argv[1])
