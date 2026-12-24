#!/usr/bin/env python3
"""A server connection opened with a PROXY header carries one client's address
and TLVs: no other client's request may go over it. Many clients at once, four
threads, against a server which answers with what the header of the connection
told it.

    python3 -B ppreuse.py BINARY [mode] [clients] [requests]

Three proxies: the address from the client's own PROXY header (`accept-proxy`),
from `set-src` per request, and a TLV made from a request header. Clients come
from few addresses, so that connections can be reused at all; the last line says
how many requests each server connection carried.
"""
import collections, os, random, socket, struct, subprocess, sys, tempfile, threading, time

SIG = b"\r\n\r\n\0\r\nQUIT\n"


def recv_exactly(sock, data, size):
    while len(data) < size:
        more = sock.recv(65536)
        if not more:
            raise EOFError
        data += more
    return data


class Server:
    """Answers each request with `<source> <port> <tlv 0xE1>` of its connection."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(512)
        self.port = self.sock.getsockname()[1]
        self.connections = self.requests = 0
        self.lock = threading.Lock()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            conn, _ = self.sock.accept()
            with self.lock:
                self.connections += 1
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        try:
            data = recv_exactly(conn, b"", 16)
            assert data.startswith(SIG), data[:16]
            size = struct.unpack(">H", data[14:16])[0]
            data = recv_exactly(conn, data, 16 + size)
            body, data = data[16:16 + size], data[16 + size:]
            source = socket.inet_ntoa(body[0:4])
            port = struct.unpack(">H", body[8:10])[0]
            tlv, rest = b"-", body[12:]
            while rest:
                length = struct.unpack(">H", rest[1:3])[0]
                if rest[0] == 0xE1:
                    tlv = rest[3:3 + length]
                rest = rest[3 + length:]
            told = b"%s %d %s" % (source.encode(), port, tlv)
            while True:
                while b"\r\n\r\n" not in data:
                    data = recv_exactly(conn, data, len(data) + 1)
                data = data.split(b"\r\n\r\n", 1)[1]
                with self.lock:
                    self.requests += 1
                time.sleep(random.choice([0, 0, 0.002]))
                conn.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n%s" % (len(told), told))
        except (EOFError, OSError):
            pass
        conn.close()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def answer(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        data = recv_exactly(sock, data, len(data) + 1)
    head, body = data.split(b"\r\n\r\n", 1)
    if not head.startswith(b"HTTP/1.1 200"):
        return head.split(b"\r\n")[0]
    size = int(head.lower().split(b"content-length: ")[1].split(b"\r\n")[0])
    return recv_exactly(sock, body, size)


def main():
    binary = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "always"
    clients = int(sys.argv[3]) if len(sys.argv) > 3 else 40
    requests = int(sys.argv[4]) if len(sys.argv) > 4 else 60
    server = Server()
    ports = {name: free_port() for name in ("accept", "setsrc", "tlv")}
    path = os.path.join(tempfile.mkdtemp(), "h.cfg")
    server_line = f"server s 127.0.0.1:{server.port} send-proxy-v2"
    open(path, "w").write(f"""global
    nbthread 4
    thread-groups 1
defaults
    mode http
    timeout client 10s
    timeout server 10s
    timeout connect 2s
    http-reuse {mode}
listen accept
    bind 127.0.0.1:{ports['accept']} accept-proxy
    {server_line}
listen setsrc
    bind 127.0.0.1:{ports['setsrc']}
    http-request set-src hdr(x-src)
    http-request set-src-port hdr(x-port)
    {server_line}
listen tlv
    bind 127.0.0.1:{ports['tlv']} accept-proxy
    http-request set-var(txn.tlv) req.hdr(x-tlv)
    {server_line} set-proxy-v2-tlv-fmt(0xE1) %[var(txn.tlv)]
""")
    proxy = subprocess.Popen([binary, "-db", "-f", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    counts, wrong, lock = collections.Counter(), [], threading.Lock()

    def one(number):
        rng = random.Random(number)
        name = ["accept", "setsrc", "tlv"][number % 3]
        sock = None
        for _ in range(requests):
            if sock is None or rng.random() < 0.15:
                if sock:
                    sock.close()
                sock = socket.create_connection(("127.0.0.1", ports[name]), timeout=10)
                source, port = f"10.0.0.{rng.randrange(4)}", 1000 + rng.randrange(2)
                if name != "setsrc":
                    sock.sendall(f"PROXY TCP4 {source} 10.9.9.9 {port} 80\r\n".encode())
                    time.sleep(0.001)
            tlv = "-"
            extra = ""
            if name == "setsrc":
                source, port = f"10.1.0.{rng.randrange(4)}", 2000 + rng.randrange(2)
                extra = f"x-src: {source}\r\nx-port: {port}\r\n"
            elif name == "tlv":
                tlv = f"t{rng.randrange(3)}"
                extra = f"x-tlv: {tlv}\r\n"
            try:
                sock.sendall(f"GET / HTTP/1.1\r\nhost: a\r\n{extra}\r\n".encode())
                got = answer(sock).decode()
            except (OSError, EOFError) as error:
                got = type(error).__name__
            expected = f"{source} {port} {tlv}"
            with lock:
                counts[name, got == expected] += 1
                if got != expected:
                    wrong.append(f"{name}: wanted {expected!r} got {got!r}")
            if got != expected:
                sock = None

    threads = [threading.Thread(target=one, args=(n,)) for n in range(clients)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(dict(counts))
    print("wrong:", len(wrong), wrong[:5])
    print(f"{server.requests} requests over {server.connections} server connections, alive {proxy.poll() is None}")
    proxy.kill()


main()
