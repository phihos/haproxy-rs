#!/usr/bin/env python3
"""Many clients on four threads reading, replacing and abandoning the same cached objects, with readers which stall
and a server which cuts responses short. Every response a client gets whole must be one version of one object, and
memory must stay near `total-max-size`. Once per proxy:

    cacheload.py BINARY SECONDS SEED [mode]      mode: plain (default), hints, vary
"""
import os, random, re, socket, subprocess, sys, tempfile, threading, time


def body_of(path, version, size):
    piece = b"%s#%d;" % (path, version)
    return (piece * (size // len(piece) + 1))[:size]


class Server:
    def __init__(self):
        self.version = 0
        self.lock = threading.Lock()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1000)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        buf = b""
        try:
            while True:
                while b"\r\n\r\n" not in buf:
                    data = conn.recv(65536)
                    if not data:
                        return
                    buf += data
                head, buf = buf.split(b"\r\n\r\n", 1)
                path = head.split()[1]
                with self.lock:
                    self.version += 1
                    version = self.version
                size = int(re.search(rb"size=(\d+)", path).group(1))
                body = body_of(path, version, size)
                out = b"HTTP/1.1 200 OK\r\nCache-Control: max-age=%d\r\nVary: accept-encoding\r\n" % random.choice([1, 2, 30])
                out += b"X-Version: %d\r\nLink: </a>; rel=preload\r\n" % version
                how = random.random()
                if how < 0.3:
                    out += b"Transfer-Encoding: chunked\r\n\r\n"
                    for at in range(0, size, 7000):
                        piece = body[at : at + 7000]
                        conn.sendall(out + b"%x\r\n" % len(piece) + piece + b"\r\n")
                        out = b""
                    if how < 0.04:
                        conn.close()
                        return
                    conn.sendall(out + b"0\r\n\r\n")
                else:
                    out += b"Content-Length: %d\r\n\r\n" % size
                    if how > 0.96:
                        conn.sendall(out + body[: size // 2])
                        conn.close()
                        return
                    conn.sendall(out + body)
        except OSError:
            pass


class Counts:
    ok = hits = cut = errors = bad = 0


def client(port, rng, paths, deadline, counts, mode):
    while time.time() < deadline:
        path = rng.choice(paths)
        headers = b"Host: h\r\nConnection: close\r\n"
        if rng.random() < 0.15:
            headers += b"Cache-Control: no-cache\r\n"
        if mode == "vary" and rng.random() < 0.5:
            headers += b"Accept-Encoding: " + rng.choice([b"gzip", b"br", b"identity"]) + b"\r\n"
        how = rng.random()
        try:
            conn = socket.socket()
            if how < 0.06:
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
            conn.settimeout(10)
            conn.connect(("127.0.0.1", port))
            conn.sendall(b"GET " + path + b" HTTP/1.1\r\n" + headers + b"\r\n")
            out = b""
            if how < 0.06:
                # A reader which stalls: the object may be replaced or evicted meanwhile.
                out = conn.recv(100)
                time.sleep(rng.random())
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                out += data
                if 0.06 <= how < 0.1:
                    break
            conn.close()
        except OSError:
            counts.errors += 1
            continue
        if 0.06 <= how < 0.1:
            continue
        head, _, rest = out.partition(b"\r\n\r\n")
        while head.startswith(b"HTTP/1.1 103"):
            head, _, rest = rest.partition(b"\r\n\r\n")
        match = re.search(rb"x-version: (\d+)", head)
        if not match:
            counts.errors += 1
            continue
        size = int(re.search(rb"size=(\d+)", path).group(1))
        if b"transfer-encoding: chunked" in head:
            body, whole = b"", False
            while rest:
                length, _, rest = rest.partition(b"\r\n")
                n = int(length, 16)
                if n == 0:
                    whole = True
                    break
                body += rest[:n]
                rest = rest[n + 2 :]
        else:
            body = rest
            whole = len(body) == size
        expected = body_of(path, int(match.group(1)), size)
        if whole and body == expected:
            counts.ok += 1
            counts.hits += b"\r\nage: " in head
        elif not whole and expected.startswith(body) and b"\r\nage: " not in head:
            # Cut short by the server: said to the client, never stored.
            counts.cut += 1
        else:
            counts.bad += 1
            print("BAD", path, head, len(body), size)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rss(pid):
    with open(f"/proc/{pid}/status") as f:
        return int(re.search(r"VmRSS:\s+(\d+)", f.read()).group(1))


def main():
    binary, seconds, seed = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
    mode = sys.argv[4] if len(sys.argv) > 4 else "plain"
    server, port = Server(), free_port()
    with tempfile.TemporaryDirectory() as tmp:
        sock = f"{tmp}/sock"
        extra = {"plain": "", "hints": " early-hints on ratio 20\n", "vary": ""}[mode]
        # The server says `Vary`, which only a cache that handles it stores.
        vary = " process-vary on\n"
        with open(f"{tmp}/cfg", "w") as f:
            f.write(f"global\n nbthread 4\n stats socket {sock} level admin\ndefaults\n mode http\n timeout client 5s\n"
                    f" timeout server 5s\n timeout connect 5s\nlisten l\n bind 127.0.0.1:{port}\n"
                    f" http-request cache-use c\n http-response cache-store c\n server s 127.0.0.1:{server.port}\n"
                    f"cache c\n total-max-size 4\n max-object-size 1000000\n max-age 30\n{vary}{extra}")
        proc = subprocess.Popen([binary, "-db", "-f", f"{tmp}/cfg"])
        time.sleep(0.5)
        first = rss(proc.pid)
        rng = random.Random(seed)
        # A few hot objects, and more large ones than the cache holds.
        paths = [b"/hot%d?size=%d" % (i, rng.choice([50, 3000, 70000])) for i in range(4)]
        paths += [b"/big%d?size=%d" % (i, rng.choice([200000, 500000, 900000])) for i in range(16)]
        paths = paths[:4] * 6 + paths[4:]
        counts, deadline = Counts(), time.time() + seconds
        threads = [threading.Thread(target=client, args=(port, random.Random(seed * 1000 + i), paths, deadline, counts, mode))
                   for i in range(32)]
        for t in threads:
            t.start()
        most = first
        while any(t.is_alive() for t in threads):
            time.sleep(0.5)
            most = max(most, rss(proc.pid))
        time.sleep(1)
        s = socket.socket(socket.AF_UNIX)
        s.connect(sock)
        s.sendall(b"show cache\n")
        out = b""
        while data := s.recv(65536):
            out += data
        lines = out.decode().splitlines()
        available = int(re.search(r"available blocks:(\d+)", lines[0]).group(1))
        held = sum(int(m) for m in re.findall(r"refcount:(\d+)", out.decode()))
        blocks = sum(int(m) for m in re.findall(r"\((\d+) blocks\)", out.decode()))
        alive = proc.poll() is None
        proc.kill()
        proc.wait()
    print(f"whole {counts.ok} (from the cache {counts.hits}), cut {counts.cut}, errors {counts.errors}, wrong {counts.bad}; "
          f"rss {first} -> {most} kB; after: {available} of 4096 blocks free, {blocks} listed, {held} held, alive {alive}")
    sys.stdout.flush()
    # With nobody left every block is free again.
    os._exit(1 if counts.bad or not alive or held or available != 4096 else 0)


main()
