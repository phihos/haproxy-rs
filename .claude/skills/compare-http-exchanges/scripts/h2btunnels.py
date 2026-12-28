#!/usr/bin/env python3
"""WebSockets and CONNECT tunnels under load over an HTTP/2 server which echoes, with each way of ending them.

    python3 -B h2btunnels.py BINARY [SECONDS] [SEED]      JOBS=32 THREADS=4 ENDS="stall close"

Prints per kind and end how many tunnels did what was meant, what the server saw, what stays on the stats page once
all clients are gone, and descriptors and memory of the proxy. Run the reference and compare the figures."""
import collections, os, random, resource, signal, socket, struct, subprocess, sys, tempfile, threading, time

resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
threading.stack_size(256 * 1024)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from h2frames import *  # noqa: E402,F403
from exchange import free_port  # noqa: E402

seen = collections.Counter()


def serve(conn):
    buf, pre, lock = b"", False, threading.Lock()
    send = lambda b: conn.sendall(b)
    try:
        send(settings((8, 1), (3, 100)))
        while True:
            part = conn.recv(65536)
            if not part:
                return
            buf += part
            if not pre and len(buf) >= 24:
                buf, pre = buf[24:], True
            out = b""
            while pre and len(buf) >= 9:
                n = int.from_bytes(buf[:3], "big")
                if len(buf) < 9 + n:
                    break
                ft, fl, sid = buf[3], buf[4], int.from_bytes(buf[5:9], "big")
                load, buf = buf[9:9 + n], buf[9 + n:]
                if ft == SETTINGS and not fl & ACK:
                    out += settings(ack=True)
                elif ft == PING and not fl & ACK:
                    out += ping(load, ack=True)
                elif ft == HEADERS:
                    out += frame(HEADERS, EH, sid, field(":status", "200"))
                elif ft == DATA:
                    if load:
                        out += wu(0, len(load)) + wu(sid, len(load))
                    if load == b"server-rst":
                        out += rst(sid)
                        seen["server reset"] += 1
                    elif load in (b"server-es", b"server-es-more"):
                        out += data(sid, b"", es=True)
                        seen["server ended"] += 1
                    elif load:
                        out += data(sid, load)
                    if fl & ES:
                        out += data(sid, b"", es=True)
                        seen["client ended"] += 1
                elif ft == RST:
                    seen["rst %d" % int.from_bytes(load, "big")] += 1
            if out:
                send(out)
    except OSError:
        seen["connection error"] += 1
    finally:
        conn.close()


def accept(sock):
    while True:
        conn, _ = sock.accept()
        seen["connections"] += 1
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


WS = (b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
      b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")


def until(s, got, want):
    while want not in got:
        part = s.recv(65536)
        if not part:
            break
        got += part
    return got


took = collections.defaultdict(list)


def one(port, rng):
    began = time.time()
    kind = rng.choice(["ws", "connect"])
    end = rng.choice(os.environ.get("ENDS", "close reset shut server-rst stall close-unread server-es server-es-more").split())
    result = "ok"
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        s.sendall(WS if kind == "ws" else b"CONNECT a:80 HTTP/1.1\r\nHost: a:80\r\n\r\n")
        head = until(s, b"", b"\r\n\r\n")
        status = head[9:12]
        if status != (b"101" if kind == "ws" else b"200"):
            return "%s %s head %s" % (kind, end, status.decode() or "eof")
        rest = head.split(b"\r\n\r\n", 1)[1]
        for _ in range(rng.randrange(1, 6)):
            msg = bytes([rng.randrange(65, 90)]) * rng.choice([1, 100, 5000, 40000])
            s.sendall(msg + b"#")
            got = until(s, rest, b"#")
            rest = b""
            if got != msg + b"#":
                result = "echo %d of %d" % (min(len(got), 9), 9)
        if end == "reset":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif end == "shut":
            s.shutdown(socket.SHUT_WR)
            until(s, b"", b"never")
        elif end.startswith("server"):
            time.sleep(0.02)
            s.sendall(end.encode())
            if end == "server-es-more":
                # The client goes on talking to a tunnel which has ended.
                for _ in range(3):
                    time.sleep(0.05)
                    s.sendall(b"M" * rng.choice([1, 40000]))
            until(s, b"", b"never")
        elif end == "stall":
            until(s, b"", b"never")
        elif end == "close-unread":
            s.sendall(b"U" * 200000)
    except socket.timeout:
        result = "timeout"
    except OSError as e:
        result = type(e).__name__
    finally:
        s.close()
    took[kind + " " + end].append(time.time() - began)
    return "%s %s %s" % (kind, end, result)


def main():
    binary, seconds, seed = sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 15, int((sys.argv + ["1"] * 3)[3])
    l = socket.socket()
    l.bind(("127.0.0.1", 0))
    l.listen(512)
    threading.Thread(target=accept, args=(l,), daemon=True).start()
    fe, admin = free_port(), tempfile.mkdtemp() + "/s"
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as f:
        f.write("global\n nbthread %s\n stats socket %s level admin\ndefaults\n mode http\n timeout client 1s\n"
                " timeout server 2s\n timeout connect 1s\n timeout tunnel 1s\n timeout client-fin 1s\n"
                "listen li\n bind 127.0.0.1:%d\n http-reuse always\n server s1 127.0.0.1:%d proto h2\n"
                % (os.environ.get("THREADS", "4"), admin, fe, l.getsockname()[1]))
        f.flush()
        proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            fds = lambda: len(os.listdir("/proc/%d/fd" % proc.pid))
            before, results, stop = fds(), collections.Counter(), time.time() + seconds

            def job(n):
                rng = random.Random(seed * 1000 + n)
                while time.time() < stop:
                    try:
                        results[one(fe, rng)] += 1
                    except OSError as e:
                        results["connect " + type(e).__name__] += 1

            jobs = [threading.Thread(target=job, args=(n,)) for n in range(int(os.environ.get("JOBS", "32")))]
            for t in jobs:
                t.start()
            for t in jobs:
                t.join()
            time.sleep(3)
            s = socket.socket(socket.AF_UNIX)
            s.connect(admin)
            s.sendall(b"show stat\n")
            text = b""
            while part := s.recv(65536):
                text += part
            rows = [r.split(",") for r in text.decode().splitlines()]
            names = rows[0]
            left = {r[1]: {k: r[names.index(k)] for k in ("scur", "h2_open_connections", "h2_backend_open_streams")
                           if k in names} for r in rows[1:] if len(r) > 1 and r[1] in ("s1", "BACKEND")}
            total = sum(results.values())
            print("tunnels", total)
            print("median ms", {k: round(1000 * sorted(v)[len(v) // 2]) for k, v in sorted(took.items())})
            odd = {k: v for k, v in results.items() if not k.endswith(" ok")}
            print("not ok", dict(sorted(odd.items())))
            print("server", {k: v for k, v in sorted(seen.items())})
            print("left", left, "fds %d before, %d after" % (before, fds()))
            print([x.strip() for x in open("/proc/%d/status" % proc.pid) if x.startswith(("VmHWM", "VmRSS"))])
            print("alive", proc.poll() is None)
        finally:
            proc.kill()
            proc.wait()


main()
