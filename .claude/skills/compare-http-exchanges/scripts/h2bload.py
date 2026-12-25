#!/usr/bin/env python3
"""Many clients of HTTP/1 and HTTP/2 over few HTTP/2 server connections, with
every answer checked against its request.

    python3 -B h2bload.py BINARY SECONDS SEED [listen lines...]
    MODES=ok,rst ...   what the server does, else all of them
    TUNE="tune.h2.be.max-concurrent-streams 3" ...   lines of `global`
    TLS=1 ...          to the server over TLS with `alpn h2`

4 threads, `http-reuse always`. The server answers each request with bytes made
from its number (a POST with a digest of what it got), and as the number says
resets the stream, closes or breaks the connection, says GOAWAY, breaks a
frame, stalls, answers in pieces, or changes its SETTINGS. Some clients take
their answer slowly. A response which is complete must be the request's own;
anything else is an error answer or a cut one. Prints counts; exit 1 on a wrong
or missing answer.
"""
import asyncio
import hashlib
import os
import random
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from h2frames import *  # noqa: E402,F403
from exchange import free_port  # noqa: E402

ALL = ("ok", "ok", "ok", "pieces", "trailers", "echo", "nolength", "rst", "rsthead", "close", "goaway",
       "goawaylate", "stall", "junk", "settings", "data0", "short", "ping", "interim")
MODES = os.environ["MODES"].split(",") if os.environ.get("MODES") else ALL
# Misbehaviour which takes the whole connection is rare: the others' streams
# are what is to be seen.
RARE = ("close", "goaway", "goawaylate", "junk", "stall")


def body(key, n):
    seed = hashlib.sha256(str(key).encode()).digest()
    return (seed * (n // 32 + 1))[:n]


class ServerConn:
    def __init__(self, reader, writer, rng, counts):
        self.r, self.w, self.rng, self.counts = reader, writer, rng, counts
        self.window, self.initial, self.peer_frame = 65535, 65535, 16384
        self.streams = {}
        self.moved = asyncio.Condition()
        self.tasks = set()

    def send(self, data):
        if not self.w.is_closing():
            self.w.write(data)

    async def run(self):
        try:
            await self.r.readexactly(len(PREFACE))
            mine = [(3, self.rng.choice((1, 3, 10, 100, 1000)))]
            if self.rng.random() < 0.3:
                mine.append((4, self.rng.choice((100, 4000, 1 << 20))))
            self.send(settings(*mine))
            self.upload = dict(mine).get(4, 65535)
            while True:
                head = await self.r.readexactly(9)
                n = int.from_bytes(head[:3], "big")
                ft, flags, sid = head[3], head[4], int.from_bytes(head[5:], "big")
                payload = await self.r.readexactly(n)
                await self.frame(ft, flags, sid, payload)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            for task in self.tasks:
                task.cancel()
            self.w.close()

    async def frame(self, ft, flags, sid, payload):
        if ft == SETTINGS and not flags & ACK:
            for k in range(0, len(payload), 6):
                key, value = struct.unpack(">HI", payload[k:k + 6])
                if key == 4:
                    for s in self.streams.values():
                        s["window"] += value - self.initial
                    self.initial = value
                if key == 5:
                    self.peer_frame = value
            self.send(settings(ack=True))
        elif ft == PING and not flags & ACK:
            self.send(ping(payload, ack=True))
        elif ft == WU:
            add = int.from_bytes(payload, "big")
            if sid == 0:
                self.window += add
            elif sid in self.streams:
                self.streams[sid]["window"] += add
        elif ft == RST:
            if sid in self.streams:
                self.streams.pop(sid)["reset"] = True
                self.counts["server saw rst"] += 1
        elif ft == HEADERS:
            if sid in self.streams:  # trailers
                self.streams[sid]["done"].set()
            else:
                text = decode(payload)
                path = text.split(":path=")[1].split(" ")[0]
                s = {"window": self.initial, "got": hashlib.sha256(), "done": asyncio.Event(), "reset": False,
                     "size": 0}
                self.streams[sid] = s
                if flags & ES:
                    s["done"].set()
                task = asyncio.ensure_future(self.answer(sid, s, path))
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)
        elif ft == DATA:
            s = self.streams.get(sid)
            if payload:
                self.send(wu(0, len(payload)))
            if s is not None:
                s["got"].update(payload)
                s["size"] += len(payload)
                if payload and not flags & ES:
                    self.send(wu(sid, len(payload)))
                if flags & ES:
                    s["done"].set()
        async with self.moved:
            self.moved.notify_all()

    async def data(self, sid, s, out, end):
        at = 0
        while True:
            async with self.moved:
                while out[at:] and min(self.window, s["window"]) <= 0:
                    await self.moved.wait()
            if s["reset"]:
                return
            n = max(min(len(out) - at, self.window, s["window"], self.peer_frame,
                        self.rng.choice((100, 5000, 16000, 16384))), 0)
            last = at + n == len(out)
            self.send(data(sid, out[at:at + n], es=end and last))
            self.window -= n
            s["window"] -= n
            at += n
            if last:
                return
            if self.rng.random() < 0.2:
                await asyncio.sleep(0.001)

    async def answer(self, sid, s, path):
        _, key, n, mode = path.split("/")[:4]
        n = int(n)
        rng = self.rng
        if mode == "echo":
            await s["done"].wait()
            out = ("%d %s" % (s["size"], s["got"].hexdigest())).encode()
        else:
            out = body(key, n)
        if rng.random() < 0.3:
            await asyncio.sleep(rng.random() * 0.02)
        if s["reset"] or self.w.is_closing():
            return
        status = [(":status", "200"), ("x-k", key)]
        if mode in ("ok", "short"):
            status.append(("content-length", str(len(out) + (mode == "short"))))
        head = frame(HEADERS, EH, sid, b"".join(field(a, b) for a, b in status))
        if mode == "rst":
            self.send(rst(sid, rng.choice((0, 2, 7, 8))))
            self.streams.pop(sid, None)
            return
        if mode == "goaway":
            self.send(goaway(rng.choice((max(sid - 2, 1), sid)), rng.choice((0, 2))))
            if rng.random() < 0.5:
                await asyncio.sleep(0.05)
                self.w.close()
                return
        if mode == "junk":
            self.send(rng.choice((frame(HEADERS, EH | ES, 0, b""), frame(PING, 0, 1, b"x" * 8), data(sid + 2000, b"x"),
                                  frame(SETTINGS, 0, 0, b"12345"), frame(DATA, 0, sid, b"y" * 17000),
                                  frame(WU, 0, 0, b"\0\0\0\0"), frame(HEADERS, EH, sid, b"\xff\xff\xff"))))
            return
        if mode == "settings":
            self.send(settings((3, rng.choice((0, 1, 2, 100))), (4, rng.choice((0, 100, 65535)))))
            self.send(settings((3, 100), (4, 65535)))
        if mode == "ping":
            self.send(ping())
        if mode == "interim":
            self.send(frame(HEADERS, EH, sid, field(":status", "103") + field("x-k", key)))
        if mode == "stall":
            if rng.random() < 0.5:
                self.send(head)
            return
        self.send(head)
        if mode == "rsthead":
            await self.data(sid, s, out[:len(out) // 2], False)
            self.send(rst(sid, rng.choice((0, 2, 8))))
        elif mode == "close":
            await self.data(sid, s, out[:len(out) // 2], False)
            await asyncio.sleep(0.01)
            self.w.close()
        elif mode == "data0":
            self.send(data(sid, b""))
            await self.data(sid, s, out, False)
            self.send(data(sid, b"", es=True))
        elif mode == "trailers":
            await self.data(sid, s, out, False)
            self.send(frame(HEADERS, EH | ES, sid, field("x-t", key)))
        elif mode == "goawaylate":
            self.send(goaway(sid, 0))
            await self.data(sid, s, out, True)
        else:
            await self.data(sid, s, out, True)


def pick(rng):
    mode = rng.choice(MODES)
    if mode in RARE and rng.random() < 0.9 and len(set(MODES) - set(RARE)):
        mode = "ok"
    return mode


class Clients:
    def __init__(self, port, port2, seed, counts, wrong, end):
        self.port, self.port2, self.counts, self.wrong, self.end = port, port2, counts, wrong, end
        self.next = 0
        self.seed = seed

    def request(self, rng):
        self.next += 1
        key = "%d-%d" % (self.seed, self.next)
        n = rng.choice((0, 1, 100, 5000, 40000, 200000 if rng.random() < 0.2 else 300))
        mode = pick(rng)
        sent = os.urandom(rng.choice((0, 10, 5000, 100000))) if mode == "echo" or rng.random() < 0.05 else None
        return key, n, mode, sent

    def check(self, key, n, mode, sent, status, got_key, got):
        self.counts["%s %s" % (mode, status)] += 1
        if status != 200:
            return
        if mode == "echo":
            expect = ("%d %s" % (len(sent), hashlib.sha256(sent).hexdigest())).encode()
        else:
            expect = body(key, n)
        if got_key != key or got != expect or mode in ("short", "close", "rsthead"):
            # A cut response may look complete only if nothing is missing.
            if got_key == key and got == expect:
                return
            self.wrong.append((key, mode, n, got_key, len(got)))

    async def h1(self, seed):
        rng = random.Random(seed)
        while time.time() < self.end:
            writer = None
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
                for _ in range(rng.randint(1, 8)):
                    if time.time() > self.end:
                        break
                    key, n, mode, sent = self.request(rng)
                    head = "%s /%s/%d/%s HTTP/1.1\r\nhost: a\r\n" % ("GET" if sent is None else "POST", key, n, mode)
                    if sent is not None:
                        head += "content-length: %d\r\n" % len(sent)
                    writer.write(head.encode() + b"\r\n" + (sent or b""))
                    if rng.random() < 0.02:
                        self.counts["aborted"] += 1
                        await asyncio.sleep(rng.random() * 0.02)
                        break
                    status, got_key, got, complete = await asyncio.wait_for(self.response(reader, rng), 15)
                    if complete:
                        self.check(key, n, mode, sent, status, got_key, got)
                    else:
                        self.counts["%s cut" % mode] += 1
                        break
            except (ConnectionError, asyncio.IncompleteReadError):
                self.counts["closed"] += 1
            except asyncio.TimeoutError:
                self.wrong.append(("no answer", seed))
            finally:
                if writer:
                    writer.close()

    async def response(self, reader, rng):
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).lower()
                status = int(head.split()[1])
                if status >= 200:
                    break
        except asyncio.IncompleteReadError:
            return 0, None, b"", False
        fields = dict(x.split(b": ", 1) for x in head.split(b"\r\n")[1:] if b": " in x)
        got_key = fields.get(b"x-k", b"").decode()
        got = b""
        slow = rng.random() < 0.02
        try:
            if fields.get(b"transfer-encoding") == b"chunked":
                while True:
                    size = int(await reader.readuntil(b"\r\n"), 16)
                    if not size:
                        while await reader.readuntil(b"\r\n") != b"\r\n":
                            pass
                        return status, got_key, got, True
                    got += await reader.readexactly(size)
                    await reader.readexactly(2)
                    if slow:
                        await asyncio.sleep(0.01)
            length = int(fields.get(b"content-length", b"0"))
            got = await reader.readexactly(length)
            return status, got_key, got, True
        except (asyncio.IncompleteReadError, ConnectionError):
            return status, got_key, got, False

    async def h2(self, seed):
        rng = random.Random(seed)
        while time.time() < self.end:
            writer = None
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", self.port2)
                writer.write(PREFACE + settings((4, rng.choice((100, 3000, 65535, 1 << 20)))) + wu(0, 1 << 30))
                open_streams, sid, buf = {}, 1, b""
                last = time.time()
                total = rng.randint(5, 60)
                while True:
                    while total and len(open_streams) < 12 and time.time() < self.end:
                        key, n, mode, sent = self.request(rng)
                        sent = None if sent is None else sent[:40000]
                        path = "/%s/%d/%s" % (key, n, mode)
                        writer.write(headers(sid, es=sent is None, method="GET" if sent is None else "POST", path=path))
                        if sent is not None:
                            for at in range(0, len(sent), 10000):
                                writer.write(data(sid, sent[at:at + 10000]))
                            writer.write(data(sid, b"", es=True))
                        open_streams[sid] = {"req": (key, n, mode, sent), "status": 0, "key": None, "got": b"",
                                             "slow": time.time() + rng.random() if rng.random() < 0.05 else 0,
                                             "held": 0}
                        if rng.random() < 0.03:
                            writer.write(rst(sid))
                            open_streams.pop(sid)
                            self.counts["aborted"] += 1
                        sid += 2
                        total -= 1
                    if not open_streams:
                        break
                    for k, s in open_streams.items():
                        if s["held"] and time.time() > s["slow"]:
                            writer.write(wu(k, s["held"]))
                            s["held"] = 0
                    try:
                        part = await asyncio.wait_for(reader.read(65536), 0.1)
                        if not part:
                            raise ConnectionError
                        buf += part
                        last = time.time()
                    except asyncio.TimeoutError:
                        if time.time() - last > 15:
                            self.wrong.append(("no frames", seed, [s["req"][:3] for s in open_streams.values()]))
                            break
                    while len(buf) >= 9:
                        length = int.from_bytes(buf[:3], "big")
                        if len(buf) < 9 + length:
                            break
                        ft, flags, k = buf[3], buf[4], int.from_bytes(buf[5:9], "big")
                        payload, buf = buf[9:9 + length], buf[9 + length:]
                        if ft == SETTINGS and not flags & ACK:
                            writer.write(settings(ack=True))
                        s = open_streams.get(k)
                        if s is None:
                            continue
                        if ft == HEADERS:
                            text = decode(payload)
                            if ":status=" in text:
                                s["status"] = int(text.split(":status=")[1].split()[0])
                                if "x-k=" in text:
                                    s["key"] = text.split("x-k=")[1].split()[0]
                        elif ft == DATA:
                            s["got"] += payload
                            if time.time() > s["slow"]:
                                if payload and not flags & ES:
                                    writer.write(wu(k, len(payload)))
                            else:
                                s["held"] += len(payload)
                        elif ft == RST:
                            self.counts["%s rst" % s["req"][2]] += 1
                            open_streams.pop(k)
                            continue
                        if ft in (HEADERS, DATA) and flags & ES:
                            self.check(*s["req"], s["status"], s["key"], s["got"])
                            open_streams.pop(k)
                writer.write(goaway(0, 0))
            except ConnectionError:
                self.counts["closed"] += 1
            finally:
                if writer:
                    writer.close()


def gauges(path):
    """What the server and its backend still count."""
    wanted = ("scur", "idle_conn_cur", "safe_conn_cur", "used_conn_cur", "h2_open_connections",
              "h2_backend_open_streams")
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(path)
            s.sendall(b"show stat\n")
            out = b""
            while True:
                part = s.recv(65536)
                if not part:
                    break
                out += part
    except OSError as e:
        return str(e)
    lines = out.decode().splitlines()
    names = lines[0][2:].split(",")
    rows = [dict(zip(names, x.split(","))) for x in lines[1:] if x]
    return {r["svname"]: {k: r[k] for k in wanted if r.get(k)} for r in rows if r["svname"] in ("s1", "BACKEND")}


async def main():
    binary, seconds, seed = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
    counts = __import__("collections").Counter()
    wrong = []
    rng = random.Random(seed)

    async def serve(reader, writer):
        counts["server connections"] += 1
        await ServerConn(reader, writer, random.Random(rng.random()), counts).run()

    context, options = None, "proto h2"
    if os.environ.get("TLS"):
        d = tempfile.mkdtemp()
        key, crt = os.path.join(d, "k"), os.path.join(d, "c")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                        "-subj", "/CN=a", "-days", "1"], check=True, capture_output=True)
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(crt, key)
        context.set_alpn_protocols(["h2"])
        options = "ssl verify none alpn h2"
    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    fe, fe2 = free_port(), free_port()
    stats = os.path.join(tempfile.mkdtemp(), "stats")
    config = """
global
    nbthread 4
    stats socket %s level admin
    %s
defaults
    mode http
    timeout client 5s
    timeout server 1s
    timeout connect 1s
    http-reuse always
listen li
    bind 127.0.0.1:%d
    bind 127.0.0.1:%d proto h2
    server s1 127.0.0.1:%d %s
    %s
""" % (stats, os.environ.get("TUNE", ""), fe, fe2, port, options, "\n    ".join(sys.argv[4:]))
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as f, tempfile.TemporaryFile() as log:
        f.write(config)
        f.flush()
        proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=log, stderr=log)
        await asyncio.sleep(0.3)
        clients = Clients(fe, fe2, seed, counts, wrong, time.time() + seconds)
        await asyncio.gather(*[clients.h1(seed * 100 + i) for i in range(12)],
                             *[clients.h2(seed * 100 + 50 + i) for i in range(6)])
        # With the clients gone and the server's timeouts over, nothing may
        # be left of a stream.
        await asyncio.sleep(3)
        left = await asyncio.get_running_loop().run_in_executor(None, gauges, stats)
        with open("/proc/%d/status" % proc.pid) as status:
            memory = [x for x in status if x.startswith("VmHWM")] if proc.poll() is None else []
        exited = proc.poll()
        ticks = open("/proc/%d/stat" % proc.pid).read().split()[13:15] if exited is None else []
        proc.terminate()
        proc.wait()
        log.seek(0)
        said = log.read().decode("latin-1")
    print(dict(sorted(counts.items())))
    print("left", left)
    print("memory", memory, "cpu seconds", sum(map(int, ticks)) / os.sysconf("SC_CLK_TCK"))
    if said.strip():
        print(said[-3000:])
    if exited is not None:
        print("exited", exited)
    print("%d wrong" % len(wrong), wrong[:10])
    sys.stdout.flush()
    os._exit(1 if wrong or exited is not None else 0)


if __name__ == "__main__":
    asyncio.run(main())
