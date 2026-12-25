#!/usr/bin/env python3
"""Many HTTP/2 connections with many streams each against one proxy, with
every answer checked against its request.

    python3 -B h2load.py BINARY SECONDS SEED [listen lines...]
    TLS=1 ...      over TLS, HTTP/2 agreed by ALPN, with a certificate made here

4 threads, http-reuse always. The server answers GET /S/N/K with N bytes made
from K, POST with what it was sent. Streams are reset at random, windows are
random (some small), and what the client writes is cut at random places.
Prints counts and the proxy's largest memory and CPU time; exit 1 on any
wrong answer.
"""
import asyncio
import hashlib
import os
import random
import ssl
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from h2frames import *  # noqa: E402,F403
from exchange import free_port  # noqa: E402

CONNECTIONS, STREAMS = 12, 20


def body(k, n):
    seed = hashlib.sha256(str(k).encode()).digest()
    return (seed * (n // 32 + 1))[:n]


async def serve(reader, writer):
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            method, path, _ = head.split(b" ", 2)
            low = head.lower()
            got = b""
            if b"transfer-encoding: chunked" in low:
                while True:
                    n = int((await reader.readline()).split(b";")[0], 16)
                    if not n:
                        while await reader.readline() != b"\r\n":
                            pass
                        break
                    got += await reader.readexactly(n)
                    await reader.readexactly(2)
            elif b"content-length:" in low:
                got = await reader.readexactly(int(low.split(b"content-length:")[1].split(b"\r\n")[0]))
            _, kind, n, k = path.split(b"/")
            out = got if method == b"POST" else body(int(k), int(n))
            h = b"HTTP/1.1 200 OK\r\nx-k: %s\r\n" % k
            if kind == b"c":
                writer.write(h + b"Transfer-Encoding: chunked\r\n\r\n")
                for i in range(0, len(out), 7000):
                    part = out[i:i + 7000]
                    writer.write(b"%x\r\n%s\r\n" % (len(part), part))
                    await writer.drain()
                writer.write(b"0\r\nx-t: %s\r\n\r\n" % k)
            else:
                writer.write(h + b"Content-Length: %d\r\n\r\n" % len(out) + out)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError, ValueError):
        pass
    finally:
        writer.close()


class Stream:
    def __init__(self, rng, sid, key):
        self.sid, self.key = sid, key
        self.post = rng.random() < 0.3
        self.size = rng.choice([0, 1, 100, 1000, 16000, 16384, 20000, 70000, 200000])
        self.kind = rng.choice("fc")
        self.data = body(key, self.size) if self.post else b""
        self.sent = 0
        self.window = 0
        self.got = bytearray()
        self.status = None
        self.reset = rng.random() < 0.08
        self.cl = self.post and rng.random() < 0.5


async def connection(port, rng, stats, until, keys, tls):
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=tls)
    if tls:
        assert writer.get_extra_info("ssl_object").selected_alpn_protocol() == "h2"
    initial = rng.choice([65535, 1000, 200000])
    queue = bytearray()

    async def flush():
        nonlocal queue
        data, queue = bytes(queue), bytearray()
        at = 0
        while at < len(data):
            n = rng.choice([1, 9, 10, 100, 5000, len(data)])
            writer.write(data[at:at + n])
            at += n
            if n < 100 and rng.random() < 0.2:
                await writer.drain()
        await writer.drain()

    queue += PREFACE + settings((4, initial))
    await flush()
    streams, next_sid, peer_window, conn_window = {}, 1, 65535, 65535
    block_left = 0
    buf = b""
    while time.time() < until or streams:
        while len(streams) < STREAMS and time.time() < until:
            keys[0] += 1
            s = Stream(rng, next_sid, keys[0])
            next_sid += 2
            s.window = peer_window
            path = "/%s/%d/%d" % (s.kind, s.size, s.key)
            extra = [("content-length", str(len(s.data)))] if s.cl else []
            queue += headers(s.sid, method="POST" if s.post else "GET", path=path, es=not s.post, extra=extra)
            streams[s.sid] = s
            stats["streams"] += 1
        for s in list(streams.values()):
            while s.post and s.sent is not None and s.window > 0 and conn_window > 0:
                part = s.data[s.sent:s.sent + min(rng.choice([1, 500, 16384]), s.window, conn_window)]
                s.sent += len(part)
                s.window -= len(part)
                conn_window -= len(part)
                end = s.sent >= len(s.data)
                queue += data(s.sid, part, es=end)
                if end:
                    s.sent = None
            if s.reset and rng.random() < 0.5:
                queue += rst(s.sid)
                del streams[s.sid]
                stats["reset"] += 1
        await flush()
        try:
            part = await asyncio.wait_for(reader.read(65536), 10)
        except asyncio.TimeoutError:
            stats["stuck"] += 1
            print("stuck", [(s.sid, s.post, s.size, s.sent, s.window, len(s.got)) for s in streams.values()][:5], conn_window)
            break
        if not part:
            stats["closed"] += 1
            break
        buf += part
        while len(buf) >= 9 and len(buf) >= 9 + int.from_bytes(buf[:3], "big"):
            n = int.from_bytes(buf[:3], "big")
            ft, flags, sid = buf[3], buf[4], int.from_bytes(buf[5:9], "big")
            payload, buf = buf[9:9 + n], buf[9 + n:]
            s = streams.get(sid)
            if ft == SETTINGS and not flags & ACK:
                for k in range(0, n, 6):
                    i, v = struct.unpack(">HI", payload[k:k + 6])
                    if i == 4:
                        for x in streams.values():
                            x.window += v - peer_window
                        peer_window = v
                queue += settings(ack=True)
            elif ft == WU:
                inc = int.from_bytes(payload, "big")
                if sid == 0:
                    conn_window += inc
                elif s:
                    s.window += inc
            elif ft == GOAWAY:
                stats["goaway"] += 1
                print("goaway", payload.hex())
            elif ft == RST and s:
                stats["rst_by_proxy"] += 1
                print("rst", payload.hex(), s.sid, s.post, s.size, s.status, len(s.got))
                del streams[sid]
            elif ft == HEADERS and s:
                text = decode(payload)
                if s.status is None:
                    s.status = text.split()[0]
                    if "x-k=%d" % s.key not in text.split():
                        stats["wrong"] += 1
                        print("wrong head", s.sid, s.key, text[:200])
                elif "x-t=%d" % s.key not in text.split():
                    stats["wrong"] += 1
                    print("wrong trailers", text)
            elif ft == DATA:
                if n:
                    queue += wu(0, n)
                    if s:
                        queue += wu(sid, n)
                if s:
                    s.got += payload
            if s and ft in (DATA, HEADERS) and flags & ES and sid in streams:
                want = body(s.key, s.size)
                if s.status != ":status=200" or bytes(s.got) != want:
                    stats["wrong"] += 1
                    print("wrong body", s.sid, s.key, s.status, len(s.got), len(want), s.post)
                stats["ok"] += 1
                del streams[sid]
    writer.close()


def usage(pid):
    with open("/proc/%d/status" % pid) as f:
        rss = int(f.read().split("VmRSS:")[1].split()[0])
    with open("/proc/%d/stat" % pid) as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return rss, (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


async def main():
    binary, seconds, seed = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
    server = await asyncio.start_server(serve, "127.0.0.1", 0, backlog=4096)  # an overflow reads as 502 SH--
    fe, sp = free_port(), server.sockets[0].getsockname()[1]
    tls, bind = None, "proto h2"
    if os.environ.get("TLS"):
        here = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                        "-keyout", here + "/key", "-out", here + "/crt"], check=True, capture_output=True)
        with open(here + "/full", "w") as out:
            out.write(open(here + "/crt").read() + open(here + "/key").read())
        tls, bind = ssl.create_default_context(cafile=here + "/crt"), "ssl crt %s/full alpn h2,http/1.1" % here
        tls.check_hostname = False
        tls.set_alpn_protocols(["h2"])
    config = ("global\n    nbthread 4\ndefaults\n    mode http\n    timeout client 20s\n    timeout server 20s\n"
              "    timeout connect 5s\n    http-reuse always\nlisten li\n    bind 127.0.0.1:%d %s\n"
              "    server s1 127.0.0.1:%d\n" % (fe, bind, sp)) + "".join("    %s\n" % x for x in sys.argv[4:])
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as f:
        f.write(config)
        f.flush()
        proxy = await asyncio.create_subprocess_exec(binary, "-db", "-f", f.name)
        await asyncio.sleep(0.5)
        stats = dict.fromkeys("streams ok reset wrong stuck closed goaway rst_by_proxy".split(), 0)
        peak = [0, 0.0]

        async def watch():
            while proxy.returncode is None:
                rss, cpu = usage(proxy.pid)
                peak[0], peak[1] = max(peak[0], rss), cpu
                await asyncio.sleep(0.2)

        watcher = asyncio.create_task(watch())
        rng = random.Random(seed)
        keys, until = [seed * 1000000], time.time() + seconds
        await asyncio.gather(*[connection(fe, random.Random(rng.random()), stats, until, keys, tls)
                               for _ in range(CONNECTIONS)])
        alive = proxy.returncode is None
        await asyncio.sleep(0.3)
        rss_end, _ = usage(proxy.pid)
        watcher.cancel()
        proxy.terminate()
        await proxy.wait()
    print(stats, "peak rss %d kB, at end %d kB, cpu %.2fs, alive %s" % (peak[0], rss_end, peak[1], alive))
    sys.exit(1 if stats["wrong"] or stats["stuck"] or not alive else 0)


asyncio.run(main())
