#!/usr/bin/env python3
"""Uploads over HTTP/1 to an HTTP/2 server, with every body checked.

    h2upload_load.py BINARY SECONDS

40 clients -> BINARY -proto h2-> the reference -> a server which answers with the SHA-1 of what it got. Bodies of
0 to 1 MB, chunked ones, split anywhere; some clients stop in the middle and reset, half-close, stall or close.
Prints wrong answers, descriptors and VmRSS at rest."""
import asyncio, hashlib, os, random, resource, socket, struct, subprocess, sys, tempfile, time, signal
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
ours, secs = os.path.abspath(sys.argv[1]), float(sys.argv[2])
def free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
async def serve(r, w):
    try:
        while True:
            h = (await r.readuntil(b"\r\n\r\n")).lower()
            sha = hashlib.sha1()
            if b"transfer-encoding: chunked" in h:
                while True:
                    n = int(await r.readline(), 16)
                    if not n: await r.readline(); break
                    sha.update(await r.readexactly(n)); await r.readexactly(2)
            else:
                i = h.find(b"content-length: "); n = int(h[i+16:h.index(b"\r\n", i)])
                while n:
                    d = await r.read(min(n, random.choice((100, 5000, 70000))))
                    if not d: return
                    n -= len(d); sha.update(d)
                    if random.random() < 0.02: await asyncio.sleep(0.05)
            d = sha.hexdigest().encode()
            w.write(b"HTTP/1.1 200 OK\r\ncontent-length: 40\r\n\r\n" + d)
            await w.drain()
    except Exception:
        pass
    finally:
        w.close()
ok = bad = aborted = 0
async def client(port, stop):
    global ok, bad, aborted
    r = w = None
    while time.time() < stop:
        try:
            if w is None: r, w = await asyncio.open_connection("127.0.0.1", port)
            n = random.choice((0, 1, 100, 15000, 15305, 16375, 16376, 32000, 65536, 200000, 1000000))
            body = os.urandom(n)
            chunked = random.random() < 0.2
            kind = random.random()
            if chunked:
                data = b"POST / HTTP/1.1\r\nHost: h\r\ntransfer-encoding: chunked\r\n\r\n"
                i = 0
                while i < n:
                    k = random.randint(1, 40000); part = body[i:i+k]; i += k
                    data += b"%x\r\n%s\r\n" % (len(part), part)
                data += b"0\r\n\r\n"
            else:
                data = b"POST / HTTP/1.1\r\nHost: h\r\ncontent-length: %d\r\n\r\n" % n + body
            end = len(data)
            if kind < 0.15: end = random.randrange(1, len(data) + 1)
            at = 0
            while at < end:
                k = min(end - at, random.choice((1, 50, 1000, 16000, 100000))) if end < 3000 or at > 100 else 60
                w.write(data[at:at+k]); at += k
                await asyncio.wait_for(w.drain(), 10)
                if random.random() < 0.05: await asyncio.sleep(random.random() * 0.1)
            if kind < 0.15 and end < len(data):
                aborted += 1
                how = random.random()
                if how < 0.3:
                    w.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                elif how < 0.6:
                    w.write_eof(); await asyncio.wait_for(r.read(), 10)
                elif how < 0.8:
                    await asyncio.sleep(3)
                w.close(); w = None
                continue
            h = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 15)
            i = h.lower().find(b"content-length: "); ln = int(h[i+16:h.index(b"\r\n", i)])
            got = await asyncio.wait_for(r.readexactly(ln), 15)
            if h.startswith(b"HTTP/1.1 200") and got == hashlib.sha1(body).hexdigest().encode(): ok += 1
            else:
                bad += 1
                if bad < 4: print("BAD", n, chunked, h[:40], got[:60], flush=True)
                w.close(); w = None
        except Exception as e:
            bad += 1
            if bad < 4: print("BAD", type(e).__name__, e, flush=True)
            if w: w.close()
            w = None
    if w: w.close()
def cfg(text):
    f = tempfile.NamedTemporaryFile("w", delete=False); f.write(text); f.close(); return f.name
def rss(p):
    for l in open(f"/proc/{p.pid}/status"):
        if l.startswith("VmRSS"): return int(l.split()[1])
async def main():
    sp, mp, fe = free(), free(), free()
    await asyncio.start_server(serve, "127.0.0.1", sp, limit=1 << 22)
    d = "defaults\n mode http\n timeout client 2s\n timeout server 5s\n timeout connect 2s\n"
    a = cfg(d + f"listen m\n bind 127.0.0.1:{mp} proto h2\n server s 127.0.0.1:{sp}\n")
    b = cfg("global\n nbthread 4\n" + d + f"listen l\n bind 127.0.0.1:{fe}\n server s 127.0.0.1:{mp} proto h2\n http-reuse always\n")
    ref = subprocess.Popen([os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy", "-db", "-f", a], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    err = tempfile.TemporaryFile("w+")
    p = subprocess.Popen([ours, "-db", "-f", b], stdout=err, stderr=err)
    try:
        await asyncio.sleep(0.5)
        fds = lambda: len(os.listdir(f"/proc/{p.pid}/fd"))
        r0, f0 = rss(p), fds()
        stop = time.time() + secs
        await asyncio.gather(*[client(fe, stop) for _ in range(40)])
        await asyncio.sleep(6)
        print(f"ok {ok} bad {bad} aborted {aborted} rss {r0} -> {rss(p)} fds {f0} -> {fds()} alive {p.poll() is None}")
        err.seek(0); print("".join(l for l in err.read().splitlines(True) if "panic" in l)[:500])
    finally:
        p.kill(); ref.kill(); p.wait(); ref.wait()
asyncio.run(main())
