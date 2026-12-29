#!/usr/bin/env python3
"""Downloads over HTTP/2 from an HTTP/1 server, with every body checked.

    h2download_load.py BINARY SECONDS        TLS=1: the clients speak TLS with `alpn h2`

30 clients of `proto h2` with windows of 0, 1, 100, 16 kB and 1 MB, window updates of odd sizes, resets and
closes; the server answers with content-length, chunked and close-delimited bodies in pieces. Watches for wrong
and stalled answers, a crash, descriptors and VmRSS; on a crash what haproxy said is in crash.txt. Run it for the
reference too. A stream reset by the proxy is printed with its last frames (type, flags, length); at the end come
the log lines of those requests (`PD--`: the response was refused) and `show errors`, which has the bytes the
server's parser stopped at and its state."""
import asyncio, os, random, resource, ssl, struct, subprocess, sys, tempfile, time, socket
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
ours, secs = os.path.abspath(sys.argv[1]), float(sys.argv[2])
BODY = os.urandom(1 << 20)
def free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
async def serve(r, w):
    try:
        while True:
            h = await r.readuntil(b"\r\n\r\n")
            _, n, how, _id = h.split(b" ")[1].split(b"/"); n = int(n)
            body = BODY[:n]
            if how == b"cl": w.write(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % n)
            elif how == b"chunked": w.write(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
            else: w.write(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
            i = 0
            while i < n:
                k = random.choice((1, 100, 9000, 16000, 16384, 70000, 1 << 20))
                part = body[i:i+k]; i += len(part)
                w.write(b"%x\r\n%s\r\n" % (len(part), part) if how == b"chunked" else part)
                await w.drain()
                if random.random() < 0.05: await asyncio.sleep(0.02)
            if how == b"chunked": w.write(b"0\r\n\r\n")
            if how == b"close": break
    except Exception:
        pass
    finally:
        w.close()
def frame(t, f, sid, p): return struct.pack(">I", len(p))[1:] + bytes([t, f]) + struct.pack(">I", sid) + p
ok = bad = aborted = 0
seq = 0
reset_ids = []
context, bound = None, ""
if os.environ.get("TLS"):
    d = tempfile.mkdtemp(prefix="h2dl-")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/k", "-out", d + "/c",
                    "-subj", "/CN=a", "-days", "1"], check=True, capture_output=True)
    open(d + "/pem", "w").write(open(d + "/c").read() + open(d + "/k").read())
    bound = f" ssl crt {d}/pem alpn h2"
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.set_alpn_protocols(["h2"])
async def client(port, stop):
    global ok, bad, aborted
    while time.time() < stop:
        r, w = await asyncio.open_connection("127.0.0.1", port, ssl=context)
        try:
            iw = random.choice((0, 1, 100, 16384, 65535, 1 << 20))
            mfs = random.choice((16384, 16384, 20000, 65536))
            w.write(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, struct.pack(">HIHI", 4, iw, 5, mfs)))
            streams = {}
            info = {}
            for k in range(random.randint(1, 8)):
                sid = 2 * k + 1
                n = random.choice((0, 1, 100, 15235, 16384, 40000, 65536, 300000, 1 << 20))
                how = random.choice((b"cl", b"cl", b"chunked", b"close"))
                global seq
                seq += 1
                path = b"/%d/%s/r%d" % (n, how, seq)
                info[sid] = (seq, [])
                w.write(frame(1, 5, sid, b"\x82\x86\x04" + bytes([len(path)]) + path + b"\x41\x01a"))
                streams[sid] = [n, bytearray(), False]
            kill = random.random() < 0.15
            if iw < 65535:
                for sid in streams: w.write(frame(8, 0, sid, struct.pack(">I", random.choice((1, 1000, 100000)))))
            open_ = set(streams)
            while open_:
                h = await asyncio.wait_for(r.readexactly(9), 20)
                ln = int.from_bytes(h[:3], "big"); t, f = h[3], h[4]; sid = int.from_bytes(h[5:], "big") & 0x7fffffff
                p = await asyncio.wait_for(r.readexactly(ln), 20)
                if sid in info: info[sid][1].append((t, f, ln))
                if t == 4 and not f & 1: w.write(frame(4, 1, 0, b""))
                elif t == 0:
                    assert ln <= mfs, "frame too large"
                    streams[sid][1] += p
                    if ln:
                        w.write(frame(8, 0, 0, struct.pack(">I", ln)))
                        more = random.choice((ln, ln, ln + 5000, 1 + ln // 2))
                        w.write(frame(8, 0, sid, struct.pack(">I", more)))
                    if f & 1:
                        n, got, _ = streams[sid]
                        if bytes(got) == BODY[:n]: ok += 1
                        else: bad += 1; print("BAD body", n, len(got), flush=True)
                        open_.discard(sid)
                    elif random.random() < 0.005:
                        w.write(frame(3, 0, sid, struct.pack(">I", 8))); open_.discard(sid); aborted += 1
                elif t == 1:
                    if f & 1:
                        if streams[sid][0]: bad += 1; print("BAD empty", streams[sid][0], flush=True)
                        else: ok += 1
                        open_.discard(sid)
                elif t == 8: pass
                elif t == 3:
                    bad += 1; reset_ids.append(info[sid][0]); open_.discard(sid)
                    print("BAD rst", p, streams[sid][0], len(streams[sid][1]), "iw", iw, "mfs", mfs, "r%d" % info[sid][0], info[sid][1][-8:], flush=True)
                elif t == 7: raise ConnectionError("goaway %r" % p)
                if t == 8 and sid: pass
                # a window of nothing is opened after a while
                if t == 1 and iw < 2 and sid in open_: w.write(frame(8, 0, sid, struct.pack(">I", 3000)))
                if kill and random.random() < 0.02:
                    aborted += 1
                    if random.random() < 0.5: await asyncio.sleep(random.random() * 3)
                    break
        except Exception as e:
            bad += 1; print("BAD", type(e).__name__, e, flush=True)
        finally:
            w.close()
def rss(p):
    for l in open(f"/proc/{p.pid}/status"):
        if l.startswith("VmRSS"): return int(l.split()[1])
async def main():
    sp, fe = free(), free()
    await asyncio.start_server(serve, "127.0.0.1", sp, limit=1 << 22)
    f = tempfile.NamedTemporaryFile("w", delete=False)
    admin = os.path.join(tempfile.mkdtemp(prefix="h2dl-"), "admin")
    f.write(f"global\n nbthread 4\n stats socket {admin} level admin\ndefaults\n mode http\n log stdout format raw local0\n option httplog\n option dontlog-normal\n timeout client 3s\n timeout server 8s\n timeout connect 2s\nlisten l\n bind 127.0.0.1:{fe} {bound or 'proto h2'}\n server s 127.0.0.1:{sp}\n"); f.close()
    err = tempfile.NamedTemporaryFile("w+", delete=False)
    p = subprocess.Popen([ours, "-db", "-f", f.name], stdout=err, stderr=err)
    try:
        await asyncio.sleep(0.5)
        fds = lambda: len(os.listdir(f"/proc/{p.pid}/fd"))
        r0, f0 = rss(p), fds()
        stop = time.time() + secs
        try: await asyncio.gather(*[client(fe, stop) for _ in range(30)])
        except Exception as e: print("exit", p.poll(), e); err.seek(0); open("crash.txt","w").write(err.read()); os._exit(1)
        await asyncio.sleep(9)
        print(f"ok {ok} bad {bad} aborted {aborted} rss {r0} -> {rss(p)} fds {f0} -> {fds()} alive {p.poll() is None}")
        err.seek(0); said = err.read().splitlines(True)
        print("".join(l for l in said if "panic" in l)[:500])
        for i in reset_ids[:20]:
            print("".join(l for l in said if "/r%d " % i in l)[:400], end="")
        if reset_ids:
            u = socket.socket(socket.AF_UNIX); u.connect(admin); u.sendall(b"show errors\n")
            shown = b""
            while x := u.recv(65536): shown += x
            print(shown[:3000].decode("latin1"))
        os.unlink(admin); os.rmdir(os.path.dirname(admin))
    finally:
        p.kill(); p.wait()
asyncio.run(main())
