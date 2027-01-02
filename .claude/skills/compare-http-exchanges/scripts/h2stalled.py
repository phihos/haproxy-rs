#!/usr/bin/env python3
"""h2stalled.py N BINARY...: VmRSS (kB a connection) of N stalled HTTP/2 clients: {cache,server} x {shut,default,open window} x {1,10} streams.
Bodies of 1 MB fit in the socket; BODY=10000000 leaves it full. Small N is noisy, take 400 for what is per connection.
POOLS=1: the reference's buffers a connection (`show pools`). DHAT=FILE KIND=cache-default-1 (symbols, N of 50): what is live, for dhat_live.py."""
import os, shutil, socket, struct, subprocess, sys, tempfile, time, resource
resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
DHAT = os.environ.get("DHAT")
BODY = int(os.environ.get("BODY", 1<<20))
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload
def literal(n, v): return b"\x00" + bytes([len(n)]) + n + bytes([len(v)]) + v
def stalled(mode, port, streams):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096); s.connect(("127.0.0.1", port))
    w = 0x7FFFFFFF
    if mode == "open": pre = frame(4,0,0,struct.pack(">HI",4,w)) + frame(8,0,0,struct.pack(">I",w-65535))
    elif mode == "shut": pre = frame(4,0,0,struct.pack(">HI",4,0))
    else: pre = frame(4,0,0)
    head = b"".join(literal(n,v) for n,v in ((b":method",b"GET"),(b":scheme",b"http"),(b":path",b"/0"),(b":authority",b"a")))
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + pre + b"".join(frame(1,5,1+2*i,head) for i in range(streams)))
    return s
def rss(p): return int(next(l for l in open(f"/proc/{p.pid}/status") if l.startswith("VmRSS")).split()[1])
def pools(sock):
    s = socket.socket(socket.AF_UNIX); s.connect(sock); s.sendall(b"show pools\n"); out = b""
    while True:
        d = s.recv(65536)
        if not d: break
        out += d
    r = {}
    for l in out.decode().splitlines():
        if "- Pool " in l:
            name = l.split()[3]; size = l.split("(")[1].split()[0]; used = l.split(",")
            u = [x for x in used if " used" in x]
            if u: r[name] = (int(size), int(u[0].split()[0]))
    return r
def run(binary, n, kind):
    src, mode, streams = kind.split("-"); streams = int(streams)
    d = tempfile.mkdtemp(prefix="h2so-")
    up, plain, h2 = free_port(), free_port(), free_port()
    open(f"{d}/body","wb").write(b"x"*BODY)
    open(f"{d}/origin.cfg","w").write(f"global\n tune.bufsize {BODY+50000}\ndefaults\n mode http\n timeout client 600s\nfrontend o\n"
        f" bind 127.0.0.1:{up}\n http-request return status 200 hdr cache-control max-age=600 content-type text/plain file {d}/body\n")
    ours_ref = os.path.realpath(binary) == REF
    stats = f" stats socket {d}/sock level admin\n" if os.environ.get("POOLS") and ours_ref else ""
    cache = " http-request cache-use c\n http-response cache-store c\n" if src == "cache" else ""
    open(f"{d}/cfg","w").write("global\n nbthread 1\n maxconn 2000\n" + (" chroot /\n" if DHAT else "") + stats + "defaults\n mode http\n timeout client 600s\n timeout server 600s\n timeout connect 50s\n"
        f"frontend f\n bind 127.0.0.1:{plain}\n bind 127.0.0.1:{h2} proto h2\n default_backend be\nbackend be\n" + cache +
        f" server s 127.0.0.1:{up}\ncache c\n total-max-size 128\n max-object-size {BODY+100000}\n max-age 600\n")
    q = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    origin = subprocess.Popen([REF,"-db","-f",f"{d}/origin.cfg"], **q)
    wrap = ["valgrind","--tool=dhat",f"--dhat-out-file={DHAT}"] if DHAT else []
    proxy = subprocess.Popen(wrap+[os.path.abspath(binary),"-db","-f",f"{d}/cfg"], **q)
    try:
        for t in (up, plain):
            for _ in range(3000):
                try: socket.create_connection(("127.0.0.1",t)).close(); break
                except OSError: time.sleep(0.02)
        if src == "cache":
            s = socket.create_connection(("127.0.0.1",plain))
            s.sendall(b"GET /0 HTTP/1.1\r\nhost: a\r\n\r\n"); got=b""
            while b"\r\n\r\n" not in got: got += s.recv(65536)
            left = BODY - (len(got)-got.index(b"\r\n\r\n")-4)
            while left: left -= len(s.recv(min(left,65536)))
            s.close()
        time.sleep(0.5)
        # warm-up of one connection
        w = stalled(mode, h2, streams); time.sleep(2 if DHAT else 0.5)
        before = rss(proxy); p0 = pools(f"{d}/sock") if stats else None
        cs = [stalled(mode, h2, streams) for _ in range(n)]
        time.sleep(30 if DHAT else 4)
        held = rss(proxy)
        out = f"{kind:18} {(held-before)/n:7.1f} kB"
        if stats:
            p1 = pools(f"{d}/sock")
            ds = sorted(((size*(u-p0.get(k,(0,0))[1])/n, k, (u-p0.get(k,(0,0))[1])/n) for k,(size,u) in p1.items()), reverse=True)
            out += "  " + " ".join(f"{k}:{c:.2f}" for b,k,c in ds[:5] if b > 500)
        if DHAT:
            proxy.terminate(); proxy.wait(60)
        for c in cs+[w]: c.close()
        return out
    finally:
        proxy.kill(); proxy.wait(); origin.kill(); origin.wait(); shutil.rmtree(d, ignore_errors=True)
args = sys.argv[1:]; n = int(args.pop(0))
kinds = os.environ.get("KIND", " ".join(f"{s}-{m}-{k}" for s in ("cache","server") for m in ("shut","default","open") for k in (1,10))).split()
for b in args:
    assert os.path.exists(b), b
    for k in kinds: print(run(b, n, k), "", b, flush=True)
