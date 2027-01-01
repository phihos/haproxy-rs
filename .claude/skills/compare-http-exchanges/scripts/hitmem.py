#!/usr/bin/env python3
"""VmRSS of a cache of large objects and of hits which stand still, per binary (kB):

    hitmem.py [N] BINARY...      N stalled clients of each kind (100); name the reference as a BINARY

`stored`: behind forty objects of 1 MB over the start. The stalled clients ask for one of them and read nothing:
`h1`, `tls` (HTTP/1), `h2` with all windows open, `h2w` with the default window. Then they leave: `left`."""
import os, shutil, socket, ssl, struct, subprocess, sys, tempfile, time, resource

resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def literal(name, value):
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


def stalled(kind, port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.connect(("127.0.0.1", port))
    if kind == "tls":
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        s = context.wrap_socket(s)
    if kind in ("h2", "h2w"):
        window = 0x7FFFFFFF
        open_all = (frame(4, 0, 0, struct.pack(">HI", 4, window)) + frame(8, 0, 0, struct.pack(">I", window - 65535))
                    if kind == "h2" else frame(4, 0, 0))
        request = b"".join(literal(n, v) for n, v in ((b":method", b"GET"), (b":scheme", b"http"),
                                                      (b":path", b"/0"), (b":authority", b"a")))
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + open_all + frame(1, 5, 1, request))
    else:
        s.sendall(b"GET /0 HTTP/1.1\r\nhost: a\r\n\r\n")
    return s


def rss(p):
    return int(next(l for l in open(f"/proc/{p.pid}/status") if l.startswith("VmRSS")).split()[1])


def run(binary, n):
    d = tempfile.mkdtemp(prefix="hitmem-")
    up, plain, tls, h2 = free_port(), free_port(), free_port(), free_port()
    open(f"{d}/body", "wb").write(b"x" * (1 << 20))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "3", "-subj", "/CN=a", "-keyout", f"{d}/key", "-out", f"{d}/crt"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(f"{d}/pem", "w").write(open(f"{d}/crt").read() + open(f"{d}/key").read())
    open(f"{d}/origin.cfg", "w").write(
        "global\n tune.bufsize 1100000\ndefaults\n mode http\n timeout client 60s\nfrontend o\n"
        f" bind 127.0.0.1:{up}\n http-request return status 200 hdr cache-control max-age=600 content-type "
        f"text/plain file {d}/body\n")
    open(f"{d}/cfg", "w").write(
        "global\n nbthread 1\n maxconn 2000\ndefaults\n mode http\n timeout client 60s\n timeout server 60s\n"
        f" timeout connect 5s\nfrontend f\n bind 127.0.0.1:{plain}\n bind 127.0.0.1:{h2} proto h2\n"
        f" bind 127.0.0.1:{tls} ssl crt {d}/pem alpn http/1.1\n default_backend be\nbackend be\n"
        f" http-request cache-use c\n http-response cache-store c\n server s 127.0.0.1:{up}\n"
        "cache c\n total-max-size 64\n max-object-size 2000000\n max-age 600\n")
    quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    origin = subprocess.Popen([REF, "-db", "-f", f"{d}/origin.cfg"], **quiet)
    said = []
    try:
        for kind, port in (("h1", plain), ("tls", tls), ("h2", h2), ("h2w", h2)):
            proxy = subprocess.Popen([os.path.abspath(binary), "-db", "-f", f"{d}/cfg"], **quiet)
            try:
                for target in (up, plain):
                    for _ in range(500):
                        try:
                            socket.create_connection(("127.0.0.1", target)).close()
                            break
                        except OSError:
                            time.sleep(0.02)
                start = rss(proxy)
                s = socket.create_connection(("127.0.0.1", plain))
                for name in range(40):
                    s.sendall(b"GET /%d HTTP/1.1\r\nhost: a\r\n\r\n" % name)
                    got = b""
                    while b"\r\n\r\n" not in got:
                        got += s.recv(65536)
                    left = (1 << 20) - (len(got) - got.index(b"\r\n\r\n") - 4)
                    while left:
                        left -= len(s.recv(min(left, 65536)))
                s.close()
                time.sleep(0.5)
                stored = rss(proxy)
                clients = [stalled(kind, port) for _ in range(n)]
                time.sleep(3)
                held = rss(proxy)
                for c in clients:
                    c.close()
                time.sleep(2)
                said.append(f"{kind}: stored {stored - start} stalled +{held - stored} left +{rss(proxy) - stored}")
            finally:
                proxy.kill()
                proxy.wait()
    finally:
        origin.kill()
        origin.wait()
        shutil.rmtree(d, ignore_errors=True)
    return said


arguments = sys.argv[1:]
count = int(arguments.pop(0)) if arguments[0].isdigit() else 100
for binary in arguments:
    for line in run(binary, count):
        print(f"{line:50} {binary}", flush=True)
