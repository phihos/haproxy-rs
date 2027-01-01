#!/usr/bin/env python3
"""In which pieces a cache hit goes out, which `cache_hits.py` shows only of chunked bodies: the sizes of the sends to
an HTTP/1 client (under strace), or of the DATA frames to an HTTP/2 one with large and with default windows.

    hitsizes.py h1|h2|h1s|h2s SIZE BINARY... [-- GLOBALLINE]    name the reference as a BINARY; GLOBALLINE goes
                                                        into `global`; `s`: over TLS (of the sends, then, the records')

The first line of each binary and kind is for the second hit, behind the one which stores."""
import os, re, shutil, socket, ssl, struct, subprocess, sys, tempfile, time

REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def connect(port, alpn):
    s = socket.create_connection(("127.0.0.1", port))
    if not TLS:
        return s
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.set_alpn_protocols([alpn])
    return context.wrap_socket(s)


def certificate(d):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-days", "3", "-subj", "/CN=a", "-keyout", f"{d}/key", "-out", f"{d}/crt"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(f"{d}/pem", "w").write(open(f"{d}/crt").read() + open(f"{d}/key").read())


def configure(d, size, port, up, extra, h2):
    bind = (" ssl crt " + f"{d}/pem" + (" alpn h2" if h2 else " alpn http/1.1")) if TLS else (" proto h2" if h2 else "")
    if TLS:
        certificate(d)
    open(f"{d}/body", "wb").write(b"x" * size)
    open(f"{d}/origin.cfg", "w").write(
        f"global\n tune.bufsize {size + 16384}\ndefaults\n mode http\n timeout client 10s\nfrontend o\n"
        f" bind 127.0.0.1:{up}\n http-request return status 200 hdr cache-control max-age=600 content-type text/plain "
        f"file {d}/body\n")
    open(f"{d}/cfg", "w").write(
        f"global\n nbthread 1\n {extra}\ndefaults\n mode http\n timeout client 10s\n timeout server 10s\n"
        f" timeout connect 2s\nlisten l\n bind 127.0.0.1:{port}{bind}\n http-request cache-use c\n"
        f" http-response cache-store c\n server s 127.0.0.1:{up}\ncache c\n total-max-size 64\n"
        f" max-object-size {size + size // 16 + 2000}\n max-age 600\n")


def h1(port, trace):
    s = connect(port, "http/1.1")

    def one():
        s.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
        got = b""
        while b"\r\n\r\n" not in got:
            got += s.recv(65536)
        head, rest = got.split(b"\r\n\r\n", 1)
        left = int(re.search(rb"(?i)content-length: (\d+)", head)[1]) - len(rest)
        while left > 0:
            left -= len(s.recv(left))

    one()
    time.sleep(0.3)
    before = len(open(trace).readlines())
    one()
    time.sleep(0.3)
    lines = open(trace).readlines()[before:]
    return " ".join(m[1] for m in (re.search(r"(?:sendto|sendmsg|write|writev)\(.*= (\d+)", l) for l in lines) if m)


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def literal(name, value):
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


def h2(port, window):
    s = connect(port, "h2")
    s.settimeout(5)
    large = window != 65535
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, struct.pack(">HI", 4, window) if large else b"")
              + (frame(8, 0, 0, struct.pack(">I", window - 65535)) if large else b""))
    request = b"".join(literal(n, v) for n, v in ((b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"),
                                                  (b":authority", b"a")))
    buffer = b""
    for stream in (1, 3):
        s.sendall(frame(1, 5, stream, request))
        sizes, done = [], False
        while not done:
            while len(buffer) < 9 or len(buffer) < 9 + int.from_bytes(buffer[:3], "big"):
                buffer += s.recv(65536)
            length, kind, flags = int.from_bytes(buffer[:3], "big"), buffer[3], buffer[4]
            buffer = buffer[9 + length:]
            if kind == 0:
                sizes.append(length)
                if not large and length:
                    for at in (0, stream):
                        s.sendall(frame(8, 0, at, struct.pack(">I", length)))
            done = kind in (0, 1) and flags & 1 != 0
    return f"window {window}: " + " ".join(map(str, sizes))


def run(kind, size, binary, extra):
    d = tempfile.mkdtemp(prefix="hitsizes-")
    port, up = free_port(), free_port()
    configure(d, size, port, up, extra, kind == "h2")
    command = [os.path.abspath(binary), "-db", "-f", f"{d}/cfg"]
    if kind == "h1":
        command = ["strace", "-f", "-o", f"{d}/trace", "-e", "trace=sendto,sendmsg,write,writev"] + command
    quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    origin = subprocess.Popen([REF, "-db", "-f", f"{d}/origin.cfg"], **quiet)
    proxy = subprocess.Popen(command, **quiet)
    try:
        for target in (up, port):
            for _ in range(500):
                try:
                    socket.create_connection(("127.0.0.1", target)).close()
                    break
                except OSError:
                    time.sleep(0.02)
        if kind == "h1":
            return [h1(port, f"{d}/trace")]
        return [h2(port, window) for window in (0x7FFFFFFF, 65535)]
    finally:
        # strace goes on while the proxy lives.
        subprocess.run(["pkill", "-9", "-f", "--", f"{d}/cfg"])
        for p in (proxy, origin):
            p.kill()
            p.wait()
        shutil.rmtree(d, ignore_errors=True)


arguments = sys.argv[1:]
extra = ""
if "--" in arguments:
    at = arguments.index("--")
    arguments, extra = arguments[:at], " ".join(arguments[at + 1:])
kind, size, binaries = arguments[0], int(arguments[1]), arguments[2:]
TLS, kind = kind.endswith("s"), kind.removesuffix("s")
for binary in binaries:
    for line in run(kind, size, binary, extra):
        print(f"{binary}: {line}")
