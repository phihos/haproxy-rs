#!/usr/bin/env python3
"""VmRSS per connection of a proxy before a server, in kB: connections which wait, or whose request waits.

    idle_memory.py HAPROXY [KIND,...] [CONNECTIONS]     KIND: h1 h2 tls1 tls2 active connect  (default: all but the last, 2000)

h1, h2 (`proto h2`), tls1, tls2 (ALPN): each client sends one request, reads the answer and stays. `active`: HTTP/1
clients whose request reaches a server which never answers, so that every stream and server connection is held.
`h2active`: the same with one stream of an HTTP/2 client each.
`connect`: the request waits for its server connection, whose SYN is never answered.
`h1-new`: connections which have sent nothing; `h1-part`: a part of a request; `h1-100`: after a hundred requests. One process for each kind, one thread. Memory is stable to about 0.1 kB
at 2000 connections; run reference and ours side by side.
`MASSIF=FILE` runs the proxy under massif, which writes FILE as the proxy is ended (use one kind and 500 connections);
`massif_peak.py FILE` then says who holds what. The figure printed is valgrind's and tells nothing.
`DHAT=FILE` does the same under dhat: `dhat_live.py FILE 520` gives the blocks of each connection, with their sizes."""
import os, resource, selectors, socket, ssl, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
from exchange import free_port, REF  # noqa: E402
from h2frames import PREFACE, settings, headers  # noqa: E402

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
MASSIF = os.environ.get("MASSIF")
DHAT = os.environ.get("DHAT")
CERT = os.path.join(os.path.dirname(REF), "reg-tests/ssl/certs/common.pem")
REQUEST = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"


def rss(pid):
    for line in open("/proc/%d/status" % pid):
        if line.startswith("VmRSS"):
            return int(line.split()[1])


def silent():
    """A server which reads and never answers."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4096)
    selector = selectors.DefaultSelector()
    selector.register(listener, selectors.EVENT_READ)

    def run():
        while True:
            for key, _ in selector.select():
                if key.fileobj is listener:
                    s, _ = listener.accept()
                    selector.register(s, selectors.EVENT_READ)
                    continue
                try:
                    got = key.fileobj.recv(4096)
                except OSError:
                    got = b""
                if not got:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()

    threading.Thread(target=run, daemon=True).start()
    return listener.getsockname()[1]


def connect(kind, port):
    s = socket.create_connection(("127.0.0.1", port), 10)
    if kind.startswith("tls"):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["h2" if kind == "tls2" else "http/1.1"])
        s = context.wrap_socket(s)
    if kind in ("h1-new", "h1-part"):
        if kind == "h1-part":
            s.sendall(REQUEST[:9])
        return s
    if kind == "h2active":
        s.sendall(PREFACE + settings() + headers(1, method="GET", path="/"))
    elif kind in ("h2", "tls2"):
        s.sendall(PREFACE + settings() + headers(1, method="GET", path="/"))
        got = b""
        while b"y" * 100 not in got:
            got += s.recv(65536) or sys.exit("closed: %r" % got)
    else:
        # `h1-100`: idle after a hundred requests.
        for _ in range(100 if kind == "h1-100" else 1):
            s.sendall(REQUEST)
            if kind not in ("active", "connect"):
                got = b""
                while b"y" * 100 not in got:
                    got += s.recv(65536) or sys.exit("closed: %r" % got)
    return s


def unanswering():
    """A port whose queue of connections is full, so that a SYN to it is dropped."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(0)
    for _ in range(3):
        s = socket.socket()
        s.setblocking(False)
        s.connect_ex(listener.getsockname())
        HELD.append(s)
    HELD.append(listener)
    return listener.getsockname()[1]


HELD = []


def measure(binary, kind, count):
    origin, front = free_port(), free_port()
    work = tempfile.mkdtemp(prefix="idlemem-")
    server = None
    if kind in ("active", "h2active"):
        origin = silent()
    elif kind == "connect":
        origin = unanswering()
    else:
        with open(work + "/s.cfg", "w") as f:
            f.write("global\n  maxconn 9000\ndefaults\n  mode http\n  timeout client 300s\nfrontend s\n"
                    "  bind 127.0.0.1:%d\n  http-request return status 200 content-type text/plain string %s\n"
                    % (origin, "y" * 100))
        server = subprocess.Popen([REF, "-db", "-q", "-f", work + "/s.cfg"])
    bind = {"h2": " proto h2", "h2active": " proto h2", "tls1": " ssl crt %s alpn http/1.1" % CERT,
            "tls2": " ssl crt %s alpn h2" % CERT}.get(kind, "")
    with open(work + "/p.cfg", "w") as f:
        f.write("global\n" + ("  chroot /\n" if MASSIF or DHAT else "") + "  nbthread 1\n  maxconn 9000\ndefaults\n  mode http\n  timeout client 300s\n"
                "  timeout server 300s\n  timeout connect 60s\n  timeout http-request 300s\nfrontend f\n"
                "  bind 127.0.0.1:%d%s\n  default_backend b\nbackend b\n  server s 127.0.0.1:%d\n" % (front, bind, origin))
    run = [binary]
    if DHAT:
        # What is live when the proxy is ended, block by block: `dhat_live.py` reads it.
        run = ["valgrind", "--tool=dhat", "--num-callers=40", "--dhat-out-file=" + os.path.abspath(DHAT), binary]
    elif MASSIF:
        # With `chroot /` or haproxy cannot write its file at the end, which SIGKILL would lose too.
        run = ["valgrind", "--tool=massif", "--detailed-freq=1", "--depth=40", "--massif-out-file=" + os.path.abspath(MASSIF), binary]
    proxy = subprocess.Popen(run + ["-db", "-q", "-f", work + "/p.cfg"])
    try:
        # Under massif the start takes long: the system's certificates are read.
        for _ in range(2000 if MASSIF or DHAT else 100):
            try:
                connect("h1-new" if not kind.startswith("tls") else kind[:3] + "1", front).close()
                break
            except (OSError, ssl.SSLError):
                time.sleep(0.05)
        warm = [connect(kind, front) for _ in range(20)]
        time.sleep(0.5)
        first = rss(proxy.pid)
        kept = [connect(kind, front) for _ in range(count)]
        # Under valgrind the connections are still being taken long after the clients have them.
        time.sleep(20 if MASSIF or DHAT else 1.5)
        each = (rss(proxy.pid) - first) / count
        if DHAT:
            proxy.terminate()
            proxy.wait()
        for s in warm + kept:
            s.close()
        return each
    finally:
        if MASSIF or DHAT:
            proxy.terminate()
        else:
            proxy.kill()
        proxy.wait()
        if server:
            server.kill()
            server.wait()
        for name in os.listdir(work):
            os.unlink(os.path.join(work, name))
        os.rmdir(work)


if __name__ == "__main__":
    binary = sys.argv[1]
    kinds = (sys.argv[2] if len(sys.argv) > 2 else "h1-new,h1-part,h1,h2,tls1,tls2,active").split(",")
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 2000
    for kind in kinds:
        print("%-7s %6.1f kB" % (kind, measure(binary, kind, count)), flush=True)
