#!/usr/bin/env python3
"""`show sess all`, or the bytes in log and `show stat`, of one standing tunnel of each kind, C beside ours.

    sess_tunnels.py OURS [--kinds tcp,tls,...] [--states passed,idle,half,mid] [--what sess|log]

Kinds: tcp, tls, ws1, ws1tls, ws2, h2s (to a server of HTTP/2, which a second reference plays), connect, splice,
splicews, flt, fltws (`filter trace`). States: 64 kB have passed, nothing has, the client has shut its write side,
the client takes no more. Pointers, ports and descriptors are masked; what is left of the difference is printed.
Both run at once, and all kinds with them. A case which prints nothing at all for both sides ended before the dump."""
import argparse, difflib, os, re, shutil, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "compare-http-exchanges", "scripts"))
sys.dont_write_bytecode = True
import tunnels as t

REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
KINDS = "tcp,tls,ws1,ws1tls,ws2,h2s,connect,splice,splicews,flt,fltws"
PORTS = threading.Lock()


def echo(port):
    """A server of its own for `CONNECT` and for a client which shuts its side: it does not end with its peer."""
    l = socket.socket()
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind(("127.0.0.1", port))
    l.listen(64)

    def one(c):
        try:
            h = c.recv(65536)
            if not h:
                return
            if h.startswith(b"GET ") or h.startswith(b"CONNECT "):
                while b"\r\n\r\n" not in h:
                    h += c.recv(4096)
                head, rest = h.split(b"\r\n\r\n", 1)
                if head.startswith(b"GET"):
                    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n"
                              b"sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n" + rest)
                else:
                    c.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + rest)
            else:
                c.sendall(h)
            while True:
                x = c.recv(65536)
                if not x:
                    break
                c.sendall(x)
            time.sleep(5)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = l.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def upgraded(s, request):
    s.sendall(request)
    head = b""
    while b"\r\n\r\n" not in head:
        part = s.recv(4096)
        if not part:
            raise OSError("closed before the response")
        head += part


def client(kind, port):
    if kind in ("ws1tls", "connect"):
        s = socket.create_connection(("127.0.0.1", port), 10)
        if kind == "ws1tls":
            s = t.client_context().wrap_socket(s)
            upgraded(s, b"GET /ws HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: websocket\r\n"
                        b"sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
        else:
            upgraded(s, b"CONNECT a:1 HTTP/1.1\r\nhost: a:1\r\n\r\n")
        c = object.__new__(t.Conn)
        c.kind, c.s, c.got, c.frames, c.unacked = "ws1" if kind == "ws1tls" else "raw", s, 0, b"", 0
        return c
    raw = {"tcp": "raw", "tls": "tls", "h2s": "ws1", "splice": "raw", "flt": "raw", "splicews": "ws1",
           "fltws": "ws1"}
    return t.Conn(raw.get(kind, kind), port)


def case(binary, kind, state, what):
    d = tempfile.mkdtemp(prefix="sesstun-")
    procs = []

    def start(b, name, cfg, port):
        open(d + "/" + name + ".cfg", "w").write(cfg)
        p = subprocess.Popen([b, "-db", "-f", d + "/" + name + ".cfg"], stdout=open(d + "/" + name + ".out", "w"),
                             stderr=subprocess.DEVNULL)
        procs.append(p)
        t.listens(port)

    try:
        with PORTS:
            S, ST, P, F = t.free_port(), t.free_port(), t.free_port(), t.free_port()
            own = kind == "connect" or state == "half"
            args = ["--echo", str(S)] if own else ["--serve", str(S), str(ST)]
            script = __file__ if own else t.__file__
            procs.append(subprocess.Popen([sys.executable, "-B", script] + args))
            t.listens(S)
        server = "127.0.0.1:%d" % S
        mode = "tcp" if kind.startswith(("tcp", "tls", "splice", "flt")) and kind not in ("splicews", "fltws") else "http"
        timeouts = " timeout client 60s\n timeout server 50s\n timeout connect 5s\n timeout tunnel 70s\n"
        if kind == "h2s":
            start(REF, "f", "defaults\n mode http\n timeout client 60s\n timeout server 60s\n timeout connect 5s\n"
                  " timeout tunnel 60s\nfrontend f\n bind 127.0.0.1:%d proto h2\n default_backend b\nbackend b\n"
                  " server s 127.0.0.1:%d\n" % (F, S), F)
            server = "127.0.0.1:%d proto h2" % F
        bind = {"tls": " ssl crt " + t.CERT, "ws1tls": " ssl crt " + t.CERT, "ws2": " proto h2"}.get(kind, "")
        splice = " option splice-request\n option splice-response\n"
        extra = {"splice": splice, "splicews": splice, "flt": " filter trace quiet\n",
                 "fltws": " filter trace quiet\n"}.get(kind, "")
        log = ' log stdout format raw local0\n log-format "B=%B U=%U ts=%ts"\n'
        start(binary, "p", "global\n nbthread 1\n stats socket %s/cli level admin\ndefaults\n mode %s\n%s"
              "listen l\n bind 127.0.0.1:%d%s\n%s%s server s %s\n"
              % (d, mode, timeouts, P, bind, extra, log, server), P)
        time.sleep(0.3)
        c = client(kind, P)
        time.sleep(0.3)
        if state != "idle":
            c.send()
            t.wait_echo(c, 100)
            c.send(b"b" * 65536)
            t.wait_echo(c, 65536)
        if state == "half":
            c.s.shutdown(socket.SHUT_WR)
        if state == "mid":
            c.s.settimeout(0.3)
            try:
                for _ in range(200):
                    c.send(b"c" * 65536)
            except Exception:
                pass
        time.sleep(1.1)

        def cli(cmd):
            u = socket.socket(socket.AF_UNIX)
            u.connect(d + "/cli")
            u.sendall(cmd + b"\n")
            out = b""
            while True:
                x = u.recv(65536)
                if not x:
                    break
                out += x
            u.close()
            return out.decode()

        if what == "sess":
            blocks = re.split(r"\n(?=0x)", cli(b"show sess all"))
            out = "\n".join(b for b in blocks if "unix_stream" not in b)
            out = re.sub(r"0x[0-9a-f]{9,}", "P", out)
            out = re.sub(r"127\.0\.0\.1:\d+", "A", out)
            out = re.sub(r"\[\d\d/\w+/\d{4}:\d\d:\d\d:\d\d\.\d+\]", "[D]", out)
            out = re.sub(r"\b(age|calls|cpu|lat|uniq_id|id|port)=\S+", r"\1=N", out)
            return re.sub(r"\bfd=(\d+)/\d+", r"fd=\1/N", out).splitlines()

        def stat():
            rows = [l.split(",") for l in cli(b"show stat").splitlines() if l and l[0] != "#"]
            return " ".join("%s:bin=%s,bout=%s" % (r[1], r[8], r[9]) for r in rows)

        standing = stat()
        c.s.close()
        time.sleep(0.5)
        closed = stat()
        time.sleep(0.2)
        return ["standing " + standing, "closed " + closed,
                "log %s" % [l for l in open(d + "/p.out").read().splitlines() if l.startswith("B=")]]
    except Exception as error:
        return ["failed: %r" % error]
    finally:
        for p in procs:
            p.kill()
        for p in procs:
            p.wait()
        shutil.rmtree(d, ignore_errors=True)


def main():
    if sys.argv[1:2] == ["--echo"]:
        return echo(int(sys.argv[2]))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ours")
    ap.add_argument("--kinds", default=KINDS)
    ap.add_argument("--states", default="passed,idle,half,mid")
    ap.add_argument("--what", default="sess", choices=("sess", "log"))
    args = ap.parse_args()
    kinds, ours = args.kinds.split(","), os.path.abspath(args.ours)
    with ThreadPoolExecutor(2 * len(kinds)) as pool:
        for state in args.states.split(","):
            state = "" if state == "passed" else state
            sides = {(k, b): pool.submit(case, b, k, state, args.what) for k in kinds for b in (REF, ours)}
            for k in kinds:
                c, o = sides[k, REF].result(), sides[k, ours].result()
                print("=== %s %s (%d lines)" % (state or "passed", k, len(c)))
                for line in difflib.unified_diff(c, o, "C", "ours", n=0, lineterm=""):
                    print(line)


if __name__ == "__main__":
    main()
