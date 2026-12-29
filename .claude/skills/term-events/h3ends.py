#!/usr/bin/env python3
"""term_events of HTTP/3 clients (and of QUIC servers with `server`): the reference is the other end.

    python3 -B h3ends.py BINARY [name-part...]          BINARY serves quic4@, a gateway of the reference asks
    python3 -B h3ends.py BINARY --server [name-part...] BINARY asks quic4@ of the reference's listener

Prints the log lines of BINARY. Run it with the reference and with yours and diff."""
import os, signal, socket, struct, subprocess, sys, tempfile, threading, time

REF = os.environ.get("REF", "/home/user/upstream/ref/haproxy")
BIN = sys.argv[1]
SERVER_SIDE = "--server" in sys.argv
WANT = [a for a in sys.argv[2:] if a != "--server"]


def free(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def backend(behaviour):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(50)

    def one(c):
        try:
            c.settimeout(5)
            got = c.recv(65536)
            if behaviour == "ok":
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                time.sleep(0.3)
            elif behaviour == "slow":
                time.sleep(3)
            elif behaviour == "part":
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc")
                time.sleep(3)
            elif behaviour == "cut":
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc")
                time.sleep(0.2)
            elif behaviour == "big":
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4000000\r\n\r\n" + b"x" * 4000000)
                time.sleep(2)
            elif behaviour == "junk":
                c.sendall(b"junk\r\n\r\n")
                time.sleep(0.2)
            elif behaviour == "rst":
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()
        except OSError:
            pass

    def run():
        while True:
            c, _ = s.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1]


NAMES = ["ok", "slow", "part", "cut", "big", "junk", "rst", "close", "deny", "dead"]
# name, path, request body announced and sent, what the client does, after how long
CASES = [(n, n, None, None, 0) for n in NAMES]
CASES += [(n + " client leaves", n, None, "close", 0.5) for n in ("slow", "part", "big")]
CASES += [(n + " client resets", n, None, "rst", 0.5) for n in ("slow", "part", "big")]
CASES += [("upload leaves", "slow", (10, 3), "close", 0.5), ("upload resets", "slow", (10, 3), "rst", 0.5),
          ("upload stalls", "slow", (10, 3), None, 0), ("upload gateway killed", "slow", (10, 3), "kill", 0.5),
          ("slow gateway killed", "slow", None, "kill", 0.5)]


def run(name, path, body, leave, after, d):
    ports = {n: backend(n) for n in NAMES if n not in ("close", "deny", "dead")}
    ports["close"], ports["deny"], ports["dead"] = backend("close"), ports["ok"], free()
    fe, gw = free(socket.SOCK_DGRAM), free()
    common = "global\n expose-experimental-directives\n log stdout format raw daemon\n nbthread 1\ndefaults\n mode http\n log global\n" \
             " timeout connect 500ms\n timeout client %s\n timeout server %s\n"
    server = common % ("1500ms", "1s") + " log-format \"%%ST %%tsc te=%%[term_events]\"\n" \
        "frontend f\n bind quic4@127.0.0.1:%d ssl crt %s/s.pem alpn h3\n timeout client 1500ms\n" \
        " http-request deny if { path /deny }\n" % (fe, d) + \
        "".join(" use_backend b_%s if { path /%s }\n" % (n, n) for n in NAMES if n != "deny") + \
        "".join("backend b_%s\n server s 127.0.0.1:%d\n" % (n, ports[n]) for n in NAMES if n != "deny")
    client = common % ("5s", "5s") + " log-format \"%%ST %%tsc te=%%[term_events]\"\nfrontend g\n bind 127.0.0.1:%d\n" \
        " default_backend b\nbackend b\n server s quic4@127.0.0.1:%d ssl verify none alpn h3 sni str(localhost)\n" % (gw, fe)
    open(d + "/s.cfg", "w").write(server)
    open(d + "/c.cfg", "w").write(client)
    tested, other = ("c", "s") if SERVER_SIDE else ("s", "c")
    logs = open(d + "/" + tested + ".log", "w")
    a = subprocess.Popen([BIN, "-db", "-f", d + "/%s.cfg" % tested], stdout=logs, stderr=logs)
    b = subprocess.Popen([REF, "-db", "-f", d + "/%s.cfg" % other], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs = {tested: a, other: b}
    try:
        time.sleep(0.5)
        c = socket.create_connection(("127.0.0.1", gw), timeout=3)
        head = "GET /%s HTTP/1.1\r\nHost: localhost\r\n\r\n" % path
        if body:
            head = "POST /%s HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n%s" % (path, body[0], "x" * body[1])
        c.sendall(head.encode())
        if leave:
            time.sleep(after)
            if leave == "kill":
                procs["c"].send_signal(signal.SIGKILL)
            elif leave == "rst":
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()
        else:
            try:
                while c.recv(65536):
                    if path != "big":
                        break
            except OSError:
                pass
        time.sleep(3.0)
    finally:
        for p in (a, b):
            p.kill()
            p.wait()
    return [x for x in open(d + "/" + tested + ".log").read().splitlines() if "te=" in x or "ALERT" in x]


def main():
    d = tempfile.mkdtemp()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                    "-keyout", d + "/s.pem", "-out", d + "/s.pem"], check=True, stderr=subprocess.DEVNULL)
    try:
        for case in CASES:
            if not WANT or any(w in case[0] for w in WANT):
                print(case[0], " | ".join(run(*case, d)), flush=True)
    finally:
        subprocess.run(["rm", "-rf", d])


main()
