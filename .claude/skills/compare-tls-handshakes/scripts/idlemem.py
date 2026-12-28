#!/usr/bin/env python3
"""Memory a proxy (nbthread 1) holds for each idle connection, in the clear and over TLS.

    idlemem.py BINARY [-c 1000] [case-part ...]

Cases: how far a connection got before it went quiet: `shaken` (the handshake alone), `small` (one short request),
`big` (100 kB up), each `clear`, `13` and `12`. It prints kB of VmRSS a connection above what the
proxy had after one such connection."""
import argparse, atexit, os, shutil, socket, ssl, subprocess, tempfile, time, resource

a = argparse.ArgumentParser()
a.add_argument("words", nargs="+")
a.add_argument("-c", type=int, default=1000)
args = a.parse_intermixed_args()
binaries = [w for w in args.words if os.path.isfile(w)]
parts = [w for w in args.words if w not in binaries]
hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
work = tempfile.mkdtemp(prefix="idlemem-")
atexit.register(shutil.rmtree, work, True)
subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=localhost "
               "-keyout %s/key -out %s/cert 2>/dev/null && cat %s/cert %s/key >%s/pem" % ((work,) * 5), shell=True,
               check=True)


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rss(pid):
    return int([l for l in open("/proc/%d/status" % pid) if l.startswith("VmRSS")][0].split()[1])


def one(port, context, how):
    s = socket.create_connection(("127.0.0.1", port), 30)
    if context:
        s = context.wrap_socket(s, server_hostname="localhost")
    if how == "shaken":
        return s
    size = 100000 if how == "big" else 0
    s.sendall(b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\n\r\n" % size + b"x" * size)
    data = b""
    while b"\r\n\r\n" not in data:
        more = s.recv(65536)
        assert more, data[:200]
        data += more
    return s


for how in ("shaken", "small", "big"):
    for tls in ("clear", "13", "12"):
        name = "%s-%s" % (how, tls)
        if parts and not any(p in name for p in parts):
            continue
        for binary in binaries:
            port = free()
            bind = "" if tls == "clear" else "ssl crt %s/pem ssl-min-ver TLSv1.%s ssl-max-ver TLSv1.%s" % (work, tls[1], tls[1])
            open(work + "/h.cfg", "w").write("""global
    nbthread 1
    maxconn %d
defaults
    mode http
    timeout client 120s
    timeout http-request 120s
    timeout http-keep-alive 120s
frontend f
    bind 127.0.0.1:%d %s
    http-request wait-for-body time 10s
    http-request return status 200
""" % (args.c + 100, port, bind))
            proxy = subprocess.Popen([binary, "-db", "-f", work + "/h.cfg"], stdout=subprocess.DEVNULL)
            held = []
            try:
                for _ in range(100):
                    try:
                        socket.create_connection(("127.0.0.1", port), 1).close()
                        break
                    except OSError:
                        time.sleep(0.05)
                context = None
                if tls != "clear":
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                held.append(one(port, context, how))
                time.sleep(0.5)
                before = rss(proxy.pid)
                for _ in range(args.c):
                    held.append(one(port, context, how))
                time.sleep(1.5)
                print("%-10s %-40s %6.1f kB" % (name, binary[-40:], (rss(proxy.pid) - before) / args.c), flush=True)
            finally:
                proxy.kill()
                proxy.wait()
                for s in held:
                    s.close()
