#!/usr/bin/env python3
"""What one handshake costs a proxy (nbthread 1): CPU, instructions or system calls, full and resumed.

    hscost.py BINARY... [-n N] [--count cpu|ir|strace] [--out DIR] [case-part ...]

Cases are KEY-GROUP-VERSION-KIND, such as ec-X25519-13-full. One connection at a time, one request on each (which
is how a client of TLS 1.3 gets its ticket). `cpu` (release builds, under quiet.sh) is the time on the processor
from /proc/*/schedstat. KIND `full` and `resumed` are of a `bind` line; `srvfull` and `srvresumed` of a `server`
line, whose origin is the reference and whose client speaks in the clear (a new server connection per request); `ir` runs under callgrind (which hides AVX-512 from both) and keeps the dump in DIR for
`icount.py sum DUMP N self`; `strace` shows the system calls per handshake. The client is Python's ssl."""
import argparse, atexit, glob, os, shutil, signal, socket, ssl, subprocess, sys, tempfile, time
# glibc copies what is longer than some 4 kB with `rep movsb`, which callgrind counts once per byte: a value that grows past
# it then seems to cost thousands of instructions. Copies are counted as the vector moves they are otherwise.
os.environ.setdefault("GLIBC_TUNABLES", "glibc.cpu.x86_rep_movsb_threshold=100000000")

a = argparse.ArgumentParser()
a.add_argument("words", nargs="+")
a.add_argument("-n", type=int, default=400)
a.add_argument("--count", default="cpu", choices=["cpu", "ir", "strace"])
a.add_argument("--out")
args = a.parse_intermixed_args()
binaries = [w for w in args.words if os.path.isfile(w)]
parts = [w for w in args.words if w not in binaries]
work = tempfile.mkdtemp(prefix="hscost-")
atexit.register(shutil.rmtree, work, True)
for name, key in (("ec", "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1"), ("rsa", "-newkey rsa:2048")):
    subprocess.run("openssl req -x509 %s -nodes -days 30 -subj /CN=localhost -keyout %s/key -out %s/cert 2>/dev/null && "
                   "cat %s/cert %s/key >%s/%s.pem" % (key, work, work, work, work, work, name), shell=True, check=True)


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def one(context, port, session):
    raw = socket.create_connection(("127.0.0.1", port), 30)
    with context.wrap_socket(raw, server_hostname="localhost", session=session) as tls:
        tls.sendall(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        data = b""
        while more := tls.recv(4096):
            data += more
        assert b" 200 " in data, data
        return tls.session, tls.session_reused


def cpu(pid):
    return sum(int(open(p).read().split()[0]) for p in glob.glob("/proc/%d/task/*/schedstat" % pid))


def plain(port):
    with socket.create_connection(("127.0.0.1", port), 30) as raw:
        raw.sendall(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        data = b""
        while more := raw.recv(4096):
            data += more
        assert b" 200 " in data, data


def run(binary, key, group, version, kind):
    server = kind.startswith("srv")
    port = free()
    config = """global
    nbthread 1
    maxconn 100
    chroot /
defaults
    mode http
    timeout client 30s
frontend f
    bind 127.0.0.1:%d ssl crt %s/%s.pem curves %s ssl-min-ver TLSv1.%s ssl-max-ver TLSv1.%s
    http-request return status 200
""" % (port, work, key, group, version[1], version[1])
    origin = None
    if server:
        other = free()
        open(work + "/o.cfg", "w").write(config.replace("127.0.0.1:%d " % port, "127.0.0.1:%d " % other))
        config = """global
    nbthread 1
    maxconn 100
    chroot /
defaults
    mode http
    timeout client 30s
    timeout server 30s
    timeout connect 30s
listen l
    bind 127.0.0.1:%d
    http-reuse never
    option http-server-close
    server s 127.0.0.1:%d ssl verify none %s
""" % (port, other, "no-ssl-reuse" if kind == "srvfull" else "")
        origin = subprocess.Popen([os.environ.get("REF", "/home/user/upstream/ref/haproxy"), "-db", "-f",
                                   work + "/o.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.3)
    open(work + "/h.cfg", "w").write(config)
    command = [binary, "-db", "-f", work + "/h.cfg"]
    cg = work + "/cg"
    if args.count == "ir":
        command = ["valgrind", "--tool=callgrind", "--callgrind-out-file=" + cg, "--vgdb-prefix=" + work + "/vgdb"] + command
    log = open(work + "/log", "w")
    proxy = subprocess.Popen(command, stdout=log, stderr=log)
    try:
        for _ in range(600):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        if server:
            request = lambda: plain(port)
            session = None
        else:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            session = one(context, port, None)[0]
            if kind == "full":
                session = None
            request = lambda: one(context, port, session)[1]
        for _ in range(20):
            request()
        time.sleep(0.2)
        if args.count == "ir":
            ctl = ["callgrind_control", "--vgdb-prefix=" + work + "/vgdb"]
            subprocess.run(ctl + ["-z", str(proxy.pid)], capture_output=True, check=True)
        elif args.count == "strace":
            tracer = subprocess.Popen(["strace", "-f", "-c", "-p", str(proxy.pid), "-o", work + "/st"],
                                      stderr=subprocess.DEVNULL)
            time.sleep(0.5)
        before = cpu(proxy.pid)
        reused = 0
        for _ in range(args.n):
            reused += request() or 0
        time.sleep(0.2)
        used = cpu(proxy.pid) - before
        assert server or reused == (args.n if kind == "resumed" else 0), (reused, kind)
        name = "%s-%s-%s-%s" % (key, group, version, kind)
        if args.count == "cpu":
            print("%-32s %-40s %7.1f us" % (name, binary[-40:], used / args.n / 1000), flush=True)
        elif args.count == "ir":
            subprocess.run(ctl + ["-d", str(proxy.pid)], capture_output=True, check=True)
            time.sleep(1)
            dump = sorted(glob.glob(cg + ".*"))[0]
            total = int([l for l in open(dump) if l.startswith("summary:")][0].split()[1])
            print("%-32s %-40s %9.1fk instr" % (name, binary[-40:], total / args.n / 1000), flush=True)
            if args.out:
                shutil.move(dump, "%s/%s-%s.cg" % (args.out, os.path.basename(binary), name))
            for left in glob.glob(cg + "*"):
                os.remove(left)
        else:
            tracer.send_signal(signal.SIGINT)
            tracer.wait()
            print(name, binary[-40:])
            for line in open(work + "/st"):
                x = line.split()
                if len(x) >= 5 and x[3].isdigit() and (int(x[3]) >= args.n // 4 or x[-1] == "total"):
                    print("    %-18s %.2f/handshake" % (x[-1], int(x[3]) / args.n))
    finally:
        for process in (proxy, origin):
            if process:
                process.kill()
                process.wait()


for key in ("ec", "rsa"):
    for group in ("X25519", "X25519MLKEM768"):
        for version in ("13", "12"):
            for kind in ("full", "resumed", "srvfull", "srvresumed"):
                name = "%s-%s-%s-%s" % (key, group, version, kind)
                # The hybrid is of TLS 1.3 alone.
                if version == "12" and group != "X25519":
                    continue
                if parts and not any(p in name for p in parts):
                    continue
                for binary in binaries:
                    run(binary, key, group, version, kind)
