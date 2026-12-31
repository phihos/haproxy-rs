#!/usr/bin/env python3
"""Where the CPU of a large body goes: cipher, record layer, copies, allocator, kernel; system calls; who copies.

    bulkwhere.py MODE BINARY [--h2] [--clear] [--upload] [-n N] [--origin REFERENCE] [--top K]

MODE `perf`: us of the proxy's CPU per MB by part, and the K largest symbols (`apt-get install linux-tools-generic`;
the software clock of `perf` works without a PMU). `calls`: system calls per MB and the sizes of sends and receives,
one connection. `copies`: who calls memcpy with 2000 bytes and more, one connection (gdb; a binary with symbols).
One thread on CPU 0; origin (`mode haterm` of the reference) and h2load elsewhere. Bodies of 1 MB; HTTP/1 unless
--h2. Run `perf` under quiet.sh and compare percentages of one run, times only between runs close together."""
import argparse, atexit, collections, glob, os, re, shutil, signal, socket, subprocess, tempfile, time

a = argparse.ArgumentParser()
a.add_argument("mode", choices=["perf", "calls", "copies"])
a.add_argument("binary")
a.add_argument("--h2", action="store_true")
a.add_argument("--clear", action="store_true")
a.add_argument("--upload", action="store_true")
a.add_argument("-n", type=int)
a.add_argument("--origin", default="/home/user/upstream/ref/haproxy")
a.add_argument("--top", type=int, default=0)
args = a.parse_args()
n = args.n or {"perf": 3000, "calls": 20, "copies": 4}[args.mode]
work = tempfile.mkdtemp(prefix="bulkwhere-")
started = []


def stop():
    for p in reversed(started):
        p.kill()
        p.wait()
    shutil.rmtree(work, True)


atexit.register(stop)


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


origin, clear, tls = free(), free(), free()
HEAD = "global\n nbthread 1\ndefaults\n mode http\n timeout client 300s\n timeout server 300s\n timeout connect 5s\n"
subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -keyout %s/k -out %s/c "
               "2>/dev/null && cat %s/c %s/k >%s/both.pem" % ((work,) * 5), shell=True, check=True)


def start(binary, config, name, port, cpu):
    with open(f"{work}/{name}", "w") as f:
        f.write(HEAD + config)
    p = subprocess.Popen(["taskset", "-c", cpu, binary, "-db", "-f", f"{work}/{name}"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    started.append(p)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return p
        except OSError:
            time.sleep(0.05)
    raise SystemExit(f"{binary} does not start")


start(args.origin, f"frontend s\n mode haterm\n bind 127.0.0.1:{origin}\n", "origin.cfg", origin, "1")
proxy = start(args.binary, f"frontend f\n bind 127.0.0.1:{clear}\n bind 127.0.0.1:{tls} ssl crt {work}/both.pem "
              f"alpn h2,http/1.1\n default_backend b\nbackend b\n server s 127.0.0.1:{origin}\n", "proxy.cfg", clear, "0")
load = ["taskset", "-c", "2,3", "h2load", "-n", str(n)]
load += ["-t2", "-c20"] if args.mode == "perf" else ["-t1", "-c1"]
load += [] if args.h2 else ["--h1"]
if args.upload:
    with open(f"{work}/body", "wb") as f:
        f.write(bytes(1 << 20))
    load += ["-d", f"{work}/body"]
url = f"http://127.0.0.1:{clear}" if args.clear else f"https://127.0.0.1:{tls}"
load.append(url + ("/?s=100" if args.upload else "/?s=1m"))


def run_load():
    out = subprocess.run(load, capture_output=True, text=True, timeout=250).stdout
    for line in out.splitlines():
        if re.match(r"requests:|Cipher:|finished", line):
            print(line)


def part(dso, sym):
    if re.search(r"gcm|chacha|poly1305|ghash", sym, re.I):
        return "cipher"
    if dso.startswith("[kernel"):
        return "kernel copies" if re.search(r"copy_(to|from)_iter", sym) else "kernel other"
    if re.search(r"memmove|memcpy|memset", sym):
        return "memcpy"
    if dso.startswith("libc"):
        return "libc other"
    if "rustls" in sym or re.match(r"(tls|ssl|SSL|ssl3|tls1|BIO)", sym):
        return "record layer"
    return "haproxy other"


if args.mode == "perf":
    perf = sorted(glob.glob("/usr/lib/linux-tools*/*/perf") + glob.glob("/usr/lib/linux-tools-*/perf"))
    if not perf:
        raise SystemExit("no perf: apt-get install linux-tools-generic")
    record = subprocess.Popen([perf[-1], "record", "-q", "-e", "cpu-clock", "-F", "4999", "-o", f"{work}/data",
                               "-p", str(proxy.pid)], stderr=subprocess.DEVNULL)
    started.append(record)
    time.sleep(0.5)
    run_load()
    record.send_signal(signal.SIGINT)
    record.wait()
    report = subprocess.run([perf[-1], "report", "-i", f"{work}/data", "--no-children", "-F",
                             "overhead,sample,period,dso,sym"], capture_output=True, text=True).stdout
    rows = [(int(f[1]), f[3], " ".join(f[5:])) for f in (l.split() for l in report.splitlines() if "%" in l)]

    def us(samples):
        return samples / 4999 * 1e6 / n

    parts = collections.Counter()
    for samples, dso, sym in rows:
        parts[part(dso, sym)] += samples
    print(f"total {us(sum(parts.values())):.0f} us/MB: " +
          ", ".join(f"{k} {us(v):.0f}" for k, v in parts.most_common()))
    for samples, dso, sym in rows[:args.top]:
        print(f"{us(samples):6.0f} {dso[:20]:20} {sym[:120]}")
elif args.mode == "calls":
    trace = subprocess.Popen(["strace", "-f", "-qq", "-o", f"{work}/trace", "-e",
                              "trace=%network,read,write,readv,writev,epoll_wait,epoll_pwait,epoll_ctl,mmap,munmap,"
                              "brk,madvise", "-p", str(proxy.pid)])
    started.append(trace)
    time.sleep(0.5)
    run_load()
    trace.send_signal(signal.SIGINT)
    trace.wait()
    calls = collections.Counter()
    sizes = collections.defaultdict(collections.Counter)
    for line in open(f"{work}/trace"):
        m = re.match(r"\d+\s+(?:<\.\.\. )?(\w+)(?:\(| resumed)", line)
        if not m:
            continue
        calls[m[1]] += 1
        result = re.search(r"\) += (\d+)", line)
        if result and m[1] in ("sendto", "recvfrom", "read", "write", "writev", "sendmsg", "recvmsg", "readv"):
            sizes[m[1]][int(result[1])] += 1
    # A call which did not return at once stands twice.
    print("per MB:", {k: round(v / n, 1) for k, v in calls.most_common()})
    for name, counted in sizes.items():
        print(name, "(bytes, times):", counted.most_common(14))
else:
    script = f"""
import collections, gdb
total, calls = collections.Counter(), collections.Counter()
class Copy(gdb.Breakpoint):
    def stop(self):
        size = int(gdb.parse_and_eval('$rdx'))
        if size >= 2000:
            frame, names = gdb.newest_frame().older(), []
            while frame is not None and len(names) < 3:
                names.append((frame.name() or '?')[:90])
                frame = frame.older()
            total[' < '.join(names)] += size
            calls[' < '.join(names)] += 1
        return False
Copy('__memcpy_avx512_unaligned_erms')
def done(event):
    if isinstance(event, gdb.SignalEvent) and event.stop_signal == 'SIGINT':
        for k, v in total.most_common({args.top or 8}):
            print('RESULT %9d bytes/MB %6.1f calls/MB  %s' % (v / {n}, calls[k] / {n}, k))
        gdb.execute('detach')
        gdb.execute('quit')
gdb.events.stop.connect(done)
"""
    with open(f"{work}/copies.py", "w") as f:
        f.write(script)
    with open(f"{work}/gdb.log", "w") as log:
        gdb = subprocess.Popen(["gdb", "-q", "-batch", "-p", str(proxy.pid), "-x", f"{work}/copies.py", "-ex",
                                "continue"], stdout=log, stderr=subprocess.STDOUT)
    started.append(gdb)
    time.sleep(4)
    run_load()
    gdb.send_signal(signal.SIGINT)
    gdb.wait(timeout=60)
    found = [l[7:] for l in open(f"{work}/gdb.log") if l.startswith("RESULT ")]
    print("".join(found) or open(f"{work}/gdb.log").read()[-2000:])
