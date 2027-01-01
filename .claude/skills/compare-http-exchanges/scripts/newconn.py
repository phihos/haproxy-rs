#!/usr/bin/env python3
"""New connections a second, and what they do to a light client beside them.

    .claude/skills/catch-up/quiet.sh python3 -B newconn.py ROUNDS NAME=BINARY...

`wrk` makes a connection for every request (`Connection: close`, 64 at a time), in the clear and with TLS, while a
client on a kept connection asks every 2 ms and notes how long each answer takes. Printed per binary, kind and
`nbthread` (`THREADS=1,4`): connections a second, CPU per connection (and how much of it in user and system time), and p50 and p99 of the light requests,
alone and beside the load, and how many connections failed in all rounds (a run with any is void). The builds take turns within each round; the median of the rounds counts. The proxy
runs on cores 0 (one thread) or 0 to 3, `wrk` on 1 and 2, the light client on 3.
KINDS=plain,tls are those two; `keep` is HTTP/1 with KEEP requests a connection (5), `h2` and `h2keep` are HTTP/2 in
the clear with one and KEEP requests, made by `conns.rs` (built once), and the light client stays HTTP/1.
Give a copy of one binary under a second name as well (`twin=COPY`): what the two differ by is the noise, and only a
difference beyond it is one. At 4 threads the rate varies by 10% and more between equal builds, the CPU by 3 to 5%.
"""
import os
import resource
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

rounds = int(sys.argv[1])
bins = dict(a.split("=", 1) for a in sys.argv[2:])
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
work = Path(tempfile.mkdtemp(prefix="newconn-"))
SECONDS = 3


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


plain, tls, h2 = port(), port(), port()
KEEP = int(os.environ.get("KEEP", "5"))
kinds = os.environ.get("KINDS", "plain,tls").split(",")
if any(k in ("keep", "h2", "h2keep") for k in kinds):
    subprocess.run(["rustc", "-O", "--edition", "2024", "-o", work / "conns", Path(__file__).with_name("conns.rs")], check=True)
subprocess.run(
    f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=x "
    f"-keyout {work}/k -out {work}/c 2>/dev/null && cat {work}/c {work}/k > {work}/c.pem",
    shell=True,
    check=True,
)


def config(threads):
    path = work / f"{threads}.cfg"
    path.write_text(
        f"global\n  maxconn 4000\n  nbthread {threads}\ndefaults\n  mode http\n  timeout client 30s\n"
        f"frontend f\n  bind 127.0.0.1:{plain}\n  bind 127.0.0.1:{tls} ssl crt {work}/c.pem alpn http/1.1\n  bind 127.0.0.1:{h2} proto h2\n"
        f"  http-request return status 200 content-type text/plain string ok\n"
    )
    return str(path)


def light(seconds):
    """One request every 2 ms on one kept connection, each timed."""
    s = socket.create_connection(("127.0.0.1", plain), timeout=10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    times = []
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        start = time.perf_counter()
        s.sendall(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
        answer = b""
        while not answer.endswith(b"\r\n\r\nok"):
            data = s.recv(4096)
            if not data:
                raise SystemExit("the light connection was closed")
            answer += data
        times.append((time.perf_counter() - start) * 1e6)
        time.sleep(0.002)
    s.close()
    times.sort()
    return times[len(times) // 2], times[len(times) * 99 // 100]


def cpu(p):
    return sum(int((t / "schedstat").read_text().split()[0]) for t in Path(f"/proc/{p.pid}/task").iterdir()) / 1000


def user_system(p):
    """utime and stime of every thread in us, in ticks of 10 ms."""
    fields = [(t / "stat").read_text().rsplit(")", 1)[1].split() for t in Path(f"/proc/{p.pid}/task").iterdir()]
    return [sum(int(f[at]) for f in fields) * 1e4 for at in (11, 12)]


def measure(binary, kind, threads):
    cores = "0" if threads == 1 else "0-3"
    proxy = subprocess.Popen(
        ["taskset", "-c", cores, binary, "-db", "-f", config(threads)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", plain), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        os.sched_setaffinity(0, {3})
        rest = light(1)
        url = f"https://127.0.0.1:{tls}/" if kind == "tls" else f"http://127.0.0.1:{plain}/"
        before = cpu(proxy)
        split = user_system(proxy)
        command = ["wrk", "-t2", "-c64", f"-d{SECONDS}s", "-H", "Connection: close", url]
        if kind in ("keep", "h2", "h2keep"):
            to, proto = (plain, "h1") if kind == "keep" else (h2, "h2")
            command = [work / "conns", str(to), proto, str(1 if kind == "h2" else KEEP), "64", str(SECONDS)]
        load = subprocess.Popen(["taskset", "-c", "1,2", *command], stdout=subprocess.PIPE, text=True)
        time.sleep(0.3)
        beside = light(SECONDS - 0.6)
        out = load.communicate()[0]
        used = cpu(proxy) - before
        split = [after - at for after, at in zip(user_system(proxy), split)]
        failed = 0
        if command[0] == "wrk":
            if "Socket errors:" in out:
                errors = out.split("Socket errors:")[1].splitlines()[0]
                failed += sum(int(part.split()[-1]) for part in errors.split(","))
            if "Non-2xx" in out:
                failed += int(out.split("responses:")[1].split()[0])
            rate = float(out.split("Requests/sec:")[1].split()[0])
            count = int(out.split(" requests in ")[0].split()[-1])
        else:
            count, failed = map(int, out.split())
            rate = count / SECONDS
        return rate, used / count, rest[0], rest[1], beside[0], beside[1], split[0] / count, split[1] / count, failed
    finally:
        proxy.kill()
        proxy.wait()


try:
    threads = [int(t) for t in os.environ.get("THREADS", "1,4").split(",")]
    results = {}
    for _ in range(rounds):
        for kind in kinds:
            for n in threads:
                for name, binary in bins.items():
                    results.setdefault((kind, n, name), []).append(measure(binary, kind, n))
    print(f"load {os.getloadavg()[0]:.1f}; median of {rounds} rounds")
    print("kind   t binary      conns/s  cpu/conn   user +    sys  rest p50/p99 us  beside p50/p99 us  failed")
    for (kind, n, name), found in results.items():
        m = [statistics.median(column) for column in zip(*found)]
        failed = sum(f[8] for f in found)
        print(f"{kind:6} {n} {name:8} {m[0]:9.0f} {m[1]:7.1f}us {m[6]:6.1f} +{m[7]:6.1f}  {m[2]:6.0f} /{m[3]:6.0f}   {m[4]:6.0f} /{m[5]:6.0f}   {failed:6d}")
finally:
    shutil.rmtree(work)
