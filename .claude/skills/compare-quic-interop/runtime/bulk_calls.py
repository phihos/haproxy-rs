#!/usr/bin/env python3
"""The system calls of a QUIC listener for bodies of 1 MB, per MB, and the times it stood still.

    bulk_calls.py BINARY [down|up] [N=40] [CONNS=1]
The client is the reference (`http-reuse never`: a connection each request). TRACE=file keeps the trace, TT=1 adds
times and prints the gaps of more than 3 ms. strace slows the proxy: read the calls and sizes, and believe a gap only
if it shows without strace too, as throughput."""
import os, sys, subprocess, time, tempfile, signal, re, collections, socket
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("W", tempfile.mkdtemp(prefix="quic-calls-"))
from common import W, REF, start, wait_port
binary = os.path.abspath(sys.argv[1]); way = sys.argv[2] if len(sys.argv) > 2 else "down"
N = int(sys.argv[3]) if len(sys.argv) > 3 else 40
C = int(sys.argv[4]) if len(sys.argv) > 4 else 1
B = int(os.environ.get("BASE", "24100"))
QUIC, GW, ORIGIN = B, B + 1, B + 2
DFLT = "defaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 5s\n"
open(W + "/body", "wb").write(os.urandom(1 << 20))
procs = []
try:
    procs.append(start(REF, f"global\n  nbthread 2\ndefaults\n  mode haterm\n  timeout client 30s\nfrontend f\n  bind 127.0.0.1:{ORIGIN}\n", "o"))
    p = start(binary, f"global\n  nbthread 1\n  limited-quic\n{DFLT}listen l\n  bind quic4@127.0.0.1:{QUIC} ssl crt {W}/s.pem alpn h3\n  server s 127.0.0.1:{ORIGIN}\n", "p")
    procs.append(p)
    time.sleep(0.3)
    procs.append(start(REF, f"global\n  nbthread 2\n  limited-quic\n  expose-experimental-directives\n{DFLT}listen g\n  bind 127.0.0.1:{GW}\n  http-reuse never\n  server s quic4@127.0.0.1:{QUIC} ssl verify none alpn h3 sni str(a.example)\n", "g"))
    wait_port(GW); time.sleep(0.3)
    cmd = ["h2load", "--h1", f"-c{C}", f"-n{N}"]
    cmd += ["-d", W + "/body", f"http://127.0.0.1:{GW}/"] if way == "up" else [f"http://127.0.0.1:{GW}/?s=" + os.environ.get("SIZE", "1m")]
    trace = os.environ.get("TRACE", W + "/trace")
    tr = subprocess.Popen(["strace", "-f", "-s", "0", "-v", *(["-tt","-T"] if os.environ.get("TT") else []), "-e", "trace=%network,epoll_wait,epoll_pwait,epoll_pwait2,epoll_ctl,futex,read,write,readv,writev,timerfd_settime", "-p", str(p.pid), "-o", trace], stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
    assert f"{N} succeeded" in out, out
    tr.send_signal(signal.SIGINT); tr.wait()
    calls = collections.Counter(); hist = collections.defaultdict(collections.Counter)
    for line in open(trace):
        m = re.match(r"\d+\s+(?:[\d:.]+\s+)?(?:<\.\.\. )?(\w+)", line)
        if not m or "unfinished" in line: continue
        name = m[1]
        r = re.search(r"= (-?\d+)", line.rsplit(")", 1)[-1]) if ")" in line else None
        res = int(r[1]) if r else None
        calls[name + (" err" if res is not None and res < 0 else "")] += 1
        if res is not None and res > 0:
            if name in ("sendmsg", "sendto", "recvmsg", "recvfrom"):
                gso = "gso" if re.search(r"SOL_UDP", line) else ""
                hist[name + gso][res] += 1
    mb = N
    if os.environ.get("TT"):
        times = []
        for line in open(trace):
            g = re.match(r"\d+\s+(\d+):(\d+):([\d.]+) ", line)
            if g: times.append(int(g[1]) * 3600 + int(g[2]) * 60 + float(g[3]))
        gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 0.003]
        print(f"gaps over 3 ms: {len(gaps)}, {sum(gaps):.3f} s of {times[-1] - times[0]:.3f}")
    print("per MB:", "  ".join(f"{k} {v/mb:.1f}" for k, v in calls.most_common()))
    for k, h in hist.items():
        total = sum(s * c for s, c in h.items()); n = sum(h.values())
        print(f"{k}: {n/mb:.1f} calls/MB, {total/mb:.0f} bytes/MB, mean {total/n:.0f}; common sizes " +
              " ".join(f"{s}x{c/mb:.1f}" for s, c in h.most_common(8)))
finally:
    for q in procs: q.kill(); q.wait()
