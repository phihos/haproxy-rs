#!/usr/bin/env python3
"""Instructions of one check, by callgrind: two runs of different length, and the difference.
    python3 -B instructions.py SERVER BINARY DIR
DIR gets short.out and long.out for `callgrind_annotate`; the difference of the functions in the two is what the
checks cost. Takes a minute. The checked proxy has `chroot /`: without it the reference leaves the directory of a
root user and callgrind cannot write its file (`chroot(".")`)."""
import os, re, signal, socket, subprocess, sys, tempfile, time

server, binary, out = sys.argv[1:4]
os.makedirs(out, exist_ok=True)
SERVERS, TIMES = 100, {"short": 10, "long": 30}
TIMEOUTS = "  mode http\n  timeout client 10s\n  timeout server 10s\n  timeout connect 5s\n"


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
with tempfile.TemporaryDirectory() as work:
    port = free()
    open(f"{work}/s.cfg", "w").write(f"global\n  maxconn 4000\n  nbthread 1\ndefaults\n{TIMEOUTS}frontend f\n"
                                     f"  bind 127.0.0.1:{port} backlog 4096\n  http-request return status 200\n")
    answering = subprocess.Popen([server, "-db", "-f", f"{work}/s.cfg"], **quiet)
    totals = {}
    try:
        runs = {}
        for name in TIMES:
            lines = "".join(f"  server s{i} 127.0.0.1:{port} check inter 1s\n" for i in range(SERVERS))
            open(f"{work}/{name}.cfg", "w").write(
                f"global\n  maxconn 500\n  chroot /\n  nbthread 1\ndefaults\n{TIMEOUTS}frontend f\n"
                f"  bind 127.0.0.1:{free()}\nbackend b\n{lines}")
            runs[name] = subprocess.Popen(
                ["valgrind", "--tool=callgrind", f"--callgrind-out-file={os.path.abspath(out)}/{name}.out",
                 binary, "-db", "-f", f"{work}/{name}.cfg"], **quiet)
        started = time.monotonic()
        for name, p in runs.items():
            time.sleep(max(0, started + TIMES[name] - time.monotonic()))
            os.kill(p.pid, signal.SIGUSR1)
            p.wait(timeout=30)
            totals[name] = int(re.search(r"^(?:summary|totals): (\d+)",
                                         open(f"{out}/{name}.out").read(), re.M)[1])
    finally:
        for p in list(runs.values()) + [answering]:
            p.kill()
            p.wait()
checks = SERVERS * (TIMES["long"] - TIMES["short"])
print(f"instructions a check: {(totals['long'] - totals['short']) // checks} (about {checks} checks between them)")
