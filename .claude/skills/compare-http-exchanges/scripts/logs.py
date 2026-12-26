#!/usr/bin/env python3
"""Compare the log lines of the reference haproxy and ours for the same traffic.

    python3 -B logs.py CASES.py [name-substring ...]      # differences
    python3 -B logs.py -v CASES.py [name-substring ...]   # also print the lines
    python3 -B logs.py -a CASES.py [name-substring ...]   # also what client and server got

JOBS=8 runs that many cases at once (default 2); cases mostly wait.

CASES.py has the form of exchange.py's, and CONFIG may also use {log}: the UDP
port of the collector. `wait` also delays the end of the log. stdout and stderr
of the process are compared too (`log stdout`). Dates, pids, ports and times
are masked; `-v` shows the reference's lines unmasked next to ours, to compare
the times by eye. A case with `signal: True` has the proxy stopped softly.
"""
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exchange
from exchange import OK, REQ, CLOSE, SHUT, Server, free_port

DEFAULT_CONFIG = """
global
    nbthread 1
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 500ms
    log 127.0.0.1:{log} local0
    option httplog
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
"""


class Collector:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.lines = []
        self.done = False
        self.thread = threading.Thread(target=self.read, daemon=True)
        self.thread.start()

    def read(self):
        while True:
            try:
                self.lines.append(self.sock.recv(65536))
            except socket.timeout:
                if self.done:
                    return
            except OSError:
                return

    def finish(self):
        self.done = True
        self.thread.join()
        self.sock.close()
        return self.lines


def run(binary, case, base):
    server = Server(case.get("serve", [REQ, OK]))
    log = Collector()
    fe, dead = free_port(), free_port()

    def fill(text):
        for key, value in (("fe", fe), ("s1", server.port), ("dead", dead), ("log", log.port)):
            text = text.replace("{%s}" % key, str(value))
        return text

    with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
        f.write(fill(base + case.get("config", "")) + "\n")
    out = tempfile.TemporaryFile()
    err = tempfile.TemporaryFile()
    proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=out, stderr=err)
    got = b""
    try:
        client = None
        for _ in range(200):
            try:
                client = socket.create_connection(("127.0.0.1", fe), timeout=1)
                break
            except OSError:
                if proc.poll() is not None:
                    break
                time.sleep(0.02)
        if client:
            send = case["send"]
            for step in send if isinstance(send, list) else [send]:
                if step == SHUT:
                    client.shutdown(socket.SHUT_WR)
                elif step == "RESET":
                    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
                    client.close()
                    break
                elif isinstance(step, float):
                    time.sleep(step)
                else:
                    try:
                        client.sendall(step)
                    except OSError:
                        break
            try:
                client.settimeout(case.get("wait", 0.3))
                while True:
                    data = client.recv(65536)
                    if not data:
                        got += b" closed"
                        break
                    got += data
            except socket.timeout:
                pass
            except OSError:
                got += b" reset" if client.fileno() >= 0 else b""
            client.close()
        time.sleep(0.15)
        if case.get("signal"):
            proc.send_signal(signal.SIGUSR1)
            time.sleep(0.2)
    finally:
        proc.kill()
        proc.wait()
        server.sock.close()
        os.unlink(f.name)
    out.seek(0)
    err.seek(0)
    return {"client": got, "server": [b"".join(r) for r in server.seen],
            "udp": log.finish(), "stdout": out.read().splitlines(), "stderr": err.read().splitlines(),
            "ports": (fe, server.port, dead, log.port)}


MONTHS = b"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
MASKS = [
    (MONTHS + rb" [ \d]\d \d\d:\d\d:\d\d", b"DATE"),
    (rb"\d\d/" + MONTHS + rb"/\d{4}:\d\d:\d\d:\d\d(\.\d{3}| \+0000)?", b"DATE"),
    (rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d\d:\d\d", b"ISO"),
    (rb"(haproxy|gt|\S*tag\S*)\[\d+\]", rb"\1[PID]"),
    (rb"127\.0\.0\.1:\d+", b"127.0.0.1:PORT"),
    # %TR/%Tw/%Tc/%Tr/%Ta: which are -1 matters, how long the others took does not
    (rb" \+?(-1|\d+)/(-1|\d+)/(-1|\d+)/(-1|\d+)/\+?\d+ ",
     lambda m: b" " + b"/".join(b"-1" if p == b"-1" else b"T" for p in m.group(0).strip().split(b"/")) + b" "),
    # %Tw/%Tc/%Tt of `option tcplog`
    (rb" (-1|\d+)/(-1|\d+)/\+?\d+ ",
     lambda m: b" " + b"/".join(b"-1" if p == b"-1" else b"T" for p in m.group(0).strip().split(b"/")) + b" "),
    (rb"\b(bp|sp)=\d+", rb"\1=PORT"),
    # named timers: which are -1 or 0 matters
    (rb"\b(T[a-zA-Z])=(\+?)[1-9]\d*", rb"\1=\2T"),
    # the start of the process, as a unique id shows it
    (rb"-[0-9A-F]{8}\b", b"-SECONDS"),
    (rb'"" "" \d+ \d+ ', b'"" "" PORT MS '),
    (rb"^(<\d+>1 )?(\S+ )?(h gt|h mytag) \d+", rb"\1\2\3 PID"),
    (rb"^(<\d+>1 ISO h \S+) \d+", rb"\1 PID"),
    (rb"\(\d+\)", b"(PID)"),
    (rb"/tmp/tmp\w+\.cfg", b"CFG"),
]


def mask(result, everything=False):
    masked = {}
    if everything:
        date = rb"(?i)\r\ndate: [^\r]*"
        masked["client"] = [re.sub(date, b"", result["client"])]
        masked["server"] = result["server"]
    for key in ("udp", "stdout", "stderr"):
        lines = []
        for line in result[key]:
            for port in result["ports"]:
                line = line.replace(b":%d" % port, b":PORT")
            for pattern, value in MASKS:
                line = re.sub(pattern, value, line)
            if b"[NOTICE]" in line or b"root user" in line:
                continue
            lines.append(line)
        masked[key] = lines
    return masked


def main():
    args = sys.argv[1:]
    verbose = everything = False
    while args[:1] and args[0] in ("-v", "-a"):
        verbose |= args[0] == "-v"
        everything |= args[0] == "-a"
        args = args[1:]
    scope = {"REQ": REQ, "CLOSE": CLOSE, "SHUT": SHUT, "OK": OK, "RESET": "RESET"}
    with open(args[0]) as f:
        exec(compile(f.read(), args[0], "exec"), scope)
    cases = [c for c in scope["CASES"] if len(args) < 2 or any(w in c["name"] for w in args[1:])]
    base = scope.get("CONFIG", DEFAULT_CONFIG)

    def compare(case):
        return case, run(exchange.REF, case, base), run(exchange.OURS, case, base)

    differences = 0
    with ThreadPoolExecutor(int(os.environ.get("JOBS", "2"))) as pool:
        for case, ref, ours in pool.map(compare, cases):
            a, b = mask(ref, everything), mask(ours, everything)
            if a != b:
                differences += 1
            if a != b or verbose:
                print("=== " + case["name"])
                for key in a:
                    if a[key] != b[key] or verbose and ref[key]:
                        raw = key in ("client", "server")
                        for label, lines in (("ref ", a[key] if raw else ref[key]),
                                             ("ours", b[key] if raw else ours[key])):
                            for line in lines:
                                print(f"  {key} {label}: {line!r}")
    print(f"{len(cases)} cases, {differences} differ")


if __name__ == "__main__":
    main()
