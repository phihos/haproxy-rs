#!/usr/bin/env python3
"""Random `trace` commands, `traces` sections and `-dt` arguments for the reference haproxy and ours, and the diff
of what the command line, the rings and standard error say.

    python3 -B traces.py <reference binary> <our binary> <first seed> <end seed> [port]
    python3 -B traces.py <reference binary> <our binary> show <seed> [port]

Lines of the sources in WRITTEN are compared, all others are dropped: add a source here once ours writes it, and
its events, lock criteria and verbosities to the generator."""
import difflib
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

WRITTEN = ["h1", "pt", "h2", "fcgi", "spop", "acme", "applet", "ssl", "peers", "check", "session", "h3", "qcm", "quic"]
SRC = ("h2 fcgi spop acme ssl h3 quic qcm h1 stream peers check applet filter pt session haterm").split()

CONFIG = """global
    stats socket DIR/cli.sock level admin
    nbthread 1
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
frontend fe
    bind 127.0.0.1:PORT
    http-request return status 200
"""


def run(binary, cmds, extra, args, port):
    d = tempfile.mkdtemp(prefix="traces")
    with open(d + "/c.cfg", "w") as f:
        f.write((CONFIG + extra).replace("DIR", d).replace("PORT", str(port)))
    out = []
    with open(d + "/err", "wb") as err:
        # `timeout` passes SIGTERM on; killing it outright would leave haproxy running.
        p = subprocess.Popen(["timeout", "20", binary, "-f", d + "/c.cfg", "-db", *args], stdout=err, stderr=err)
        try:
            for _ in range(100):
                if os.path.exists(d + "/cli.sock") or p.poll() is not None:
                    break
                time.sleep(0.02)
            time.sleep(0.05)
            for c in cmds:
                if c == "@http":
                    s = socket.create_connection(("127.0.0.1", port), timeout=3)
                    s.sendall(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                    while s.recv(4096):
                        pass
                else:
                    s = socket.socket(socket.AF_UNIX)
                    s.settimeout(3)
                    s.connect(d + "/cli.sock")
                    s.sendall(c.encode() + b"\n")
                    buf = b""
                    while r := s.recv(65536):
                        buf += r
                    out.append(">>> %s\n%s" % (c, buf.decode(errors="replace")))
                s.close()
                # A session is freed after its client has seen the end.
                time.sleep(0.1)
        except OSError as e:
            out.append("EXC %r\n" % e)
        finally:
            p.terminate()
            p.wait()
    with open(d + "/err", errors="replace") as f:
        out.append("--- stderr\n" + f.read())
    shutil.rmtree(d)
    return "".join(out)


def clean(t, binary):
    t = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+\+00:00", "T", t)
    t = re.sub(r"[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d", "D", t)
    t = re.sub(r"\(\d+\)|haproxy\[\d+\]|haproxy \d+ ", "N", t).replace(binary, "HAP")
    t = re.sub(r"traces[^/ ]{8}/", "T/", t)
    t = re.sub(r"(?m)^\[(NOTICE|WARNING) *\]\s+N : (Automatically|haproxy version|path to|\[|Loading).*\n", "", t)
    other = "|".join(s for s in SRC if s not in WRITTEN)
    t = re.sub(r"(?m)^(\t|.*\[\d\d\|(%s)\|).*(\n|$)" % other, "", t)
    # What starts or stops a source of ours is missing with its lines.
    return re.sub(r"(?m)^ \[[.wR]\] (?=(%s) )" % other, " [*] ", t).rstrip()


def word(r, config=False):
    """One `trace` statement. In a `traces` section (`config`) only a source in WRITTEN is started: ours refuses the
    start for the others."""
    src = r.choice(["session"] * 8 + SRC + ["all", "0", "zz", ""])
    event = ["sess_new", "sess_end", "sess_err", "any", "none", "now", "+sess_new", "-sess_end", "!sess_new",
             "--sess_new", "rx_data", "zz", "-any", "+now", "", "-"]
    ev = r.choice(event)
    lock = ["nothing", "thread", "session", "listener", "frontend", "backend", "server", "connection", "stream",
            "check", "appctx", "applet", "qconn", "h1s", "h2s", "zz", ""]
    # A source which follows one of which ours has no lines stays silent here.
    follow = ["none", "session", ""] if src == "session" else ["none", "session", "h1", "zz", ""]
    cmds = {
        "event": ev, "start": ev, "stop": ev, "pause": ev,
        "level": r.choice(["error", "user", "proto", "state", "data", "developer", "zz", ""]),
        "lock": r.choice(lock),
        "verbosity": r.choice(["quiet", "default", "clean", "minimal", "complete", "zz", ""]),
        "sink": r.choice(["buf0", "buf0", "buf0", "none", "stderr", "dpapi", "zz", "", "r1", "r1"]),
        "follow": r.choice(follow),
        "foo": "x",
    }
    if config and src not in WRITTEN:
        for k in ("start", "pause", "follow"):
            del cmds[k]
    words = ["trace", src]
    for _ in range(r.choice([0, 1, 1, 1, 2, 2, 3])):
        k = r.choice(list(cmds))
        words += [k, cmds[k]] if cmds[k] else [k]
        if not cmds[k]:
            break
    return " ".join(words).strip()


def entry(r):
    """One entry of `-dt`."""
    name = r.choice(WRITTEN * 4 + ["zz"])
    fields = [name]
    if r.random() < 0.7:
        fields.append(r.choice(["", "error", "user", "state", "developer", "zz"]))
        if r.random() < 0.4:
            own = ["", "quiet", "default"]
            fields.append(r.choice(own if name == "session" else own + ["a:b"]))
    return ":".join(fields)


def case(seed):
    r = random.Random(seed)
    cmds = []
    shows = ["show trace", "show trace session", "show events buf0", "show events r1", "show events dpapi",
             "show trace h1", "show events"]
    for _ in range(r.randint(2, 14)):
        x = r.random()
        cmds.append("@http" if x < 0.12 else r.choice(shows) if x < 0.2 else word(r))
    cmds += ["@http", "show trace", "show trace session", "show events buf0", "show events r1"]
    formats = ["timed", "raw", "iso", "short", "rfc5424", "rfc3164", "priority", "local"]
    extra = "ring r1\n    size 40000\n    format %s\n" % r.choice(formats)
    if r.random() < 0.4:
        statements = [word(r, config=True) for _ in range(r.randint(1, 4))]
        extra += "traces\n" + "".join("    %s\n" % s for s in statements if s.split()[1:])
    args = []
    if r.random() < 0.3:
        for _ in range(r.randint(1, 2)):
            args += ["-dt", ",".join(entry(r) for _ in range(r.randint(1, 3)))]
    return cmds, extra, args


def one(seed, port, show=False):
    cmds, extra, args = case(seed)
    a, b = [clean(run(w, cmds, extra, args, port), w) for w in BINS]
    if a != b and show:
        print(cmds, extra, args)
        print("\n".join(difflib.unified_diff(a.splitlines(), b.splitlines(), lineterm="")))
    return a != b


BINS = [os.path.abspath(b) for b in sys.argv[1:3]]
if sys.argv[3] == "show":
    sys.exit(one(int(sys.argv[4]), int(sys.argv[5]) if len(sys.argv) > 5 else 18731, True))
lo, hi = int(sys.argv[3]), int(sys.argv[4])
port = int(sys.argv[5]) if len(sys.argv) > 5 else 18731
bad = [s for s in range(lo, hi) if one(s, port)]
print("differ", len(bad), "of", hi - lo, bad[:20])
