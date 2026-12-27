#!/usr/bin/env python3
"""What haproxy says at start and on the CLI about servers: `-c` ends before it.

    server_messages.py <reference haproxy> <our haproxy> [<instrumented haproxy>]

State files which cannot be used, mailers without Lua, and servers added and
changed at run time. Prints what differs; nothing but "same" lines means all
are equal. A third binary is run too, for coverage, and not compared.
"""
import os
import re
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import atexit
import difflib

BINARIES = [os.path.realpath(a) for a in sys.argv[1:4]]
WORK = tempfile.mkdtemp(prefix="srvmsg.")
os.chdir(WORK)
atexit.register(shutil.rmtree, WORK, True)


def cli(command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect("s.sock")
    s.sendall(command.encode() + b"\n")
    out = b""
    while chunk := s.recv(65536):
        out += chunk
    return out.decode("latin1")


def without_times(line):
    """`lastchg`, `downtime` and `check_duration` of a `show stat` line."""
    fields = line.split(",")
    if len(fields) > 50:
        fields[23:25] = ["T", "T"]
        fields[38] = "T"
    return ",".join(fields)


def run(binary, config, commands):
    open("c.cfg", "w").write(config)
    p = subprocess.Popen([binary, "-f", "c.cfg"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(0.5)
    replies = []
    for command in commands:
        if p.poll() is not None:
            break
        replies.append(f"> {command}\n" + cli(command))
        time.sleep(0.05)
    if p.poll() is None:
        p.send_signal(signal.SIGUSR1)
    try:
        out = p.communicate(timeout=5)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0]
    text = out.decode("latin1") + "".join(replies) + f"exit {p.returncode}\n"
    text = re.sub(r" *\(\d+\) :", " :", text)
    text = re.sub(r".*(path to executable|started as the root user|usable CPUs).*\n", "", text)
    # Times of change count whole seconds from the start, and differ by one.
    text = re.sub(r"^(\d+ \S+ \d+ \S+ \S+ \d+ \d+ \d+ \d+) \d+", r"\1 T", text, flags=re.M)
    text = re.sub(r"check duration: \d+ms", "check duration: T", text)
    return "".join(map(without_times, text.splitlines(True)))


def compare(name, config, commands=()):
    results = [run(b, config, commands) for b in BINARIES]
    if results[0] == results[1]:
        print("same", name)
    else:
        print("=====", name)
        sys.stdout.writelines(difflib.unified_diff(results[0].splitlines(1), results[1].splitlines(1), n=1))


GLOBAL = f"global\n\tstats socket {os.getcwd()}/s.sock level admin\n\tnbthread 2\n\tlog stdout format raw local0\n"
TIMEOUTS = "\ttimeout connect 1s\n\ttimeout client 1s\n\ttimeout server 1s\n"
BASE = GLOBAL + "defaults\n\tlog global\n\tmode http\n" + TIMEOUTS

# State files.
open("noversion", "w").write("")
open("oldversion", "w").write("7\n")
open("corrupted", "w").write("1\nnot a line\n")
line = "3 other 1 a 127.0.0.1 2 0 1 1 9 1 0 0 0 0 0 0 - 1 - 0 0 - - 0\n"
# A local file's line is taken by backend id or by name, and says so when only
# one of the two fits.
open("mismatch", "w").write("1\n" + line.replace("3 other", "99 b") + "".join(
    line.replace("3 other", f"{n} other") for n in range(1, 9)))
for name, path in [("missing", "nothing"), ("empty", "noversion"), ("version", "oldversion"),
                   ("corrupted", "corrupted"), ("mismatch", "mismatch"), ("long", "x/" * 2100)]:
    server = "\tload-server-state-from-file {}\n\tserver a 127.0.0.1:1\n"
    compare("global " + name, GLOBAL.replace("global\n", f"global\n\tserver-state-file {os.getcwd()}/{path}\n")
            + "defaults\n\tlog global\n" + TIMEOUTS + "backend b\n" + server.format("global"))
    compare("local " + name, GLOBAL.replace("global\n", f"global\n\tserver-state-base {os.getcwd()}\n")
            + "defaults\n\tlog global\n" + TIMEOUTS + "backend b\n"
            + f"\tserver-state-file-name {path}\n" + server.format("local"))

mail = "\temail-alert mailers m\n\temail-alert from a@b\n\temail-alert to c@d\n"
compare("global long below a base", GLOBAL.replace("global\n", f"global\n\tserver-state-base {os.getcwd()}\n"
        f"\tserver-state-file {'x/' * 2100}\n") + "defaults\n\tlog global\n" + TIMEOUTS
        + "backend b\n\tload-server-state-from-file global\n\tserver a 127.0.0.1:1\n")

compare("mailers", BASE + "mailers m\n\tmailer a 127.0.0.1:25\nbackend b\n" + mail + "backend c\n" + mail)

# Servers added and changed at run time.
config = BASE + f"""defaults d2
\tmode tcp
{TIMEOUTS}backend b
\tserver a 127.0.0.1:1
\tserver c 127.0.0.1:1 check inter 1h
backend k
\tserver k 127.0.0.1:1 track b/c
\tserver l 127.0.0.1:1 track k/k
backend static
\tbalance static-rr
\tserver a 127.0.0.1:1
backend logb
\tmode log
\tserver a udp@127.0.0.1:1
backend t from d2
\tserver a 127.0.0.1:1
"""
added = ["static/x 127.0.0.1:1", "logb/x 127.0.0.1:1", "b/a 127.0.0.1:1", "b/y", "t/x 127.0.0.1:1 proto h1",
         "t/x 127.0.0.1:1 cookie zz"]
added += [f"b/{n} {rest}" for n, rest in enumerate(
    ["127.0.0.1:1 proto " + p for p in ("foo", "fcgi", "quic", "spop", "none", "qmux")]
    + ["quic4@127.0.0.1:1", "127.0.0.1:1 cookie zz", "127.0.0.1:1 from d", "127.0.0.1:1 id 1",
       "127.0.0.1:1 weight 300", "127.0.0.1:1 track b/none", "127.0.0.1:1 check", "127.0.0.1:1 check port 5",
       "127.0.0.1:1 agent-check", "0.0.0.0 check", "127.0.0.1:1 stick", "127.0.0.1:1 resolvers r",
       "127.0.0.1:1 init-addr last", "127.0.0.1:1 observe layer7", "127.0.0.1:1 namespace x",
       "127.0.0.1:1 check ssl", "127.0.0.1:1 sni req.hdr(", "127.0.0.1:1 healthcheck zz", "x.invalid:80",
       "localhost:80", "_x:80", "127.0.0.1:1 sigalgs x", "127.0.0.1:1 frob"], start=100)]
changed = ["ssl on", "ssl off", "ssl x", "state drain", "state maint", "state ready", "weight 0", "agent up",
           "health down", "health up", "addr 127.0.0.2 port 80", "check-port 0", "agent-port 0", "fqdn x.y"]
compare("cli", config, ["add server " + a for a in added] + ["set server b/a " + c for c in changed]
        + [f"{verb} server {name}" for name in ("b/c", "k/k") for verb in ("disable", "enable")]
        + [f"set server b/c state {s}" for s in ("drain", "maint", "drain", "ready", "maint", "ready")]
        + ["enable server b/124", "enable server b/125", "show servers state", "show stat"])

# A server added at run time which tracks: its own kind, one of the file, one without a check.
track = BASE + """backend b
\tserver c 127.0.0.1:1 check inter 1h
\tserver d 127.0.0.1:1
backend o
\toption httpchk
\thttp-check disable-on-404
\tserver e 127.0.0.1:1 check inter 1h
"""
compare("track at run time", track, ["add server b/dyn 127.0.0.1:1 check", "add server b/t1 127.0.0.1:1 track b/dyn",
        "add server b/t2 127.0.0.1:1 track dyn", "add server o/x 127.0.0.1:1 track b/dyn",
        "add server b/t3 127.0.0.1:1 track b/c", "add server b/t4 127.0.0.1:1 track b/t3",
        "add server b/t5 127.0.0.1:1 track b/d", "add server b/t6 127.0.0.1:1 track o/e",
        "add server b/t7 127.0.0.1:1 track b/t7", "add server b/t8 127.0.0.1:1 track /",
        "add server b/t9 127.0.0.1:1 track z/c", "add server b/u 127.0.0.1:1 track dyn check",
        "enable server b/t3", "disable server b/c", "del server b/t3", "del server b/t4",
        "add server b/dyn2 127.0.0.1:1", "add server b/t10 127.0.0.1:1 track b/dyn2",
        "show servers state", "show stat"])
