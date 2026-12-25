#!/usr/bin/env python3
"""Server events as Lua scripts see them: both proxies run events.lua, which dumps what every subscription is
called with, while a server goes down and up and the CLI changes servers. Prints the differences.

    python3 -B events.py <reference haproxy> <our haproxy>

The order of the lines and every field must be the same; `duration` is masked. A check which falls between two
commands gives one line more on one side: run again. The script's `print` is silent under `-q`.
"""
import difflib, os, re, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = """global
    # Handlers and checks on one thread: otherwise their lines come in either order.
    nbthread 1
    tune.lua.bool-sample-conversion normal
    stats socket @SOCK@ level admin
    lua-load @LUA@
defaults
    mode tcp
    timeout client 1s
    timeout server 1s
    timeout connect 1s
listen li
    bind :20960
backend be
    default-server inter 1s downinter 200ms rise 1 fall 1 fastinter 200ms
    server s1 127.0.0.1:20961 check
    server s2 127.0.0.1:20962
    server s3 127.0.0.1:20962 disabled
    server s4 127.0.0.1:20962 track be/s1
    server s5 127.0.0.1:20963 check slowstart 1s
"""


def run(binary, directory):
    sock = os.path.join(directory, "cli.sock")
    conf = os.path.join(directory, "events.cfg")
    with open(conf, "w") as f:
        f.write(CONFIG.replace("@SOCK@", sock).replace("@LUA@", os.path.join(HERE, "events.lua")))
    said = []
    listening = []

    def listen(port):
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(100)
        listening.append(s)
        def loop():
            while True:
                try: c, _ = s.accept()
                except OSError: return
                c.close()
        threading.Thread(target=loop, daemon=True).start()
        return s
    def cli(cmd):
        c = socket.socket(socket.AF_UNIX); c.connect(sock); c.sendall(cmd.encode() + b"\n"); r = b""
        while True:
            d = c.recv(4096)
            if not d: break
            r += d
        said.append("$ %s -> %s" % (cmd, r.decode().strip()))

    out = os.path.join(directory, "out.log")
    p = subprocess.Popen(["timeout", "20", binary, "-f", conf], stdout=open(out, "w"), stderr=subprocess.STDOUT)
    try:
        time.sleep(0.7)
        a = listen(20963)
        srv = listen(20961); time.sleep(0.7)
        srv.shutdown(socket.SHUT_RDWR); srv.close(); time.sleep(0.7)
        srv = listen(20961); time.sleep(2.2)
        for cmd in ["disable server be/s2", "enable server be/s2", "set server be/s2 state drain", "set server be/s2 state maint", "set server be/s2 state ready",
                    "set server be/s1 health down", "set server be/s1 health up", "disable server be/s1", "enable server be/s1",
                    "set weight be/s2 0", "set server be/s2 addr 127.0.0.2 port 20970", "enable server be/s3", "disable server be/s3",
                    "add server be/n1 127.0.0.1:20962", "enable server be/n1", "disable server be/n1", "del server be/n1",
                    "add server be/n2 127.0.0.1:20962", "set server be/n2 name n9", "del server be/n9"]:
            cli(cmd); time.sleep(0.15)
        time.sleep(0.3)
    finally:
        p.terminate()
        p.wait()
        for s in listening:
            # A listener which a thread waits on is closed only once it is shut down.
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()
    lines = []
    for line in open(out).read().splitlines():
        if not re.search("NOTICE|started as the root", line):
            line = re.sub(r" ?\([0-9]+\)", "", line)
            lines.append(re.sub(r"duration: [0-9]+ms", "duration", line))
    return lines + said


with tempfile.TemporaryDirectory(prefix="events-") as top:
    results = []
    for name, binary in zip(("ref", "ours"), sys.argv[1:3]):
        os.mkdir(os.path.join(top, name))
        results.append(run(os.path.abspath(binary), os.path.join(top, name)))
    difference = list(difflib.unified_diff(*results, "ref", "ours", lineterm=""))
    print("\n".join(difference) if difference else "same: %d lines" % len(results[0]))
    sys.exit(bool(difference))
