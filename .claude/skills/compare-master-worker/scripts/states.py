#!/usr/bin/env python3
"""Listener states and counters: `show stat` with `option socket-stats`, `show info`, `show cli sockets`, the
listeners of `show fd`, while limits are reached, frontends disabled and shut down, and a soft stop.

    states.py HAPROXY [VARIANT]        as root (its own network namespace); VARIANT: plain groups byshard
"""
import os, re, shutil, signal, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../../compare-namespaces"))
import lab

VARIANTS = {"plain": "    nbthread 2\n", "groups": "    thread-groups 2\n    nbthread 4\n",
            "byshard": "    nbthread 4\n    tune.listener.default-shards by-thread\n"}


def config(d, variant):
    return f"""global
{VARIANTS[variant]}    stats socket unix@{d}/s level admin
    stats socket unix@{d}/o level operator
    stats socket ipv4@127.0.0.1:12009 level user thread 1
    stats socket abns@states-cli mode 600
    maxconn 12
defaults
    mode http
    timeout connect 2s
    timeout client 20s
    timeout server 2s
    option socket-stats
frontend fe
    bind 127.0.0.1:12001 maxconn 1 name one id 7
    bind 127.0.0.1:12002 shards 2
    bind unix@{d}/u.sock
    http-request return status 200
frontend small
    maxconn 1
    bind 127.0.0.1:12003
    bind 127.0.0.1:12004
    http-request return status 200
frontend slow
    rate-limit sessions 1
    bind 127.0.0.1:12005
    http-request return status 200
listen both
    mode tcp
    bind 127.0.0.1:12006
    server s 127.0.0.1:12099
"""


def run(binary, variant):
    d = tempfile.mkdtemp(prefix="st")
    open(f"{d}/cfg", "w").write(config(d, variant))
    err = open(f"{d}/err", "w")
    p = subprocess.Popen([binary, "-db", "-f", f"{d}/cfg"], stdout=err, stderr=err, env={"PATH": "/usr/bin:/bin"})
    held = []
    try:
        time.sleep(0.5)
        if p.poll() is not None:
            print(open(f"{d}/err").read())
            return

        def cli(command):
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(3)
            s.connect(f"{d}/s")
            s.sendall(command.encode() + b"\n")
            data = b""
            while part := s.recv(65536):
                data += part
            s.close()
            return data.decode(errors="replace").replace(d, "D")

        def look(label):
            print("--", label)
            for line in cli("show stat").split("\n"):
                f = line.split(",")
                if len(f) > 40 and not line.startswith("#"):
                    print(f"  stat {f[0]},{f[1]} {f[17]} scur={f[4]} smax={f[5]} slim={f[6]} stot={f[7]} "
                          f"iid={f[27]} sid={f[28]} type={f[32]} econ={f[13]} ereq={f[12]} dreq={f[10]} conn={f[78] if len(f) > 78 else ''}")
            info = dict(l.split(": ", 1) for l in cli("show info").split("\n") if ": " in l)
            print("  info", {k: info.get(k) for k in ("CurrConns", "CumConns", "Maxconn", "MaxConnReached", "Jobs",
                                                     "Unstoppable Jobs", "Listeners", "Stopping", "CurrStreams")})
            queued = [(int(f[1].split(":")[1], 16), int(f[4].split(":")[1], 16))
                      for f in (l.split() for l in open("/proc/net/tcp").readlines()[1:]) if f[3] == "0A"]
            print("  queued", sorted((port, n) for port, n in queued if n))

        def connect(address, send=True):
            s = socket.socket(socket.AF_UNIX if isinstance(address, str) else socket.AF_INET)
            s.settimeout(0.4)
            try:
                s.connect(address)
                if send:
                    s.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
                    s.recv(100)
            except OSError:
                pass
            held.append(s)
            return s

        def drop():
            for s in held:
                s.close()
            held.clear()
            time.sleep(0.3)

        print("==", variant)
        print(cli("show cli sockets").strip())
        look("start")
        connect(("127.0.0.1", 12001)); look("bind maxconn reached")
        connect(("127.0.0.1", 12001)); look("and one waits")
        connect(("127.0.0.1", 12003)); look("frontend maxconn reached")
        connect(("127.0.0.1", 12004)); look("and one waits")
        for _ in range(3):
            connect(("127.0.0.1", 12005))
        look("rate limit")
        for _ in range(8):
            connect(("127.0.0.1", 12002))
        look("global maxconn")
        fds = cli("show fd")
        kinds = []
        for line in fds.split("\n"):
            if "sock_accept_iocb" in line or "l.st=" in line:
                kinds.append(re.sub(r"^ *\d+ :", "", " ".join(w for w in line.split()
                             if w.startswith(("st=", "l.st=", "l.fr=", "nm=", "ev=")))))
        print("  show fd listeners:", sorted(set(kinds)))
        drop(); time.sleep(1.2); look("all gone")
        for command in ("disable frontend fe", "show stat fe", "enable frontend fe", "shutdown frontend small"):
            print(" ", command, "->", cli(command).strip()[:80] if command != "show stat fe" else "")
        look("after shutdown of small")
        print(" ", cli("enable frontend small").strip(), "|", cli("disable frontend small").strip())
        print(" ", cli("disable frontend both").strip())
        look("both disabled")
        print(" ", cli("set maxconn frontend fe 0").strip())
        connect(("127.0.0.1", 12002)); look("maxconn 0")
        drop()
        print(" ", cli("set maxconn global 1").strip())
        connect(("127.0.0.1", 12002)); look("global 1")
        connect(("127.0.0.1", 12002)); look("global 1, more")
        drop()
    finally:
        err.flush()
        for line in open(f"{d}/err"):
            if "NOTICE" not in line and "root user" not in line:
                print("  says:", re.sub(r"\(\d+\)", "(N)", line.replace(d, "D").rstrip()))
        for s in held:
            s.close()
        p.kill()
        p.wait()
        shutil.rmtree(d, ignore_errors=True)


lab.enter()
run(os.path.abspath(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else "plain")
