#!/usr/bin/env python3
"""SIGTTOU/SIGTTIN, `disable`/`enable frontend`, listeners which cannot come back, with a soft stop and `maxconn`.

    pause.py HAPROXY [CASE...]        as root (its own network and mount namespace)

For every step: what the kernel holds (/proc/net), what a new client gets, what became of clients which were waiting,
the listeners' states, the counters and what the process says. Compare the outputs of two binaries.
"""
import os, re, shutil, signal, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../../compare-namespaces"))
import lab
sys.path.insert(0, HERE)

PORTS = {"tcp": 12001, "tcp2": 12002, "lim": 12004, "stats": 12009, "peers": 12010, "logtcp": 12012}


def config(d, extra=""):
    return f"""global
    stats socket unix@{d}/s level admin
    stats socket ipv4@127.0.0.1:12009 level user
    nbthread 2
    log 127.0.0.1:12097 local0
{extra}
defaults
    mode http
    log global
    timeout connect 2s
    timeout client 20s
    timeout server 2s
    option socket-stats
frontend fe
    bind 127.0.0.1:12001
    bind 127.0.0.1:12002 name second
    bind unix@{d}/u.sock
    bind abns@pause-abns
    bind abnsz@pause-abnsz
    bind fd@100
    http-request return status 200
frontend small
    maxconn 1
    bind 127.0.0.1:12004
    bind unix@{d}/small.sock
    http-request return status 200
frontend q
    bind quic4@127.0.0.1:12008 ssl crt {d}/crt.pem alpn h3
    bind 127.0.0.1:12005 ssl crt {d}/crt.pem
    http-request return status 200
peers p
    bind 127.0.0.1:12010
    server {socket.gethostname()}
    server other 127.0.0.1:12099
    table t type ip size 10
log-forward lf
    dgram-bind 127.0.0.1:12011
    dgram-bind unix@{d}/dg.sock
    dgram-bind abns@pause-dg
    bind 127.0.0.1:12012
    log 127.0.0.1:12098 local0
"""


def proc_net():
    out = []
    for line in open("/proc/thread-self/net/tcp").read().split("\n")[1:]:
        f = line.split()
        if f and f[3] in ("0A", "07"):
            out.append(f"tcp {int(f[1].split(':')[1], 16)} st={f[3]} queued={int(f[4].split(':')[1], 16)}")
    for line in open("/proc/thread-self/net/udp").read().split("\n")[1:]:
        f = line.split()
        if f:
            port, peer = int(f[1].split(":")[1], 16), int(f[2].split(":")[1], 16)
            if 12000 < port < 12050:
                out.append(f"udp {port} st={f[3]} connected={peer} queued={'some' if int(f[4].split(':')[1], 16) else 0}")
    for line in open("/proc/thread-self/net/unix").read().split("\n")[1:]:
        f = line.split()
        if len(f) > 7 and (f[5] == "01" and int(f[3], 16) & 0x10000 or f[4] == "0002"):
            name = re.sub(r"\.\d+\.tmp$", ".N.tmp", re.sub(r"/tmp/ps\w+/", "D/", f[7])).rstrip("@")
            if "D/" in name or "pause" in name:
                out.append(f"unix{'-dgram' if f[4] == '0002' else ''} {name}")
    return sorted(out)


class Run:
    def __init__(self, binary, extra=""):
        self.d = tempfile.mkdtemp(prefix="ps")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=a",
                        "-keyout", f"{self.d}/key", "-out", f"{self.d}/c"], check=True, capture_output=True)
        open(f"{self.d}/crt.pem", "w").write(open(f"{self.d}/c").read() + open(f"{self.d}/key").read())
        self.parent = socket.socket()
        self.parent.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.parent.bind(("127.0.0.1", 12013))
        self.parent.listen(100)
        os.dup2(self.parent.fileno(), 100)
        self.logs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.logs.bind(("127.0.0.1", 12097))
        self.forwarded = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.forwarded.bind(("127.0.0.1", 12098))
        for s in (self.logs, self.forwarded):
            s.setblocking(False)
        open(f"{self.d}/cfg", "w").write(config(self.d, extra))
        self.err = open(f"{self.d}/err", "w")
        self.p = subprocess.Popen([binary, "-db", "-f", f"{self.d}/cfg"], stdout=self.err, stderr=self.err,
                                  pass_fds=(100,), env={"PATH": "/usr/bin:/bin"})
        self.read = 0
        self.cli_socket = None
        time.sleep(0.4)
        # A CLI connection of its own, which stays when nothing accepts.
        self.cli_socket = socket.socket(socket.AF_UNIX)
        self.cli_socket.settimeout(3)
        self.cli_socket.connect(f"{self.d}/s")
        self.cli_socket.sendall(b"prompt\n")
        time.sleep(0.05)
        self.cli_socket.recv(100)
        self.waiting = {}

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        self.cli_socket.close()
        os.close(100)
        for s in (self.parent, self.logs, self.forwarded):
            s.close()
        for s in self.waiting.values():
            s.close()
        shutil.rmtree(self.d, ignore_errors=True)

    def clean(self, text):
        text = text.replace(self.d, "D").replace(str(self.p.pid), "PID")
        return re.sub(r"\(\d+\)", "(N)", text)

    def said(self):
        time.sleep(0.15)
        text = open(f"{self.d}/err").read()
        new, self.read = text[self.read:], len(text)
        for line in self.clean(new).split("\n"):
            if line and "NOTICE" not in line and "root user" not in line:
                print("   says:", line)
        for name, s in (("log", self.logs), ("forwarded", self.forwarded)):
            while True:
                try:
                    line = s.recv(4096)
                except OSError:
                    break
                line = re.sub(r"^<(\d+)>.*?haproxy\[\d+\]: ", r"<\1> ", self.clean(line.decode(errors="replace")))
                if "/" not in line[:60] or "Paus" in line or "Resum" in line:
                    print(f"   {name}:", re.sub(r"<(\d+)>\w+ +\d+ [\d:]+ \S+ ", r"<\1> ", line.strip())[:200])

    def cli(self, command):
        try:
            self.cli_socket.sendall(command.encode() + b"\n")
            time.sleep(0.1)
            data = self.cli_socket.recv(1 << 20)
            if not data:
                return "closed"
            return self.clean(data.decode(errors="replace")).strip().removesuffix(">").strip()
        except OSError as e:
            return type(e).__name__

    def connect(self, name, request=True):
        """Opens a connection, sends a request, and keeps it: what came at once."""
        if name in PORTS:
            family, address = socket.AF_INET, ("127.0.0.1", PORTS[name])
        elif name == "fd":
            family, address = socket.AF_INET, ("127.0.0.1", 12013)
        elif name.startswith("abnsz"):
            family, address = socket.AF_UNIX, b"\0pause-abnsz"
        elif name == "abns":
            family, address = socket.AF_UNIX, b"\0pause-abns".ljust(108, b"\0")
        else:
            family, address = socket.AF_UNIX, f"{self.d}/{name}.sock"
        s = socket.socket(family)
        s.settimeout(0.5)
        try:
            s.connect(address)
            if request:
                if name == "stats":
                    s.sendall(b"show env NOTHING\n")
                else:
                    s.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
        except OSError as e:
            s.close()
            return None, type(e).__name__
        return s, self.answer(s)

    def answer(self, s):
        s.settimeout(0.3)
        try:
            data = s.recv(100)
        except socket.timeout:
            return "waits"
        except OSError as e:
            return type(e).__name__
        return data.split(b"\r\n")[0].decode(errors="replace") if data else "closed"

    def look(self, names=("tcp", "tcp2", "u", "abns", "abnsz", "fd", "lim", "small", "stats", "peers", "logtcp")):
        for line in proc_net():
            print("   net:", self.clean(line))
        for name in names:
            s, r = self.connect(name)
            print(f"   new {name}: {r}")
            if s and r == "waits" and name not in ("peers", "logtcp"):
                self.waiting[f"{name}{len(self.waiting)}"] = s
            elif s:
                s.close()
        time.sleep(0.2)
        self.states()

    def states(self):
        text = self.cli("show stat")
        for line in text.split("\n"):
            f = line.split(",")
            if len(f) > 17 and not line.startswith("#"):
                print(f"   stat: {f[0]},{f[1]} {f[17]} scur={f[4]} smax={f[5]} stot={f[7]}")

    def dgrams(self):
        for address in (("127.0.0.1", 12011), f"{self.d}/dg.sock", b"\0pause-dg".ljust(108, b"\0")):
            s = socket.socket(socket.AF_INET if isinstance(address, tuple) else socket.AF_UNIX, socket.SOCK_DGRAM)
            label = address[1] if isinstance(address, tuple) else "unix" if isinstance(address, str) else "abns"
            s.settimeout(0.3)
            try:
                s.sendto(f"<13>Jan  1 00:00:00 h t: to {label} at {self.step}\n".encode(), address)
                print(f"   dgram {label}: sent")
            except OSError as e:
                print(f"   dgram {label}: {type(e).__name__}")
            s.close()

    def waited(self):
        for name, s in list(self.waiting.items()):
            r = self.answer(s)
            print(f"   waiting {re.sub('[0-9]+$', '', name)}: {r}")
            if r != "waits":
                s.close()
                del self.waiting[name]

    def do(self, step, datagrams=True):
        self.step = step
        print(f"-- {step}")
        if step == "SIGTTOU":
            os.kill(self.p.pid, signal.SIGTTOU)
        elif step == "SIGTTIN":
            os.kill(self.p.pid, signal.SIGTTIN)
        elif step == "SIGUSR1":
            os.kill(self.p.pid, signal.SIGUSR1)
        elif step != "look":
            print("   cli:", self.cli(step)[:600])
        time.sleep(0.15)
        self.waited()
        if datagrams:
            self.dgrams()
        self.said()
        if self.p.poll() is not None:
            print("   ended", self.p.returncode)


def intruder(address, family=socket.AF_INET, kind=socket.SOCK_STREAM):
    s = socket.socket(family, kind)
    try:
        if family == socket.AF_INET:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(address)
        s.listen(1)
        print("   intruder: took", "an abstract name" if family == socket.AF_UNIX else address[1])
        return s
    except OSError as e:
        print("   intruder:", type(e).__name__, e.errno)
        s.close()


def case_signals(run):
    run.do("look"); run.look()
    run.do("SIGTTOU"); run.look()
    run.do("SIGTTOU")
    run.do("show cli sockets", False)
    run.do("SIGTTIN"); run.waited(); run.look(); run.said()
    run.do("SIGTTIN")
    run.do("SIGTTOU"); run.do("SIGTTIN"); run.look()


def case_disable(run):
    for name in ("fe", "small", "q"):
        run.do(f"disable frontend {name}", False)
    run.do("disable frontend fe", False)
    run.do("disable frontend p", False)
    run.do("disable frontend lf", False)
    run.do("disable frontend GLOBAL", False)
    run.look()
    run.do("show cli sockets")
    for name in ("fe", "small", "q", "p", "lf", "GLOBAL", "fe"):
        run.do(f"enable frontend {name}", False)
    run.waited()
    run.look()


def case_taken(run):
    for how in ("SIGTTOU", "disable frontend fe"):
        run.do(how)
        held = [intruder(("127.0.0.1", 12001)), intruder(b"\0pause-abnsz", socket.AF_UNIX)]
        run.do("SIGTTIN" if how == "SIGTTOU" else "enable frontend fe")
        run.look(("tcp", "tcp2", "u", "abns", "abnsz", "fd"))
        for s in held:
            if s:
                s.close()
        run.do("SIGTTIN" if how == "SIGTTOU" else "enable frontend fe")
        run.look(("tcp", "tcp2", "u", "abns", "abnsz", "fd"))


def case_full(run):
    held, r = run.connect("lim")
    print("   held:", r)
    second, r = run.connect("lim")
    print("   second:", r)
    third, r = run.connect("small")
    print("   third:", r)
    run.waiting.update({"second1": second, "third2": third})
    run.states()
    run.do("SIGTTOU")
    held.close()
    time.sleep(0.2)
    run.waited(); run.states()
    run.do("SIGTTIN")
    run.waited(); run.states()
    held, r = run.connect("lim")
    print("   held:", r)
    run.do("disable frontend small")
    run.do("enable frontend small")
    run.waited(); run.states()
    held.close()
    time.sleep(0.2)
    run.waited(); run.states()


def case_full_stop(run):
    held, r = run.connect("lim")
    print("   held:", r)
    second, r = run.connect("lim")
    print("   second:", r)
    third, r = run.connect("small")
    print("   third:", r)
    run.waiting.update({"second1": second, "third2": third})
    run.states()
    run.do("SIGUSR1")
    run.waited(); run.look()
    held.close()
    time.sleep(0.3)
    run.waited()


def stops(first, second):
    def case(run):
        held, r = run.connect("tcp")
        print("   held:", r)
        run.do(first); run.do(second)
        if run.p.poll() is None:
            run.look()
            run.do("SIGTTIN"); run.look(("tcp", "u", "abns", "stats"))
            run.do("SIGTTOU"); run.look(("tcp", "u", "abns", "stats"))
        held.close()
        time.sleep(0.5)
        print("   ended:", run.p.poll())
        run.said()
    return case


CASES = {"signals": case_signals, "disable": case_disable, "taken": case_taken, "full": case_full, "full_stop": case_full_stop,
         "paused_then_stop": stops("SIGTTOU", "SIGUSR1"), "stop_then_paused": stops("SIGUSR1", "SIGTTOU"),
         "disabled_then_stop": stops("disable frontend fe", "SIGUSR1"),
         "grace": stops("SIGUSR1", "SIGTTOU"), "grace_resume": stops("SIGUSR1", "disable frontend fe")}


def main():
    lab.enter()
    binary = os.path.abspath(sys.argv[1])
    for name, case in CASES.items():
        if len(sys.argv) > 2 and name not in sys.argv[2:]:
            continue
        print("=====", name, flush=True)
        run = Run(binary, "    grace 2s\n    hard-stop-after 4s\n" if name.startswith("grace") else "")
        try:
            case(run)
        finally:
            run.close()


main()
