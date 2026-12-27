#!/usr/bin/env python3
"""`idle-ping` of bind and server lines: scripted HTTP/2 clients and servers
which answer a PING, answer it late, wrongly or never, against the reference
haproxy and ours. Prints, for each case which differs, both time lines: frames
received with their times, how the connection ended, log lines and counters.

    python3 -B idle_ping.py CASES.py [name-substring ...]    SHOW=1: the reference only
    SAME=1: the reference against itself     J=n: cases at once (default 6)
    FULL=1: both time lines of a case which differs, not only the lines of one

CASES.py defines CASES, a list of dicts, `from idle_ping import *` gives the
helpers. A case:
  name     shown on a difference
  side     "front" (scripted client), "back" (scripted server) or "rhttp"
  defaults lines of `defaults`; bind, server: words appended to those lines
  global_  lines of `global`
  answer   what the peer does with a PING: "ack" (default), a float (ack that
           much later), None (never), "wrong" (ack with other bytes), "once"
  script   of the client: (time, what) with what bytes, "SHUT", "RESET",
           "CLOSE", "USR1" (soft stop), ("cli", command)
  clients  side back: (time, path) requests of HTTP/1 clients, each on a
           connection of its own; bytes in place of the path are sent as they are
  hold     side back: how long the server takes to answer a request
  extra    side back: (time, bytes) the server sends on its first connection
  reply    side back: function of the stream id giving (delay, bytes or "SHUT",
           "RESET", "CLOSE") in place of the answer to a request
  keep_te  side back or rhttp: compare `term_events` of the log lines too
  until    seconds after which the case ends (default 4)
Times differ by less than TOL (0.2 s) to count as equal.
"""
import difflib
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port, REF, OURS  # noqa: E402
from h2frames import PREFACE, frame, settings, field  # noqa: E402

DATA, HEADERS, PRIORITY, RST, SETTINGS, PUSH, PING, GOAWAY, WU, CONT = range(10)
ES, ACK, EH = 1, 1, 4
NAMES = "DATA HEADERS PRIORITY RST SETTINGS PUSH PING GOAWAY WU CONT".split()
TOL = float(os.environ.get("TOL", "0.2"))

FORMAT = '"%ci %ST %B %tsc %ac/%fc/%bc/%sc/%rc te=%[term_events] %{+Q}r"'


def hello():
    return PREFACE + settings()


def request(sid=1, path="/", es=True):
    block = field(":method", "GET") + field(":scheme", "http") + field(":path", path) + field(":authority", "a")
    return frame(HEADERS, EH | (ES if es else 0), sid, block)


def ping(payload=b"abcdefgh", ack=False):
    return frame(PING, ACK if ack else 0, 0, payload)


class Line:
    def __init__(self, start):
        self.start = start
        self.events = []
        self.lock = threading.Lock()

    def add(self, *what):
        with self.lock:
            self.events.append((round(time.time() - self.start, 2), " ".join(str(w) for w in what)))


class Peer:
    """One connection: reads frames, records them and answers as the case says."""

    def __init__(self, sock, line, who, case, server=False):
        self.sock, self.line, self.who, self.case, self.server = sock, line, who, case, server
        # Without this an ACK waits behind a delayed one of TCP, longer than a short idle-ping.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.lock = threading.Lock()
        self.pings = 0
        self.thread = threading.Thread(target=self.run, daemon=True)

    def send(self, data):
        try:
            with self.lock:
                self.sock.sendall(data)
        except OSError:
            pass

    def later(self, delay, data):
        timer = threading.Timer(delay, self.send, (data,))
        timer.daemon = True
        timer.start()

    def act(self, what):
        try:
            if what == "RESET":
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                self.sock.close()
            elif what == "SHUT":
                self.sock.shutdown(socket.SHUT_WR)
            elif what == "CLOSE":
                self.sock.close()
            else:
                self.send(what)
        except OSError:
            pass

    def run(self):
        buf = b""
        preface = self.server
        while True:
            try:
                got = self.sock.recv(65536)
            except ConnectionResetError:
                self.line.add(self.who, "reset")
                return
            except OSError:
                return
            if not got:
                self.line.add(self.who, "eof")
                if self.case.get("close_on_eof", True):
                    try:
                        self.sock.close()
                    except OSError:
                        pass
                return
            buf += got
            if preface:
                if len(buf) < len(PREFACE):
                    continue
                buf = buf[len(PREFACE):]
                preface = False
                if self.case.get("greet", True):
                    self.send(settings())
            while len(buf) >= 9:
                length = int.from_bytes(buf[:3], "big")
                if len(buf) < 9 + length:
                    break
                ft, flags = buf[3], buf[4]
                sid = int.from_bytes(buf[5:9], "big")
                payload, buf = buf[9:9 + length], buf[9 + length:]
                self.frame(ft, flags, sid, payload)

    def frame(self, ft, flags, sid, payload):
        name = NAMES[ft] if ft < len(NAMES) else str(ft)
        shown = payload.hex() if ft in (PING, GOAWAY, RST) else ""
        self.line.add(self.who, name, flags, sid, shown)
        if ft == SETTINGS and not flags & ACK and self.case.get("ack_settings", True):
            self.send(settings(ack=True))
        elif ft == PING and not flags & ACK:
            self.pings += 1
            answer = self.case.get("answer", "ack")
            if answer == "ack" or answer == "once" and self.pings == 1:
                self.send(ping(payload, True))
            elif answer == "wrong":
                self.send(ping(b"ZZZZZZZZ", True))
            elif isinstance(answer, float):
                self.later(answer, ping(payload, True))
        elif ft == HEADERS and self.server and "reply" in self.case:
            for delay, what in self.case["reply"](sid):
                timer = threading.Timer(delay, self.act, (what,))
                timer.daemon = True
                timer.start()
        elif ft == HEADERS and (self.server or self.case.get("side") == "gw"):
            body = frame(HEADERS, EH, sid, field(":status", "200")) + frame(DATA, ES, sid, b"ok")
            self.later(self.case.get("hold", 0), body)


CONFIG = """
global
    nbthread 1
    uid 0
    log stdout format raw daemon
    stats socket {sock} level admin
{global_}
defaults
    mode http
    log global
    log-format {format}
{defaults}
"""

DEFAULTS = "    timeout client 2s\n    timeout server 2s\n    timeout connect 1s\n"


def lines(text):
    return "".join("    " + l.strip() + "\n" for l in text.split(";") if l.strip())


def config(case, sock, ports):
    head = CONFIG.format(sock=sock, format=FORMAT, global_=lines(case.get("global_", "")),
                         defaults=case.get("base", DEFAULTS) + lines(case.get("defaults", "")))
    side = case.get("side", "front")
    if side == "front":
        return head + ("listen li\n    bind 127.0.0.1:{fe} {proto} {bind}\n"
                       "    http-request return status 200 content-type text/plain string ok\n").format(
            fe=ports[0], bind=case.get("bind", ""), proto=case.get("proto", "proto h2"))
    if side == "gw":
        return head + ("frontend front\n    bind 127.0.0.1:{fe}\n    default_backend dev\n"
                       "frontend reg\n    bind 127.0.0.1:{rev} proto h2 {bind}\n"
                       "    tcp-request session attach-srv dev/srv\n"
                       "backend dev\n    server srv rhttp@ {server}\n").format(
            fe=ports[0], rev=ports[2], bind=case.get("bind", ""), server=case.get("server", ""))
    if side == "act":
        return head + ("backend be\n    server gw 127.0.0.1:{s1} proto h2 {server}\n"
                       "frontend li\n    bind rhttp@be/gw {bind}\n"
                       "    http-request return status 200 content-type text/plain string ok\n").format(
            s1=ports[1], bind=case.get("bind", ""), server=case.get("server", ""))
    return head + ("listen li\n    bind 127.0.0.1:{fe}\n{extra}"
                   "    server s1 127.0.0.1:{s1} proto h2 {server}\n").format(
        fe=ports[0], s1=ports[1], server=case.get("server", ""), extra=lines(case.get("backend", "")))


def cli(sock, command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(sock)
    s.sendall(command.encode() + b"\n")
    out = b""
    while True:
        got = s.recv(65536)
        if not got:
            break
        out += got
    s.close()
    return out.decode(errors="replace")


def counters(sock):
    wanted = ("h2_open_conn", "h2_backend_open_conn", "h2_frontend_open", "goaway")
    out = []
    try:
        for line in cli(sock, "show stat typed").splitlines():
            parts = line.split(":")
            if len(parts) > 3 and any(w in line for w in ("h2_", "eresp", "econ", "wretr", "cli_abrt",
                                                          "srv_abrt", ".conn_tot", "req_tot", "ereq", "idle_conn",
                                                          "used_conn", "scur", "connect", "reuse")):
                value = parts[-1]
                name = parts[0]
                if value not in ("0", "") and "rate" not in name and "time" not in name:
                    out.append(name + "=" + value)
        for line in cli(sock, "show info").splitlines():
            if line.split(":")[0] in ("CurrConns", "CumConns", "CumReq", "Tasks_disabled"):
                out.append(line)
    except OSError as e:
        out.append("cli: %s" % e)
    return out


def run(binary, case):
    with tempfile.TemporaryDirectory(prefix="idleping") as tmp:
        sock = os.path.join(tmp, "cli")
        side = case.get("side", "front")
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        fe = free_port()
        rev = free_port()
        path = os.path.join(tmp, "h.cfg")
        with open(path, "w") as f:
            f.write(config(case, sock, (fe, listener.getsockname()[1], rev)))
        log = open(os.path.join(tmp, "log"), "wb")
        proxy = subprocess.Popen([binary, "-db", "-f", path], stdout=log, stderr=log)
        try:
            deadline = time.time() + 5
            while not os.path.exists(sock):
                if proxy.poll() is not None or time.time() > deadline:
                    log.flush()
                    return ["start failed: " + open(log.name, errors="replace").read().replace(tmp, "D")]
                time.sleep(0.02)
            time.sleep(0.05)
            line = Line(time.time())
            if side == "front":
                front(case, line, fe, listener, sock, proxy)
            elif side == "gw":
                gateway(case, line, fe, rev, sock, proxy)
            else:
                back(case, line, fe, listener, sock, proxy)
            stats = counters(sock) if proxy.poll() is None else ["exit %s" % proxy.poll()]
        finally:
            proxy.kill()
            proxy.wait()
            listener.close()
        log.close()
        text = open(log.name, errors="replace").read().replace(tmp, "D")
        # What the start says is the same everywhere but for process ids and paths.
        logs = sorted(re.sub(r"\(\d+\)", "(P)", l.replace(str(fe), "FE")) for l in text.splitlines()
                      if not l.startswith("[NOTICE]"))
        # Which of two connections' lines comes first is chance; each keeps its order.
        events = sorted(line.events, key=lambda e: e[1].split()[0])
        ends = [e[0] for e in events if e[1] == "end"]
        if ends:
            events = [e for e in events if e[0] < ends[0] and e[1] != "end"]
        if side != "front":
            # When the window is granted follows the reads, and the events
            # noted for HTTP/2 to a server differ with or without the setting.
            # The server's ACK of our SETTINGS may pass the request.
            events = [e for e in events if " WU " not in e[1] and " SETTINGS 1 " not in e[1]]
            if not case.get("keep_te"):
                logs = [re.sub(r" te=\{[^}]*\}", "", l) for l in logs]
        return events + ["log " + l for l in logs] + stats


def at(line, when):
    pause = line.start + when - time.time()
    if pause > 0:
        time.sleep(pause)


def act(what, sock, proxy, cli_sock, line):
    try:
        if what == "SHUT":
            sock.shutdown(socket.SHUT_WR)
        elif what == "RESET":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            sock.close()
        elif what == "CLOSE":
            sock.close()
        elif what == "USR1":
            proxy.send_signal(signal.SIGUSR1)
        elif isinstance(what, tuple):
            line.add("cli", cli(cli_sock, what[1]).strip().replace("\n", " | "))
        else:
            sock.sendall(what)
    except OSError:
        # Whether a write after the close still succeeds is chance.
        pass


def front(case, line, fe, listener, cli_sock, proxy):
    sock = socket.create_connection(("127.0.0.1", fe))
    peer = Peer(sock, line, "c", case)
    peer.thread.start()
    for when, what in case.get("script", [(0, hello())]):
        at(line, when)
        act(what, sock, proxy, cli_sock, line)
    at(line, case.get("until", 4))
    line.add("end")
    sock.close()


def gateway(case, line, fe, rev, cli_sock, proxy):
    """The proxy is the gateway of reverse HTTP: the peer connects to it, is
    turned into its server and asked the clients' requests."""
    sock = socket.create_connection(("127.0.0.1", rev))
    peer = Peer(sock, line, "a", case)
    peer.thread.start()
    peer.send(hello())
    for i, (when, path) in enumerate(case.get("clients", [(0.3, "/")])):
        at(line, when)
        client = socket.create_connection(("127.0.0.1", fe))
        client.settimeout(5)
        client.sendall(("GET %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n" % path).encode())
        try:
            line.add("x c%d" % i, client.recv(4096)[:12].decode(errors="replace"))
        except OSError as e:
            line.add("x c%d" % i, type(e).__name__)
        client.close()
    at(line, case.get("until", 4))
    line.add("end")
    sock.close()


def back(case, line, fe, listener, cli_sock, proxy):
    peers = []

    def accept():
        while True:
            try:
                sock, _ = listener.accept()
            except OSError:
                return
            peer = Peer(sock, line, "s%d" % (len(peers) + 1), case, server=True)
            peers.append(peer)
            line.add(peer.who, "accept")
            peer.thread.start()

    threading.Thread(target=accept, daemon=True).start()

    def client(when, path, number):
        at(line, when)
        try:
            sock = socket.create_connection(("127.0.0.1", fe))
            sock.settimeout(10)
            if isinstance(path, bytes):
                sock.sendall(path)
            else:
                sock.sendall(("GET %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n" % path).encode())
            got = b""
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                got += part
            line.add("x c%d" % number, got[:12].decode(errors="replace"))
            sock.close()
        except OSError as e:
            line.add("x c%d" % number, type(e).__name__)

    threads = [threading.Thread(target=client, args=(when, path, i), daemon=True)
               for i, (when, path) in enumerate(case.get("clients", [(0, "/")]))]
    for t in threads:
        t.start()
    for when, what in case.get("extra", []):
        at(line, when)
        if isinstance(what, tuple):
            what = ("cli", what[1].replace("{s1}", str(listener.getsockname()[1])))
        if isinstance(what, tuple) or what == "USR1" or not peers:
            act(what, None, proxy, cli_sock, line)
        else:
            act(what, peers[0].sock, proxy, cli_sock, line)
    at(line, case.get("until", 4))
    line.add("end")


def same(a, b):
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if isinstance(x, tuple) and isinstance(y, tuple):
            if x[1] != y[1] or abs(x[0] - y[0]) > TOL:
                return False
        elif x != y:
            return False
    return True


def show(result):
    return "\n".join("  %5.2f %s" % e if isinstance(e, tuple) else "  " + e for e in result)


def brief(first, second):
    """What only one side has, times aside where they are close."""
    def text(e):
        return e[1] if isinstance(e, tuple) else e

    matcher = difflib.SequenceMatcher(a=[text(e) for e in first], b=[text(e) for e in second], autojunk=False)
    out = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for x, y in zip(first[i1:i2], second[j1:j2]):
                if isinstance(x, tuple) and abs(x[0] - y[0]) > TOL:
                    out.append("  time %s: %.2f, ours %.2f" % (x[1], x[0], y[0]))
            continue
        out += ["  - " + show([e]).strip() for e in first[i1:i2]]
        out += ["  + " + show([e]).strip() for e in second[j1:j2]]
    return out


def main():
    scope = {}
    exec(compile(open(sys.argv[1]).read(), sys.argv[1], "exec"), scope)
    cases = [c for c in scope["CASES"] if not sys.argv[2:] or any(n in c["name"] for n in sys.argv[2:])]
    other = REF if os.environ.get("SAME") else os.environ.get("OURS", OURS)

    def one(case):
        first = run(REF, case)
        if os.environ.get("SHOW"):
            return case, first, None
        return case, first, run(other, case)

    differ = []
    with ThreadPoolExecutor(int(os.environ.get("J", "6"))) as pool:
        for case, first, second in pool.map(one, cases):
            if os.environ.get("SHOW"):
                print("==", case["name"])
                print(show(first))
            elif not same(first, second):
                differ.append(case["name"])
                print("== DIFF", case["name"])
                if os.environ.get("FULL"):
                    print(" reference:\n" + show(first))
                    print(" ours:\n" + show(second))
                else:
                    print("\n".join(brief(first, second)))
    if not os.environ.get("SHOW"):
        print("%d cases, %d differ: %s" % (len(cases), len(differ), " ".join(differ)))
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
