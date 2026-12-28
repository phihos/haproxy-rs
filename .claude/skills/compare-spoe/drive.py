#!/usr/bin/env python3
"""Run haproxy with `filter spoe` against the scripted agent of agent.py.

  drive.py <haproxy> [case-name-prefix...]      prints a transcript per case
  diff <(drive.py $R/haproxy) <(drive.py target/debug/haproxy)

Cases are in cases.py. Times are rounded, ids which differ from run to run are
replaced. CASES_JOBS sets how many run at once (default 8).
"""
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent as agentlib
import cases as caselib

STATS = ["scur", "smax", "stot", "bin", "bout", "econ", "eresp", "wretr", "wredis", "status",
         "qcur", "qmax", "connect", "reuse", "idle_conn_cur", "used_conn_cur"]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Server:
    """Answers each request with what it was sent of the x- headers."""

    def __init__(self):
        self.events = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.delay = 0
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        data = b""
        try:
            while True:
                while b"\r\n\r\n" not in data:
                    piece = c.recv(65536)
                    if not piece:
                        return
                    data += piece
                head, data = data.split(b"\r\n\r\n", 1)
                lines = head.split(b"\r\n")
                length = 0
                for line in lines:
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":")[1])
                while len(data) < length:
                    piece = c.recv(65536)
                    if not piece:
                        return
                    data += piece
                data = data[length:]
                shown = b" ".join(l for l in lines[1:] if l.lower().startswith(b"x-"))
                self.events.append("server %s body=%d %s" % (lines[0].decode(), length, shown.decode()))
                time.sleep(self.delay)
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\nx-server: s1\r\n\r\n%s" % (len(shown), shown))
        except OSError:
            pass
        finally:
            c.close()


def client(port, step, out):
    """One connection. step: ("get"|"raw", data?, opts)."""
    kind, data, opts = step
    try:
        s = socket.create_connection(("127.0.0.1", port))
    except OSError as e:
        out.append("client error %s" % type(e).__name__)
        return
    s.settimeout(opts.get("timeout", 8))
    start = time.time()
    try:
        if kind == "get":
            data = b"GET /%s HTTP/1.1\r\nhost: a\r\nconnection: close\r\n%s\r\n" % (
                opts.get("path", "").encode(), data.encode())
        pieces = data if isinstance(data, list) else [data]
        for number, piece in enumerate(pieces):
            if number:
                time.sleep(opts.get("gap", 0.2))
            s.sendall(piece)
        if "abort" in opts:
            time.sleep(opts["abort"])
            if opts.get("reset"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
                out.append("client reset")
                return
            s.shutdown(socket.SHUT_WR)
            out.append("client shut")
        got = b""
        while True:
            piece = s.recv(65536)
            if not piece:
                break
            got += piece
        head, _, body = got.partition(b"\r\n\r\n")
        lines = head.decode("latin1").split("\r\n")
        heads = [l for l in lines[1:] if l.lower().startswith("x-")]
        out.append("client %s %s body=%r after=%s" % (lines[0], heads, body[:300], rounded(time.time() - start)))
    except OSError as e:
        out.append("client error %s" % type(e).__name__)
    finally:
        s.close()


def rounded(seconds):
    return "~%d00ms" % round(seconds * 10) if seconds >= 0.05 else "~0"


def normalise(line):
    line = re.sub(r"^(\[\w+\]\s+)\(\d+\)", r"\1(PID)", line)
    line = re.sub(r"(orker) \(\d+\)", r"\1 (PID)", line)
    line = re.sub(r"^(SPOE: \[\S+\] <\S+> sid=\d+ st=\d+) (-?\d+)",
                  lambda m: "%s %s" % (m[1], rounded(int(m[2]) / 1000)), line)
    line = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "UUID", line)
    return line


def ask(path, command):
    """What the stats socket answers: the steps `("cli", "show servers conn agents")`."""
    try:
        s = socket.socket(socket.AF_UNIX)
        s.connect(path)
        s.sendall(command.encode() + b"\n")
        got = b""
        while True:
            piece = s.recv(65536)
            if not piece:
                break
            got += piece
        s.close()
    except OSError as e:
        return "stats: %s" % e
    return got.decode()


def stats(path):
    rows = ask(path, "show stat").split("\n")
    if rows[0].startswith("stats: "):
        return rows[:1]
    names = rows[0].lstrip("# ").split(",")
    out = []
    for row in rows[1:]:
        cells = row.split(",")
        if cells[0] != "agents":
            continue
        line = dict(zip(names, cells))
        out.append("stat %s/%s %s" % (line["pxname"], line["svname"],
                   " ".join("%s=%s" % (n, line.get(n, "")) for n in STATS)))
    return out


def run(binary, name, case):
    root = tempfile.mkdtemp(prefix="spoe-")
    out = []
    script = dict(case.get("agent", {}))
    if script.get("tls"):
        script["tls"] = caselib.pem(root)
    if script.get("unix"):
        script["unix"] = os.path.join(root, "agent.sock")
    if script.get("unix"):
        case = dict(case, agent_addr="unix@" + script["unix"])
    ag = agentlib.Agent(script)
    server = Server()
    server.delay = case.get("server_delay", 0)
    fe = free_port()
    conf = caselib.config(case, fe, server.port, ag.port, root)
    for file, text in conf.items():
        with open(os.path.join(root, file), "w") as f:
            f.write(text)
    # As master and worker the step ("reload",) has a new worker take over while the old one finishes.
    proc = subprocess.Popen([binary, "-W" if case.get("master") else "-db", "-f", os.path.join(root, "haproxy.cfg")],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log, events = [], []
    reader = threading.Thread(target=lambda: log.extend(proc.stdout.read().decode("latin1").split("\n")))
    reader.start()
    try:
        deadline = time.time() + 5
        while True:
            if os.path.exists(os.path.join(root, "cli")):
                time.sleep(0.05)
                break
            if time.time() > deadline or proc.poll() is not None:
                out.append("no start")
                break
            time.sleep(0.02)
        running = []
        for step in case.get("steps", [("get", "", {})]):
            if step[0] == "sleep":
                time.sleep(step[1])
            elif step[0] == "bg":
                t = threading.Thread(target=client, args=(fe, step[1], out))
                t.start()
                running.append(t)
                time.sleep(0.05)
            elif step[0] == "many":
                seen = []
                for _ in range(step[1]):
                    client(fe, step[2], seen)
                seen = [re.sub(r" after=\S+", "", line) for line in seen]
                out.extend("%d times %s" % (seen.count(line), line) for line in sorted(set(seen)))
            elif step[0] == "cli":
                out.extend("cli " + normalise(line) for line in ask(os.path.join(root, "cli"), step[1]).split("\n") if line)
            elif step[0] == "reload":
                proc.send_signal(signal.SIGUSR2)
                time.sleep(0.4)
            elif step[0] == "resume":
                ag.resume.set()
                time.sleep(0.3)
            elif step[0] == "wait":
                for t in running:
                    t.join()
            else:
                client(fe, step, out)
        for t in running:
            t.join()
        time.sleep(case.get("settle", 0.3))
        for line in stats(os.path.join(root, "cli")):
            out.append(line)
        out.append("alive %s" % (proc.poll() is None))
        # What the agent saw while the proxy ran: what its end closes is not.
        with ag.lock:
            events = list(ag.events)
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        reader.join()
        ag.stop()
        server.sock.close()
        shutil.rmtree(root)
    if case.get("quiet"):
        server.events = []
    events = sorted(events, key=lambda e: e.split()[0]) if case.get("sort") else events
    lines = ["== " + name] + out + server.events + [normalise(e) for e in events]
    logs = [normalise(l.replace(root, "DIR")) for l in log if l and not l.startswith("[NOTICE]") and "started as the root user" not in l]
    lines += ["log " + l for l in (sorted(logs) if case.get("sort") else logs)]
    return "\n".join(lines)


def main():
    binary = os.path.abspath(sys.argv[1])
    wanted = sys.argv[2:]
    chosen = [(n, c) for n, c in caselib.CASES.items() if not wanted or any(n.startswith(w) for w in wanted)]
    with ThreadPoolExecutor(int(os.environ.get("CASES_JOBS", "8"))) as pool:
        for text in pool.map(lambda c: run(binary, *c), chosen):
            print(text, flush=True)


if __name__ == "__main__":
    main()
