#!/usr/bin/env python3
"""What the rules which run within the accept do, and what is counted when: `tcp-request connection` and
`session` rules with each of their actions, PROXY protocol headers which are slow, broken or absent, and
connections which stay, leave at once and come again.

    accept_rules.py BINARY [name-part...]

Prints per case what each client saw, the log, the table and the counters of the frontend, without ports
and times; one thread, so two runs of one binary agree. Run it for the reference and ours and diff.
"""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

FIELDS = "scur smax stot dreq dresp ereq econ status rate rate_max req_tot conn_tot conn_rate conn_rate_max dcon dses".split()


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Client:
    def __init__(self, p, src="127.0.0.1"):
        self.got = b""
        self.end = None
        try:
            self.s = socket.create_connection(("127.0.0.1", p), 3, (src, 0))
        except OSError as e:
            self.s, self.end = None, type(e).__name__

    def send(self, data):
        if self.s and data:
            try:
                self.s.sendall(data)
            except OSError as e:
                self.end = type(e).__name__

    def read(self, wait=0.15):
        if not self.s or self.end:
            return
        self.s.settimeout(wait)
        try:
            while True:
                data = self.s.recv(4096)
                if not data:
                    self.end = "closed"
                    return
                self.got += data
        except socket.timeout:
            pass
        except OSError as e:
            self.end = type(e).__name__

    def show(self):
        head = self.got.split(b"\r\n", 1)[0]
        body = self.got.split(b"\r\n\r\n", 1)[-1] if b"\r\n\r\n" in self.got else b""
        return f"{head.decode('latin1')} [{body.decode('latin1')}] {self.end or 'open'}"

    def close(self):
        if self.s:
            self.s.close()


GET = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n"
TABLE = "stick-table type ip size 100 expire 1h store conn_cur,conn_cnt,conn_rate(10s),sess_cnt,sess_rate(10s),gpc0,http_req_cnt"
ANSWER = 'http-request return status 200 content-type text/plain lf-string "%[src] %[sc0_conn_cur] %[fe_conn] %[sc0_get_gpc0]"'
SHORT = "timeout client 700ms"

# name: (lines of the frontend, extra of the bind line, steps). A step is (send, source, leave at once).
HOLD = [(GET, "127.0.0.1", False)] * 4
MIXED = HOLD[:3] + [(GET, "127.0.0.2", False), (GET, "127.0.0.1", True), (GET, "127.0.0.1", False)]
CASES = {
    "conn-reject-cur": (["tcp-request connection track-sc0 src", "tcp-request connection reject if { sc0_conn_cur gt 2 }"], "", MIXED),
    "conn-reject-src": (["tcp-request connection track-sc0 src", "tcp-request connection reject if { src_conn_cur gt 2 }"], "", MIXED),
    "conn-reject-rate": (["tcp-request connection track-sc0 src", "tcp-request connection reject if { sc0_conn_rate gt 3 }"], "", MIXED),
    "sess-reject-cur": (["tcp-request connection track-sc0 src", "tcp-request session reject if { sc0_conn_cur gt 2 }"], "", MIXED),
    "sess-track": (["tcp-request session track-sc0 src", "tcp-request session reject if { sc0_conn_cur gt 2 }"], "", MIXED),
    "conn-reject-fe": (["tcp-request connection track-sc0 src", "tcp-request connection reject if { fe_conn gt 2 }"], "", MIXED),
    "conn-accept": (["tcp-request connection track-sc0 src", "tcp-request connection accept if { src 127.0.0.1 }", "tcp-request connection reject"], "", MIXED),
    "sess-accept": (["tcp-request connection track-sc0 src", "tcp-request session accept if { src 127.0.0.1 }", "tcp-request session reject"], "", MIXED),
    "sc-inc": (["tcp-request connection track-sc0 src", "tcp-request connection sc-inc-gpc0(0)", "tcp-request session sc-inc-gpc0(0)", "tcp-request session reject if { sc0_get_gpc0 gt 6 }"], "", MIXED),
    "set-src": (["tcp-request connection set-src ipv4(9.9.9.9) if { src 127.0.0.2 }", "tcp-request connection track-sc0 src", "tcp-request session set-src-port int(7)"], "", MIXED),
    "silent-conn": (["tcp-request connection track-sc0 src", "tcp-request connection silent-drop if { sc0_conn_cur gt 2 }"], "", MIXED),
    "silent-sess": (["tcp-request connection track-sc0 src", "tcp-request session silent-drop if { sc0_conn_cur gt 2 }"], "", MIXED),
    "set-var": (["tcp-request connection set-var(sess.a) fe_conn", "tcp-request session set-var(sess.b) fe_conn", ANSWER.replace("%[src] ", "%[var(sess.a)] %[var(sess.b)] ")], "", MIXED),
    "maxconn-fe": (["maxconn 2", "tcp-request connection track-sc0 src"], "", HOLD),
    "maxconn-line": (["tcp-request connection track-sc0 src"], "maxconn 2", HOLD),
    "maxconn-backlog": (["maxconn 2", "backlog 1"], "", HOLD),
    "capture": (["declare capture request len 32", "tcp-request connection track-sc0 src", "tcp-request content capture src len 32", "log-format \"%ci %ST %tsc %hr %fc %sc\""], "", MIXED),
}
V1 = b"PROXY TCP4 1.2.3.4 5.6.7.8 11 22\r\n"
PROXY_STEPS = {
    "whole": [V1 + GET],
    "split": [V1[:4], V1[4:9], V1[9:] + GET],
    "bytes": [bytes([b]) for b in V1] + [GET],
    "slow": [V1[:10]],
    "nothing": [],
    "broken": [b"PROXY TCP4 nonsense\r\n" + GET],
    "plain": [GET],
    "half-closed": [V1[:10], None],
    "closed": [None],
    "unknown": [b"PROXY UNKNOWN\r\n" + GET],
}
EXPECT = {
    "accept-proxy": ([], "accept-proxy"),
    "expect-proxy": (["tcp-request connection expect-proxy layer4 if { src 127.0.0.1 }"], ""),
    "proxy-rules": (["tcp-request connection track-sc0 src", "tcp-request session reject if { src 1.2.3.4 }"], "accept-proxy"),
}


def cli(path, command):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)
        s.sendall(command.encode() + b"\n")
        out = b""
        while data := s.recv(65536):
            out += data
    return out.decode()


def run(binary, tmp, name, lines, bind, drive):
    p, path = port(), tmp + "/cli"
    body = "".join(f"  {line}\n" for line in lines)
    if not any("http-request return" in line for line in lines):
        body += f"  {ANSWER}\n"
    if "log-format" not in body:
        body += '  log-format "%ci %ST %tsc %B"\n'
    with open(tmp + "/c.cfg", "w") as f:
        f.write(
            f"global\n  nbthread 1\n  stats socket {path} level admin\n  log stdout format raw daemon\n"
            f"defaults\n  mode http\n  log global\n  {SHORT}\n  timeout server 2s\n"
            f"frontend f\n  bind 127.0.0.1:{p} {bind}\n  {TABLE}\n{body}"
        )
    with open(tmp + "/log", "wb") as log:
        proxy = subprocess.Popen([binary, "-db", "-f", tmp + "/c.cfg"], stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(100):
                if os.path.exists(path):
                    break
                time.sleep(0.02)
            time.sleep(0.1)
            print(f"== {name}")
            drive(p)
            time.sleep(0.2)
            print("table:", re.sub(r"0x[0-9a-f]+: |exp=\d+ |use=\d+ ", "", "; ".join(cli(path, "show table f").split("\n")[1:]).strip("; ")))
            rows = cli(path, "show stat").split("\n")
            names = rows[0].lstrip("# ").split(",")
            for row in rows[1:]:
                v = dict(zip(names, row.split(",")))
                if v.get("pxname") == "f":
                    print("stat:", v["svname"], " ".join(f"{k}={v[k]}" for k in FIELDS if v.get(k)))
            info = dict(x.split(": ", 1) for x in cli(path, "show info").split("\n") if ": " in x)
            print("info:", " ".join(f"{k}={info.get(k)}" for k in ("CurrConns", "CumConns", "CumReq", "MaxConnRate", "MaxSessRate")))
        finally:
            proxy.kill()
            proxy.wait()
            os.path.exists(path) and os.unlink(path)
    with open(tmp + "/log", errors="replace") as log:
        for line in log:
            line = re.sub(r":\d{2,5}\b|\[\d\d/\w+/[\d:. ]+\]|0x[0-9a-f]+|\(\d+\)", "_", line.rstrip())
            if line and not any(w in line for w in ("Loading success", "path to executable", "root user", "version is ")):
                print("log:", line.replace(tmp, "TMP"))


def held(steps):
    def drive(p):
        clients = []
        for data, src, leaves in steps:
            c = Client(p, src)
            c.send(data)
            c.read()
            print("client:", c.show())
            if leaves:
                c.close()
                time.sleep(0.1)
            else:
                clients.append(c)
        # The first leaves: what waited for room gets it.
        if clients:
            clients[0].close()
        time.sleep(0.15)
        for c in clients[1:]:
            c.read(0.05)
            print("later:", c.show())
        for c in clients:
            c.close()

    return drive


def pieces(parts):
    def drive(p):
        c = Client(p)
        for part in parts:
            if part is None:
                try:
                    c.s.shutdown(socket.SHUT_WR)
                except OSError as e:
                    print("shutdown:", type(e).__name__)
            else:
                c.send(part)
            time.sleep(0.01)
        c.read(1.5)
        print("client:", c.show())
        c.close()

    return drive


def main():
    binary = os.path.abspath(sys.argv[1])
    wanted = sys.argv[2:]
    tmp = tempfile.mkdtemp(prefix="accept-rules-")
    try:
        cases = [(n, lines, bind, held(steps)) for n, (lines, bind, steps) in CASES.items()]
        cases += [
            (f"{n}-{k}", lines, bind, pieces(parts))
            for n, (lines, bind) in EXPECT.items()
            for k, parts in PROXY_STEPS.items()
        ]
        for name, lines, bind, drive in cases:
            if not wanted or any(w in name for w in wanted):
                run(binary, tmp, name, lines, bind, drive)
                sys.stdout.flush()
    finally:
        shutil.rmtree(tmp)


if __name__ == "__main__":
    main()
