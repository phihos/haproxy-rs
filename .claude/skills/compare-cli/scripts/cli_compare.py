#!/usr/bin/env python3
"""Sends the same bytes to the stats sockets of the reference and of ours, after
the same traffic, and shows what differs.

    python3 -B cli_compare.py <reference dir> <our haproxy> [-k word] [-v]

A case is a name and steps (CASES below). Each binary runs each group of cases
in a fresh process. Pids, dates, times and timings are masked, and what
`help` lists is cut to the commands we have."""

import functools
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from ssl_cases import SSL_CONFIG, files, steps as ssl_steps

CONFIG = """
global
    stats socket {dir}/adm.sock level admin
    stats socket {dir}/op.sock
    stats socket {dir}/usr.sock level user severity-output number
    stats timeout 3s
    tune.bufsize {bufsize}

defaults
    mode http
    timeout client 3s
    timeout server 3s
    timeout connect 500ms

frontend fe
    bind 127.0.0.1:{fe}
    http-request deny if {{ path /deny }}
    http-request redirect location /x if {{ path /redir }}
    default_backend be

backend be
    balance roundrobin
    server s1 127.0.0.1:{s1}
    server s2 127.0.0.1:{s2} backup
    server s3 127.0.0.1:1 disabled weight 5

listen li
    bind 127.0.0.1:{li}
    option socket-stats
    server x 127.0.0.1:{s1}
"""


# The `dynamic` group's own: a default proxy for each refusal of `add backend`.
DYNAMIC_CONFIG = """
global
    stats socket {dir}/adm.sock level admin
    stats socket {dir}/op.sock
    stats socket {dir}/usr.sock level user severity-output number
    tune.bufsize {bufsize}

defaults d1
    mode http
    timeout client 3s
    timeout server 3s
    timeout connect 500ms

listen li
    bind 127.0.0.1:{li}
    guid taken
    server x 127.0.0.1:{s1}

frontend fe
    bind 127.0.0.1:{fe}
    default_backend li

defaults nomode
    timeout client 3s
    timeout server 3s
    timeout connect 500ms

defaults logm
    mode log

defaults dshare
    mode http
    http-request set-header a b

frontend fes from dshare
    bind unix@{dir}/fes.sock

defaults dconn
    mode http
    tcp-request connection accept

defaults dfilt
    mode http
    filter-config bwlim-in id b limit 1k

defaults dhash
    mode http
    balance hash nofetch

# No server can be added to what these make.
defaults dstatic
    mode http
    balance static-rr

defaults dhashres
    mode http
    balance hash res.hdr(x)

defaults dl6
    mode http
    balance hash req.len

defaults duid
    mode http
    unique-id-format %[res.hdr(x)]
    unique-id-header x

defaults dmail
    mode http
    email-alert mailers nomail
    email-alert from a@b
    email-alert to a@b
"""

# The `tcp` group's own: one section per way a `mode tcp` connection can go.
TCP_CONFIG = """
global
    stats socket {dir}/adm.sock level admin
    stats socket {dir}/op.sock
    stats socket {dir}/usr.sock level user severity-output number
    tune.bufsize {bufsize}

defaults
    mode tcp
    timeout client 3s
    timeout server 3s
    timeout connect 500ms

frontend fe
    bind 127.0.0.1:{fe}
    default_backend be

backend be
    server s1 127.0.0.1:{s1}

listen creject
    bind 127.0.0.1:{creject}
    tcp-request connection reject
    server x 127.0.0.1:{s1}

listen sreject
    bind 127.0.0.1:{sreject}
    tcp-request session reject
    server x 127.0.0.1:{s1}

listen cdrop
    bind 127.0.0.1:{cdrop}
    tcp-request connection silent-drop
    server x 127.0.0.1:{s1}

listen content
    bind 127.0.0.1:{content}
    tcp-request inspect-delay 200ms
    tcp-request content reject if {{ req.payload(0,1) -m str x }}
    tcp-request content silent-drop if {{ req.payload(0,1) -m str y }}
    tcp-request content accept
    server x 127.0.0.1:{s1}

listen response
    bind 127.0.0.1:{response}
    tcp-response inspect-delay 1s
    tcp-response content reject if {{ res.len gt 0 }}
    server x 127.0.0.1:{s1}

listen dead
    bind 127.0.0.1:{dead}
    retries 2
    server x 127.0.0.1:1

listen none
    bind 127.0.0.1:{none}

listen header
    bind 127.0.0.1:{header} accept-proxy
    server x 127.0.0.1:{s1} send-proxy

listen waiting
    bind 127.0.0.1:{waiting}
    timeout client 300ms
    tcp-request inspect-delay 1s
    tcp-request content accept if {{ req.len ge 100 }}
    server x 127.0.0.1:{s1}

listen idle
    bind 127.0.0.1:{idle}
    timeout client 300ms
    server x 127.0.0.1:{s1}

listen silent
    bind 127.0.0.1:{silent}
    timeout server 300ms
    server x 127.0.0.1:{s1}

listen reset
    bind 127.0.0.1:{reset}
    server x 127.0.0.1:{rst}

listen upgrade
    bind 127.0.0.1:{upgrade}
    tcp-request inspect-delay 1s
    tcp-request content switch-mode http if HTTP
    default_backend web

listen hreject
    mode http
    bind 127.0.0.1:{hreject}
    tcp-request content reject
    server x 127.0.0.1:{s1}

listen hresponse
    mode http
    bind 127.0.0.1:{hresponse}
    tcp-response inspect-delay 1s
    tcp-response content reject if {{ status 200 }}
    server x 127.0.0.1:{s1}

backend web
    mode http
    server s1 127.0.0.1:{s1}
"""
# The `maps` groups' own: maps and ACLs of every kind of name and matching, and
# rules which change them and say what they find.
MAPS_CONFIG = """
global
    stats socket {dir}/adm.sock level admin
    stats socket {dir}/op.sock
    stats socket {dir}/usr.sock level user severity-output number
    tune.bufsize {bufsize}

defaults
    mode http
    timeout client 3s
    timeout server 3s
    timeout connect 500ms

frontend fe
    bind 127.0.0.1:{fe}
    acl one path -f {dir}/a.acl
    acl beg path_beg -f {dir}/a.acl
    acl ins path -i -f virt@ins
    acl net url_param(ip) -m ip 10.0.0.0/8 ::1
    acl num url_param(n) -m int 3:5 ge 100
    acl byid path -u 2 /by/id
    acl known path -m found -f virt@found
    acl flag url_param(n) -m bool -f virt@flag
    acl verb method GET HEAD
    acl both path -M -f {dir}/b.map
    http-request add-acl({dir}/a.acl) %[url_param(add)] if {{ url_param(add) -m found }}
    http-request del-acl({dir}/a.acl) %[url_param(del)] if {{ url_param(del) -m found }}
    http-request set-map({dir}/a.map) %[url_param(k)] %[url_param(v)] if {{ url_param(k) -m found }}
    http-request del-map({dir}/a.map) %[url_param(unk)] if {{ url_param(unk) -m found }}
    http-request set-map(virt@int) %[url_param(ik)] %[url_param(iv)] if {{ url_param(ik) -m found }}
    http-request set-var(txn.s) url_param(q),map({dir}/a.map,none)
    http-request set-var(txn.b) url_param(q),map_beg({dir}/a.map,none)
    http-request set-var(txn.i) url_param(q),map_str_int(virt@int,-1)
    http-request set-var(txn.p) url_param(q),map_ip({dir}/ip.map,none)
    http-request set-var(txn.r) url_param(q),map_reg(virt@reg,none)
    http-request set-var(txn.e) url_param(q),map_end(virt@end,none)
    http-request return status 200 hdr x-m "%[var(txn.s)]/%[var(txn.b)]/%[var(txn.i)]/%[var(txn.p)]/%[var(txn.r)]/%[var(txn.e)]" hdr x-one yes if one
    http-request return status 201 hdr x-m "%[var(txn.s)]/%[var(txn.b)]/%[var(txn.i)]/%[var(txn.p)]/%[var(txn.r)]/%[var(txn.e)]"
"""
MAPS_FILES = {
    "a.acl": "/x\n/y y\n/x\n",
    "a.map": "# c\nk1 v1\nk2  v 2  \nk1 dup\n",
    "b.map": "/b bee\n",
    "ip.map": "10.0.0.0/8 ten\n::1 six\n10.0.0.0/255.0.255.0 odd\n192.168.1.1 host\n",
}

TCP_PORTS = "creject sreject cdrop content response dead none header waiting idle silent reset upgrade hreject hresponse".split()


def resetting():
    """A server which answers the first bytes with a few of its own and then
    resets."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(50)

    def loop():
        while True:
            c, _ = s.accept()
            c.recv(100)
            c.sendall(b"some")
            time.sleep(0.1)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def free_ports(count):
    sockets = [socket.socket() for _ in range(count)]
    for s in sockets:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


def serve(sock, name):
    """A server which answers every request head with `ok`, its name in `srv`,
    and keeps the connection."""

    def handle(c):
        data = b""
        try:
            while True:
                more = c.recv(65536)
                if not more:
                    break
                data += more
                while b"\r\n\r\n" in data:
                    head, data = data.split(b"\r\n\r\n", 1)
                    if head.startswith(b"GET /hold "):
                        time.sleep(1.5)
                    c.sendall(b"HTTP/1.1 200 OK\r\nsrv: %s\r\nContent-Length: 2\r\n\r\nok" % name)
        except OSError:
            pass
        c.close()

    while True:
        c, _ = sock.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def backend(name=b"s1"):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(500)
    threading.Thread(target=serve, args=(s, name), daemon=True).start()
    return s.getsockname()[1]


class Run:
    def __init__(self, binary, ports, bufsize, config=CONFIG):
        self.dir = tempfile.mkdtemp(prefix="clic")
        self.ports = ports
        for name, content in MAPS_FILES.items():
            with open(f"{self.dir}/{name}", "w") as f:
                f.write(content)
        if "crt-base {dir}" in config:
            for name, content in files().items():
                os.makedirs(os.path.dirname(f"{self.dir}/{name}"), exist_ok=True)
                with open(f"{self.dir}/{name}", "w") as f:
                    f.write(content)
        config = config.format(dir=self.dir, bufsize=bufsize, **ports)
        with open(self.dir + "/a.cfg", "w") as f:
            f.write(config)
        self.log = open(self.dir + "/log", "w+b")
        self.process = subprocess.Popen(
            [binary, "-f", self.dir + "/a.cfg", "-db"], stdout=self.log, stderr=self.log
        )
        for _ in range(200):
            if os.path.exists(self.dir + "/adm.sock"):
                try:
                    self.talk("adm", [b"\n"])
                    break
                except OSError:
                    pass
            time.sleep(0.02)
        self.seen = self.log.seek(0, 2)
        self.kept = {}

    def connect(self, who):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(8)
        s.connect(f"{self.dir}/{who}.sock")
        return s

    def talk(self, who, pieces, shut=True, pause=0.05):
        s = self.connect(who)
        out = b""
        try:
            for piece in pieces:
                s.sendall(piece)
                if len(pieces) > 1:
                    time.sleep(pause)
            if shut:
                s.shutdown(socket.SHUT_WR)
            while True:
                more = s.recv(65536)
                if not more:
                    break
                out += more
        except OSError as e:
            out += b"<%s>" % type(e).__name__.encode()
        s.close()
        return out

    def http(self, port, requests):
        """One connection to `port`, the raw requests one after the other."""
        out = []
        s = socket.socket()
        s.settimeout(5)
        try:
            s.connect(("127.0.0.1", self.ports[port]))
        except OSError as e:
            return type(e).__name__.encode()
        for request in requests:
            data = b""
            try:
                s.sendall(request)
                while b"\r\n\r\n" not in data:
                    more = s.recv(65536)
                    if not more:
                        break
                    data += more
            except OSError as e:
                data += type(e).__name__.encode()
            out.append(data.split(b"\r\n", 1)[0])
        s.close()
        # Until the connection is gone on both sides, which `smax` sees.
        time.sleep(0.3)
        return b"\n".join(out)

    def raw(self, port, steps):
        """One connection to `port`: bytes are sent, "shut" half-closes,
        "reset" aborts, a number is a pause; then everything is read."""
        out = b""
        s = socket.socket()
        s.settimeout(2)
        try:
            s.connect(("127.0.0.1", self.ports[port]))
            for step in steps:
                if step == "shut":
                    s.shutdown(socket.SHUT_WR)
                elif step == "reset":
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
                    break
                elif isinstance(step, float):
                    time.sleep(step)
                else:
                    s.sendall(step)
            else:
                while True:
                    more = s.recv(65536)
                    if not more:
                        break
                    out += more
        except OSError as e:
            out += b"<%s>" % type(e).__name__.encode()
        s.close()
        time.sleep(0.3)
        # What a PROXY line says of the ports differs, and a reset for an end.
        out = re.sub(rb"\d{4,5}", b"N", out).replace(b"<ConnectionResetError>", b"")
        return out.split(b"\r\n")[0]

    def keep(self, name, port, path):
        """A request on the connection `name`, opened when first used: the
        status, the `connection: close` and server of the answer, and whether
        the connection goes on."""
        s = self.kept.get(name)
        data = b""
        try:
            if s is None:
                s = self.kept[name] = socket.create_connection(("127.0.0.1", self.ports[port]), 5)
            s.sendall(b"GET %s HTTP/1.1\r\nhost: a\r\n\r\n" % path.encode())
            while b"\r\n\r\n" not in data:
                more = s.recv(65536)
                if not more:
                    break
                data += more
        except OSError as e:
            data += type(e).__name__.encode()
        out = [data.split(b"\r\n", 1)[0].decode("latin1") or "closed"]
        out += [l for l in data.decode("latin1").lower().split("\r\n") if l.startswith(("connection:", "srv:", "x-"))]
        if s is not None:
            if select.select([s], [], [], 0.2)[0]:
                try:
                    ended = not s.recv(1, socket.MSG_PEEK)
                except OSError:
                    ended = True
            else:
                ended = False
            out.append("closed" if ended else "open")
            if ended:
                s.close()
                del self.kept[name]
        return "\n".join(out)

    def said(self):
        """The warnings and alerts since the last call."""
        time.sleep(0.02)
        self.log.seek(self.seen)
        data = self.log.read()
        self.seen = self.log.tell()
        return re.sub(rb"\(\d+\)", b"(PID)", data)

    def stop(self):
        self.process.terminate()
        try:
            self.process.wait(5)
        except subprocess.TimeoutExpired:
            self.process.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


GET = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"
TRAFFIC = [
    ("http", "fe", [GET]),
    ("http", "fe", [GET, GET]),
    ("http", "li", [GET]),
    ("http", "fe", [b"GET /deny HTTP/1.1\r\nhost: a\r\n\r\n"]),
    ("http", "fe", [b"GET /redir HTTP/1.1\r\nhost: a\r\n\r\n"]),
    ("http", "fe", [b"GET / HTTP/1.1\r\nbad header\x01: x\r\n\r\n"]),
]


def raw(port, *steps):
    return ("raw", port, steps)


def cli(text, who="adm", **options):
    pieces = text if isinstance(text, list) else [text]
    return ("cli", who, [p.encode() if isinstance(p, str) else p for p in pieces], options)


def byref(listing, at, text):
    """Sends `text` with `{}` replaced by what names the entry `at` of the
    answer to `listing`."""
    return ("byref", listing.encode(), at, text)


def get(path):
    """One request on a connection of its own, for what the rules say of it."""
    return keep("m" + path, "fe", path)


def keep(name, port="fe", path="/"):
    return ("keep", name, port, path)


def choices(*names):
    """One request on each of these connections, in turn."""
    return [keep(name) for name in names * 2]


# name -> steps. A step is cli(...), ("http", "fe"|"li", [requests]),
# keep(connection), or ("said",) for what the process has said on its standard error.
CASES = {
    "lines": [
        cli("\n"),
        cli(";;\n"),
        cli("echo a\\;b;echo c\\\\ d\n"),
        cli("echo a\\\nb\n"),
        cli("echo a\0echo b\n"),
        cli("echo x"),
        cli("echo a  b   c;echo\n"),
        cli("show cli level\r\n"),
        cli("show cli level;\n"),
        cli("quit\nshow cli level\n"),
        cli("show cli level;quit;show cli level\n"),
        cli("echo" + " a" * 63 + "\n"),
        cli("echo" + " a" * 64 + "\n"),
        cli("echo" + " a" * 63 + "  \n"),
        cli(["echo sp", "lit\n"]),
        cli("echo first\necho second\n"),
    ],
    "prompt": [
        cli("prompt\nshow cli level\n\nfoo\n"),
        cli("prompt\r\nshow cli level\r\nquit\r\n"),
        cli("prompt\nshow cli level;show cli level\n"),
        cli("prompt i\nshow cli level;show cli level\nshow cli level\n"),
        cli("prompt p;echo a\necho b\n"),
        cli("prompt n\necho b\n"),
        cli("prompt\nprompt\necho b\n"),
        cli("prompt timed\n\n"),
        cli("prompt help\n"),
        cli("prompt xx\n"),
        cli("prompt\necho a\necho b"),
        cli(["prompt\n", "echo a\n", "echo b;echo c\n", "quit\n"]),
        cli("set severity-output number\nshow cli level\n"),
    ],
    "payload": [
        cli("echo <<EOF\nl1\nEOF\n"),
        cli("<<EOF\n"),
        cli("prompt\necho <<\nl1\n\nshow cli level\n"),
        cli("prompt\necho <<EOF\nl1\nl2\nEOF\necho z\n"),
        cli(["prompt\necho <<EOF\n", "l1\n", "l", "2\nEOF\n"]),
        cli(["echo <<E\n", "x" * 100 + "\n", "E\n"]),
        cli("echo <<" + "P" * 65 + "\n"),
        cli("prompt\necho <<" + "P" * 64 + "\nx\n" + "P" * 64 + "\n"),
        cli("add map virt@none <<\nk v\n\n"),
    ],
    "limits": [
        cli("echo " + "a" * 17000 + "\n"),
        cli("a" * 17000),
        cli("echo " + "a" * (16384 - 6) + "\n"),
        cli("echo " + "a" * (16384 - 5) + "\n"),
        cli("echo hi\necho " + "a" * 17000 + "\n"),
        cli("prompt\necho " + "a" * 17000 + "\n"),
        cli("echo <<E\n" + ("x" * 1000 + "\n") * 100 + "E\n"),
        cli("echo <<E\n" + "x" * 40000 + "\nE\n"),
        cli("echo <<E\n" + ("x" * 1000 + "\n") * 200 + "E\n"),
    ],
    "unknown": [
        cli("help\n"),
        cli("foo\n"),
        cli("show\n"),
        cli("show cli\n"),
        cli("help quit;help prompt\n"),
        cli("help set maxconn\n"),
        cli("help show cli\n"),
        cli("show stats\n"),
        cli("set server\n"),
    ],
    "levels": [
        cli("show cli level\n", "adm"),
        cli("show cli level\n", "op"),
        cli("show cli level\n", "usr"),
        cli("operator;show cli level;user;show cli level;operator;show cli level\n"),
        cli("user;show env;set maxconn global 1;set server be/s1 state maint\n"),
        cli("operator;set maxconn global 1;clear counters;clear counters all;user;clear counters\n"),
        cli("expert-mode\nexpert-mode on\n"),
        cli("expert-mode;expert-mode on;expert-mode;experimental-mode on;experimental-mode;user;expert-mode\n"),
        cli("operator -;echo a;user -;echo b\n"),
        cli("set maxconn global 5;add acl x y;add map x y z;set rate-limit sessions global 1\n", "op"),
        cli("foo;show env nope;show cli level\n", "usr"),
        cli("set severity-output number;foo\n"),
        cli("set severity-output string;show env NOPE;show cli level;set severity-output none;show cli level\n"),
        cli("set severity-output;set severity-output foo;set severity-output none x\n"),
        cli("set severity-output string -;show version\n"),
    ],
    "general": [
        cli("show version\n"),
        cli("echo" + " a" * 70 + "\n"),
        cli("show env HAPROXY_LOCALPEER;show env NOPE;show env HAPROXY_LOC\n"),
        cli("show cli sockets\n"),
        cli("show anon;set anon on 5;show anon;set anon off;show anon\n"),
        cli("set anon on 0;set anon off x;set anon global-key 5;set anon global-key x\n"),
        cli("show anon\n", "usr"),
        cli("set timeout;set timeout cli;set timeout cli 0;set timeout cli x;set timeout foo 1;set timeout cli 3\n"),
    ],
    "settings": [
        cli("set maxconn global;set maxconn global 100000000\n"),
        cli("set maxconn global 1234;show info\n", keep="Maxconn"),
        cli("set maxconn global 0;show info\n", keep="Maxconn"),
        cli("set maxconn frontend;set maxconn frontend nosuch 1;set maxconn frontend fe;set maxconn frontend fe -1;set maxconn frontend be 1\n"),
        cli("set maxconn frontend fe 12;set maxconn server be/s1 3\n"),
        cli("show stat\n", columns="pxname,svname,slim"),
        cli("set maxconn server be;set maxconn server be/x;set maxconn server be/s1;set maxconn server be/s1 x;set maxconn server be/s1 1x;set maxconn server nob/s1 3\n"),
        cli("set rate-limit;set rate-limit connections global;set rate-limit connections global -1;set rate-limit connections x 1\n"),
        cli("set rate-limit connections global 100;set rate-limit sessions global 50;set rate-limit ssl-sessions global 7;set rate-limit http-compression global 2;show info\n", keep="Limit|RateLim"),
    ],
    "servers": TRAFFIC[:2] + [
        cli("set server be;set server be/;set server /s1;set server x/s1;set server be/x;set server be/s1\n"),
        cli("set server be/s1 foo;set server be/s1 state foo;set server be/s1 weight;set server be/s1 weight x;set server be/s1 weight 257;set server be/s1 weight -1;set server be/s1 weight -1%;set server be/s1 weight 1x\n"),
        cli("set server be/s1 health foo;set server be/s1 agent up;set server be/s1 agent-addr;set server be/s1 agent-port 1;set server be/s1 agent-send x;set server be/s1 check-port 1;set server be/s1 check-addr;set server be/s1 fqdn;set server be/s1 fqdn a;set server be/s1 name;set server be/s1 ssl on\n"),
        cli("get weight;get weight be;get weight x/y;get weight be/y;get weight be/s3;get weight #3/#1\n"),
        cli("set weight;set weight be/s1;set weight be/s1 50%;get weight be/s1;set weight be/s1 5;get weight be/s1;enable server;disable server be\n"),
        ("said",),
        cli("set server be/s1 state maint\n"),
        cli("set server be/s1 state maint\n"),
        cli("show stat\n", columns="pxname,svname,status,weight,act,bck,chkdown"),
        cli("set server be/s1 state drain\n"),
        cli("set server be/s1 state ready\n"),
        cli("set server be/s2 state maint\n"),
        ("said",),
        cli("set server be/s1 state maint\n"),
        ("said",),
        cli("show stat\n", columns="pxname,svname,status,weight,act,bck,chkdown"),
        ("http", "fe", [GET]),
        cli("set server be/s2 state ready;set server be/s1 state ready\n"),
        cli("set server be/s1 state drain;set server be/s1 state maint;set server be/s1 state drain\n"),
        cli("set server be/s1 health down;set server be/s1 state ready;set server be/s1 health down;set server be/s1 state maint;set server be/s1 state ready\n"),
        cli("set server be/s1 health down;set server be/s1 health up;set server be/s1 health stopping\n"),
        cli("show stat be 4 -1\n", columns="svname,status,weight,act,bck"),
        ("http", "fe", [GET]),
        cli("set server be/s1 health up;disable server be/s3;enable server be/s3;set server be/s3 state maint\n"),
        ("said",),
        cli("set server be/s1 addr\n"),
        cli("set server be/s1 addr x\n"),
        cli("set server be/s1 addr 127.0.0.1\n"),
        cli("set server be/s1 addr 127.0.0.2 port x\n"),
        cli("set server be/s1 addr 127.0.0.2 port 80\n"),
        cli("set server be/s1 addr ::1\n"),
        cli("set server be/s1 addr 127.0.0.1 port +1\n"),
        cli("set server be/s1 addr 127.0.0.1 port -1\n"),
        cli("show stat\n", columns="pxname,svname,addr"),
    ],
    "choices": [
        *choices("a", "b", "c"),
        cli("set server be/s2 state ready;set server be/s1 weight 3\n"),
        *choices("a", "d"),
        cli("set server be/s1 state drain\n"),
        *choices("a", "b"),
        cli("set server be/s1 state ready;enable server be/s3\n"),
        *choices("a", "c"),
        cli("set server be/s1 state maint;set server be/s3 state maint\n"),
        *choices("b", "e"),
    ],
    # A stopped proxy keeps no connection, a paused one does.
    "kept": [
        keep("a"), keep("b"), keep("c", "li"),
        cli("disable frontend fe\n"),
        keep("a"), keep("b"),
        cli("enable frontend fe\n"),
        keep("d"),
        cli("shutdown frontend fe\n"),
        keep("a"), keep("b"), keep("d"), keep("c", "li"),
        cli("shutdown frontend li\n"),
        keep("c", "li"),
    ],
    "frontends": [
        cli("disable frontend;disable frontend x;enable frontend;enable frontend fe;shutdown frontend;shutdown frontend nosuch;disable frontend be\n"),
        ("said",),
        cli("disable frontend fe\n"),
        ("http", "fe", [GET]),
        cli("show stat fe 1 -1\n", columns="pxname,status"),
        cli("disable frontend fe\n"),
        cli("enable frontend fe\n"),
        ("http", "fe", [GET]),
        cli("disable frontend li;show stat li 8 -1\n", columns="svname,status"),
        cli("enable frontend li\n"),
        ("http", "li", [GET]),
        ("said",),
        cli("shutdown frontend fe\n"),
        ("http", "fe", [GET]),
        cli("disable frontend fe;enable frontend fe;shutdown frontend fe\n"),
        cli("show stat\n", columns="pxname,svname,status"),
        ("said",),
    ],
    "stat": TRAFFIC + [
        cli("show stat\n"),
        cli("show stat\n", "usr"),
        cli("user;show stat\n"),
        cli("show stat typed\n"),
        cli("show stat desc typed\n"),
        cli("show stat json\n"),
        cli("show stat no-maint up\n"),
        cli("show stat fe -1 -1\n"),
        cli("show stat li 8 -1\n"),
        cli("show stat li 8 1\n"),
        cli("show stat li 8 9 typed\n"),
        cli("show stat be 4 2 json\n"),
        cli("show stat 3 6 -1\n"),
        cli("show stat -1 2 -1\n"),
        cli("show stat #2 1 -1\n"),
        cli("show stat x;show stat 1 2;show stat nosuch 1 1;show stat 0 1 1\n"),
        cli("show stat domain;show stat domain x;show stat domain proxy be 2 -1\n"),
    ],
    "info": TRAFFIC + [
        cli("show info\n"),
        cli("show info typed\n"),
        cli("show info desc\n"),
        cli("show info json\n"),
        cli("show info typed desc float\n"),
        cli("show info float\n"),
        cli("show schema json\n"),
    ],
    "clear": TRAFFIC + [
        cli("clear counters\n"),
        cli("show stat\n", columns="pxname,svname,stot,smax,rate_max,req_tot"),
        cli("clear counters server;clear counters server be;clear counters server be/x;clear counters server x/y\n"),
        cli("clear counters server be/s1 x\n"),
        cli("show stat\n", columns="pxname,svname,stot,lbtot"),
        cli("clear counters all\n"),
        cli("show stat\n"),
        ("http", "fe", [GET]),
        cli("show stat\n", columns="pxname,svname,stot,bin,bout,req_tot"),
    ],
}

REQUEST = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"
TCP_TRAFFIC = [
    raw("fe", REQUEST, 0.2, "shut"),
    raw("fe", REQUEST, 0.2, REQUEST, 0.2, "shut"),
    raw("fe", REQUEST, 0.2, "reset"),
    raw("creject", b"a"),
    raw("sreject", b"a"),
    raw("cdrop"),
    raw("content", b"xx"),
    raw("content", b"yy"),
    raw("content", REQUEST, 0.3, "shut"),
    raw("response", REQUEST),
    raw("dead", b"a"),
    raw("none", b"a"),
    raw("header", b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n" + REQUEST, 0.2, "shut"),
    raw("header", b"GET nothing\r\n"),
    raw("waiting", b"abc"),
    raw("waiting", b"abc", 0.1, "reset"),
    raw("idle", REQUEST),
    raw("silent", b"abc"),
    raw("reset", b"abc"),
    raw("upgrade", REQUEST, 0.2, "shut"),
    raw("hreject", REQUEST),
    raw("hresponse", REQUEST),
]
CASES["tcp"] = TCP_TRAFFIC + [
    cli("show stat\n"),
    cli("show info\n"),
    cli("disable frontend fe\n"),
    raw("fe", REQUEST, 0.2, "shut"),
    cli("show stat fe 1 -1\n", columns="pxname,status"),
    cli("enable frontend fe\n"),
    raw("fe", REQUEST, 0.2, "shut"),
    cli("shutdown frontend fe\n"),
    raw("fe", REQUEST, 0.2, "shut"),
    cli("show stat fe 1 -1\n", columns="pxname,status"),
]

# What depends on the moment or on the machine.
VOLATILE_INFO = (
    "Pid|Uptime|Uptime_sec|uptime|PoolAlloc_MB|PoolUsed_MB|PoolAlloc_bytes|PoolUsed_bytes|"
    "Tasks|Run_queue|Idle_pct|TotalBytesOut|BytesOutRate|Start_time_sec|BootTime_ms|Worker_id|"
    "ConnRate|SessRate|MaxConnRate|MaxSessRate|PatternsAdded"
)
VOLATILE_COLUMNS = set(
    "lastchg lastsess qtime ctime rtime ttime qtime_max ctime_max rtime_max ttime_max "
    "rate rate_max req_rate req_rate_max conn_rate conn_rate_max".split()
)

M, A = "{dir}/a.map", "{dir}/a.acl"


def all_of(*texts):
    return [cli(t + "\n") for t in texts]


LOOK = [
    get("/x?q=k1"),
    get("/y?q=k2"),
    get("/?q=10.1.2.3"),
    get("/?q=%3a%3a1&n=4&ip=10.1.1.1"),
]

# `get var` and `set var`, and what `debug dev log` sends.
# `wait` with every end it has: expired, interrupted by the client's end unless `-u`, done.
CASES["wait"] = [
    ("hold",),
    cli("wait 1ms srv-removable be/s1\n"),
    cli("disable server be/s1\n"),
    ("waiting", b"wait -u 10s srv-removable be/s1\n"),
    cli("kill unintr\n"),
    ("waited",),
    cli("wait 200ms srv-removable be/s1\n", shut=False),
    cli("wait 5s srv-removable be/s1\n"),
    cli("wait -u 200ms srv-removable be/s1\n"),
    cli("wait 5s srv-removable be/s1\n", shut=False),
    cli("wait 200ms\n", shut=False),
]

CASES["vars"] = [
    cli("get var;get var proc.a;get var sess.a;get var x;set var proc.a int(1)\n"),
    cli("experimental-mode on -;set var;set var proc.a;set var x int(1);set var sess.x int(1);set var proc. int(1)\n"),
    cli("experimental-mode on -;set var proc.a-b int(1);set var proc.n nothing(1);set var proc.n foo str(1);set var proc.n expr path\n"),
    cli("experimental-mode on -;set var proc.a int(5);set var proc.b expr str(a),sha1;set var proc.c fmt x-%[var(proc.a)]-%ft/%B/%rt\n"),
    cli("get var proc.a;get var proc.b;get var proc.c\n"),
    cli("experimental-mode on -;set var proc.a,ifexists int(3);set var proc.d,ifexists int(3);set var proc.a,iflt int(1);set var proc.a,foo int(1)\n"),
    cli("get var proc.a;get var proc.d\n"),
    cli("experimental-mode on -;set var proc.e nbsrv(no);set var proc.e fmt %[table_cnt(no)]%[nbsrv(x)];set var proc.e fmt %[fe_name]\n"),
    cli("experimental-mode on -;set var proc.e nbsrv(be);set var proc.f str(a),map(/etc/hostname)\n"),
    cli("get var proc.e;get var proc.f\n"),
    cli("get var proc.a\n", "usr"),
    cli("show info\n", keep="Cum|Tainted|DebugCommands"),
    cli("expert-mode on -;debug dev log hello  world\n"),
    cli("debug dev log x\n"),
    ("said",),
]

CASES["profiling"] = [
    cli("show profiling status;set profiling;set profiling x;set profiling tasks;set profiling tasks on x\n"),
    cli("set profiling tasks on;show profiling status;set profiling tasks off;show profiling status\n"),
    cli("set profiling tasks auto;show profiling status;set profiling memory on;show profiling x\n"),
    cli("show profiling memory;show profiling status memory;show profiling 3 status\n"),
]

CASES["hardening"] = [
    cli("show http-hardening;show http-hardening trusted;show http-hardening untrusted;show http-hardening basic-web\n"),
    cli("show http-hardening x;set http-hardening;set http-hardening x all on;set http-hardening trusted nope on\n"),
    cli("set http-hardening trusted reject-lowercase-meth on;set http-hardening trusted delete on;set http-hardening trusted all yes;set http-hardening trusted 40 on\n"),
    cli("set http-hardening trusted 2 on;set http-hardening trusted all-delete on;set http-hardening trusted 0 on;set http-hardening trusted 2x off\n"),
    cli("show http-hardening trusted\n"),
    ("http", "fe", [GET, b"get / HTTP/1.1\r\nHost: a\r\n\r\n"]),
    cli("set http-hardening trusted all off;show http-hardening trusted\n"),
    ("http", "fe", [b"get / HTTP/1.1\r\nHost: a\r\n\r\n"]),
]

CASES["sessions"] = [
    cli("show sess help\n"),
    cli("show sess 0x1;show sess zz;show sess 5 all;show sess older;show sess older x;show sess older 999999999999\n"),
    cli("show sess server;show sess server be;show sess server nope/s1;show sess server be/nope\n"),
    cli("show sess backend;show sess backend nope;show sess frontend nope;show sess frontend fe backend be\n"),
    cli("show sess susp;show sess all susp;show sess older 100\n"),
    cli("shutdown session;shutdown session zz;shutdown session 0x123;kill;kill x;kill unintr;kill unintr x\n"),
]

CASES["engine"] = [
    cli("show dev x;show pools x;show pools match;show fd x;show fd -z;show fd 9/\n"),
    cli("show activity -2;show activity 999\n", "op"),
    cli("show activity;show activity 999;show fd;show fd x\n", "usr"),
    cli("show fd 99999\n", "op"),
]

# The refusals and answers of `debug dev` and `debug counters`; what ends or
# blocks a process is in debug_deaths.py.
EXPERT = "expert-mode on;debug dev "
CASES["debug"] = [cli(EXPERT + rest + "\n") for rest in [
    "hex", "hex 0", "hex abc", "hex 1", "hex 1 40", "hex 0x10 3", "hex 0x1234 3000", "hex -5 7",
    "sym", "stream", "stream bogus", "stream wake", "stream txn.f", "task", "task 1x", "task 1",
    "task -1", "sched", "sched foo", "sched task", "sched tasklet bogus", "sched task count 2",
    "sched task count=1 inter=zz", "write", "write 200", "write 16384", "write -1", "close",
    "close -1", "close 100000000", "close 999", "close 0", "tkill 9", "tkill -1", "tkill 0 28",
    "delay 5", "loop 10 isolated", "hash a b", "warn", "check", "check", "deadlock 0",
]] + [cli(who + "debug dev " + rest + "\n") for rest in ["hex", "task", "bug", "exit", "fd", "warn"]
      for who in ("", "operator;", "operator;expert-mode on;")] + [cli(line + "\n") for line in [
    "debug dev hash foo", "user;debug dev hash foo", "set anon on 5;debug dev hash foo",
    "user;debug dev write 3", "debug counters", "debug counters cnt", "debug counters zzz",
    "debug counters reset", "debug counters", "user;debug counters",
    "operator;debug counters reset", "operator;debug counters on", "user;show libs",
    "help debug", "expert-mode on;help debug dev", "debug dev nothing",
    "expert-mode on;debug dev nothing", "show lib",
]]

CASES["lists"] = [
    cli("show backend;show defaults;show default-server;show default-server be;show default-server x\n"),
]

CASES["maps"] = [
    *all_of("show map", "show acl", f"show map {M}", f"show acl {A}", "show acl #2", "show acl #", "show map file@" + M,
            "show acl opt@" + A, "show map #2", "show acl #0", "show map #999", "show map #x", "show map nope",
            "show map @0 " + M, "show map @7 " + M, "show map @x " + M, "show map @1"),
    cli("help show map\n"),
    cli("help add\n"),
    cli("help set\n"),
    cli("show\n"),
    *LOOK,
    *all_of(f"get map {M} k1", f"get map {M} k2", f"get map {M} nope", "get map {dir}/ip.map 10.9.9.9",
            "get map {dir}/ip.map ::1", "get map {dir}/ip.map ::ffff:10.0.0.7", "get map {dir}/ip.map abc",
            f"get acl {A} /x", f"get acl {A} /x/y", "get acl virt@ins /A", "get acl #2 /by/id",
            "get acl virt@found /q", "get acl virt@flag 1", "get acl virt@flag 0", "get acl virt@flag zz",
            "get acl {dir}/b.map /b", "get map {dir}/b.map /b", f"get map", "get acl x", "get acl nope x"),
    *[cli(f"get acl #{i} GET\n") for i in range(3, 12)],
    *[cli(f"get acl #{i} 4\n") for i in range(3, 12)],
    *all_of(f"add map {M} k3 v3", f"add map {M} k1 third", f"add acl {A} /new", f"add acl {A} /new",
            f"add acl {A} /two words", f"add map {A} /keyed val", "add acl {dir}/a.map k", "add acl {dir}/b.map k",
            "add acl virt@ins /MiXed", "add acl virt@flag 1", "add map virt@int a 1", "add map virt@int b zz",
            "add map virt@int b 007", "add map virt@int c -0x", "add map {dir}/ip.map zz 1", "add map {dir}/ip.map 1.2.3.4/33 x",
            "add map {dir}/ip.map localhost x", "add map virt@reg ^/a(.*) hit", "add map virt@end .php php",
            "add map", f"add map {M}", f"add map {M} k", "add acl", f"add acl {A}", "add map nope a b", "add acl nope a",
            "show map", "show acl"),
    *all_of(f"show map {M}", f"show acl {A}", "show map virt@int", "show map virt@reg", "show acl virt@ins",
            "get map virt@int a", "get map virt@int b", "get map virt@reg /abc", "get map virt@end /i.php",
            "get acl virt@ins /mixed", f"get acl {A} /two"),
    cli(f"add map {M} <<\np1 a b  \np2\t\tc\np3 \np4\n\n"),
    cli(f"add map {M} <<END\n x\n\nEND\n"),
    cli(f"add acl {A} <<\n/p1\n/p2 x\n\n"),
    cli(f"add acl {A} x <<\n/p1\n/p2 x\n\n"),
    cli(f"add acl {A} x <<END\n/p3\n\n /p4\nEND\n"),
    cli("add map virt@int <<\nm1 1\nm2 zz\nm3 3\n\n"),
    cli(f"add map {M} <<\n\n"),
    *all_of(f"show map {M}", f"show acl {A}", "show map virt@int", "show map", "show acl"),
    *all_of(f"set map {M} k1 new value", f"set map {M} k2 new", f"set map {M} nope v", "set map virt@int a zz",
            "set map virt@int a 12", "set map virt@int nope zz", "set map {dir}/ip.map 10.0.0.0/8 TEN",
            f"set map {A} /x val", "set map virt@ins /mixed v", f"set map {M} k", "set map", "set map nope a b",
            "set map #2 /by/id v", "set acl virt@ins /a b"),
    *all_of(f"show map {M}", f"show acl {A}", "show map virt@int", "show acl #2", "show map"),
    byref(f"show map {M}\n", 1, "set map {dir}/a.map {} by-reference\n"),
    byref(f"show map {M}\n", 2, "del map {dir}/a.map {}\n"),
    byref(f"show map {M}\n", 0, "del map virt@int {}\n"),
    byref(f"show map {M}\n", 0, "set map virt@int {} 5\n"),
    byref(f"show acl {A}\n", 0, "del acl {dir}/a.acl {}\n"),
    byref("show map virt@int\n", 0, "set map virt@int {} zz\n"),
    *all_of(f"del map {M} #0x1", f"del map {M} #0x", f"del map {M} #0x12g", f"set map {M} #0x12 v",
            f"set map {M} #0x v", f"del map {M} #12", f"set map {M} #0xffffffffffffffffffff v",
            f"del map {M} k1", f"del map {M} k1", f"del map {M} k1", f"del map {M} k1", f"del acl {A} /x",
            "del acl virt@ins /mixed", "del acl virt@ins /MiXed", "del map virt@int m1", "del map virt@int m1",
            f"del acl {M} k2", f"del map {A} /y", "del map", "del acl x", "del map nope x", "del map @1 x",
            "del acl #2 /by/id", "show acl #2", "get acl #2 /by/id"),
    *all_of(f"show map {M}", f"show acl {A}", "show map virt@int", "show map", "show acl"),
    cli("show info\n", keep="Patterns"),
    *LOOK,
]

CASES["maps versions"] = [
    *all_of(f"prepare map {M}", f"prepare map {M}", f"add map @1 {M} k1 one", f"add map @2 {M} k1 two",
            f"add map @2 {M} k9 nine", f"add map @3 {M} k x", f"add map @0 {M} zz zero", f"add map @abc {M} zz2 zero"),
    get("/x?q=k1"),
    *all_of(f"show map {M}", f"show map @1 {M}", f"show map @2 {M}", f"show map @0 {M}", "show map", f"get map {M} k9",
            f"set map {M} k9 v", f"del map {M} k9", f"commit map @3 {M}", f"commit map @0 {M}",
            f"commit map @2 {M}"),
    get("/y?q=k1"),
    get("/z?q=k9"),
    *all_of(f"show map {M}", f"show map @1 {M}", f"show map @0 {M}", "show map", f"commit map @1 {M}",
            f"commit map @2 {M}", f"add map @1 {M} old v", f"show map @1 {M}", f"prepare map {M}", "show map",
            f"commit map @3 {M}", f"show map {M}", "show map", f"commit map {M}", "commit map @1",
            f"commit map @x {M}", "commit map @4 nope", f"commit acl @1 {M}", "commit map", "prepare map",
            "prepare map nope", f"prepare acl {M}", "prepare map #2", "clear map", "clear map @1",
            "clear map nope", "clear acl", f"clear acl {M}", "clear map #2"),
    # What clears and what a lower generation keeps from being cleared.
    *all_of("add map virt@int a 1", "prepare map virt@int", "add map @1 virt@int b 2", "prepare map virt@int",
            "add map @2 virt@int c 3", "clear map @2 virt@int", "show map @2 virt@int", "show map",
            "clear map virt@int", "clear map @2 virt@int", "show map @1 virt@int", "clear map @1 virt@int",
            "clear map @2 virt@int", "show map @2 virt@int", "show map", "commit map @2 virt@int",
            "show map virt@int", "show map", "prepare map virt@int", "commit map @3 virt@int", "show map"),
    *all_of("prepare acl " + A, "add acl @1 " + A + " /fresh", "show acl " + A, "show acl @1 " + A,
            "add map @1 " + A + " /m v", "commit acl @1 " + A, "show acl " + A, "show acl", f"get acl {A} /fresh",
            "clear acl " + A, "show acl " + A, "show acl"),
    cli(f"prepare map {M};prepare map {M}\n"),
    cli(f"add map @5 {M} <<\na 1\nb 2\n\n"),
    cli(f"commit map @5 {M};show map {M};show map\n"),
    cli("show info\n", keep="Patterns"),
]

CASES["maps rules"] = [
    get("/x?q=k3&k=k3&v=three"),
    get("/x?q=k3&k=k3&v=again"),
    get("/x?q=k1&k=k1&v=all"),
    get("/x?q=k1&unk=k1"),
    get("/x?q=k1"),
    get("/n?add=/n"),
    get("/n?add=/n"),
    get("/x?del=/x"),
    get("/x?del=/x"),
    get("/x"),
    get("/?q=a&ik=a&iv=5"),
    get("/?q=a&ik=a&iv=zz"),
    get("/?q=b&ik=b&iv=zz"),
    get("/?k=empty&v=&q=empty"),
    *all_of(f"show map {M}", f"show acl {A}", "show map virt@int", "show map", "show acl"),
    cli("show info\n", keep="Patterns"),
    # A prepared generation is not what rules see.
    *all_of(f"prepare map {M}", f"add map @1 {M} only new"),
    get("/x?q=only&k=only&v=cur"),
    get("/x?q=only&unk=only"),
    *all_of(f"show map {M}", f"show map @1 {M}", f"commit map @1 {M}"),
    get("/x?q=only"),
]

CASES["maps levels"] = [
    cli("show map\n", "op"),
    cli("show map\n", "usr"),
    cli(f"add map {M} a b\n", "op"),
    cli(f"get map {M} k1\n", "usr"),
    cli("set map x a b\n", "op"),
    cli("del acl x a\n", "op"),
    cli("clear acl x\n", "usr"),
    cli("prepare map x\n", "op"),
    cli("commit map @1 x\n", "op"),
    cli("set severity-output number;show map nope;prepare map " + M + ";add map " + M + " a b;show map " + M + "\n"),
    cli(f"prompt\nprepare map {M}\nshow map {M}\nquit\n"),
]


CASES["dynamic"] = [
    # One command a connection: what follows the first line is not read.
    cli("add backend nodyn from dstatic\n"),
    cli("add server nodyn/x 127.0.0.1:1\n"),
    cli("add server li/dyn 127.0.0.1:1\n"),
    cli("add server li/follows 127.0.0.1:1 track li/dyn\n"),
    cli("add backend a/b from d1\nadd backend x from zz\nadd backend x from nomode\nadd backend x from logm\n"),
    cli("add backend li from d1\nadd backend y from d1 guid taken\nadd backend y from d1 guid 'a b'\n"),
    cli("add backend z from d1\nadd backend z from d1\nadd backend y from d1 mode foo\nadd backend\n"),
    ("said",),
    # Where each refusal goes: the answer, standard error or both.
    cli("add backend rdshare from dshare\n"),
    ("said",),
    cli("add backend rdconn from dconn\n"),
    ("said",),
    cli("add backend rdfilt from dfilt\n"),
    ("said",),
    cli("add backend rdhash from dhash\n"),
    ("said",),
    cli("add backend rdhashres from dhashres\n"),
    ("said",),
    cli("add backend rdl6 from dl6\n"),
    ("said",),
    cli("add backend rduid from duid\n"),
    ("said",),
    cli("add backend rdmail from dmail\n"),
    ("said",),
    # A refusal leaves the name free.
    cli("add backend rdshare from d1\nadd backend rdconn from d1\nadd backend rdfilt from d1\nadd backend rdhash from d1\n"),
    ("said",),
    cli("set severity-output number;add backend s from dhash\n"),
    cli("set severity-output number;add backend s from dfilt\n"),
    ("said",),
    cli("show backend\n"),
]

CASES.update(ssl_steps(cli))


def mask_csv(text, columns):
    out, names = [], None
    for line in text.split("\n"):
        if line.startswith("# "):
            names = line[2:].split(",")
            if columns:
                line = "# " + columns
        elif names and line.count(",") >= 3:
            fields = line.split(",")
            if columns:
                line = ",".join(fields[names.index(c)] for c in columns.split(","))
            else:
                # Whether a connection that is closing is still counted when
                # the next comes is chance, in the reference too.
                if names and "smax" in names and len(fields) > 1:
                    at = names.index("smax")
                    if fields[1] == "FRONTEND" or fields[1].startswith("sock-"):
                        fields[at] = "+" if fields[at] not in ("", "0") else fields[at]
                line = ",".join(
                    "*" if n in VOLATILE_COLUMNS and v else v for n, v in zip(names, fields)
                )
        out.append(line)
    return "\n".join(out)


def mask(data, run, options):
    text = data.decode("latin1").replace(run.dir, "DIR")
    # Whether C puts this in front of a warning depends on the thread.
    text = text.replace(" : CLI : parsing [", " : parsing [")
    # Both close with input unread, where the reset may or may not be seen.
    text = text.replace("<ConnectionResetError>", "")
    for name, port in run.ports.items():
        text = re.sub(rf"\b{port}\b", name.upper(), text)
    text = re.sub(r"\b(src|to) 127\.0\.0\.1:\d+", r"\1 127.0.0.1:N", text)
    if options.get("keep"):
        return "\n".join(l for l in text.split("\n") if re.search(options["keep"], l))
    # Where C has the address of an entry, ours is made to look like one.
    text = re.sub(r"(?m)^((?:> )?)0x[0-9a-f]+ ", r"\g<1>0xENTRY ", text)
    text = re.sub(r"unknown\(0x[0-9a-f]+\)", "unknown(FUNCTION)", text)
    # `get acl` of a `bool` keeps what the thread's last lookup left there.
    text = re.sub(r"(type=bool, .*)idx=(tree|list), pattern=unknown", r"\1idx=?, pattern=unknown", text)
    if "# pxname" in text:
        text = mask_csv(text, options.get("columns"))
    # show info, plain, typed and JSON
    text = re.sub(rf"(?m)^({VOLATILE_INFO}): .*$", r"\1: *", text)
    text = re.sub(rf"(?m)^(\d+\.({VOLATILE_INFO})\.1:\w+:\w+:)[^:\n]*", r"\1*", text)
    text = re.sub(rf'("name":"({VOLATILE_INFO})"}},.*?"value":{{"type":"\w+","value":)("[^"]*"|[\d.]+)', r"\1*", text)
    # show stat, typed and JSON
    volatile = "|".join(sorted(VOLATILE_COLUMNS))
    text = re.sub(rf"(?m)^([FBLS]\.\d+\.\d+\.\d+\.({volatile})\.1:\w+:\w+:)[^:\n]*", r"\1*", text)
    text = re.sub(rf'("name":"({volatile})"}},.*?"value":{{"type":"\w+","value":)-?\d+', r"\1*", text)
    text = re.sub(r"(?m)^([FL]\.\d+\.\d+\.5\.smax\.1:\w+:\w+:)[1-9]\d*", r"\1+", text)
    text = re.sub(r'("objType":"(?:Frontend|Listener)",[^{}]*"field":{"pos":5,"name":"smax"},.*?"value":{"type":"u32","value":)[1-9]\d*', r"\1+", text)
    text = re.sub(r"\[\d+:\d\d:\d\d:\d\d\]", "[UPTIME]", text)
    return text


def commands(help_text):
    return {l for l in help_text.split("\n") if l.startswith("  ")}


def cut_help(reference, ours, known):
    """Cuts lists of commands in the reference's answer to those we have."""
    if "commands" not in reference:
        return reference, ours
    out, lists_more = [], False
    for line in reference.split("\n"):
        if line.startswith("  ") and line not in known:
            lists_more = True
        else:
            out.append(line)
    if lists_more and "Unknown command" in reference:
        # Suggestions are chosen among all commands: only the frame compares.
        frame = lambda t: "\n".join(l for l in t.split("\n") if not l.startswith("  "))
        return frame(reference), frame(ours)
    return "\n".join(out), ours


def run_group(binary, ports, steps, bufsize=16384, config=CONFIG):
    run = Run(binary, ports, bufsize, config)
    results, known = [], set()
    try:
        known = commands(run.talk("adm", [b"expert-mode on;help\n"]).decode("latin1"))
        for step in steps:
            if step[0] == "cli":
                _, who, pieces, options = step
                if "crt-base {dir}" in config:
                    pieces = [functools.reduce(lambda p, f: p.replace(b"{f:%s}" % f[0].encode(), f[1].encode()),
                                               files().items(), p) for p in pieces]
                pieces = [p.replace(b"{dir}", run.dir.encode()) for p in pieces]
                # The connection before is over, as `Jobs` counts.
                time.sleep(0.03)
                out = mask(run.talk(who, pieces, shut=options.get("shut", True)), run, options)
                label = f"{who} {b''.join(pieces)[:150]!r}"
            elif step[0] == "http":
                out = run.http(step[1], step[2]).decode("latin1")
                label = f"http {step[1]} {step[2][0][:60]!r}"
            elif step[0] == "raw":
                out = run.raw(step[1], step[2]).decode("latin1")
                label = f"raw {step[1]} {str(step[2])[:80]}"
            elif step[0] == "byref":
                _, listing, at, text = step
                time.sleep(0.03)
                entries = re.findall(rb"(?m)^(0x[0-9a-f]+) ", run.talk("adm", [listing.replace(b"{dir}", run.dir.encode())]))
                named = entries[at].decode() if at < len(entries) else "0x1"
                sent = text.replace("{}", "#" + named).replace("{dir}", run.dir)
                out = mask(run.talk("adm", [sent.encode()]), run, {})
                label = f"byref {listing!r} {at} {text!r}"
            elif step[0] == "hold":
                # A request which stays in its server for a while.
                held = run.kept["hold"] = socket.create_connection(("127.0.0.1", run.ports["fe"]), 5)
                held.sendall(b"GET /hold HTTP/1.1\r\nhost: a\r\n\r\n")
                time.sleep(0.2)
                continue
            elif step[0] == "waiting":
                # A command which is left to wait while the next steps run.
                waiting = run.kept["waiting"] = run.connect("adm")
                waiting.sendall(step[1])
                time.sleep(0.2)
                continue
            elif step[0] == "waited":
                out, label = run.kept["waiting"].recv(65536).decode("latin1"), "the waiting command"
            elif step[0] == "keep":
                out = run.keep(*step[1:])
                label = " ".join(step)
            else:
                out = mask(run.said(), run, {})
                label = "standard error"
            results.append((label, out))
        # Whatever happened, it still answers.
        results.append(("alive", run.talk("adm", [b"echo alive\n"]).decode("latin1")))
    finally:
        run.stop()
    return results, known


def concurrent(binary, ports):
    """Two interactive clients taking turns, and one which does not read."""
    run = Run(binary, ports, 16384)
    out = []
    try:
        a, b = run.connect("adm"), run.connect("op")
        for s, text in ((a, b"prompt\n"), (b, b"prompt\n"), (a, b"echo a\n"), (b, b"show cli level\n"),
                        (a, b"user\n"), (b, b"show cli level\n"), (a, b"show cli level\n")):
            s.sendall(text)
            time.sleep(0.05)
            out.append(("two clients " + repr(text), s.recv(65536).decode("latin1")))
        deaf = run.connect("adm")
        deaf.sendall(b"prompt\n" + b"show stat\n" * 1000)
        time.sleep(0.3)
        started = time.time()
        a.sendall(b"echo still here\n")
        out.append(("beside a client which does not read", a.recv(65536).decode("latin1")))
        out.append(("within a second", str(time.time() - started < 1)))
        # `stats timeout` ends an idle connection.
        time.sleep(3.5)
        out.append(("idle", b.recv(65536).decode("latin1")))
    finally:
        run.stop()
    return out


def main():
    args = sys.argv[1:]
    verbose = "-v" in args
    args = [a for a in args if a != "-v"]
    wanted = None
    if "-k" in args:
        at = args.index("-k")
        wanted = args[at + 1]
        del args[at : at + 2]
    if len(args) != 2:
        sys.exit(__doc__)
    reference, ours = args[0] + "/haproxy", os.path.abspath(args[1])
    servers = {"s1": backend(), "s2": backend(b"s2"), "rst": resetting()}
    total = differ = 0
    for name, steps in list(CASES.items()) + [("concurrent", None)]:
        if wanted and wanted not in name:
            continue
        fe, li = free_ports(2)
        ports = dict(servers, fe=fe, li=li)
        config = CONFIG
        if name.startswith("maps"):
            config = MAPS_CONFIG
        if name.startswith("ssl"):
            config = SSL_CONFIG
        if name == "dynamic":
            config = DYNAMIC_CONFIG
        if name == "tcp":
            ports.update(zip(TCP_PORTS, free_ports(len(TCP_PORTS))))
            config = TCP_CONFIG
        if steps is None:
            theirs, mine = concurrent(reference, ports), concurrent(ours, ports)
            known = set()
        else:
            # Rows of typed output with descriptions are cut to the buffer,
            # and where depends on values which are masked.
            size = 65536 if name in ("stat", "info", "tcp") else 16384
            if name == "ssl noext":
                config = SSL_CONFIG.replace("global\n", "global\n    ssl-load-extra-del-ext\n")
            if name == "ssl long line":
                size = 131072
            theirs, _ = run_group(reference, ports, steps, size, config)
            mine, known = run_group(ours, ports, steps, size, config)
        for (label, r), (_, o) in zip(theirs, mine):
            total += 1
            r, o = cut_help(r, o, known)
            if r != o:
                differ += 1
                print(f"=== {name}: {label}")
                show_difference(r, o, verbose)
    print(f"{differ} of {total} steps differ")
    sys.exit(differ != 0)


def columns_that_differ(reference, ours):
    """For CSV of `show stat`: each row with the columns which differ, by
    name; None if the two are not the same rows."""
    a, b = reference.split("\n"), ours.split("\n")
    if len(a) != len(b) or not a[0].startswith("# pxname,svname,"):
        return None
    names = a[0][2:].split(",")
    out = []
    for r, o in zip(a[1:], b[1:]):
        x, y = r.split(","), o.split(",")
        if x[:2] != y[:2] or len(x) != len(y):
            return None
        wrong = [f"{n} {i!r}->{j!r}" for n, i, j in zip(names, x, y) if i != j]
        if wrong:
            out.append(f"{x[0]}/{x[1]}: " + ", ".join(wrong))
    return out


def show_difference(reference, ours, verbose):
    import difflib

    rows = columns_that_differ(reference, ours)
    if rows is not None:
        print("  (reference->ours)")
        for row in rows if verbose else rows[:14]:
            print("  " + row)
        return

    lines = list(
        difflib.unified_diff(reference.split("\n"), ours.split("\n"), "reference", "ours", n=0, lineterm="")
    )
    for line in lines if verbose else lines[:14]:
        print("  " + line[: 1000 if verbose else 220])


if __name__ == "__main__":
    main()
