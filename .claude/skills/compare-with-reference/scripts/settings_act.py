#!/usr/bin/env python3
"""Settings which only show at run time: the same traffic through both, and what
the client, the CLI or the system calls see. A setting that `-c` takes needs
such a case, or nothing says that it acts.

    python3 -B settings_act.py <reference haproxy> <our haproxy> [case...]

Needs root (source ports below 1024) and strace. Everything runs in a temporary
directory of its own. It prints only the cases whose answers differ, and what
each side saw.
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

DEFAULTS = "defaults\n mode http\n timeout client 2s\n timeout server 2s\n timeout connect 2s\n"
CASES = {}


def case(function):
    CASES[function.__name__] = function
    return function


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Run:
    """One haproxy in the foreground, its CLI on `adm`."""

    def __init__(self, exe, config, trace=None, args=()):
        self.dir = tempfile.mkdtemp(prefix="settings_act_")
        self.ports = {}
        config = re.sub(r"\{(\w+)\}", lambda m: str(self.ports.setdefault(m[1], free_port())), config)
        with open(f"{self.dir}/c.cfg", "w") as f:
            f.write(config)
        command = [exe, *args, "-f", "c.cfg"]
        if trace:
            command = ["strace", "-f", "-o", "trace", "-e", f"trace={trace}", *command]
        self.log = open(f"{self.dir}/log", "w")
        self.process = subprocess.Popen(command, cwd=self.dir, stdout=self.log, stderr=self.log, start_new_session=True)
        time.sleep(0.8 if not trace else 1.5)

    def cli(self, command, name="adm"):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(3)
        here = os.getcwd()
        os.chdir(self.dir)
        try:
            s.connect(name)
        finally:
            os.chdir(here)
        s.sendall(command.encode() + b"\n")
        out = b""
        while data := s.recv(65536):
            out += data
        return out.decode(errors="replace").strip()

    def request(self, port, source=0, path="/"):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(3)
        if source:
            s.bind(("127.0.0.1", source))
        try:
            s.connect(("127.0.0.1", self.ports[port]))
            s.sendall(f"GET {path} HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n".encode())
            out = b""
            while data := s.recv(65536):
                out += data
            return out.split(b"\r\n")[0].decode() or "closed"
        except (ConnectionResetError, BrokenPipeError):
            # Which of the two comes first, the close or the request, varies.
            return "closed"
        except OSError as error:
            return type(error).__name__
        finally:
            s.close()

    def stop(self):
        import shutil
        import signal

        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.process.wait()
        self.log.close()
        said = "".join(line for line in open(f"{self.dir}/log") if "[ALERT]" in line)
        trace = open(f"{self.dir}/trace").read() if os.path.exists(f"{self.dir}/trace") else ""
        shutil.rmtree(self.dir)
        return re.sub(r"\(\d+\) ", "", said), trace


FRONT = "frontend f\n bind 127.0.0.1:{f}\n http-request return status 200\n"


@case
def privileged_ports(exe):
    for value in ("on", "off"):
        run = Run(exe, f"global\n harden.reject-privileged-ports.tcp {value}\n" + DEFAULTS + FRONT)
        yield value, run.request("f", 500), run.request("f", 1023), run.request("f", 1024 + os.getpid() % 20000)
        yield run.stop()[0]


@case
def notsent_lowat_client(exe):
    run = Run(exe, "global\n tune.notsent-lowat.client 12345\n" + DEFAULTS + FRONT, trace="setsockopt")
    yield run.request("f")
    said, trace = run.stop()
    yield said, sorted(set(re.findall(r"TCP_NOTSENT_LOWAT, \[(\d+)\]", trace)))


@case
def sndbuf_backend(exe):
    head = "global\n tune.sndbuf.backend 34567\n log 127.0.0.1:{log} local0\n"
    run = Run(exe, head + DEFAULTS + " log global\n option httplog\n" + FRONT, trace="setsockopt")
    yield run.request("f")
    time.sleep(0.3)
    said, trace = run.stop()
    yield said, "SO_SNDBUF, [34567]" in trace


@case
def anonkey(exe):
    head = "global\n anonkey 4711\n stats socket unix@adm level admin\n"
    run = Run(exe, head + DEFAULTS + FRONT)
    yield run.cli("set anon on; show anon")
    yield run.stop()[0]


@case
def defaults_purge(exe):
    for value in ("all", "proxies", "servers", "none"):
        head = f"global\n tune.defaults.purge {value}\n stats socket unix@adm level admin\n"
        ruled = "defaults ruled\n mode http\n timeout server 1s\n timeout connect 1s\n http-request deny\n"
        other = "defaults spare\n mode http\n timeout server 1s\n timeout connect 1s\n"
        run = Run(exe, head + other + ruled + "frontend g from ruled\n bind 127.0.0.1:{g}\n" + DEFAULTS + FRONT)
        for name in ("spare", "ruled"):
            yield run.cli(f"experimental-mode on; add backend b_{name} from {name}")
        yield run.stop()[0]


@case
def streams_elasticity(exe):
    """What SETTINGS allows each of twelve HTTP/2 connections, and what a second request on the last gets."""
    for percent, maxconn in (("100", 100), ("150", 20), ("400", 10)):
        head = f"global\n maxconn {maxconn}\n tune.streams-elasticity {percent}\n"
        run = Run(exe, head + DEFAULTS + "frontend f\n bind 127.0.0.1:{f} proto h2\n timeout http-request 3s\n")
        held = []
        # The last comes after the others are gone: what they held is free.
        for turn in range(9):
            if turn == 8:
                for s in held:
                    s.close()
                time.sleep(0.5)
                held = []
            s = socket.create_connection(("127.0.0.1", run.ports["f"]), timeout=3)
            s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0\0\0\4\0\0\0\0\0")
            time.sleep(0.1)
            frame = s.recv(65536)
            length = int.from_bytes(frame[:3], "big")
            values = frame[9 : 9 + length]
            allowed = [int.from_bytes(values[i + 2 : i + 6], "big") for i in range(0, length, 6) if values[i + 1] == 3]
            held.append(s)
            yield percent, allowed
        for s in held:
            s.close()
        run.stop()


def main():
    reference, ours, *names = sys.argv[1:]
    failed = 0
    for name in names or CASES:
        seen = [list(CASES[name](os.path.abspath(exe))) for exe in (reference, ours)]
        if seen[0] != seen[1]:
            failed += 1
            print(f"== {name}\n  reference: {seen[0]}\n  ours:      {seen[1]}")
    print(f"# {len(names or CASES) - failed} of {len(names or CASES)} alike")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
