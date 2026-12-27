#!/usr/bin/env python3
"""Compare what reference and ours say of proxies which stop, pause and resume.

    python3 -B .claude/skills/compare-with-reference/scripts/proxy_states.py <reference binary> <our binary>

Each scenario starts both in the foreground and prints whether standard error is the same, and the reference's lines.
"""
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = """global
 stats socket {dir}/s.sock level admin
{lines}
defaults
 mode http
 log global
 timeout client 30s
 timeout server 30s
 timeout connect 1s
listen l
 bind 127.0.0.1:{port}
 server s 127.0.0.1:9
"""


# What the CLI answered in the scenario which runs.
ANSWERS = []


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cli(d, command):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(3)
        s.connect(f"{d}/s.sock")
        s.sendall(command + b"\n")
        answer = b""
        while chunk := s.recv(65536):
            answer += chunk
        return answer


def hard_stop(p, d, port):
    """A connection which has sent nothing has no stream to shut down and outlasts the hard stop."""
    idle = socket.create_connection(("127.0.0.1", port))
    request = socket.create_connection(("127.0.0.1", port))
    request.sendall(b"GET / HTTP/1.1\r\n")
    time.sleep(0.2)
    p.send_signal(signal.SIGUSR1)
    time.sleep(3)
    idle.close()
    request.close()


def soft_stop(p, d, port):
    time.sleep(0.2)
    p.send_signal(signal.SIGUSR1)


def pause_resume_busy(p, d, port):
    p.send_signal(signal.SIGTTOU)
    time.sleep(0.5)
    with socket.socket() as taken:
        taken.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        taken.bind(("127.0.0.1", port))
        taken.listen()
        p.send_signal(signal.SIGTTIN)
        time.sleep(0.5)


def enable_busy(p, d, port):
    """SIGTTIN resumes by protocol; only the CLI asks the proxy and hears which port it was."""
    ANSWERS.append(cli(d, b"disable frontend l"))
    with socket.socket() as taken:
        taken.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        taken.bind(("127.0.0.1", port))
        taken.listen()
        ANSWERS.append(cli(d, b"enable frontend l").replace(str(port).encode(), b"PORT"))


def disable_rhttp(p, d, port):
    """A reverse HTTP listener cannot be paused."""
    ANSWERS.append(cli(d, b"disable frontend r"))


def enable_abns_busy(p, d, port):
    """An abstract socket is closed by a pause and has no port to name."""
    ANSWERS.append(cli(d, b"disable frontend a"))
    # The threads let go of the socket after the answer.
    time.sleep(0.3)
    with socket.socket(socket.AF_UNIX) as taken:
        try:
            taken.bind(f"\0haproxy-states-{d[-8:]}")
            taken.listen()
        except OSError as error:
            ANSWERS.append(f"cannot take the name: {error.strerror}")
        ANSWERS.append(cli(d, b"enable frontend a"))


def enable_mixed_busy(p, d, port):
    """With a TCP socket beside it the abstract one is bound again, and has no port to be named by."""
    ANSWERS.append(cli(d, b"disable frontend a"))
    # The threads let go of the socket after the answer.
    time.sleep(0.3)
    with socket.socket(socket.AF_UNIX) as taken:
        taken.bind(f"\0haproxy-states-{d[-8:]}")
        taken.listen()
        ANSWERS.append(cli(d, b"enable frontend a"))


def disable_unix(p, d, port):
    """A unix listener cannot be paused."""
    ANSWERS.extend([cli(d, b"disable frontend u"), cli(d, b"enable frontend u")])
    p.send_signal(signal.SIGTTOU)
    time.sleep(0.3)
    p.send_signal(signal.SIGTTIN)
    time.sleep(0.3)


SCENARIOS = [
    ("hard-stop", " hard-stop-after 500ms", "", hard_stop),
    ("soft-stop", "", "", soft_stop),
    ("resume-busy", " noreuseport", "", pause_resume_busy),
    ("enable-busy", " noreuseport", "", enable_busy),
    (
        "pause-rhttp",
        " expose-experimental-directives",
        "backend b\n server s 127.0.0.1:9 proto h2\nfrontend r\n bind rhttp@b/s\n default_backend l\n",
        disable_rhttp,
    ),
    (
        "enable-abns-busy",
        "",
        "frontend a\n bind abnsz@haproxy-states-{tag}\n default_backend l\n",
        enable_abns_busy,
    ),
    (
        "enable-mixed-busy",
        "",
        "frontend a\n bind abnsz@haproxy-states-{tag}\n bind 127.0.0.1:{port2}\n default_backend l\n",
        enable_mixed_busy,
    ),
    (
        "enable-abns-groups",
        " thread-groups 2\n nbthread 2",
        "frontend a\n bind abnsz@haproxy-states-{tag}\n default_backend l\n",
        enable_abns_busy,
    ),
    ("pause-unix", "", "frontend u\n bind {dir}/u.sock\n default_backend l\n", disable_unix),
]


def run(binary, lines, extra, steps):
    with tempfile.TemporaryDirectory(prefix="haproxy-states.") as d:
        port = free_port()
        Path(d, "a.cfg").write_text(BASE.format(dir=d, lines=lines, port=port) + extra.format(dir=d, tag=d[-8:], port2=free_port()))
        errors = open(f"{d}/err", "wb")
        p = subprocess.Popen([binary, "-db", "-f", f"{d}/a.cfg"], stdout=errors, stderr=errors)
        ANSWERS.clear()
        try:
            for _ in range(200):
                if Path(d, "s.sock").exists():
                    break
                time.sleep(0.02)
            time.sleep(0.2)
            steps(p, d, port)
            try:
                p.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                pass
        finally:
            status = p.poll()
            p.kill()
            p.wait()
        text = Path(d, "err").read_text(errors="replace").replace(d, "DIR").replace(d[-8:], "TAG").replace(str(port), "PORT")
        said = [re.sub(r"\(\d+\)", "(PID)", line) for line in text.splitlines()]
        # What a start says names the program and depends on who starts it.
        skip = ("path to executable", "started as the root", "maxconn")
        return status, [line for line in said if not any(word in line for word in skip)] + [f"cli: {a}" for a in ANSWERS]


def main():
    differ = 0
    for name, lines, extra, steps in SCENARIOS:
        reference, ours = (run(str(Path(b).resolve()), lines, extra, steps) for b in sys.argv[1:3])
        same = reference == ours
        differ += not same
        print(name, "same" if same else "DIFF", f"exit={reference[0]}")
        for line in reference[1]:
            print("   ", line[:160])
        if not same:
            print(f"  ours (exit={ours[0]}):", *ours[1], sep="\n    ")
    print(differ, "differ")
    sys.exit(differ != 0)


if __name__ == "__main__":
    main()
