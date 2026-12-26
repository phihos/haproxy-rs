#!/usr/bin/env python3
"""How long after SIGUSR1 each binary lives, and what it says, for scripts which keep something open.

    softstop.py <reference haproxy> <ours> [case.lua...]     (default: ../softstop/*.lua)

A case is a Lua script; `<case>.cfg` is appended to the configuration (`{dir}` is a scratch directory) and
`<case>.py` runs after the start with `connect_cli()`, `read_and_close(socket)`, `holds` and a `print` whose
lines are compared too. `$SILENT` is a port
which accepts and never says anything. A CLI connection which the client does not close keeps C's process."""
import concurrent.futures
import difflib
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

LIMIT = 8


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run(binary, case, silent):
    d = tempfile.mkdtemp(prefix="softstop.")
    port = free_port()
    extra = case.with_suffix(".cfg")
    config = f"""global
  lua-load {case}
  log stdout format raw local0
  stats socket unix@{d}/s.sock level admin
  stats timeout 30s
  nbthread 1
defaults
  mode http
  timeout client 20s
  timeout server 20s
  timeout connect 5s
frontend f
  bind 127.0.0.1:{port}
  http-request return status 200
backend be
  server s1 127.0.0.1:{silent}
""" + (extra.read_text().replace("{dir}", d) if extra.exists() else "")
    pathlib.Path(d, "c.cfg").write_text(config)
    process = subprocess.Popen(
        [binary, "-db", "-f", f"{d}/c.cfg"],
        env={"PATH": "/usr/bin:/bin", "SILENT": str(silent)},
        stdout=open(f"{d}/out", "w"),
        stderr=subprocess.STDOUT,
    )
    holds = []
    printed = []

    def connect_cli():
        s = socket.socket(socket.AF_UNIX)
        s.connect(f"{d}/s.sock")
        return s

    def read_and_close(s):
        def all_of_it():
            while s.recv(1000):
                pass
            s.close()

        threading.Thread(target=all_of_it, daemon=True).start()

    try:
        time.sleep(0.7)
        driver = case.with_suffix(".py")
        if driver.exists():
            names = {"connect_cli": connect_cli, "read_and_close": read_and_close, "holds": holds}
            names["print"] = lambda *what: printed.append(" ".join(str(w) for w in what))
            exec(driver.read_text(), names)
        time.sleep(1)
        if process.poll() is None:
            process.send_signal(signal.SIGUSR1)
        start = time.time()
        while process.poll() is None and time.time() - start < LIMIT:
            time.sleep(0.05)
        if process.poll() is None:
            ended = f"alive after {LIMIT}s"
        else:
            ended = f"exit {process.returncode} after {round(time.time() - start)}s"
        said = pathlib.Path(d, "out").read_text().replace(binary, "HAPROXY")
        said = re.sub(r"\(\d+\)|\d{3}/\d{6}", "", said)
        # The start-up's notices, and the time and ports of a request's log line.
        said = re.sub(r"(?m)^.*(version is|path to exec|as the root|Automatically|bool-sample).*\n", "", said)
        said = re.sub(r"\[\d\d/.*?\]|127\.0\.0\.1:\d+|\d+/-1/\d+", "_", said)
        return printed + [ended] + said.splitlines()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        shutil.rmtree(d)


def main():
    reference, ours = (os.path.abspath(p) for p in sys.argv[1:3])
    here = pathlib.Path(__file__).resolve().parent.parent / "softstop"
    cases = [pathlib.Path(p).resolve() for p in sys.argv[3:]] or sorted(here.glob("*.lua"))
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen(1000)
    kept = []

    def accept():
        while True:
            kept.append(silent.accept()[0])

    threading.Thread(target=accept, daemon=True).start()
    port = silent.getsockname()[1]
    differing = 0
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        runs = [(case, pool.submit(run, reference, case, port), pool.submit(run, ours, case, port)) for case in cases]
        for case, theirs, mine in runs:
            a, b = theirs.result(), mine.result()
            if a != b:
                differing += 1
                print("==", case.stem)
                print("\n".join(difflib.unified_diff(a, b, "reference", "ours", lineterm="")))
    print(f"{len(cases)} cases, {differing} differ")


main()
