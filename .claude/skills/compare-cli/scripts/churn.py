#!/usr/bin/env python3
"""Adds and removes servers, or backends, over one admin connection and prints
VmRSS, the memory each removed one has cost and the time of a cycle, per tenth.

churn.py <haproxy> <cycles> [srv|be] ["<server keywords>"]

A cost which stays the same from tenth to tenth is what an entry keeps; a time
which grows is a walk over what was removed. To see who holds the memory, run a
wrapper around `valgrind --tool=massif` instead of the binary (WAIT=12 lets it
start): the configuration has `chroot /`, without which a haproxy started as
root cannot have massif's file written when it ends.
"""
import os, resource, signal, socket, subprocess, sys, tempfile, time

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
binary, cycles = sys.argv[1], int(sys.argv[2])
mode = sys.argv[3] if len(sys.argv) > 3 else "srv"
keywords = sys.argv[4] if len(sys.argv) > 4 else ""
tmp = tempfile.TemporaryDirectory()
sock = f"{tmp.name}/s.sock"
config = f"""global
  stats socket {sock} level admin
  nbthread 4
  chroot /
defaults d
  mode http
  timeout connect 1s
  timeout client 5s
  timeout server 5s
backend b
  server keep 127.0.0.1:9
"""
with open(f"{tmp.name}/c.cfg", "w") as out:
    out.write(config)
process = subprocess.Popen([binary, "-f", f"{tmp.name}/c.cfg"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
buffer = b""


def answer():
    global buffer
    while not buffer.endswith(b"> "):
        part = cli.recv(65536)
        if not part:
            sys.exit("the CLI has closed")
        buffer += part
    got, buffer = buffer, b""
    return got


def command(line):
    cli.sendall(line.encode() + b"\n")
    return answer()


def rss():
    with open(f"/proc/{process.pid}/status") as status:
        return next(int(line.split()[1]) for line in status if line.startswith("VmRSS"))


def cycle(i):
    if mode == "be":
        command(f"add backend be{i} from d")
        name = f"be{i}/x"
    else:
        name = f"b/s{i}"
    made = command(f"add server {name} 127.0.0.1:9 {keywords}")
    if "check" in keywords.split():
        command(f"enable health {name}")
    if mode == "be":
        command(f"unpublish backend be{i}")
        command(f"del server {name}")
        last = command(f"del backend be{i}")
    else:
        last = command(f"del server {name}")
    if b"deleted" not in last:
        sys.exit(f"{made!r}\n{last!r}")


try:
    time.sleep(float(os.environ.get("WAIT", "0.5")))
    cli = socket.socket(socket.AF_UNIX)
    cli.connect(sock)
    command("prompt")
    command("experimental-mode on")
    step, done, before = max(cycles // 10, 1), 0, rss()
    while done < cycles:
        started = time.time()
        for i in range(done, done + step):
            cycle(i)
        done += step
        now = rss()
        print(f"{done:7d}  rss {now} kB  {(now - before) * 1024 / step:.0f} B each  "
              f"{(time.time() - started) * 1000 / step:.3f} ms each", flush=True)
        before = now
    started = time.time()
    for _ in range(20):
        command("show stat")
    print(f"show stat {(time.time() - started) * 50:.2f} ms")
    cli.close()
finally:
    process.send_signal(signal.SIGUSR1)
    try:
        process.wait(30)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
