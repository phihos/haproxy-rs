#!/usr/bin/env python3
"""Random global sections started for real: which processors each thread of each process may run on, the limits of
each process, the threads and groups, `show info` and what is said at the start.

  placement.py REFERENCE OURS FIRST LAST     compare the seeds FIRST..LAST-1 (needs root: unshare, taskset)
  placement.py --show REFERENCE OURS SEED    print the configuration and both answers of one seed

Half of the cases bind a made-up /sys/devices/system (several NUMA nodes, packages, caches, clusters, offline
processors) from `topology.py` over the real one. Only the processors the host has can be bound.

Threads are listed in the order of their ids, and sorted where there are several groups, which C creates in no
fixed order. Ours has a first thread which does not serve: it is compared with C's thread 1, which it stands for.
"""
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compare-with-reference" / "scripts"))
import topology  # noqa: E402

N = os.cpu_count()


def config(r, sock):
    lines = topology.thread_lines(r)
    for _ in range(r.choice([0, 0, 1, 1, 2, 3, 6])):
        target = r.choice(["1/1", "1/1", "1/2", "1/3", "1/1-2", "1/2-4", "1/all", "1/odd", "1/even", "2/1", "2/all",
                           "auto:1/1-4", "auto:1/1-2", "1", "all", "3", "1-2"])
        cpus = r.choice(["0", "1", "2", "3", "0-1", "1-2", "0 2", "3", "4-7", "1-3", "0,2", "64", "1000", "2 9"])
        if target.startswith("auto:"):
            cpus = r.choice(["0-3", "3 2 1 0", "1-2", "0 0 1 1", "2-5"])
        lines += f"  cpu-map {target} {cpus}\n"
    for setting, values in (("maxconn", [10, 100, 4000]), ("ulimit-n", [64, 500, 1000, 100000]),
                            ("fd-hard-limit", [50, 200, 100000]), ("maxsslconn", [5]), ("maxpipes", [0, 7])):
        if r.random() < 0.1:
            lines += f"  {setting} {r.choice(values)}\n"
    if r.random() < 0.05:
        lines += "  no strict-limits\n" if r.random() < 0.5 else "  strict-limits\n"
    if r.random() < 0.05:
        lines += "  nbthread 6\n  thread-groups 3\n"
    args = []
    if r.random() < 0.15:
        args += ["-W"]
    if r.random() < 0.08:
        args += ["-n", str(r.choice([20, 3000]))]
    if r.random() < 0.05:
        args += ["-m", "500"]
    if r.random() < 0.05:
        args += ["-dD"]
    text = (f"global\n  stats socket {sock} level admin\n{lines}"
            "listen l\n  mode http\n  bind 127.0.0.1:{port}\n  timeout client 5s\n  timeout connect 5s\n"
            "  timeout server 5s\n")
    return text, args


def ask(sock, command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(sock)
    s.sendall(command + b"\n")
    out = b""
    while chunk := s.recv(65536):
        out += chunk
    s.close()
    return out.decode(errors="replace")


def status(path, key):
    for line in Path(path, "status").read_text().splitlines():
        if line.startswith(key + ":"):
            return line.split(":", 1)[1].strip()
    return "?"


def children(pid):
    out = []
    for task in os.listdir(f"/proc/{pid}/task"):
        out += [int(c) for c in Path(f"/proc/{pid}/task/{task}/children").read_text().split()]
    return out


def look(pid, ours, groups):
    """One process: the affinity of its threads and its limits."""
    tasks = sorted(int(t) for t in os.listdir(f"/proc/{pid}/task"))
    seen = []
    first = status(f"/proc/{pid}/task/{pid}", "Cpus_allowed_list")
    named = ours and any(Path(f"/proc/{pid}/task/{t}/comm").read_text().startswith("haproxy-") for t in tasks)
    # Our master has a second thread, which takes its signals.
    if ours and not named:
        tasks = [pid]
    for t in tasks:
        task = f"/proc/{pid}/task/{t}"
        name = Path(task, "comm").read_text().strip()
        # `haproxy-wdt` is the watchdog, which C has not.
        if named and (not name.startswith("haproxy-") or name == "haproxy-wdt"):
            continue
        seen.append(status(task, "Cpus_allowed_list"))
    if groups > 1:
        seen.sort()
    limits = [line for line in Path(f"/proc/{pid}/limits").read_text().splitlines()[1:]
              if not line.startswith(("Max pending signals",))]
    return {"first": first, "threads": seen, "limits": [re.sub(r"\s+", " ", x).strip() for x in limits]}


def run(exe, ours, tree, affinity, text, args, work):
    sock = f"{work}/s"
    cfg = f"{work}/c.cfg"
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    Path(cfg).write_text(text.replace("{port}", str(port)).replace("{sock}", sock))
    if os.path.exists(sock):
        os.unlink(sock)
    cmd = ["taskset", "-c", affinity, str(exe), "-db", *args, "-f", cfg]
    if tree:
        cmd = ["unshare", "-m", "sh", "-c", 'mount --bind "$1" /sys/devices/system && shift && exec "$@"', "x",
               tree, *cmd]
    with open(f"{work}/log", "w+b") as log:
        p = subprocess.Popen(cmd, stdout=log, stderr=log, start_new_session=True)
        info = None
        for _ in range(300):
            if p.poll() is not None:
                break
            try:
                info = ask(sock, b"show info")
                if info:
                    break
            except OSError:
                pass
            time.sleep(0.02)
        result = {}
        if info:
            time.sleep(0.4)
            keep = ("Nbthread", "Ulimit-n", "Maxsock", "Maxconn", "Hard_maxconn", "Maxpipes", "Memmax_MB",
                    "Nbtgroups", "nb_thread_groups", "MaxSslConns", "Maxzlibmem", "Process_num", "PoolAlloc_na")
            result["info"] = [x for x in info.splitlines() if x.split(":")[0] in keep]
            groups = 1
            for x in info.splitlines():
                if x.lower().startswith(("nbthreadgroups:", "nbtgroups:", "nb_thread_groups:")):
                    groups = int(x.split(":")[1])
            try:
                result["process"] = look(p.pid, ours, groups)
                result["workers"] = [look(c, ours, groups) for c in children(p.pid)]
            except OSError as e:
                result["gone"] = str(e)
            result["groups"] = groups
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL if not info else signal.SIGTERM)
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait(5)
            result["exit"] = "running"
        else:
            result["exit"] = p.returncode
        log.seek(0)
        said = log.read().decode(errors="replace")
    said = said.replace(str(exe), "BIN")
    said = re.sub(r"\(\d+\)", "(P)", said)
    said = re.sub(r"pid \d+|\[\d+\]", "P", said)
    # What stopping says depends on the moment.
    said = [x for x in said.splitlines() if "xiting" not in x and "Current worker" not in x]
    result["said"] = sorted(said) if "-W" in args else said
    return result


def case(seed, work):
    r = random.Random(seed)
    tree = None
    if r.random() < 0.4:
        tree = f"{work}/sys"
        topology.tree(r, tree)
    text, args = config(r, f"{work}/s")
    affinity = f"0-{N - 1}" if r.random() < 0.55 else ",".join(map(str, sorted(r.sample(range(N), r.randrange(1, N + 1)))))
    return tree, affinity, text, args


def compare(ref, ours, seed, base):
    work = f"{base}/{seed}"
    os.makedirs(work, exist_ok=True)
    tree, affinity, text, args = case(seed, work)
    a = run(ref, False, tree, affinity, text, args, work)
    b = run(ours, ours != ref, tree, affinity, text, args, work)
    shutil.rmtree(work, ignore_errors=True)
    # C binds its master to what the made-up tree calls online, which on a real machine is what the kernel
    # allows anyway.
    if tree and "-W" in args:
        for answer in (a, b):
            if "process" in answer:
                del answer["process"]["first"], answer["process"]["threads"]
    return seed, affinity, tree is not None, text, args, a, b


def show(x):
    seed, affinity, tree, text, args, a, b = x
    print(f"--- seed {seed} taskset {affinity} tree={tree} args={args}\n{text.split('listen')[0]}")
    def walk(name, a, b):
        if a == b:
            return
        if isinstance(a, dict) and isinstance(b, dict):
            for key in sorted(set(a) | set(b)):
                walk(f"{name}.{key}", a.get(key), b.get(key))
        elif isinstance(a, list) and isinstance(b, list) and a and isinstance(a[0], dict) and len(a) == len(b):
            for i, pair in enumerate(zip(a, b)):
                walk(f"{name}[{i}]", *pair)
        else:
            print(f"  {name}:\n    ref  {a}\n    ours {b}")

    walk("", a, b)


def main():
    args = sys.argv[1:]
    one = args[0] == "--show"
    if one:
        args = args[1:]
    ref, ours = Path(args[0]).resolve(), Path(args[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="placement-") as base:
        if one:
            x = compare(ref, ours, int(args[2]), base)
            show(x)
            print("  ref", x[5])
            return
        with ThreadPoolExecutor(2) as pool:
            out = list(pool.map(lambda s: compare(ref, ours, s, base), range(int(args[2]), int(args[3]))))
    # Where the reference ends by a signal there is nothing to compare. It also stays silent for some
    # `thread-group` lines whose numbers are not in the order of the groups.
    def silent(a):
        return a.get("exit") == "running" and "info" not in a

    crashed = [x[0] for x in out if isinstance(x[5].get("exit"), int) and x[5]["exit"] < 0]
    mute = [x[0] for x in out if silent(x[5])]
    bad = [x for x in out if x[5] != x[6] and x[0] not in crashed + mute]
    for x in bad[: int(os.environ.get("SHOW", "4"))]:
        show(x)
    started = sum(1 for x in out if "process" in x[5])
    print(f"reference crashed: {len(crashed)}, silent: {len(mute)}")
    print(f"cases {len(out)}, started {started}, differ {len(bad)}: {[x[0] for x in bad][:60]}")


if __name__ == "__main__":
    main()
