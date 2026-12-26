#!/usr/bin/env python3
"""What becomes of a task which waits when the process is told to stop or to
reload: the reference and ours side by side.

    python3 -B waits.py REF OURS [NAME...]     # NAME: wait, or wait:end

A case is a wait (what the task stands at) and an end (what the process is told
and how it runs). Told are how long the process, or the old worker, stayed and
what the server, the name server and the log saw from then on. "stays" means
that it was still there after STAYS seconds.
"""
import concurrent.futures
import difflib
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "compare-resolvers"))
import cases  # noqa: E402
import run  # noqa: E402
import server  # noqa: E402

STAYS = 20


def silent(on, nth=1, **more):
    return dict({"rules": [{"on": on, "do": "silent", "nth": nth, "times": 99}]}, **more)


DNS = "challenge dns-01\n  "

# name: (case, what is waited for: a line of the server or of the log)
WAITS = {
    "dir": (silent("directory"), "--- directory"),
    "nonce": (silent("new-nonce"), "--- new-nonce"),
    "account": (silent("new-account"), "--- new-account"),
    "order": (silent("new-order"), "--- new-order"),
    "authz": (silent("authz"), "--- authz"),
    "chall": (silent("chall"), "--- chall"),
    "finalize": (silent("finalize"), "--- finalize"),
    "cert": (silent("cert"), "--- cert"),
    "retry": (dict(rules=[{"on": "directory", "do": "status", "status": 500, "times": 99,
                           "headers": [["Retry-After", "4"]]}]), "retrying in"),
    "huge": (dict(rules=[{"on": "new-order", "do": "body", "body": "x" * 40000, "times": 99}]),
             "--- new-order"),
    "huge-closed": (dict(rules=[{"on": "new-order", "do": "body", "body": "x" * 40000, "times": 99,
                                "close": True}]), "--- new-order"),
    "huge-dir": (dict(rules=[{"on": "directory", "do": "body", "body": "x" * 17000, "times": 99,
                             "close": True}]), "--- directory"),
    "handshake": (dict(tls="silent"), "silent"),
    "tls-dir": (silent("directory", tls="ok"), "--- directory"),
    "cli": (dict(section=DNS, dns={}), "TXT record"),
    "delay": (dict(section=DNS + "challenge-ready delay\n  dns-delay 4", dns={}), "waiting 4s"),
    "names": (dict(section=DNS + "challenge-ready dns\n  dns-delay 1\n  dns-timeout 8",
                   dns={"a.example.com": "silent", "b.example.com": "silent"}), "TXT record"),
    "names-slow": (dict(section=DNS + "challenge-ready dns", resolvers="  timeout retry 30s\n"
                        "  timeout resolve 30s\n  resolve_retries 100\n",
                        dns={"a.example.com": "silent", "b.example.com": "silent"}), "TXT record"),
}

# name: (how haproxy is started, what it is told)
ENDS = {
    "usr1": ([], signal.SIGUSR1),
    "term": ([], signal.SIGTERM),
    "usr1-hard": ([], signal.SIGUSR1),
    "w-usr1": (["-W"], signal.SIGUSR1),
    "reload": (["-W"], signal.SIGUSR2),
    "ws-reload": (["-Ws"], signal.SIGUSR2),
}

# A script which says ready while the process is stopping, which the command line cannot.
LUA = """
core.register_task(function()
    local dir = "%s"
    while true do
        core.msleep(200)
        local f = io.open(dir .. "/go")
        if f then f:close() break end
    end
    for _, name in ipairs({"a.example.com", "b.example.com"}) do
        local ok, what = pcall(ACME.challenge_ready, dir .. "/site.pem", name)
        core.log(core.info, "lua: ready " .. tostring(ok) .. " " .. tostring(what))
    end
end)
"""


def children(pid):
    try:
        with open(f"/proc/{pid}/task/{pid}/children") as f:
            return [int(p) for p in f.read().split()]
    except OSError:
        return []


def alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def one(binary, side, wait, end):
    case, mark = WAITS[wait]
    held = end.startswith("held-")
    told = end.removeprefix("held-")
    args, what = ENDS[told]
    d = tempfile.mkdtemp(prefix=f"wait-{wait}-{end}-{side}-")
    out, log = [], []
    say = out.append
    acme_port, http_port, https_port = run.free_ports(3)
    srv = server.Server(d, acme_port, http_port, rules=case.get("rules", ()), say=say,
                        tls=case.get("tls"))
    asked = set()
    ns = run.names(srv, case["dns"], asked) if "dns" in case else None
    proc = None
    pids = []
    try:
        case = dict(case, name=wait)
        glob = "acme.scheduler off"
        if told == "usr1-hard":
            glob += "\n  hard-stop-after 3s"
        if held:
            with open(d + "/ready.lua", "w") as f:
                f.write(LUA % d)
            glob += "\n  lua-load ready.lua"
        case["global"] = glob
        with open(d + "/haproxy.cfg", "w") as f:
            f.write(cases.config(case, d, acme_port, http_port, https_port, srv,
                                 ns.port if ns else 0))
        proc = subprocess.Popen([binary, *args, "-f", "haproxy.cfg", "-db"], cwd=d,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env={"PATH": os.environ["PATH"]}, start_new_session=True)

        def read():
            for line in proc.stdout:
                log.append(line.decode("latin-1").rstrip("\n"))
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        sock = d + "/sock"
        for _ in range(200):
            if os.path.exists(sock) or proc.poll() is not None:
                break
            time.sleep(0.05)
        time.sleep(0.3)
        worker = children(proc.pid)[0] if args else proc.pid
        pids.append(worker)
        holder = None
        if held:
            # A connection which keeps the stopping process alive.
            holder = socket.create_connection(("127.0.0.1", http_port))
            holder.sendall(b"GET / HTTP/1.1\r\n")
            time.sleep(0.2)
        run.cli(sock, f"acme renew {d}/site.pem")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if any(mark in line for line in out + log):
                break
            time.sleep(0.05)
        else:
            say(f"!!! never saw {mark!r}")
        time.sleep(0.5)
        say(f"=== told {told}")
        since = len(log)
        os.kill(proc.pid, what)
        began = time.monotonic()
        if held:
            time.sleep(0.5)
            open(d + "/go", "w").close()
            time.sleep(6)
            say("=== the connection goes")
            holder.close()
            began = time.monotonic()
        gone = None
        while time.monotonic() - began < STAYS:
            done = proc.poll() is not None if told in ("usr1", "term", "usr1-hard", "w-usr1") \
                else not alive(worker)
            if done:
                gone = time.monotonic() - began
                break
            time.sleep(0.05)
        say("stays" if gone is None else f"gone after ~{round(gone)}s")
        if told in ("reload", "ws-reload"):
            say(f"master alive {proc.poll() is None}, new worker {bool(children(proc.pid))}")
            pids.extend(children(proc.pid))
        elif gone is not None:
            say(f"exit {proc.returncode}")
    except Exception as e:  # part of the result
        say(f"!!! {type(e).__name__}: {e}")
    finally:
        # What the killing below brings about is not part of the result.
        out, log = list(out), list(log)
        say = out.append
        if proc:
            for pid in [proc.pid] + pids + children(proc.pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            proc.wait()
            reader.join(5)
        srv.close()
        if ns:
            ns.stopped = True
    # What happens after the order is told apart; before, run.py compares it.
    at = next((i for i, line in enumerate(out) if line.startswith("=== told")), 0)
    seen = [line for line in out[at:] if line.startswith(("===", "---", "stays", "gone", "exit",
                                                          "master", "<", "!!!"))
            and not line.startswith("<  ")]
    lines = [line for line in log if re.search(r"acme|lua|soft-stop|hard|stopp|Stopp|exit|left", line)
             and "path to executable" not in line]
    seen += ["=== log"] + lines
    text = run.normal("\n".join(seen), d, acme_port, http_port, https_port)
    text = re.sub(r"\(\d+\)|pid=\d+|PID:? \d+|\[\d+\]", "(pid)", text)
    shutil.rmtree(d, ignore_errors=True)
    return text


def main():
    ref, ours, names = sys.argv[1], os.path.abspath(sys.argv[2]), sys.argv[3:]
    todo = [(w, e) for w in WAITS for e in ENDS]
    todo += [(w, "held-usr1") for w in ("cli", "delay", "retry", "names", "dir")]
    if names:
        todo = [(w, e) for w, e in todo if w in names or f"{w}:{e}" in names]
    tmp = tempfile.mkdtemp(prefix="wait-bin-")
    shutil.copy(ours, tmp + "/haproxy")
    subprocess.run(["strip", tmp + "/haproxy"])
    different = []
    with concurrent.futures.ThreadPoolExecutor(10) as pool:
        jobs = {(w, e): (pool.submit(one, ref, "c", w, e),
                         pool.submit(one, tmp + "/haproxy", "rs", w, e)) for w, e in todo}
        for (w, e), (a, b) in jobs.items():
            a, b = a.result(), b.result()
            stayed = next((x for x in a.split("\n") if x == "stays" or x.startswith("gone")), "?")
            if a != b:
                different.append(f"{w}:{e}")
                print(f"######## {w}:{e} differs")
                for line in difflib.unified_diff(a.split("\n"), b.split("\n"), "reference", "ours",
                                                 lineterm="", n=2):
                    print(line)
            else:
                print(f"same: {w}:{e} ({stayed})")
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"{len(todo) - len(different)} of {len(todo)} the same; differ: {' '.join(different)}")


if __name__ == "__main__":
    main()
