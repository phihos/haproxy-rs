#!/usr/bin/env python3
"""Of N random cases nobody has seen, how many does ours answer as C does? By area of a running proxy.

    python3 -B .claude/skills/compare-with-reference/scripts/sample_runtime.py OUT.jsonl
        [--seed S] [--cases N] [--areas NAME,...] [--ours PATH] [--lua-run PATH] [--ref DIR] [--budget SECONDS]
        [--keep DIR] [--again N]

Each area runs the random comparison of a compare-* skill twice on the same seeds: C against C and ours against C.
Every such script ends with `SAMPLE {"cases": [...], "reached": [...], "differ": [...], "crashed": [...]}`.
  cases    how many ran, those on which the reference ended by a signal taken out (crashed)
  reached  in how many the reference got to the point the area is about (each script says which, next to its SAMPLE)
  C        of the reached ones, on how many C agreed with itself: only these can say anything about ours
  ours     on how many of those ours answered as C
The figure of an area is `ours` against `C`. A case which goes by timing now and then still counts against ours, so the
figure is rather too low than too high. Where ours differs, both sides are run up to N times more (default 4, no more
than four minutes a script) and the case is listed with how often ours differs and how often C from itself: `ours 5/5, C
0/5` is a difference to look into, `ours 2/5, C 3/5` is C's own timing. That changes no figure. An area where fewer than half the cases reach the point, or
where C agrees with itself on fewer than half of them, has no figure. The total is the mean of the figures, each area
weighing the same. Nothing is masked here, nothing is left out for differing, and nothing is a gate.

Needs `cargo build -p haproxy` and `cargo build -p hap-lua --example lua-run`, `cryptography`, `curl` and `openssl`.
At most two cases run at a time; areas which go by the clock run while no other does. One JSON line is added to
OUT.jsonl. --keep leaves the output of every script in DIR.

    ... sample_runtime.py OUT.jsonl --cpu target/release/haproxy [--requests N]

The second part, instead of the first: CPU seconds of the proxy per request, C against that binary (`cargo build
--release -p haproxy` first), for HTTP/1, HTTP/2, TLS, QUIC and a Lua fetch. One thread, one connection, requests one
after another with curl, so TLS and QUIC show the cost of data and not of handshakes. The server behind is the
reference, and so is what turns curl's HTTP/1 into QUIC; only the proxy under test is counted. Median of three turns.
"""
import argparse
import atexit
import datetime
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
SKILLS = ROOT / ".claude/skills"
HTTP = SKILLS / "compare-http-exchanges/scripts"
CLI = SKILLS / "compare-cli/scripts"
LOGS = SKILLS / "compare-logs/scripts"
LUA = SKILLS / "compare-with-liblua/scripts"
QUIC = SKILLS / "compare-quic-interop/runtime"
PY = [sys.executable, "-B"]


class Source:
    """One script. `argv(run, seed, count)` and `env` give the command; `run.ours` is the binary under test,
    `run.ref` the reference's. `wide` scripts run two cases at once themselves. `each`: one process per case."""

    def __init__(self, argv, env=lambda run, seed, count: {}, wide=False, each=False):
        self.argv, self.env, self.wide, self.each = argv, env, wide, each


def py(script, *rest):
    return PY + [str(script)] + [str(x) for x in rest]


def areas():
    """name: (goes by the clock, [sources])."""
    lua_fuzz = [Source(lambda r, s, n, mode=mode: py(LUA / "fuzz.py", mode, n, s),
                       lambda r, s, n: {"LUA_RUN": r.lua}, wide=True)
                for mode in ["expr", "program", "pattern", "format", "pack", "table"]]
    return {
        "http1-exchange": (True, [Source(
            lambda r, s, n: py(HTTP / "timeline.py", HTTP / "cases_timeline_random.py"),
            lambda r, s, n: {"OURS": r.ours, "SEED": s, "N": n, "STAT": 1, "WORKERS": 2}, wide=True)]),
        "timeouts": (True, [Source(
            lambda r, s, n: py(HTTP / "timeouts.py", "random", s, n), lambda r, s, n: {"OURS": r.ours}, wide=True)]),
        "health-checks": (True, [Source(
            lambda r, s, n: py(SKILLS / "compare-checks/scripts/checks.py", SKILLS / "compare-checks/scripts/cases_random.py"),
            lambda r, s, n: {"OURS": r.ours, "REF": r.ref, "SEED": s, "N": n}, wide=True)]),
        "queues": (True, [Source(
            lambda r, s, n: py(HTTP / "queues.py", n, s), lambda r, s, n: {"OURS": r.ours}, wide=True)]),
        "retries": (True, [Source(
            lambda r, s, n: py(HTTP / "retries.py", n, s), lambda r, s, n: {"OURS": r.ours}, wide=True)]),
        "balance": (False, [Source(
            # So many configurations of each algorithm that they make about `n`.
            lambda r, s, n: py(HTTP / "balance.py", max(1, n // 5), s,
                               *["rr", "static-rr", "first", "sticky", "leastconn"][:n]),
            lambda r, s, n: {"OURS": r.ours, "REF": r.ref}, wide=True)]),
        "http1-rules": (False, [Source(
            lambda r, s, n: py(HTTP / "random_rules.py", s), lambda r, s, n: {"OURS": r.ours, "SAMPLE_CASES": n}, wide=True)]),
        "stick-tables": (False, [Source(
            lambda r, s, n: py(HTTP / "stick.py", *range(s, s + n)), lambda r, s, n: {"OURS": r.ours, "STEPS": 3})]),
        "cache": (False, [Source(
            lambda r, s, n: py(HTTP / "cache.py", n, s),
            lambda r, s, n: {"OURS": r.ours, "REF": r.ref, "STOP_AFTER": n + 1})]),
        "http2": (False, [Source(
            lambda r, s, n: py(HTTP / "h2frames.py", HTTP / "cases_h2_random.py"),
            lambda r, s, n: {"OURS": r.ours, "SEED": s, "N": n}, wide=True)]),
        "http3": (False, [Source(
            lambda r, s, n: py(QUIC / "exchanges.py", "random", s, n),
            lambda r, s, n: {"OURS": r.ours, "W": r.own("h3")})]),
        # HTTP/1, 2 and 3; the reference is the HTTP/3 client.
        "haterm": (True, [
            Source(lambda r, s, n: py(HTTP / "haterm_random.py", s, n), lambda r, s, n: {"OURS": r.ours}, wide=True),
            Source(lambda r, s, n: py(HTTP / "h2frames.py", HTTP / "cases_haterm_h2_random.py"),
                   lambda r, s, n: {"OURS": r.ours, "SEED": s, "N": n, "JOBS": 4}, wide=True),
            Source(lambda r, s, n: py(QUIC / "haterm.py", s, n),
                   lambda r, s, n: {"OURS": r.ours, "W": r.own("haterm"), "NOFIXED": 1}, wide=True)]),
        "tls-handshakes": (False, [Source(
            lambda r, s, n: py(SKILLS / "compare-tls-handshakes/scripts/handshakes.py", "random", s, n),
            lambda r, s, n: {"OURS": r.ours, "HAPROXY_REF": r.ref})]),
        "cli": (False, [
            Source(lambda r, s, n: py(CLI / "cmd_random.py", r.ref, r.ours, s, 0), lambda r, s, n: {"ROUNDS": 1}, each=True),
            Source(lambda r, s, n: py(CLI / "tables_random.py", r.ref, r.ours, s, 0), lambda r, s, n: {"STEPS": 150}, each=True),
            Source(lambda r, s, n: py(CLI / "maps_random.py", r.ref_dir, r.ours, s, 0), lambda r, s, n: {"ROUNDS": 1}, each=True)]),
        "peers": (False, [Source(
            lambda r, s, n: py(SKILLS / "compare-peers/hostile.py", r.ref, r.ours, "--seed", s, "--cases", n))]),
        "logs": (False, [
            Source(lambda r, s, n, name=name: py(LOGS / name, r.ref, r.ours, s, 0), lambda r, s, n: {"ROUNDS": n})
            for name in ["log_forward.py", "log_backend.py", "log_profile.py"]]),
        "resolvers": (False, [Source(
            lambda r, s, n: py(SKILLS / "compare-resolvers/compare.py", r.ref, r.ours, "--seed", s, "--cases", n,
                               "--rounds", 1))]),
        "spoe": (False, [Source(
            lambda r, s, n: py(SKILLS / "compare-spoe/compare.py", r.ref, r.ours, "rnd"),
            lambda r, s, n: {"SPOE_RANDOM": "%d:%d" % (s, n), "CASES_JOBS": 2}, wide=True)]),
        "filters": (False, [Source(
            lambda r, s, n: py(SKILLS / "compare-filters/random_filters.py", r.ref, r.ours, s, n), wide=True)]),
        "fastcgi": (False, [Source(
            lambda r, s, n: py(SKILLS / "compare-fastcgi/scripts/random_cases.py", s, n),
            lambda r, s, n: {"REF": r.ref_dir, "OURS": r.ours, "WORK": r.own("fcgi")}, wide=True)]),
        "lua": (False, lua_fuzz + [Source(
            lambda r, s, n: py(LUA / "patref_random.py", r.ref, r.ours, s, r.own("patref")), each=True)]),
    }


class Run:
    def __init__(self, work, ref_dir, ref, ours, lua):
        self.work, self.ref_dir, self.ref, self.ours, self.lua = work, ref_dir, ref, ours, lua

    def own(self, name):
        path = os.path.join(self.work, "%s-%d" % (name, threading.get_ident() % 100000))
        os.makedirs(path, exist_ok=True)
        return path


class Lanes:
    """Room for two cases: a narrow script takes one lane, a wide one both."""

    def __init__(self):
        self.free = 2
        self.condition = threading.Condition()

    def take(self, width):
        with self.condition:
            self.condition.wait_for(lambda: self.free >= width)
            self.free -= width

    def give(self, width):
        with self.condition:
            self.free += width
            self.condition.notify_all()


def script(argv, env, work, limit):
    """The script's output; everything it started is ended with it."""
    proc = subprocess.Popen(argv, cwd=ROOT, env={**os.environ, "TMPDIR": work, **{k: str(v) for k, v in env.items()}},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            start_new_session=True)

    def end_group():
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    try:
        out = proc.communicate(timeout=limit)[0]
    except subprocess.TimeoutExpired:
        end_group()
        out = proc.communicate()[0] + b"\n(killed: out of time)\n"
    finally:
        end_group()
    return out.decode(errors="replace")


def sample_of(out):
    for line in reversed(out.splitlines()):
        if line.startswith("SAMPLE "):
            return json.loads(line[7:])
    return None


def one_pass(run, source, seed, count, deadline):
    """One source once: ({"cases", "reached", "differ", "crashed"} with ids as strings, or None; output)."""
    total = {"cases": [], "reached": [], "differ": [], "crashed": []}
    outputs = []
    for seed_, count_ in ([(seed + i, 1) for i in range(count)] if source.each else [(seed, count)]):
        # Seven minutes, more where many cases were asked for: 100 of timeline.py take longer.
        limit = min(max(420, 12 * count_), deadline - time.time())
        if limit < 5:
            return None, "\n".join(outputs + ["no time left"])
        outputs.append(script(source.argv(run, seed_, count_), source.env(run, seed_, count_), run.work, limit))
        found = sample_of(outputs[-1])
        if found is None:
            return None, "\n".join(outputs)
        for key in total:
            total[key] += [str(x) for x in found.get(key, [])]
    return total, "\n".join(outputs)


def count_again(run_pass, cases, times):
    """How often each of `cases` differs in up to `times` more turns of both sides, for four minutes at most:
    {case: {"ours": n, "C": n}} and the turns. `run_pass(label)` gives what `one_pass` found, or None."""
    counts, turns, began = {case: {"C": 0, "ours": 0} for case in cases}, 0, time.time()
    while turns < times and (time.time() - began) * (turns + 1) <= 240 * max(turns, 1):
        found = {label: run_pass(label) for label in ("C", "ours")}
        if None in found.values():
            break
        turns += 1
        for case in cases:
            for label in counts[case]:
                counts[case][label] += case in found[label]["differ"]
    return counts, turns


def area(name, by_clock, sources, runs, args, lanes, deadline, result):
    share = [args.cases // len(sources) + (i < args.cases % len(sources)) for i in range(len(sources))]
    sums = {"cases": 0, "reached": 0, "ours": 0, "C": 0, "crashed": 0}
    differ, failed, outputs, began, ended = [], [], [], None, []
    for number, (source, count) in enumerate(zip(sources, share)):
        if not count:
            continue
        first = (args.seed * 1000 + number * 100) % 1_000_000_000
        # A script whose cases share one reference process loses them all when it ends: the next seed, twice at most.
        for attempt in range(3):
            seed, got = first + attempt, {}
            for label, run in runs:
                width = 2 if by_clock or source.wide else 1
                lanes.take(width)
                began = began or time.time()
                try:
                    got[label], out = one_pass(run, source, seed, count, deadline)
                finally:
                    lanes.give(width)
                outputs.append("### %s source %d %s seed %d\n%s" % (name, number, label, seed, out))
                if got[label] is None:
                    tail = " | ".join(out.strip().splitlines()[-3:])[-300:]
                    failed.append("source %d (%s, seed %d): %s" % (number, label, seed, tail))
                    break
            lost = len(got) == 2 and None not in got.values() and got["ours"]["cases"] and \
                set(got["ours"]["cases"]) <= set(got["ours"]["crashed"]) | set(got["C"]["crashed"])
            if not lost or attempt == 2:
                break
            ended.append(seed)
        if len(got) != 2 or None in got.values():
            continue
        ours, own = got["ours"], got["C"]
        crashed = set(ours["crashed"]) | set(own["crashed"])
        reached = set(ours["reached"]) - crashed
        sums["cases"] += len(set(ours["cases"]) - crashed)
        sums["reached"] += len(reached)
        steady = reached & set(own["reached"]) - set(own["differ"])
        sums["C"] += len(steady)
        sums["ours"] += len(steady - set(ours["differ"]))
        sums["crashed"] += len(crashed)
        script_name = Path(source.argv(runs[1][1], seed, count)[2]).name
        new = [case for case in ours["differ"] if case not in set(own["differ"]) and case not in crashed]

        def run_pass(label):
            width = 2 if by_clock or source.wide else 1
            lanes.take(width)
            try:
                found, out = one_pass(dict(runs)[label], source, seed, count, deadline)
            finally:
                lanes.give(width)
            outputs.append("### %s source %d %s seed %d, again\n%s" % (name, number, label, seed, out))
            return found

        counts, turns = ({}, 0)
        # Not where the areas still to come would miss the time.
        if new and time.time() < deadline - 0.4 * args.budget:
            counts, turns = count_again(run_pass, new, args.again)
        for case in new:
            again = "" if not turns else ": ours %d/%d, C %d/%d" % (
                counts[case]["ours"] + 1, turns + 1, counts[case]["C"], turns + 1)
            differ.append("%s seed %d case %s%s%s" % (
                script_name, seed, case, "" if case in reached else " (not reached)", again))
    figure = note = None
    if failed:
        note = "failed: " + "; ".join(failed)
    elif not sums["cases"] or sums["reached"] * 2 < sums["cases"]:
        note = "few cases reach the point"
    elif not sums["C"] or sums["C"] * 2 < sums["reached"]:
        note = "C does not agree with itself"
    else:
        figure = round(100.0 * sums["ours"] / sums["C"], 1)
    if ended:
        note = "; ".join(filter(None, [note, "the reference ended with seed %s" % ", ".join(map(str, ended))]))
    result[name] = dict(sums, figure=figure, note=note, differ=differ)
    if args.keep:
        Path(args.keep, name + ".log").write_text("\n".join(outputs))
    print("%-16s cases %3d reached %3d ours %3d C %3d  %s  (%.0fs)" % (
        name, sums["cases"], sums["reached"], sums["ours"], sums["C"],
        note if figure is None else "%.1f%%%s" % (figure, "  (%s)" % note if note else ""), time.time() - (began or time.time())), flush=True)


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cpu_seconds(pid):
    fields = Path("/proc/%d/stat" % pid).read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def cpu_part(work, ref, ours, requests):
    """name: {"C": microseconds per request, "ours": ..., "factor": ours / C}."""
    testdata = ROOT / "crates/hap-tls/src/client/testdata"
    Path(work, "s.pem").write_text((testdata / "server.crt").read_text() + (testdata / "server.key").read_text())
    Path(work, "f.lua").write_text('core.register_fetches("f", function(txn) return txn.sf:method() end)\n')
    common = """global
    nbthread 1
    limited-quic
    expose-experimental-directives
%sdefaults
    mode http
    timeout connect 3s
    timeout client 30s
    timeout server 30s
"""
    port = {name: free_port() for name in ["origin", "http1", "http2", "tls", "lua", "bridge"]}
    port["quic"] = free_port(socket.SOCK_DGRAM)
    proxy = common % ("    lua-load %s/f.lua\n" % work)
    for name, bind, rule in [("http1", "127.0.0.1:%d" % port["http1"], ""),
                             ("http2", "127.0.0.1:%d proto h2" % port["http2"], ""),
                             ("tls", "127.0.0.1:%d ssl crt %s/s.pem alpn http/1.1" % (port["tls"], work), ""),
                             ("quic", "quic4@127.0.0.1:%d ssl crt %s/s.pem alpn h3" % (port["quic"], work), ""),
                             ("lua", "127.0.0.1:%d" % port["lua"], "    http-request set-header x-l %[lua.f]\n")]:
        proxy += "frontend %s\n    bind %s\n%s    default_backend b\n" % (name, bind, rule)
    proxy += "backend b\n    server s 127.0.0.1:%d\n" % port["origin"]
    origin = common % "" + """frontend o
    bind 127.0.0.1:%d
    http-request return status 200 content-type text/plain string hello
""" % port["origin"]
    bridge = common % "" + """frontend g
    bind 127.0.0.1:%d
    default_backend b
backend b
    server s quic4@127.0.0.1:%d ssl verify none alpn h3 sni str(a.example)
""" % (port["bridge"], port["quic"])
    clients = {"http1": ["--http1.1", "http://127.0.0.1:%d" % port["http1"]],
               "http2": ["--http2-prior-knowledge", "http://127.0.0.1:%d" % port["http2"]],
               "tls": ["--http1.1", "-k", "https://127.0.0.1:%d" % port["tls"]],
               "quic": ["--http1.1", "http://127.0.0.1:%d" % port["bridge"]],
               "lua": ["--http1.1", "http://127.0.0.1:%d" % port["lua"]]}

    def start(binary, name, config):
        path = Path(work, name + ".cfg")
        path.write_text(config)
        out = open(Path(work, name + ".log"), "w")
        proc = subprocess.Popen([binary, "-db", "-f", str(path)], stdout=out, stderr=out, cwd=work,
                                env={**os.environ, "TMPDIR": work})
        time.sleep(0.5)
        if proc.poll() is not None:
            sys.exit("%s did not start: %s" % (name, Path(work, name + ".log").read_text()))
        return proc

    def drive(name, count):
        options, url = clients[name][:-1], clients[name][-1]
        said = subprocess.run(["curl", "-s", "--noproxy", "*", "-w", " %{http_code}\n", *options, "%s/?[1-%d]" % (url, count)],
                              stdout=subprocess.PIPE, text=True, timeout=600).stdout
        good = said.count("hello 200")
        if good != count:
            sys.exit("%s: %d of %d requests answered" % (name, good, count))

    taken = {name: {"C": [], "ours": []} for name in clients}
    server = start(ref, "origin", origin)
    for turn in range(3):
        for label, binary in [("C", ref), ("ours", ours)]:
            under, between = start(binary, "proxy", proxy), start(ref, "bridge", bridge)
            for name in clients:
                drive(name, 200)
                before = cpu_seconds(under.pid)
                drive(name, requests)
                taken[name][label].append((cpu_seconds(under.pid) - before) / requests * 1e6)
            for proc in (under, between):
                proc.kill()
                proc.wait()
    server.kill()
    server.wait()
    result = {}
    for name, per in taken.items():
        c, o = (sorted(per[label])[1] for label in ("C", "ours"))
        result[name] = {"C": round(c, 1), "ours": round(o, 1), "factor": round(o / c, 2) if c else None}
    return result


def end_all(work):
    """Whatever a script left running or on disk. Every process of ours inherited TMPDIR, also those which left their
    script's process group."""
    ended = 0
    for entry in os.listdir("/proc"):
        try:
            if entry.isdigit() and int(entry) != os.getpid() and \
                    ("TMPDIR=%s\0" % work).encode() in Path("/proc", entry, "environ").read_bytes():
                os.kill(int(entry), signal.SIGKILL)
                ended += 1
        except OSError:
            pass
    if ended:
        print("ended %d processes which a script had left running" % ended, flush=True)
    shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out", help="file a line of JSON is added to")
    parser.add_argument("--seed", type=int, default=random.randrange(1, 100000))
    parser.add_argument("--cases", type=int, default=16, help="per area")
    parser.add_argument("--areas", help="only these, by name")
    parser.add_argument("--ours", default=str(ROOT / "target/debug/haproxy"))
    parser.add_argument("--lua-run", default=str(ROOT / "target/debug/examples/lua-run"))
    parser.add_argument("--ref", help="the reference's directory")
    parser.add_argument("--budget", type=float, default=900, help="seconds; no script runs past them")
    parser.add_argument("--again", type=int, default=4, help="turns of a script in which ours differs")
    parser.add_argument("--keep", help="a directory for the output of the scripts")
    parser.add_argument("--cpu", metavar="BINARY", help="measure CPU per request of this release build instead")
    parser.add_argument("--requests", type=int, default=20000, help="per turn of --cpu")
    args = parser.parse_args()
    started = time.time()
    if not args.ref:
        said = subprocess.run(py(SKILLS / "catch-up/scripts/port.py", "where"), cwd=ROOT, stdout=subprocess.PIPE,
                              text=True, check=True).stdout
        args.ref = next(line.split(": ", 1)[1].strip() for line in said.splitlines() if line.startswith("C reference"))
    if args.keep:
        args.keep = os.path.abspath(args.keep)
        os.makedirs(args.keep, exist_ok=True)
    table = areas()
    wanted = args.areas.split(",") if args.areas else list(table)
    if set(wanted) - set(table):
        sys.exit("no such area: " + " ".join(set(wanted) - set(table)))

    # A short path: unix sockets are made in it.
    work = tempfile.mkdtemp(prefix="sample-")
    atexit.register(end_all, work)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    ref = os.path.join(args.ref, "haproxy")

    def stripped(source, name):
        if not os.path.exists(source):
            sys.exit("build first: %s is not there" % source)
        path = os.path.join(work, name)
        shutil.copy(source, path)
        subprocess.run(["strip", path], check=False)
        return path

    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, stdout=subprocess.PIPE,
                          text=True).stdout.strip()
    load = os.getloadavg()
    if args.cpu:
        result = cpu_part(work, ref, stripped(args.cpu, "haproxy"), args.requests)
        after = os.getloadavg()
        print("CPU microseconds per request, commit %s, load %.1f at the start, %.1f at the end" % (head, load[0], after[0]))
        for name, r in result.items():
            print("%-6s C %7.1f  ours %7.1f  factor %s" % (name, r["C"], r["ours"], r["factor"]))
        with open(args.out, "a") as out:
            out.write(json.dumps({"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                                  "commit": head, "requests": args.requests, "load": [load[0], after[0]],
                                  "cpu": result}) + "\n")
        return

    ours = stripped(args.ours, "haproxy")
    lua = stripped(args.lua_run, "lua-run")
    # The interpreter of the reference, for the C side of the Lua scripts.
    liblua = os.path.join(work, "liblua-run")
    Path(liblua).write_text('#!/bin/sh\nexec %s -I %s one 0 < "$1"\n' % (sys.executable, LUA / "liblua.py"))
    os.chmod(liblua, 0o755)
    runs = [("C", Run(work, args.ref, ref, ref, liblua)), ("ours", Run(work, args.ref, ref, ours, lua))]

    print("seed %d, %d cases per area, commit %s, load %.1f %.1f %.1f on %d cores" % (
        args.seed, args.cases, head, *load, os.cpu_count()), flush=True)
    lanes, result, deadline = Lanes(), {}, started + args.budget
    # First what goes by the clock, one after another; then the rest, two lanes full.
    for name in [n for n in wanted if table[n][0]]:
        area(name, *table[name], runs, args, lanes, deadline, result)
    threads = []
    for name in [n for n in wanted if not table[n][0]]:
        thread = threading.Thread(target=area, args=(name, *table[name], runs, args, lanes, deadline, result))
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join()

    figures = [r["figure"] for r in result.values() if r["figure"] is not None]
    total = round(sum(figures) / len(figures), 1) if figures else None
    took, after = time.time() - started, os.getloadavg()
    print("\n%-16s %5s %7s %4s %4s  %s" % ("area", "cases", "reached", "ours", "C", "figure"))
    for name in wanted:
        r = result.get(name)
        if r:
            print("%-16s %5d %7d %4d %4d  %s%s" % (
                name, r["cases"], r["reached"], r["ours"], r["C"],
                "%.1f%%%s" % (r["figure"], "  [%s]" % r["note"] if r["note"] else "") if r["figure"] is not None
                else "- " + r["note"],
                "  (%d left out: the reference ended)" % r["crashed"] if r["crashed"] else ""))
    print("%-16s %s over %d of %d areas; seed %d; %.0f s; load %.1f at the start, %.1f at the end" % (
        "all", "%.1f%%" % total if total is not None else "-", len(figures), len(wanted), args.seed, took, load[0],
        after[0]))
    for name in wanted:
        if result.get(name, {}).get("differ"):
            print("\n%s differs where C agrees with itself (%d):" % (name, len(result[name]["differ"])))
            print("\n".join("  " + line for line in result[name]["differ"][:3]))
    line = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "commit": head,
            "seed": args.seed, "cases_per_area": args.cases, "seconds": round(took), "load": [load[0], after[0]],
            "total": total,
            "areas": {n: {k: v for k, v in result[n].items() if k != "differ"} for n in wanted if n in result}}
    with open(args.out, "a") as out:
        out.write(json.dumps(line) + "\n")


if __name__ == "__main__":
    main()
