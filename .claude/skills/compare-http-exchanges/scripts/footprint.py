#!/usr/bin/env python3
"""How much code and data one kept-alive request touches, of ours or the reference. Figures of where things lie,
which load on the machine does not disturb.

    footprint.py code BINARY [N]    lines of 64 bytes and pages of 4 kB and 2 MB of code, by object (callgrind, 40
                                    connections), and those which run for every other request or more
    footprint.py data BINARY [N]    distinct data lines and pages a request reads and writes (lackey, 1 connection),
                                    by mapping, and the functions which first touch the lines of the heap (some
                                    three minutes: run it in the background)
    footprint.py stalls BINARY [N]  loads which have to wait for a narrower or shifted store before them (lackey, 1
                                    connection): how many a request, with load and store by function and source line
                                    (no simulation of the cache shows these; some 15 cycles each, more in a chain)

The binary needs its symbols for the names (scripts/release/build.sh keeps them). `rw-p` anonymous mappings are the
heap, `rwxp` the stack under valgrind."""
import bisect, collections, os, random, re, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path
HERE = Path(__file__).resolve().parent
os.environ["GLIBC_TUNABLES"] = "glibc.cpu.x86_rep_movsb_threshold=100000000"
LOAD_SOURCE = HERE / "../../compare-quic-interop/runtime/load.rs"


def code(binary, n, work):
    dump = work / "callgrind"
    env = dict(os.environ, VALGRIND="--dump-instr=yes", CONNS="40", MAXC="2000", PYTHONDONTWRITEBYTECODE="1")
    subprocess.run([sys.executable, str(HERE / "icount.py"), binary, "keep", "ir", str(n), str(dump)], env=env, check=True)
    objects, hits = {}, collections.defaultdict(collections.Counter)
    current, last, call = None, 0, False
    for line in dump.open():
        first = line[0]
        if first.isdigit() or first in "+-*":
            fields = line.split()
            a = fields[0]
            last = last if a == "*" else last + int(a, 0) if a[0] in "+-" else int(a, 0)
            if call:
                call = False  # what a call costs with its callees, at the calling instruction
            elif len(fields) > 2:
                hits[current][last] += int(fields[2])
        elif line.startswith(("ob=", "cob=")):
            found = re.match(r"c?ob=\((\d+)\)\s*(.*)", line.rstrip())
            if found:
                if found.group(2):
                    objects[found.group(1)] = found.group(2)
                if first == "o":
                    current = objects[found.group(1)]
        elif line.startswith("calls="):
            call = True
    print("instructions/request", sum(sum(c.values()) for c in hits.values()) // n)
    print(f"{'object':28}{'instr/req':>10}{'lines':>8}{'kB':>5}{'4k pages':>9}{'2M':>4}")
    for name, c in sorted(hits.items(), key=lambda item: -sum(item[1].values())):
        if sum(c.values()) >= 20 * n:
            lines = len({a >> 6 for a in c})
            print(f"{name.rsplit('/', 1)[-1][:28]:28}{sum(c.values()) // n:10}{lines:8}{lines * 64 // 1024:5}"
                  f"{len({a >> 12 for a in c}):9}{len({a >> 21 for a in c}):4}")
    hot = {(name, a >> 6) for name, c in hits.items() for a, v in c.items() if v >= n / 2}
    pages = {(name, line >> 6) for name, line in hot}
    print(f"run for every other request or more: {len(hot)} lines ({len(hot) * 64 // 1024} kB) in {len(pages)} pages")


def data(binary, n, work, stalls=False):
    for source, name in ((HERE / ("stalls.rs" if stalls else "footprint.rs"), "filter"), (LOAD_SOURCE, "load")):
        subprocess.run(["rustc", "-O", "--edition", "2021", "-o", str(work / name), str(source)], check=True)
    while True:
        port = random.randrange(20000, 30000)
        with socket.socket() as a, socket.socket() as b:
            try:
                a.bind(("127.0.0.1", port))
                b.bind(("127.0.0.1", port + 1))
                break
            except OSError:
                pass
    config, flag, out = work / "c.cfg", work / "flag", work / "out"
    config.write_text("global\n  nbthread 1\n  maxconn 100\ndefaults\n  mode http\n  timeout client 300s\n"
                      "  timeout server 300s\n  timeout connect 50s\nfrontend fe\n"
                      f"  bind 127.0.0.1:{port}\n  default_backend be\nbackend be\n  server s1 127.0.0.1:{port + 1}\n")

    def load(count):
        result = subprocess.run([str(work / "load"), "load", str(port), "/100", "1", str(count), "0"],
                                capture_output=True, text=True, timeout=600)
        return '"bad": 0' in result.stdout

    origin = subprocess.Popen([str(work / "load"), "serve", str(port + 1)], stdout=subprocess.DEVNULL)
    traced = subprocess.Popen(["valgrind", "--tool=lackey", "--trace-mem=yes", "--log-fd=1", binary, "-db", "-f",
                               str(config)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    # 40000: some instructions more than a kept request of either proxy runs.
    arguments = [str(flag), str(out)] if stalls else [str(flag), "40000", str(out)]
    reader = subprocess.Popen([str(work / "filter"), *arguments], stdin=traced.stdout)
    try:
        for _ in range(3000):
            time.sleep(0.1)
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                pass
        # The first requests of a traced process may pass the load's time limit, many on a loaded machine.
        assert any(load(1) for _ in range(30)) and load(20), "no answer from the traced proxy"
        time.sleep(1.0)
        flag.touch()
        time.sleep(0.2)
        assert load(n), "failed requests"
        time.sleep(1.0)
        maps = Path(f"/proc/{traced.pid}/maps").read_text().splitlines()
    finally:
        traced.kill()
        traced.wait()
        reader.wait()
        origin.kill()
        origin.wait()
    (report_stalls if stalls else report)(binary, out.read_text().splitlines(), *([n] if stalls else []), [line.split() for line in maps])


def report_stalls(binary, found, n, maps):
    base = min(int(m[0].split("-")[0], 16) for m in maps if len(m) > 5 and m[5] == binary)
    rows = [line.split() for line in found[1:]]
    rows = sorted(((int(load, 16), int(store, 16), size, len_, int(count) / n) for load, store, size, len_, count in rows),
                  key=lambda row: -row[4])
    print(f"stalled loads a request: {sum(row[4] for row in rows):.1f}, in {int(found[0].split()[1]) / n:.1f} waits more than 30 instructions apart")
    shown = [row for row in rows if row[4] >= 0.4][:60]
    addresses = [hex(a - base) for row in shown for a in row[:2]]
    named = subprocess.run(["addr2line", "-Cfips", "-e", binary], input="\n".join(addresses), capture_output=True, text=True).stdout
    # one entry an address, the lines of what was inlined into it behind the first
    entries = []
    for line in named.splitlines():
        if line.startswith(" (inlined by)"):
            entries[-1] += " <" + line[13:]
        else:
            entries.append(line)
    def short(entry):
        entry = re.sub(r"/\S*?/(crates/|registry/src/[^/]*/|library/)", "", entry)
        return entry[:330]
    for k, row in enumerate(shown):
        print(f"{row[4]:5.1f}  load {row[2]:>2} at {hex(row[0] - base)}: {short(entries[2 * k])}")
        print(f"       store {row[3]:>2} at {hex(row[1] - base)}: {short(entries[2 * k + 1])}")


def report(binary, trace, maps):
    print("\n".join(trace[1:3]))
    windows = max(1, int(trace[0].split()[-1]))
    ranges = [(*(int(x, 16) for x in m[0].split("-")), (m[5].rsplit("/", 1)[-1] if len(m) > 5 else "anon") + " " + m[1]) for m in maps]

    def mapping(address):
        return next((name for low, high, name in ranges if low <= address < high), "unmapped")

    lines, written = collections.Counter(), collections.Counter()
    for line in trace:
        if line[0] == "L":
            _, address, how = line.split()
            name = mapping(int(address, 16))
            lines[name] += 1
            written[name] += int(how) >> 1 & 1
    print("lines of the whole run by mapping (written):",
          ", ".join(f"{name} {count} ({written[name]})" for name, count in lines.most_common()))
    symbols = []
    for line in subprocess.run(["nm", "-nC", binary], capture_output=True, text=True).stdout.splitlines():
        fields = line.split(" ", 2)
        if len(fields) == 3 and fields[0] and fields[1] in ("t", "T", "w", "W"):
            symbols.append((int(fields[0], 16), fields[2]))
    starts = [a for a, _ in symbols]
    base = next(int(m[0].split("-")[0], 16) for m in maps if len(m) > 5 and m[5] == binary)
    first = collections.Counter()
    for line in trace:
        if line[0] == "T":
            _, ip, address, count = line.split()
            if mapping(int(address, 16)) == "anon rw-p":
                offset = int(ip, 16) - base
                inside = symbols and 0 < offset < 0x4000000
                first[symbols[bisect.bisect_right(starts, offset) - 1][1] if inside else "a library"] += int(count)
    print(f"heap lines a request, by who touches them first: {sum(first.values()) / windows:.0f}")
    for name, count in first.most_common(25):
        print(f"{count / windows:8.1f} {name[:150]}")


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("code", "data", "stalls"):
        sys.exit(__doc__)
    what, binary = sys.argv[1], os.path.abspath(sys.argv[2])
    work = Path(tempfile.mkdtemp(prefix="footprint-"))
    try:
        if what == "code":
            code(binary, int(sys.argv[3]) if len(sys.argv) > 3 else 3000, work)
        else:
            data(binary, int(sys.argv[3]) if len(sys.argv) > 3 else 100, work, what == "stalls")
    finally:
        shutil.rmtree(work)
