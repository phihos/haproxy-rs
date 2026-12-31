#!/usr/bin/env python3
"""Where the time of a lesson goes: what each side ran and slept, and what TCP says of the connection.

    lesson_waits.py RUNS LABEL=TEACHER:LEARNER...      release builds, under quiet.sh; ENTRIES=n (1000000)

The pairings are run in turns, RUNS times each. A line a run: the time from the start of the newcomer until it holds
all, then for each side the CPU and the wait for a core (`schedstat`, ns exact) and its voluntary context switches,
and of the teacher's socket the data segments, the bytes and the milliseconds it was stopped by the learner's window
(`rwnd`). A learner whose CPU is the whole time is what the teacher waits for. Then the medians, without the runs in
which the newcomer had a second session (`twice`: the two ends connected at once and the lesson started again, after
a random delay; both programs do it, ours more often under load).
"""
import ctypes, os, re, resource, socket, statistics, struct, sys, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cost  # noqa: E402

N = cost.ENTRIES
libc = ctypes.CDLL(None, use_errno=True)


def threads(pid, name):
    for t in os.listdir(f"/proc/{pid}/task"):
        yield open(f"/proc/{pid}/task/{t}/{name}").read()


def spent(pid):
    """CPU and wait for a core in seconds, voluntary context switches."""
    run = wait = switches = 0
    for text in threads(pid, "schedstat"):
        a, b, _ = text.split()
        run, wait = run + int(a), wait + int(b)
    for text in threads(pid, "status"):
        switches += int(re.search(r"^voluntary_ctxt_switches:\s+(\d+)", text, re.M)[1])
    return run / 1e9, wait / 1e9, switches


def tcp_info(pid, ports):
    """`struct tcp_info` of the process's connection with the peer, read from a copy of its descriptor (root)."""
    pidfd = libc.syscall(434, pid, 0)
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            got = libc.syscall(438, pidfd, int(fd), 0)
            if got < 0:
                continue
            try:
                s = socket.socket(fileno=got)
            except OSError:
                os.close(got)
                continue
            with s:
                try:
                    if s.family != socket.AF_INET or s.getpeername()[1] not in ports and s.getsockname()[1] not in ports:
                        continue
                    info = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
                except OSError:
                    continue
                return (struct.unpack_from("I", info, 156)[0], struct.unpack_from("Q", info, 200)[0],
                        struct.unpack_from("Q", info, 176)[0] / 1000)
    finally:
        os.close(pidfd)
    return 0, 0, 0


def run(teacher, learner):
    nodes = cost.Nodes(teacher, "AB", cost.table_of("t", "gpc0,conn_cnt,http_req_rate(10s)"))
    try:
        nodes.start("A")
        took, _ = cost.fill(nodes, "A", ["t"], N)
        time.sleep(max(0, 11 - took))
        a = nodes.proc["A"].pid
        before = spent(a)
        nodes.binary = learner
        begin = time.time()
        b = nodes.start("B").pid
        while nodes.used("B") < N and time.time() - begin < 60:
            time.sleep(0.01)
        took = time.time() - begin
        sa, sb = spent(a), spent(b)
        sa = tuple(x - y for x, y in zip(sa, before))
        twice = sum(map(int, re.findall(r"new_conn=(\d+)", nodes.cli("B", "show peers")))) > 1
        segments, sent, limited = tcp_info(a, {nodes.port["A"], nodes.port["B"]})
        return dict(took=took, a_cpu=sa[0], a_runq=sa[1], a_sleeps=sa[2], b_cpu=sb[0], b_runq=sb[1], b_sleeps=sb[2],
                    segments=segments, MB=sent / 1e6, rwnd_ms=limited, twice=twice)
    finally:
        nodes.close()


def shown(values):
    return " ".join(f"{k} {v:.3f}" if isinstance(v, float) else f"{k} {v}" for k, v in values.items())


def main():
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
    pairs = {}
    for arg in sys.argv[2:]:
        label, both = arg.split("=")
        pairs[label] = [os.path.abspath(p) for p in both.split(":")]
    seen = {label: [] for label in pairs}
    for i in range(int(sys.argv[1])):
        for label, pair in pairs.items():
            values = run(*pair)
            seen[label].append(values)
            print(label, i, shown(values), flush=True)
    for label, rows in seen.items():
        once = [r for r in rows if not r["twice"]] or rows
        medians = {k: float(statistics.median(r[k] for r in once)) for k in once[0] if k != "twice"}
        print(f"median {label} (n {len(once)}, twice {len(rows) - len(once)})", shown(medians))


main()
