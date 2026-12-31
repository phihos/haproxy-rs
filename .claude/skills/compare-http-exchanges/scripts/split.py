#!/usr/bin/env python3
"""CPU of a proxy by part, from a cpu-clock profile: the kernel by what it does, user time by the source of the
innermost inlined frame (parsing and rules, allocator, logs and counters, each part of tokio, drops, our own async
functions), so that the few large functions of a build with a profile come apart.

    split.py PERF.DATA BINARY REQUESTS ours|c [-v]      microseconds a request

`perf record -e cpu-clock -F 25000 -p PID` of the proxy while the load runs (perf is under /usr/lib/linux-tools/*/).
BINARY is the absolute path which was run. Ours needs line tables and the code of the shipped one:
scripts/release/build.sh --profile FILE with `RUSTC_WRAPPER` set to a script which runs
`"$@" -Cdebuginfo=line-tables-only -Cstrip=none`. A debuginfo setting of cargo or of RUSTFLAGS renames every symbol,
and the profile then matches nothing without a word. The machine's clock under perf and load runs high: take the
shares from here and the totals from saturate.py."""
import sys, re, subprocess, collections, glob
data, binary, n, who = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
perf = sorted(glob.glob("/usr/lib/linux-tools/*/perf"))[-1]
script = subprocess.run([perf, "script", "-i", data, "-F", "ip,sym,symoff,dso", "--no-demangle"], capture_output=True, text=True).stdout
symbols = {}
for line in subprocess.run(["nm", binary], capture_output=True, text=True).stdout.splitlines():
    f = line.split()
    if len(f) == 3 and f[1] in "tTwW":
        symbols[f[2]] = int(f[0], 16)

def kernel(s):
    for name, p in [("k: epoll", r"^(ep_|do_epoll|__x64_sys_epoll|sys_epoll)"),
                    ("k: scheduling, wake-ups", r"(try_to_wake|ttwu|schedule|sched|finish_task_switch|enqueue_|dequeue_|update_curr|_wakeup|wake_up|idle|native_write_msr|switch_mm|pick_next|__switch_to)"),
                    ("k: irq restore (deferred work)", r"_raw_spin_unlock_irq"),
                    ("k: network stack", r"(tcp|skb|ip_|__ip|inet|net|dev|sock|napi|nf_|loopback|bbr|dst_|qdisc|kfree|slab|kmem|csum|copy|page_frag|sk_|validate_xmit|process_backlog|__dev)"),
                    ("k: syscall entry, fd", r"(syscall|entry_|fdget|fput|rcu|security_|apparmor|aa_|vfs|ksys|restore_regs|srso)")]:
        if re.search(p, s):
            return name
    return "k: other"

wanted, totals, parts = collections.Counter(), collections.Counter(), collections.defaultdict(collections.Counter)
for line in script.splitlines():
    f = line.split()
    if len(f) < 3:
        continue
    dso = f[-1].strip("()")
    name, _, offset = f[1].rpartition("+")
    name = name or f[1]
    if "kernel" in dso:
        k = kernel(name); totals[k] += 1; parts[k][name] += 1
    elif dso == binary and name in symbols and who == "ours":
        wanted[symbols[name] + int(offset, 16)] += 1
    else:
        if re.search(r"clock_gettime|vdso", name + dso):
            k = "clock"
        elif re.search(r"memcpy|memmove|memset|memcmp|bcmp|memchr|strlen|strcmp", name):
            k = "copies, fills, compares (moves)"
        elif re.search(r"malloc|_int_|^free|^cfree|__libc_free|realloc|calloc|^__pool|^pool_|tcache|unlink_chunk", name):
            k = "allocator"
        elif re.search(r"^(__libc_|__GI_)?(send|recv|write|read|epoll_wait|epoll_ctl|sendto|recvfrom|sendmsg|recvmsg|syscall)$|pthread_\w*cancel|__errno", name):
            k = "libc syscall wrappers"
        elif who == "c":
            if re.search(r"^(run_tasks_from_lists|process_runnable_tasks|run_poll_loop|_do_poll|fd_|updt_fd|_update_fd|wake_expired|next_timer|__task_|task_|tasklet|eb32|eb_|__eb|conn_fd_handler|sock_conn_iocb|signal_process|activity|sched_)", name):
                k = "runtime: poller, scheduler, timers"
            elif re.search(r"^(h1_|htx_|http_|h1m|hpack)", name):
                k = "parsing, rules, HTTP messages"
            elif re.search(r"log|count|stats|_stream_process_counters|sess_change|_inc_|_add_", name):
                k = "logs and counters"
            elif re.search(r"^(conn_|ci_|co_|b_|raw_sock|sock_)", name):
                k = "connection layer"
            else:
                k = "stream, lb, queue"
        else:
            k = "libc other"
        totals[k] += 1; parts[k][name] += 1

found = subprocess.run(["addr2line", "-a", "-i", "-f", "-C", "-e", binary], input="\n".join(map(hex, wanted)),
                       capture_output=True, text=True).stdout.splitlines() if wanted else []
frames = []
for line in found:
    if line.startswith("0x"):
        frames.append([])
    else:
        frames[-1].append(line)

def classify(frame):
    names = " ".join(frame[0::2])
    places = [p.split(" (disc")[0].rsplit(":", 1)[0] for p in frame[1::2]]
    for p in places:
        if "/library/" in p or p.startswith("/rustc/") or "?" in p:
            continue
        ours = re.search(r"crates/(hap[a-z-]*)/src/(.*)", p)
        other = re.search(r"registry/src/[^/]+/([a-z0-9_-]+)-[0-9.]+/src/(.*)", p)
        if other:
            c, f = other[1], other[2]
            if c == "mio": return "tokio: driver (mio, epoll loop)", f
            if c == "tokio":
                if re.search(r"(^|/)time/|clock", f): return "tokio: timers", f
                if re.search(r"io/(scheduled_io|registration)|poll_evented|^net/|registration_set", f): return "tokio: io registration and readiness", f
                if re.search(r"io/driver|signal|process", f): return "tokio: driver (mio, epoll loop)", f
                if re.search(r"^sync/|loom/", f): return "tokio: sync (notify, watch, channels, wakers)", f
                if re.search(r"^io/", f): return "tokio: io adapters", f
                return "tokio: scheduler (tasks, LocalSet, select, budget)", f
            if c in ("parking_lot", "lock_api"): return "our locks (parking_lot)", c
            continue
        if ours:
            c, f = ours[1], ours[2]
            if "drop_glue" in names or "drop_in_place" in names: return "drops of our values", c + "/" + f
            if c == "hap-http" or re.search(r"^(http_rules|h1/|sample|acl|filters)|stream/(phases|rules)", f) or c in ("hap-sample",):
                return "parsing, rules, HTTP messages", c + "/" + f
            if re.search(r"^log|counters|stream/count", f): return "logs and counters", c + "/" + f
            if c == "hap-net": return "connection layer (hap-net)", f
            return "stream, lb, queue, session (our async functions)", c + "/" + f
    if "drop_glue" in names or "drop_in_place" in names: return "drops of our values", frame[0][:60]
    return "std alone", frame[0][:60] if frame else "?"

for a, fr in zip(wanted, frames):
    k, f = classify(fr)
    totals[k] += wanted[a]; parts[k][f] += wanted[a]
scale = 40.0 / n
kern = sum(c for k, c in totals.items() if k.startswith("k: "))
print(f"total {sum(totals.values())*scale:.2f}  kernel {kern*scale:.2f}  user {(sum(totals.values())-kern)*scale:.2f}")
for k, c in sorted(totals.items(), key=lambda x: (x[0].startswith("k: "), -x[1])):
    print(f"{c*scale:6.2f} {k}" + ("   [" + ", ".join(f"{m[:45]} {v*scale:.2f}" for m, v in parts[k].most_common(5)) + "]" if "-v" in sys.argv else ""))
