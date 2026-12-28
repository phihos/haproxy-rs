#!/usr/bin/env python3
"""Whose instructions a callgrind dump of our binary holds: tokio and mio by part, our crates, libc, per request.

    attribute.py DUMP N              DUMP: an OUT of icount.py (`ir`, N requests), of a release build with symbols:
        CARGO_PROFILE_RELEASE_DEBUG=1 CARGO_PROFILE_RELEASE_STRIP=none cargo build --release -p haproxy

A line of an inlined function counts for the file it was written in (callgrind's `fi`/`fe`), so tokio inlined into our
code is still tokio's. Lines of the standard library count for whoever's function holds them. memcpy and the allocator
are listed apart, with who calls them. Also printed: calls per request of the poller, of task polls, wakes, timers."""
import collections
import re
import sys

PARTS = [
    ("task harness (cells, state, wakers)", r"tokio-[^/]*/src/(runtime/task/(?!local)|task/(?!local|coop|yield))"),
    ("LocalSet", r"tokio-[^/]*/src/(task/local|runtime/local_runtime)"),
    ("I/O driver, registrations, AsyncFd", r"tokio-[^/]*/src/(runtime/io/|io/async_fd|runtime/driver|io/poll_evented)"),
    ("timers", r"tokio-[^/]*/src/(runtime/time|time/)"),
    ("sync (Notify, oneshot, mpsc, watch)", r"tokio-[^/]*/src/(sync/|loom/)"),
    ("scheduler, park, budget, context", r"tokio-[^/]*/src/(runtime/(scheduler|context|park|coop|metrics)|task/coop|task/yield|runtime/thread_id)"),
    ("select!, pin and other macros", r"tokio-[^/]*/src/(macros|future)"),
    ("tokio other (util lists, io traits)", r"tokio-[^/]*/src/"),
    ("mio", r"/mio-[^/]*/src/"),
    ("parking_lot", r"/parking_lot"),
    ("our hap-proxy", r"crates/hap-proxy/"),
    ("our hap-http", r"crates/hap-http/"),
    ("our hap-net", r"crates/hap-net/"),
    ("our other crates", r"crates/"),
]
STD = re.compile(r"/rustc/|/rust/library/|/lib/rustlib/|/rust/deps/|^\?\?\?$|^$")
LIBC = [
    ("libc memcpy/memmove/memset", r"mem(cpy|move|set)"),
    ("allocator (malloc, free, realloc)", r"^(malloc|free|realloc|calloc|_int_|unlink_chunk|malloc_consolidate|tcache|sysmalloc|__libc_(malloc|free|calloc|realloc)|memalign|posix_memalign)"),
]


def parse(path):
    names, files, objects = {}, {}, {}
    own = collections.Counter()          # (function, file, object) -> instructions
    calls = collections.Counter()        # (caller, callee) -> calls
    home = {}                            # function -> its file
    function = callee = current = obj = None
    pending = None

    def name(table, text):
        m = re.match(r"\((\d+)\)\s*(.*)", text)
        if not m:
            return text
        if m[2]:
            table[m[1]] = m[2]
        return table[m[1]]

    def strip(text):
        return re.sub(r"'\d+$", "", text)

    for line in open(path):
        line = line.rstrip("\n")
        if not line:
            continue
        if line[0] in "0123456789+-*":
            if pending is not None:
                calls[function, callee] += pending
                pending = None
                continue
            parts = line.split()
            if len(parts) > 1:
                own[function, current, obj] += int(parts[1])
            continue
        key, _, value = line.partition("=")
        if key == "ob":
            obj = name(objects, value)
        elif key == "cob":
            name(objects, value)
        elif key == "fl":
            current = name(files, value)
            fl = current
        elif key in ("fi", "fe"):
            current = name(files, value)
        elif key in ("cfi", "cfl"):
            name(files, value)
        elif key == "fn":
            function = strip(name(names, value))
            home.setdefault(function, fl)
            current = fl
        elif key == "cfn":
            callee = strip(name(names, value))
        elif key == "calls":
            pending = int(value.split()[0])
    return own, calls, home


def part_of(function, file, home):
    for label, pattern in LIBC:
        if re.search(pattern, function) and "::" not in function:
            return label
    for candidate in (file, home.get(function, "")):
        if candidate and not STD.search(candidate):
            for label, pattern in PARTS:
                if re.search(pattern, candidate):
                    return label
            if "/.cargo/registry/" in candidate:
                return "other dependencies"
            if "crates/" not in candidate:
                return "other: libc, start, unknown"
    # The standard library on its own (drop of an Arc, a BTreeMap): by name.
    for label, pattern in (("tokio other (util lists, io traits)", r"tokio::"), ("our hap-proxy", r"hap_proxy::"),
                           ("our hap-http", r"hap_http::"), ("our hap-net", r"hap_net::"), ("our other crates", r"hap_")):
        if re.search(pattern, function):
            return label
    return "standard library on its own" if "::" in function else "other: libc, start, unknown"


def main(path, n):
    own, calls, home = parse(path)
    parts = collections.Counter()
    functions = collections.Counter()
    for (function, file, _), count in own.items():
        label = part_of(function, file, home)
        parts[label] += count
        functions[label, function] += count
    total = sum(parts.values())
    print(f"instructions/request {total / n:.0f}")
    for label, count in parts.most_common():
        print(f"{count / n:9.0f} {100 * count / total:5.1f}%  {label}")
    runtime = sum(c for l, c in parts.items() if re.match("task|LocalSet|I/O|timers|sync|scheduler|select|tokio|mio", l))
    print(f"{runtime / n:9.0f} {100 * runtime / total:5.1f}%  = tokio and mio together")

    def per(pattern, exclude=None):
        found = collections.Counter()
        for (caller, callee), count in calls.items():
            if re.search(pattern, callee) and not (exclude and re.search(exclude, caller)):
                found[callee] += count
        return found

    print("\ncalls per request")
    for label, pattern in (
        ("epoll_wait", r"^epoll_wait|^epoll_pwait"), ("recv", r"^(recv|__libc_recv)$"), ("send/sendto", r"^(send|__send|__libc_send|sendto)$"),
        ("clock_gettime", r"clock_gettime"), ("malloc", r"^(malloc|calloc|realloc|posix_memalign|aligned_alloc)$"), ("free", r"^free$"),
        ("memcpy", r"^(__)?mem(cpy|move)"), ("task polls", r"tokio::runtime::task::raw::poll::<"),
        ("wakes (task)", r"wake_by_ref|wake_by_val"), ("ScheduledIo wake", r"ScheduledIo>::wake"), ("tasks spawned", r"tokio::task::local::Context>::spawn::<|::spawn_local::<"),
        ("timer (re)register", r"reregister$|TimerEntry::reset|Sleep::new_timeout|time::sleep::sleep"),
        ("Notify waiters", r"poll_notified"), ("LocalSet tick", r"LocalSet>::tick$"),
    ):
        found = per(pattern)
        total_calls = sum(found.values())
        print(f"{total_calls / n:9.2f}  {label}")
    for what, pattern in (("memcpy", r"^(__)?mem(cpy|move|set)"), ("malloc", r"^(malloc|calloc|realloc|posix_memalign)$"), ("clock_gettime", r"clock_gettime@"), ("ScheduledIo>::wake", r"ScheduledIo>::wake")):
        print(f"\nwho calls {what}, per request")
        found = collections.Counter()
        for (caller, callee), count in calls.items():
            if re.search(pattern, callee):
                found[caller] += count
        for caller, count in found.most_common(14):
            print(f"{count / n:9.2f}  {caller[:170]}")
    print("\nmost instructions within tokio and mio")
    for (label, function), count in functions.most_common():
        if re.match("task|LocalSet|I/O|timers|sync|scheduler|select|tokio|mio", label):
            if count / n < 40:
                break
            print(f"{count / n:9.0f}  [{label.split(' ')[0]}] {function[:160]}")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
