#!/usr/bin/env python3
"""The large copies one kept request makes: size, function and line of each `memcpy` and `memmove`.

    bigmoves.py BINARY [MIN]          MIN: the smallest size shown (default 400 bytes)

BINARY is ours, a release build with symbols (CARGO_PROFILE_RELEASE_DEBUG=1 CARGO_PROFILE_RELEASE_STRIP=none). It
runs under gdb in front of the reference, which answers 100 bytes; three requests go first, four are counted. A large
value moved in or out of a future shows here with the `await` which holds it; callgrind only counts its instructions.
Copies the compiler wrote in place (a fixed small size) are not calls and do not show."""
import collections, os, random, re, socket, subprocess, sys, tempfile, time

REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
# gdb takes `memcpy` by name for a resolver which is never called again: the address is read from our own table.
GDB = """
import gdb
gdb.execute("set pagination off")
gdb.execute("handle SIGPIPE nostop noprint pass")
gdb.execute("break main")
gdb.execute("run")
gdb.execute("delete")
pid = gdb.selected_inferior().pid
path = os.path.realpath(gdb.current_progspace().filename)
base = min(int(l.split("-")[0], 16) for l in open("/proc/%d/maps" % pid) if l.rstrip().endswith(path))

class Copy(gdb.Breakpoint):
    def stop(self):
        frame = gdb.newest_frame()
        size = int(frame.read_register("rdx"))
        if size < MIN:
            return False
        frame, seen = frame.older(), []
        while frame and len(seen) < 2:
            line = frame.find_sal()
            if line.symtab and "/crates/" in line.symtab.fullname():
                seen.append("%s:%d %s" % (line.symtab.fullname().split("/crates/")[1], line.line, str(frame.name())[:80]))
            frame = frame.older()
        print("COPY\\t%d\\t%s" % (size, " <- ".join(seen)), flush=True)
        return False

for target in {int.from_bytes(gdb.selected_inferior().read_memory(base + at, 8).tobytes(), "little") for at in OFFSETS}:
    Copy("*0x%x" % target)
gdb.execute("continue")
"""


def free_port():
    while True:
        port = random.randrange(20000, 30000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port


def main(binary, smallest):
    binary = os.path.realpath(binary)
    relocations = subprocess.run(["objdump", "-R", binary], capture_output=True, text=True, check=True).stdout
    offsets = [int(line.split()[0], 16) for line in relocations.splitlines() if re.search(r" mem(cpy|move)@", line)]
    with tempfile.TemporaryDirectory(prefix="bigmoves-") as d:
        fe, be = free_port(), free_port()
        head = "global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 5s\n"
        with open(d + "/o.cfg", "w") as f:
            f.write(head + "frontend o\n  bind 127.0.0.1:%d\n  http-request return status 200 content-type text/plain string %s\n" % (be, "x" * 100))
        with open(d + "/c.cfg", "w") as f:
            f.write(head + "frontend fe\n  bind 127.0.0.1:%d\n  default_backend b\nbackend b\n  server s 127.0.0.1:%d\n" % (fe, be))
        with open(d + "/g.py", "w") as f:
            f.write("import os\n" + GDB.replace("OFFSETS", repr(offsets)).replace("MIN", str(smallest)))
        out = d + "/gdb.out"
        origin = subprocess.Popen([REF, "-db", "-f", d + "/o.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        debugger = subprocess.Popen(["timeout", "-s", "KILL", "90", "gdb", "-batch", "-nx", "-x", d + "/g.py", "--args", binary, "-db", "-f", d + "/c.cfg"],
                                    stdout=open(out, "w"), stderr=subprocess.STDOUT, start_new_session=True)
        try:
            for _ in range(200):
                try:
                    client = socket.create_connection(("127.0.0.1", fe), 30)
                    break
                except OSError:
                    time.sleep(0.2)
            else:
                sys.exit(open(out).read()[-2000:])

            def exchange():
                client.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n")
                got = b""
                while b"x" * 100 not in got:
                    got += client.recv(65536) or sys.exit("closed:\n" + open(out).read()[-2000:])

            for _ in range(3):
                exchange()
            time.sleep(0.5)
            begin = os.path.getsize(out)
            for _ in range(4):
                exchange()
            time.sleep(0.5)
            text = open(out).read()[begin:]
        finally:
            # gdb's process group holds the proxy too.
            try:
                os.killpg(debugger.pid, 9)
            except ProcessLookupError:
                pass
            # the proxy is in a group of its own
            subprocess.run(["pkill", "-9", "-f", "^" + re.escape(binary) + " -db -f " + d], check=False)
            origin.kill()
            origin.wait()
            debugger.wait()
        counts = collections.Counter(tuple(l.split("\t")[1:]) for l in text.splitlines() if l.startswith("COPY\t"))
        total = 0
        for (size, where), n in sorted(counts.items(), key=lambda item: -int(item[0][0])):
            total += int(size) * n
            print("%5.2f x %6s  %s" % (n / 4, size, where))
        print("bytes per request in copies of %d and more: %d" % (smallest, total / 4))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 400)
