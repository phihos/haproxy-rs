#!/usr/bin/env python3
"""Every registered sample fetch in a log line of one kind, one frontend each, in both programs.

    every_fetch.py <reference haproxy> <ours> session|steps|uid        # 2 min

session: the error line of a request refused before it has a stream; steps: the lines of `log-steps accept,close`
around `http-request return`; uid: the same with the fetch in `unique-id-format`, which takes request fetches. A fetch
of one program which the other refuses in that place shows as a missing line. Values of the clock, of random numbers
and of ports always differ; so may TCP_INFO figures such as fc_reordering.
"""
import concurrent.futures, ctypes, os, random, re, select, shutil, signal, socket, subprocess, sys, tempfile, time

ARGS = ["", "(x)", "(1)", "(x,1)", "(f)", "(req.x)", "(txn.x)"]
NOISE = r"(date|pid|uuid|worker|src_port|fc_src_port|dst_port|fc_dst_port|cpu|rand|last_|lat_|master)"


def tied():
    """The proxy ends with the script, also where that is killed: a `timeout` leaves no `finally`."""
    ctypes.CDLL(None).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG


def run(binary, kind, names):
    d = tempfile.mkdtemp(prefix="evf-")
    head = "global\n maxconn 2000\ndefaults\n mode http\n timeout client 2s\n timeout server 2s\n timeout connect 1s\n"

    def section(tag, expr, port, log_port):
        if kind == "session":
            lines = [f'error-log-format "T{tag} E %ST %tsc %[{expr}] |"']
        elif kind == "uid":
            lines = [f'log-format "T{tag} %OG %ST %tsc %ID |"', f'unique-id-format "%[{expr}]"', "log-steps accept,close"]
        else:
            lines = [f'log-format "T{tag} %OG %ST %tsc %[{expr}] |"', "log-steps accept,close"]
        lines += [f"bind 127.0.0.1:{port}", f"log 127.0.0.1:{log_port} format raw local0", "http-request return status 200"]
        return f"frontend f{tag}\n " + "\n ".join(lines) + "\n"

    def accepted(name):
        for args in ARGS:
            path = f"{d}/c{random.SystemRandom().randrange(1 << 40)}.cfg"
            open(path, "w").write(head + section(0, name + args, 1, 2))
            if subprocess.run([binary, "-c", "-f", path], capture_output=True, timeout=10, preexec_fn=tied).returncode == 0:
                return name, args

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        found = [x for x in pool.map(accepted, names) if x]

    def free(base):
        try:
            for i in range(-1, len(found)):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if i < 0 else socket.SOCK_STREAM) as s:
                    s.bind(("127.0.0.1", base + i))
            return True
        except OSError:
            return False

    base = random.SystemRandom().randrange(10000, 30000)
    while not free(base):
        base = random.SystemRandom().randrange(10000, 30000)
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    sink.bind(("127.0.0.1", base - 1))
    path = d + "/all.cfg"
    open(path, "w").write(head + "".join(section(i, n + a, base + i, base - 1) for i, (n, a) in enumerate(found)))
    proc = subprocess.Popen([binary, "-db", "-f", path], stdout=subprocess.DEVNULL, stderr=open(d + "/err", "w"), preexec_fn=tied)
    out = {}
    try:
        time.sleep(1.5)
        assert proc.poll() is None, open(d + "/err").read()[-2000:]
        request = b"garbage\r\n\r\n" if kind == "session" else b"GET /p?q=1 HTTP/1.1\r\nHost: a\r\ncookie: x=1\r\n\r\n"
        for i, (name, args) in enumerate(found):
            try:
                with socket.create_connection(("127.0.0.1", base + i), timeout=2) as s:
                    s.sendall(request)
                    s.recv(4096)
            except OSError:
                pass
            lines = []
            while select.select([sink], [], [], 0.06)[0]:
                line = sink.recv(65535).decode(errors="replace").strip()
                lines.append(re.sub(r"\b\d{9,}\b", "N", re.sub(r"^.*?T\d+ ", "", line)))
            if proc.poll() is not None:
                print("left at", name)
                break
            out[name] = lines
    finally:
        proc.kill()
        proc.wait()
        shutil.rmtree(d, True)
    return out


def main():
    reference, ours, kind = sys.argv[1:4]
    listed = subprocess.run([reference, "-dKsmp", "-q", "-c", "-f", "/dev/null"], capture_output=True, text=True).stdout
    names = [m.group(1).strip() for m in map(re.compile(r"\[ [^\]]*\] ([^:(]+)").match, listed.splitlines()) if m]
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        a, b = pool.map(lambda binary: run(binary, kind, names), [reference, ours])
    differ = [n for n in a if a[n] != b.get(n) and not re.match(NOISE, n)]
    for n in differ:
        print(n, "\n  ref ", str(a[n])[:200], "\n  ours", str(b.get(n))[:200])
    print(f"{len(names)} fetches, {len(a)} in such a line, {len(differ)} differ; only ours takes {sorted(set(b) - set(a))}")


if __name__ == "__main__":
    main()
