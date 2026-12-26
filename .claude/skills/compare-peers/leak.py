#!/usr/bin/env python3
"""What a peer can make the reference and ours hold: each way of behaving for
some seconds, and the growth of the resident memory of each.

  leak.py <reference haproxy> <our haproxy> [--seconds S] [--only reconnect]
  leak.py <reference haproxy> <our haproxy> --stuck [--only silent,protocol]

--stuck: a peer asks for a lesson of many megabytes, reads none of it and stays,
then the session is ended in each way there is, without and with TLS: after
how many seconds the process has given up the connection.
"""
import argparse, os, random, resource, shutil, signal, socket, ssl, subprocess, sys, tempfile, threading, time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostile  # noqa: E402
from hostile import Instance, case, hello, lessons, number  # noqa: E402

resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))


def memory(instance):
    for line in open(f"/proc/{instance.proc.pid}/status"):
        if line.startswith("VmRSS"):
            return int(line.split()[1])


def connect(instance):
    s = socket.create_connection(("127.0.0.1", instance.port), 2)
    s.settimeout(2)
    return s


def drain(s, wait):
    s.settimeout(wait)
    try:
        while s.recv(65536):
            pass
    except OSError:
        pass


def reconnect(instance, corpus, rng):
    """Connects, says hello and something, and goes."""
    with connect(instance) as s:
        s.sendall(hello() + b"\0\0")
        if rng.random() < 0.5:
            drain(s, 0.005)


def damaged(instance, corpus, rng):
    with connect(instance) as s:
        s.sendall(case(corpus, rng))
        drain(s, 0.01)


def abandoned(instance, corpus, rng):
    """Cut hellos and resets."""
    s = connect(instance)
    s.sendall(hello()[:rng.randrange(1, 20)])
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\0\0\0\0\0\0\0")
    s.close()


def deaf(instance, corpus, rng):
    """Asks for the lesson over and over and reads nothing."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
    s.connect(("127.0.0.1", instance.port))
    s.settimeout(0.5)
    end = time.time() + 7
    try:
        s.sendall(hello())
        while time.time() < end:
            s.sendall(b"\0\0" * 200)
            time.sleep(0.05)
    except OSError:
        pass
    s.close()


def flood(instance, corpus, rng):
    """One session which sends lessons without end."""
    with connect(instance) as s:
        s.sendall(hello())
        whole = b"".join(bytes([k, w]) + (b"" if b is None else bytes([len(b)]) + b)
                         for k, w, b in corpus if b is None or len(b) < 240)
        end = time.time() + 2
        while time.time() < end:
            s.sendall(whole * 20)
            s.setblocking(False)
            try:
                s.recv(65536)
            except OSError:
                pass
            s.setblocking(True)


def held(instance, corpus, rng):
    """Many connections which say part of a hello and wait."""
    open_ones = []
    try:
        for _ in range(40):
            s = connect(instance)
            s.sendall(hello()[:rng.randrange(0, 15)])
            open_ones.append(s)
        time.sleep(1)
    except OSError:
        pass
    for s in open_ones:
        s.close()


ENDS = {
    "silent": None,
    "protocol": lambda s, i: s.sendall(b"\xff\0"),
    "toolong": lambda s, i: s.sendall(b"\x0a\x80" + number(100000)),
    "replaced": lambda s, i: replace(i),
    "halfclose": lambda s, i: socket.socket.shutdown(s, socket.SHUT_WR),
    # Last: the process stops.
    "softstop": lambda s, i: i.proc.send_signal(signal.SIGUSR1),
}


def secured(s):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context.wrap_socket(s)


def replace(instance):
    """X connects a second time and leaves."""
    s = socket.create_connection(("127.0.0.1", instance.port), 2)
    if hostile.TLS:
        s = secured(s)
    s.sendall(hello())
    s.recv(4)
    s.close()


class Big:
    """An instance of one table with some ten megabytes in it."""

    def __init__(self, program):
        self.d = tempfile.mkdtemp(prefix="peers-stuck-")
        self.port, closed = hostile.free_port(), hostile.free_port()
        if hostile.TLS:
            listen = (f"  bind 127.0.0.1:{self.port} ssl crt {hostile.TLS[0]}\n  server A\n"
                      f"  server X 127.0.0.1:{closed} ssl verify none\n")
        else:
            listen = f"  peer A 127.0.0.1:{self.port}\n  peer X 127.0.0.1:{closed}\n"
        with open(f"{self.d}/cfg", "w") as f:
            f.write(f"global\n  stats socket {self.d}/s level admin\n  nbthread 2\n"
                    "defaults\n  timeout client 60s\n  timeout server 60s\n  timeout connect 1s\n"
                    f"peers p\n{listen}backend t\n"
                    "  stick-table type string len 128 size 200k expire 1h store gpc0 peers p\n")
        self.proc = subprocess.Popen([program, "-db", "-L", "A", "-f", f"{self.d}/cfg"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(250):
            if os.path.exists(f"{self.d}/s"):
                break
            time.sleep(0.02)
        for first in range(0, 100000, 80):
            hostile.cli(f"{self.d}/s", ";".join(f"set table t key {i:0100d} data.gpc0 1"
                                                for i in range(first, min(first + 80, 100000))))

    def sockets(self):
        count = 0
        try:
            for fd in os.listdir(f"/proc/{self.proc.pid}/fd"):
                try:
                    count += os.readlink(f"/proc/{self.proc.pid}/fd/{fd}").startswith("socket:")
                except OSError:
                    pass
        except OSError:
            pass
        return count

    def stop(self):
        self.proc.kill()
        self.proc.wait()
        shutil.rmtree(self.d, ignore_errors=True)


def stuck(instance, end):
    time.sleep(0.5)
    before = instance.sockets()
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.settimeout(5)
    s.connect(("127.0.0.1", instance.port))
    if hostile.TLS:
        s = secured(s)
    try:
        s.sendall(hello() + b"\0\0")
        time.sleep(1)
        began = time.time()
        if ENDS[end]:
            ENDS[end](s, instance)
        while time.time() - began < 30:
            time.sleep(0.25)
            # The listeners are gone once a process stops.
            if instance.proc.poll() is not None or instance.sockets() < before + (end != "softstop"):
                return f"given up after {time.time() - began:.0f} s"
        return "still held after 30 s"
    finally:
        s.close()


def held_long(programs, only, keys):
    names = only.split(",") if only else list(ENDS)
    for tls in (False, True):
        hostile.TLS[:] = [hostile.certificate(keys)] if tls else []
        rows = {}
        for label, program in zip("CR", programs):
            instance = Big(program)
            try:
                for end in names:
                    rows.setdefault(end, []).append(f"{label}: {stuck(instance, end)}")
            finally:
                instance.stop()
        for end, row in rows.items():
            print(f"{'TLS' if tls else 'TCP'} {end}: {', '.join(row)}", flush=True)


WAYS = {f.__name__: f for f in (reconnect, damaged, abandoned, deaf, flood, held)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("reference")
    ap.add_argument("ours")
    ap.add_argument("--seconds", type=float, default=15)
    ap.add_argument("--only")
    ap.add_argument("--stuck", action="store_true")
    args = ap.parse_args()
    reference, ours = os.path.abspath(args.reference), os.path.abspath(args.ours)
    if args.stuck:
        keys = tempfile.mkdtemp(prefix="peers-stuck-keys-")
        try:
            held_long((reference, ours), args.only, keys)
        finally:
            shutil.rmtree(keys, ignore_errors=True)
        return
    corpus = lessons(reference)
    for name, way in WAYS.items():
        if args.only and name not in args.only.split(","):
            continue
        row = []
        for program in (reference, ours):
            instance = Instance(program)
            try:
                time.sleep(0.3)
                for i in range(50):
                    instance.cli(f"set table str key k{i} data.gpc0 {i}")
                rng = random.Random(1)
                before, count = memory(instance), 0
                end = time.time() + args.seconds
                failed = 0
                while time.time() < end:
                    try:
                        way(instance, corpus, rng)
                        count += 1
                    except OSError:
                        failed += 1
                        time.sleep(0.05)
                time.sleep(1)
                if not instance.alive():
                    sys.exit(f"{program} ended: {open(instance.d + '/log').read()[-2000:]}")
                alive = b""
                with connect(instance) as s:
                    s.sendall(hello())
                    alive = s.recv(4)
                row.append(f"{count} times ({failed} refused), {before}->{memory(instance)} kB, then {alive!r}")
            finally:
                instance.stop()
        print(f"{name}:\n  C {row[0]}\n  R {row[1]}", flush=True)


if __name__ == "__main__":
    main()
