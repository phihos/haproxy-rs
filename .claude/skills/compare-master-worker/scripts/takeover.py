#!/usr/bin/env python3
"""A process takes over another's listeners with `-x`, for every kind of listener.

    takeover.py OLD NEW [VARIANT [ROUNDS]]        as root; VARIANT: plain groups byshard

In a network and mount namespace of its own (so that any number run side by side). Prints what `_getsocks` of OLD
sends, in order, then what each listening socket of NEW is (`same` socket as OLD's, `new`, `gone`), what clients
which connect all the time saw over ROUNDS takeovers (binaries alternate from NEW on: OLD, NEW of the arguments),
what each said, and the last one's descriptors and VmRSS. Equal outputs for the four pairings mean equal behaviour.
"""
import array, collections, os, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../../compare-namespaces"))
import lab

FD, PAIR = 100, 101
try:
    socket.socket(socket.AF_INET6).close()
    V6 = True
except OSError:
    V6 = False
VARIANTS = {"plain": "    nbthread 2\n",
            "groups": "    thread-groups 2\n    nbthread 4\n",
            "byshard": "    nbthread 4\n    tune.listener.default-shards by-thread\n"}


def config(variant, which, d):
    """The old one's listeners (`which` 0) and the new one's (1): a few come, go or change."""
    later = which == 1
    changed = "interface lo" if later else ""
    only = "bind 127.0.0.1:12020" if later else "bind 127.0.0.1:12019"
    text = f"""global
{VARIANTS[variant]}    stats socket unix@{d}/stats.sock level admin expose-fd listeners
    stats socket ipv4@127.0.0.1:12009 level user
    stats socket unix@{d}/other.sock level user
    hard-stop-after 3s
namespace_list
    namespace a
defaults
    mode http
    timeout connect 5s
    timeout client 5s
    timeout server 5s
frontend fe
    bind 127.0.0.1:12001
    bind [::1]:12002 v6only
    bind [::]:12003 v6only
    bind [::]:12004 v4v6
    bind 127.0.0.1:12005 interface lo
    bind 127.0.0.1:12006 namespace a
    bind unix@{d}/u.sock
    bind abns@takeover-abns
    bind abnsz@takeover-abnsz
    bind 127.0.0.1:12007 shards 2
    bind unix@{d}/sh.sock shards by-thread
    bind fd@{FD}
    bind sockpair@{PAIR}
    bind 127.0.0.1:12015 {changed}
    bind [::1]:12016 {"v4v6" if later else "v6only"}
    bind 127.0.0.1:12017 {"transparent" if later else ""}
    bind 127.0.0.1:12018 {"" if later else "namespace a"}
    {only}
    http-request return status 200
frontend q
    bind quic4@127.0.0.1:12008 ssl crt {d}/crt.pem alpn h3
    http-request return status 200
peers p
    bind 127.0.0.1:12010
    server {socket.gethostname()}
    server other 127.0.0.1:12099
    table t type ip size 10
log-forward lf
    dgram-bind 127.0.0.1:12011
    dgram-bind unix@{d}/dg.sock
    dgram-bind abns@takeover-dg
    bind 127.0.0.1:12012
    log 127.0.0.1:12098 local0
""".replace("namespace_list\n    namespace a\n", "")
    # C ends with `sockpair@` and more than one thread group.
    left = ([] if V6 else ["bind ["]) + (["sockpair@"] if variant == "groups" else [])
    return "".join(l for l in text.splitlines(True) if not any(w in l for w in left))


def inodes(pid, ns):
    """inode -> text, of the listening and datagram sockets the process holds."""
    held = collections.Counter()
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            link = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        if link.startswith("socket:["):
            held[int(link[8:-1])] += 1
    names = {}
    for where, path in ns:
        with lab.inns(where or None):
            names.update(table(where))
    return {i: (names[i], n) for i, n in held.items() if i in names}


def table(where):
    out = {}
    base = "/proc/thread-self/net/"
    tag = f"{where}:" if where else ""
    for proto, state in (("tcp", "0A"), ("tcp6", "0A"), ("udp", "07"), ("udp6", "07")):
        if not os.path.exists(base + proto):
            continue
        for line in open(base + proto).read().split("\n")[1:]:
            f = line.split()
            if f and f[3] == state:
                addr, port = f[1].split(":")
                out[int(f[9])] = f"{tag}{proto} {addr} {int(port, 16)}"
    for line in open(base + "unix").read().split("\n")[1:]:
        f = line.split()
        if len(f) > 7 and (f[5] == "01" and int(f[3], 16) & 0x10000 or f[4] == "0002"):
            name = re.sub(r"/tmp/tk\w+/", "D/", f[7])
            name = re.sub(r"\.\d+\.tmp$", ".N.tmp", name)
            out[int(f[6])] = f"{tag}unix{'-dgram' if f[4] == '0002' else ''} {name.rstrip('@')}"
    return out


NS = (("", ""), ("a", "a"))


def getsocks(path):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(path)
    s.sendall(b"_getsocks\n")
    head = s.recv(4, socket.MSG_WAITALL)
    if len(head) != 4:
        return [f"answer {head!r}"]
    count = int.from_bytes(head, sys.byteorder)
    fds, data = [], b""
    while len(fds) < count:
        part, anc, _, _ = s.recvmsg(1 << 20, socket.CMSG_SPACE(253 * 4))
        if not part:
            break
        data += part
        for level, kind, payload in anc:
            a = array.array("i")
            a.frombytes(payload[:len(payload) - len(payload) % 4])
            fds += list(a)
        s.send(len(fds).to_bytes(4, sys.byteorder))
    s.close()
    out = [f"count {count}"]
    names = {}
    for where, _ in NS:
        with lab.inns(where or None):
            names.update(table(where))
    for fd in fds:
        n = data[0]
        netns, data = data[1:1 + n], data[1 + n:]
        n = data[0]
        ifname, data = data[1:1 + n], data[1 + n + 4:]
        ino = os.fstat(fd).st_ino
        out.append(f"  {names.get(ino, 'not listening')} ns={netns.decode()} if={ifname.decode()}")
        os.close(fd)
    return out


class World:
    def __init__(self):
        self.d = tempfile.mkdtemp(prefix="tk")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=a",
                        "-keyout", f"{self.d}/key", "-out", f"{self.d}/c"], check=True, capture_output=True)
        open(f"{self.d}/crt.pem", "w").write(open(f"{self.d}/c").read() + open(f"{self.d}/key").read())
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 12013))
        self.listener.listen(100)
        os.dup2(self.listener.fileno(), FD)
        self.pair, theirs = socket.socketpair()
        os.dup2(theirs.fileno(), PAIR)
        self.said = []
        self.count = 0

    def start(self, binary, which, variant, old=None):
        cfg = f"{self.d}/{which}.cfg"
        open(cfg, "w").write(config(variant, which, self.d))
        args = [binary, "-db", "-f", cfg]
        if old:
            args += ["-x", f"{self.d}/stats.sock", "-sf", str(old.pid)]
        self.count += 1
        err = open(f"{self.d}/err{self.count}", "w")
        p = subprocess.Popen(args, env={"PATH": "/usr/bin:/bin"}, stdout=err, stderr=err,
                             pass_fds=(FD, PAIR))
        p.err = f"{self.d}/err{self.count}"
        return p

    def messages(self, p):
        text = open(p.err).read()
        text = text.replace(self.d, "D").replace(str(p.pid), "PID")
        text = re.sub(r"\(\d+\)", "(N)", text)
        text = re.sub(r"\[\w+ +\d+ \d+:\d+:\d+\] |<\d+>\w+ +\d+ \d+:\d+:\d+ |\(N\) : ", "", text)
        text = re.sub(r"haproxy\[\d+\]: |\d+\.tmp", "", text)
        return [l for l in text.split("\n") if l]

    def ready(self, p, limit=10):
        end = time.time() + limit
        while time.time() < end and p.poll() is None:
            try:
                s = socket.create_connection(("127.0.0.1", 12001), timeout=1)
                s.close()
                if all(i in inodes(p.pid, NS) for i in []):
                    return True
            except OSError:
                time.sleep(0.02)
        return p.poll() is None


def targets(d):
    inet = socket.AF_INET, socket.AF_INET6
    return [(n, *t) for n, *t in [("v4", None, inet[0], ("127.0.0.1", 12001)), ("v6", None, inet[1], ("::1", 12002)),
            ("v6any", None, inet[1], ("::1", 12003)), ("v4v6-4", None, inet[0], ("127.0.0.1", 12004)),
            ("v4v6-6", None, inet[1], ("::1", 12004)), ("iface", None, inet[0], ("127.0.0.1", 12005)),
            ("ns", "a", inet[0], ("127.0.0.1", 12006)), ("unix", None, socket.AF_UNIX, f"{d}/u.sock"),
            ("abns", None, socket.AF_UNIX, b"\0takeover-abns".ljust(108, b"\0")),
            ("abnsz", None, socket.AF_UNIX, b"\0takeover-abnsz"),
            ("shards", None, inet[0], ("127.0.0.1", 12007)), ("unixsh", None, socket.AF_UNIX, f"{d}/sh.sock"),
            ("fd", None, inet[0], ("127.0.0.1", 12013)), ("changed", None, inet[0], ("127.0.0.1", 12015)),
            ("stats", None, inet[0], ("127.0.0.1", 12009)), ("peers", None, inet[0], ("127.0.0.1", 12010)),
            ("logtcp", None, inet[0], ("127.0.0.1", 12012))] if V6 or not n.startswith(("v6", "v4v6"))]


def ask(name, ns, family, address):
    with lab.inns(ns):
        s = socket.socket(family)
    with s:
        s.settimeout(5)
        s.connect(address)
        if name == "stats":
            s.sendall(b"show env NOTHING\n")
            s.recv(100)
            return "ok"
        if name in ("peers", "logtcp"):
            s.sendall(b"x\n\n\n\n")
            s.shutdown(socket.SHUT_WR)
            while s.recv(100):
                pass
            return "ok"
        s.sendall(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
        data = b""
        while part := s.recv(4096):
            data += part
        return "ok" if data.startswith(b"HTTP/1.1 200") else "answer " + repr(data[:20])


def ask_pair(world):
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.settimeout(5)
        socket.send_fds(world.pair, [b"\0"], [theirs.fileno()])
        theirs.close()
        ours.sendall(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
        data = b""
        while part := ours.recv(4096):
            data += part
        return "ok" if data.startswith(b"HTTP/1.1 200") else "answer " + repr(data[:20])


def main():
    lab.enter()
    old_bin, new_bin = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    variant = sys.argv[3] if len(sys.argv) > 3 else "plain"
    rounds = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    w = World()
    procs = []
    try:
        old = w.start(old_bin, 0, variant)
        procs.append(old)
        w.ready(old)
        time.sleep(0.5)
        if old.poll() is not None:
            print("the old one ended", old.returncode, w.messages(old))
            return
        print("== _getsocks of the old one")
        print("\n".join(getsocks(f"{w.d}/stats.sock")))
        for t in targets(w.d):
            try:
                r = ask(*t)
            except OSError as e:
                r = type(e).__name__
            if r != "ok":
                print("before:", t[0], r)
        before = inodes(old.pid, NS)
        print("== sockets of the old one")
        for text, n in sorted(before.values()):
            print(f"  {text} x{n}")
        stop = threading.Event()
        counts = collections.Counter()

        def load(t):
            while not stop.is_set():
                try:
                    r = ask(*t) if t else ask_pair(w)
                except OSError as e:
                    r = f"{type(e).__name__} {e.errno}"
                counts[(t[0] if t else "sockpair", r)] += 1
                time.sleep(0.002)

        threads = [threading.Thread(target=load, args=(t,)) for t in targets(w.d) + [None] * (variant != "groups")]
        for t in threads:
            t.start()
        current = old
        for i in range(rounds):
            binary = new_bin if i % 2 == 0 else old_bin
            new = w.start(binary, 1, variant, current)
            procs.append(new)
            try:
                current.wait(15)
            except subprocess.TimeoutExpired:
                print("old one did not end")
                break
            if new.poll() is not None:
                print("new one ended", new.returncode)
                break
            if i == 0:
                time.sleep(0.3)
                after = inodes(new.pid, NS)
                print("== sockets of the new one")
                for ino, (text, n) in sorted(after.items(), key=lambda x: x[1]):
                    print(f"  {text} x{n} {'same' if ino in before else 'new'}")
                for ino, (text, n) in sorted(before.items(), key=lambda x: x[1]):
                    if ino not in after:
                        print(f"  {text} gone")
                print("== messages of the old one")
                print("\n".join(w.messages(current)))
                print("== messages of the new one")
                print("\n".join(w.messages(new)))
            current = new
        time.sleep(0.5)
        stop.set()
        for t in threads:
            t.join()
        print("== clients")
        for name in [t[0] for t in targets(w.d)] + ["sockpair"] * (variant != "groups"):
            seen = {r: n for (who, r), n in counts.items() if who == name}
            bad = {r: n for r, n in seen.items() if r != "ok"}
            print(f"  {name}: {'some' if seen.get('ok') else 'none'} ok" + (f", {bad}" if bad else ""))
        if rounds > 1:
            status = open(f"/proc/{current.pid}/status").read()
            print("== last: fds", len(os.listdir(f"/proc/{current.pid}/fd")),
                  "VmRSS", re.search(r"VmRSS:\s+(\d+)", status)[1], "kB, asked", sum(counts.values()))
            said = collections.Counter()
            for p in procs:
                said.update(w.messages(p))
            print("== all messages", dict(said))
            sockets = inodes(current.pid, NS)
            print("== sockets of the last", len(sockets), sum(n for _, n in sockets.values()))
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
            p.wait()
        shutil.rmtree(w.d, ignore_errors=True)


main()
