#!/usr/bin/env python3
"""What a response whose body the proxy holds or compresses costs, by size: instructions per request under
callgrind (`ir`), or CPU and minor faults per request (`cpu`), over one kept connection to a proxy of one thread.

    bodycost.py ir|cpu KIND,... SIZE,... BINARY...     KIND: hit miss file errorfile stats comp (hit, miss and comp:
                                                       the reference behind, as the origin; miss: a URL of its own
                                                       each time, so that every response is stored)
    ORIGIN=PIECE: a scripted origin which writes the body of a `hit` PIECE bytes at a time, 1 ms apart, so that the
    cache gets short blocks; ORIGIN=0 at once, full ones. Without it the reference is the origin.
    OUT=PREFIX (ir): keeps the dump as PREFIX.KIND.SIZE.REQUESTS.BINARY-NUMBER for `icount.py sum`; REQUESTS=n: per case

The reference counts `rep movsb` once a byte: copies are made as vector moves instead, as in icount.py."""
import glob, os, re, shutil, socket, subprocess, sys, tempfile, time, resource

resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
os.environ.setdefault("GLIBC_TUNABLES", "glibc.cpu.x86_rep_movsb_threshold=100000000")
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def text(size):
    words = b"lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor ".split()
    out, i = bytearray(), 1
    while len(out) < size:
        i = (i * 1103515245 + 12345) % (1 << 31)
        out += words[(i >> 16) % len(words)] + b" "
    return bytes(out[:size])


def configure(d, kind, size, port, up):
    open(f"{d}/body", "wb").write(text(size))
    tune = max(16384, size + 16384) if kind in ("file", "errorfile") else 16384
    g = (f"global\n nbthread 1\n maxconn 100\n chroot /\n tune.bufsize {tune}\ndefaults\n mode http\n"
         " timeout client 100s\n timeout server 100s\n timeout connect 5s\n")
    origin = (f"global\n nbthread 1\n tune.bufsize {size + 16384}\ndefaults\n mode http\n timeout client 100s\n"
              f"frontend o\n bind 127.0.0.1:{up}\n http-request return status 200 hdr cache-control max-age=600 "
              f"content-type text/plain file {d}/body\n")
    if kind in ("hit", "miss"):
        cfg = (g + f"listen l\n bind 127.0.0.1:{port}\n http-request cache-use c\n http-response cache-store c\n"
               f" server s 127.0.0.1:{up}\ncache c\n total-max-size 64\n max-object-size {size + size // 16 + 2000}\n"
               " max-age 600\n")
    elif kind == "comp":
        cfg = g + f"listen l\n bind 127.0.0.1:{port}\n compression algo gzip\n server s 127.0.0.1:{up}\n"
    elif kind == "file":
        cfg = g + f"listen l\n bind 127.0.0.1:{port}\n http-request return status 200 content-type text/plain file {d}/body\n"
    elif kind == "errorfile":
        head = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: %d\r\n\r\n" % size
        open(f"{d}/err503", "wb").write(head + text(size))
        cfg = g + f"listen l\n bind 127.0.0.1:{port}\n errorfile 503 {d}/err503\n http-request deny status 503\n"
    else:  # stats: SIZE picks the number of servers, about 1 kB of page each
        servers = "".join(f" server s{i} 127.0.0.1:1\n" for i in range(max(1, size // 1000)))
        cfg = g + f"listen l\n bind 127.0.0.1:{port}\n stats enable\n stats uri /\n{servers}"
    open(f"{d}/cfg", "w").write(cfg)
    open(f"{d}/origin.cfg", "w").write(origin)


ORIGIN = """
import socket, sys, threading, time
body, piece = open(sys.argv[2], "rb").read(), int(sys.argv[3])
server = socket.create_server(("127.0.0.1", int(sys.argv[1])))
def serve(c):
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    while c.recv(65536):
        c.sendall(b"HTTP/1.1 200 OK\\r\\ncache-control: max-age=600\\r\\ncontent-type: text/plain\\r\\ncontent-length: %d\\r\\n\\r\\n" % len(body))
        for at in range(0, len(body), piece or len(body)):
            c.sendall(body[at:at + (piece or len(body))])
            if piece:
                time.sleep(0.001)
while True:
    threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()
"""


class Client:
    def __init__(self, port, kind):
        self.s = socket.create_connection(("127.0.0.1", port))
        self.request = b"GET / HTTP/1.1\r\nhost: a\r\n" + (b"accept-encoding: gzip\r\n" if kind == "comp" else b"") + b"\r\n"
        self.buffer = bytearray(1 << 20)
        self.count = 0 if kind == "miss" else None

    def one(self):
        if self.count is not None:
            self.count += 1
            self.s.sendall(self.request.replace(b"/", b"/%d" % self.count, 1))
        else:
            self.s.sendall(self.request)
        got = self.s.recv(65536)
        while b"\r\n\r\n" not in got:
            got += self.s.recv(65536)
        head, rest = got.split(b"\r\n\r\n", 1)
        length = re.search(rb"(?i)content-length: (\d+)", head)
        if length:
            left = int(length[1]) - len(rest)
            while left > 0:
                n = self.s.recv_into(self.buffer, min(left, len(self.buffer)))
                assert n, head
                left -= n
        else:
            tail = rest[-5:]
            while tail != b"0\r\n\r\n":
                more = self.s.recv(65536)
                assert more, head
                tail = (tail + more[-5:])[-5:]
        return head


def run(how, kind, size, binary, requests):
    d = tempfile.mkdtemp(prefix="bodycost-")
    port, up = free_port(), free_port()
    procs = []
    try:
        configure(d, kind, size, port, up)
        if kind in ("hit", "miss", "comp"):
            piece = os.environ.get("ORIGIN")
            origin = [REF, "-db", "-f", f"{d}/origin.cfg"] if piece is None or kind != "hit" else [
                sys.executable, "-c", ORIGIN, str(up), f"{d}/body", piece]
            procs.append(subprocess.Popen(origin, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        command = [os.path.abspath(binary), "-db", "-f", f"{d}/cfg"]
        if how == "ir":
            command = ["valgrind", "--tool=callgrind", f"--callgrind-out-file={d}/cg", f"--vgdb-prefix={d}/vgdb",
                       *os.environ.get("VALGRIND", "").split()] + command
        p = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=open(f"{d}/err", "w"))
        procs.append(p)
        for _ in range(1500):
            try:
                for target in ([up] if kind in ("hit", "miss", "comp") else []):
                    socket.create_connection(("127.0.0.1", target), 1).close()
                client = Client(port, kind)
                break
            except OSError:
                assert p.poll() is None, open(f"{d}/err").read()
                time.sleep(0.02)
        for _ in range(max(20, requests // 10)):
            head = client.one()
        time.sleep(0.2)
        if how == "ir":
            control = lambda *a: subprocess.run(["callgrind_control", f"--vgdb-prefix={d}/vgdb", *a, str(p.pid)],
                                                capture_output=True, timeout=60, check=True)
            control("-z")
            for _ in range(requests):
                client.one()
            time.sleep(0.2)
            control("-d")
            time.sleep(1)
            dump = sorted(glob.glob(f"{d}/cg.*"))[0]
            total = int(re.search(r"^summary: (\d+)", open(dump).read(), re.M)[1])
            if os.environ.get("OUT"):
                shutil.copy(dump, f"{os.environ['OUT']}.{kind}.{size}.{requests}.{binaries.index(binary)}")
            return f"instr/req {total // requests:9}"

        def used():
            f = open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()
            return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK"), int(f[7])

        cpu, faults = used()
        count, end = 0, time.time() + float(os.environ.get("SECONDS_EACH", 3))
        while time.time() < end:
            client.one()
            count += 1
        after = used()
        return f"cpu us/req {(after[0] - cpu) / count * 1e6:8.1f}  faults/req {(after[1] - faults) / count:5.1f}"
    finally:
        for q in procs:
            q.kill()
            q.wait()
        shutil.rmtree(d, ignore_errors=True)


how, kinds, sizes, binaries = sys.argv[1], sys.argv[2].split(","), [int(s) for s in sys.argv[3].split(",")], sys.argv[4:]
for kind in kinds:
    for size in sizes:
        requests = int(os.environ.get("REQUESTS", 0)) or max(30, min(1000, 30_000_000 // max(size, 1)))
        for binary in binaries:
            print(f"{kind:9} {size:8} {run(how, kind, size, binary, requests)}  {binary}", flush=True)
