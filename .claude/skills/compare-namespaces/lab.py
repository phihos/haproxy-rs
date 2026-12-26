"""Two network namespaces, `a` and `b`, beside one of its own, in a mount
namespace which nothing outside sees. Import, call `enter()`, then use `inns()`."""
import contextlib, ctypes, fcntl, os, socket, struct, subprocess, sys, threading

NAMES = ("a", "b")


def enter():
    """Runs the calling script again inside `unshare -m -n` and sets it up."""
    if os.environ.get("NETLAB") != "1":
        os.environ["NETLAB"] = "1"
        os.execvp("unshare", ["unshare", "-m", "-n", "--propagation", "private",
                              sys.executable, "-B"] + sys.argv)
    subprocess.run(["mount", "-t", "tmpfs", "none", "/run"], check=True)
    os.mkdir("/run/netns")
    up()
    for name in NAMES:
        path = f"/run/netns/{name}"
        open(path, "w").close()
        subprocess.run(["unshare", "-n", "mount", "--bind", "/proc/self/ns/net", path], check=True)
        with inns(name):
            up()


def up():
    """`ip link set lo up`."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", 0x1 | 0x8 | 0x40))


@contextlib.contextmanager
def inns(name):
    """The calling thread is in the namespace `name` (None: where it is)."""
    if name is None:
        yield
        return
    old = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    new = os.open(f"/run/netns/{name}", os.O_RDONLY)
    try:
        os.setns(new, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(old, os.CLONE_NEWNET)
        os.close(old)
        os.close(new)


def serve(name, port, tag, seen=None, host="127.0.0.1"):
    """A server in `name` which answers with `tag` and records what it read."""
    with inns(name):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(100)

    def run():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(c,), daemon=True).start()

    def one(c):
        c.settimeout(5)
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                part = c.recv(4096)
                if not part:
                    break
                data += part
            if seen is not None:
                seen.append((tag, data))
            if data:
                c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\nconnection: close\r\n\r\n%s"
                          % (len(tag), tag.encode()))
        except OSError:
            pass
        c.close()

    threading.Thread(target=run, daemon=True).start()
    return s


def ask(name, port, prefix=b"", host="127.0.0.1", path=b"/"):
    """A request from `name`; what came back, or the error."""
    try:
        with inns(name):
            s = socket.socket()
            s.settimeout(3)
            s.connect((host, port))
        s.sendall(prefix + b"GET " + path + b" HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
        data = b""
        while True:
            part = s.recv(4096)
            if not part:
                break
            data += part
        s.close()
        if not data:
            return "closed"
        head, _, body = data.partition(b"\r\n\r\n")
        return head.split(b"\r\n")[0].decode() + " " + body.decode(errors="replace").strip()
    except OSError as e:
        return type(e).__name__ + f"({e.errno})"


def pp2(netns):
    """A PROXY protocol v2 header for 1.2.3.4:5 -> 6.7.8.9:10 with a NETNS value."""
    body = socket.inet_aton("1.2.3.4") + socket.inet_aton("6.7.8.9") + struct.pack("!HH", 5, 10)
    if netns is not None:
        body += struct.pack("!BH", 0x30, len(netns)) + netns
    return b"\r\n\r\n\0\r\nQUIT\n" + struct.pack("!BBH", 0x21, 0x11, len(body)) + body
