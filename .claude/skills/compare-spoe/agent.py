"""A scripted SPOP agent: records what it is sent and answers as a case says.

Used by drive.py; `Agent(script)` listens on a free port. The script is a dict:
  hello: how AGENT-HELLO answers (see HELLO below), default "ok"
  acks:  one entry per NOTIFY, in the order they arrive on any connection,
         the last one serving the rest (see ACK below), default ["ok"]
  tls:   a server certificate and key in one PEM file: the agent speaks TLS
  unix:  the path it listens on instead of a port
  socks4: a SOCKS4 request is read and granted before the first frame
  noread: after AGENT-HELLO nothing is read until `resume` is set; then all
         that has come is taken and only its end is noted
"""
import socket
import ssl
import struct
import threading
import time


def varint(v):
    if v < 240:
        return bytes([v])
    out = [(v & 0xff) | 240]
    v = (v - 240) >> 4
    while v >= 128:
        out.append((v & 0xff) | 128)
        v = (v - 128) >> 7
    out.append(v)
    return bytes(out)


def unvarint(data, at):
    v = data[at]
    at += 1
    if v < 240:
        return v, at
    shift = 4
    while True:
        b = data[at]
        at += 1
        v += b << shift
        shift += 7
        if b < 128:
            return v, at


def string(s):
    s = s.encode() if isinstance(s, str) else s
    return varint(len(s)) + s


def typed(kind, value=None):
    """A typed value: kind is null, bool, int32, uint32, int64, uint64, ipv4, ipv6, str, bin."""
    code = ["null", "bool", "int32", "uint32", "int64", "uint64", "ipv4", "ipv6", "str", "bin"].index(kind)
    if kind == "null":
        return bytes([0])
    if kind == "bool":
        return bytes([code | (0x10 if value else 0)])
    if kind in ("int32", "uint32", "int64", "uint64"):
        return bytes([code]) + varint(value & (2**64 - 1))
    if kind == "ipv4":
        return bytes([code]) + socket.inet_aton(value)
    if kind == "ipv6":
        return bytes([code]) + socket.inet_pton(socket.AF_INET6, value)
    return bytes([code]) + string(value)


SCOPES = {"proc": 0, "sess": 1, "txn": 2, "req": 3, "res": 4}


def set_var(scope, name, value):
    return bytes([1, 3, SCOPES.get(scope, scope if isinstance(scope, int) else 9)]) + string(name) + value


def unset_var(scope, name):
    return bytes([2, 2, SCOPES[scope]]) + string(name)


def frame(kind, payload, sid=0, fid=0, flags=1, length=None):
    body = bytes([kind]) + struct.pack(">I", flags) + varint(sid) + varint(fid) + payload
    return struct.pack(">I", len(body) if length is None else length) + body


def decode_value(data, at):
    kind = data[at]
    at += 1
    t = kind & 0x0f
    if t == 0:
        return "null", at
    if t == 1:
        return "bool:%d" % ((kind >> 4) & 1), at
    if t in (2, 3, 4, 5):
        v, at = unvarint(data, at)
        return "int%d:%d" % (t, v), at
    if t == 6:
        return "ipv4:" + socket.inet_ntoa(data[at:at + 4]), at + 4
    if t == 7:
        return "ipv6:" + socket.inet_ntop(socket.AF_INET6, data[at:at + 16]), at + 16
    n, at = unvarint(data, at)
    text = data[at:at + n]
    shown = repr(bytes(text))
    if n > 80:
        shown = "%r...(%d bytes)" % (bytes(text[:40]), n)
    return "%s:%s" % ("str" if t == 8 else "bin", shown), at + n


def decode_kv(data):
    at, out = 0, []
    while at < len(data):
        n, at = unvarint(data, at)
        key = data[at:at + n].decode("latin1")
        at += n
        value, at = decode_value(data, at)
        if key == "engine-id":
            value = "uuid" if len(value) == 42 else value
        out.append("%s=%s" % (key, value))
    return " ".join(out)


def decode_messages(data):
    at, out = 0, []
    while at < len(data):
        n, at = unvarint(data, at)
        name = data[at:at + n].decode("latin1")
        at += n
        nargs = data[at]
        at += 1
        args = []
        for _ in range(nargs):
            n, at = unvarint(data, at)
            key = data[at:at + n].decode("latin1")
            at += n
            value, at = decode_value(data, at)
            args.append("%s=%s" % (key, value))
        out.append("%s(%s)" % (name, ", ".join(args)))
    return " ".join(out)


def default_hello(vsn="2.0", size=16380, caps="pipelining", extra=b"", drop=()):
    items = []
    if "version" not in drop:
        items.append(string("version") + typed("str", vsn))
    if "max-frame-size" not in drop:
        items.append(string("max-frame-size") + typed("uint32", size))
    if "capabilities" not in drop:
        items.append(string("capabilities") + typed("str", caps))
    return b"".join(items) + extra


def disconnect(code, message="bye"):
    return frame(102, string("status-code") + typed("uint32", code) + string("message") + typed("str", message))


class Agent:
    def __init__(self, script):
        self.script = script
        self.events = []
        self.lock = threading.Lock()
        self.notifies = 0
        self.conns = 0
        self.closing = False
        self.resume = threading.Event()
        self.sock = socket.socket(socket.AF_UNIX if "unix" in script else socket.AF_INET)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if script.get("noread"):
            # So that the proxy is the one which holds what is not read.
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.sock.bind(script["unix"] if "unix" in script else ("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = 0 if "unix" in script else self.sock.getsockname()[1]
        self.open = []
        threading.Thread(target=self.accept, daemon=True).start()

    def note(self, text):
        with self.lock:
            self.events.append(text)

    def accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                number = self.conns
                self.conns += 1
                self.open.append(c)
            threading.Thread(target=self.serve, args=(c, number), daemon=True).start()

    def read(self, c, n):
        data = b""
        while len(data) < n:
            piece = c.recv(n - len(data))
            if not piece:
                raise EOFError
            data += piece
        return data

    def frames(self, c):
        length = struct.unpack(">I", self.read(c, 4))[0]
        body = self.read(c, length)
        kind = body[0]
        flags = struct.unpack(">I", body[1:5])[0]
        sid, at = unvarint(body, 5)
        fid, at = unvarint(body, at)
        return kind, flags, sid, fid, body[at:], length

    def send(self, c, lock, data, split=None):
        with lock:
            try:
                if split:
                    for i in range(0, len(data), split):
                        c.sendall(data[i:i + split])
                        time.sleep(0.005)
                else:
                    c.sendall(data)
            except OSError:
                pass

    def serve(self, c, number):
        lock = threading.Lock()
        try:
            if self.script.get("socks4"):
                head = self.read(c, 8)
                while self.read(c, 1) != b"\0":
                    pass
                self.note("c%d socks4 %d %d to %s" % (number, head[0], head[1], socket.inet_ntoa(head[4:8])))
                c.sendall(b"\0\x5a\0\0\0\0\0\0")
            if "tls" in self.script:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(self.script["tls"])
                c = context.wrap_socket(c, server_side=True)
                with self.lock:
                    self.open.append(c)
            while True:
                kind, flags, sid, fid, payload, length = self.frames(c)
                if kind == 1:
                    self.note("c%d HELLO %d %d/%d %s" % (number, flags, sid, fid, decode_kv(payload)))
                    if not self.hello(c, lock, number, payload):
                        return
                    if self.script.get("noread"):
                        self.resume.wait()
                        self.drain(c, number)
                        return
                elif kind == 3:
                    with self.lock:
                        index = self.notifies
                        self.notifies += 1
                    self.note("c%d NOTIFY %d %d/%d len=%d %s" % (number, flags, sid, fid, length, decode_messages(payload)))
                    acks = self.script.get("acks", ["ok"])
                    how = acks[min(index, len(acks) - 1)]
                    threading.Thread(target=self.ack, args=(c, lock, how, sid, fid), daemon=True).start()
                elif kind == 2:
                    self.note("c%d DISCONNECT %d %d/%d %s" % (number, flags, sid, fid, decode_kv(payload)))
                    if not self.script.get("stay_after_disconnect"):
                        self.send(c, lock, disconnect(0, "ok"))
                        c.close()
                        return
                else:
                    self.note("c%d frame type %d" % (number, kind))
        except (EOFError, ConnectionError):
            self.note("c%d closed" % number)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def drain(self, c, number):
        """How much had left the proxy is the kernel's: only how it ends."""
        last = 0
        try:
            while True:
                last = self.frames(c)[0]
        except (EOFError, OSError):
            self.note("c%d drained, DISCONNECT %s" % (number, "last" if last == 2 else "not seen"))

    def hello(self, c, lock, number, payload):
        """HELLO: "ok", "never", "close", ("late", seconds), ("lateclose", seconds), ("split", n), ("raw", bytes),
        ("kv", dict of default_hello arguments), a list of these per connection."""
        how = self.script.get("hello", "ok")
        if isinstance(how, list):
            how = how[min(number, len(how) - 1)]
        if b"healthcheck" in payload:
            how = self.script.get("health", "ok")
        if how == "never":
            return True
        if how == "close":
            c.shutdown(socket.SHUT_RDWR)
            return False
        split = None
        if how == "ok":
            data = frame(101, default_hello())
        elif how[0] == "late":
            time.sleep(how[1])
            data = frame(101, default_hello())
        elif how[0] == "lateclose":
            time.sleep(how[1])
            c.shutdown(socket.SHUT_RDWR)
            return False
        elif how[0] == "split":
            data, split = frame(101, default_hello()), how[1]
        elif how[0] == "kv":
            data = frame(101, default_hello(**how[1]))
        elif how[0] == "raw":
            data = how[1]
        self.send(c, lock, data, split)
        return True

    def ack(self, c, lock, how, sid, fid):
        """ACK: "ok", "never", "close", ("act", actions), ("late", s, actions), ("split", n, actions),
        ("drip", pieces, gap, actions), ("noise", count, gap, actions),
        ("raw", function(sid, fid) -> bytes), ("rawclose", function), ("disconnect", code)."""
        split, close, actions = None, False, b""
        if how == "never":
            return
        if how == "close":
            how = ("rawclose", lambda s, f: b"")
        if how == "ok":
            how = ("act", set_var("sess", "score", typed("uint32", 42)))
        if how[0] == "act":
            data = frame(103, how[1], sid, fid)
        elif how[0] == "late":
            time.sleep(how[1])
            data = frame(103, how[2], sid, fid)
        elif how[0] == "split":
            data, split = frame(103, how[2], sid, fid), how[1]
        elif how[0] == "drip":
            data = frame(103, how[3], sid, fid)
            size = max(1, (len(data) + how[1] - 1) // how[1])
            for at in range(0, len(data), size):
                time.sleep(how[2])
                self.send(c, lock, data[at:at + size])
            return
        elif how[0] == "noise":
            # Frames of an unknown type before the answer.
            for _ in range(how[1]):
                time.sleep(how[2])
                self.send(c, lock, frame(9, b"", sid, fid))
            time.sleep(how[2])
            data = frame(103, how[3], sid, fid)
        elif how[0] in ("raw", "rawclose"):
            data, close = how[1](sid, fid), how[0] == "rawclose"
        elif how[0] == "disconnect":
            data = disconnect(how[1])
        self.send(c, lock, data, split)
        if close:
            time.sleep(0.02)
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def stop(self):
        self.sock.close()
        for c in self.open:
            try:
                c.close()
            except OSError:
                pass
