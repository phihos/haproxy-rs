"""A scripted name server on 127.0.0.1, over UDP and TCP on one port, and the
building of its messages. What it answers is a function of the query and of how
often it was asked, so two proxies which ask alike are answered alike."""
import random, socket, struct, threading, time

A, CNAME, TXT, AAAA, SRV, OPT = 1, 5, 16, 28, 33, 41


def labels(name):
    out = b""
    for part in name.split("."):
        if part:
            out += bytes([len(part)]) + part.encode("latin1")
    return out + b"\0"


def record(name, kind, data, ttl=30, cls=1):
    """`name` is text, or bytes already in wire form (a pointer, say)."""
    owner = labels(name) if isinstance(name, str) else name
    return owner + struct.pack(">HHIH", kind, cls, ttl, len(data)) + data


def a(name, address):
    return record(name, A, socket.inet_aton(address))


def aaaa(name, address):
    return record(name, AAAA, socket.inet_pton(socket.AF_INET6, address))


def cname(name, target):
    return record(name, CNAME, labels(target))


def srv(name, target, port, weight=1, priority=0):
    return record(name, SRV, struct.pack(">HHH", priority, weight, port) + labels(target))


class Query:
    def __init__(self, data):
        self.data = data
        self.id = data[:2]
        at, parts = 12, []
        while at < len(data) and data[at]:
            parts.append(data[at + 1:at + 1 + data[at]].decode("latin1"))
            at += 1 + data[at]
        self.name = ".".join(parts)
        self.kind = struct.unpack(">H", data[at + 1:at + 3])[0]
        self.question = data[12:at + 5]


def reply(query, answers=(), authority=(), additional=(), rcode=0, flags=0x8180,
          question=None, counts=None, qdcount=1):
    n = counts or (len(answers), len(authority), len(additional))
    head = query.id + struct.pack(">HHHHH", flags | rcode, qdcount, *n)
    body = query.question if question is None else question
    return head + body + b"".join(answers) + b"".join(authority) + b"".join(additional)


class Server:
    """`answer(query, tcp, times)` returns a list of (delay in seconds, bytes);
    `times` counts earlier queries for the same name, type and transport."""

    def __init__(self, answer, tcp=True, udp=True, port=0):
        self.answer, self.times, self.log = answer, {}, []
        self.lock, self.stopped = threading.Lock(), False
        self.udp = self.tcp = None
        for _ in range(100):
            try:
                if udp:
                    self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    self.udp.bind(("127.0.0.1", port))
                    self.port = self.udp.getsockname()[1]
                if tcp:
                    self.tcp = socket.socket()
                    self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    self.tcp.bind(("127.0.0.1", self.port if udp else port))
                    self.tcp.listen(1024)
                    self.port = self.tcp.getsockname()[1]
                break
            except OSError:
                if port:
                    raise
        for sock, serve in ((self.udp, self.serve_udp), (self.tcp, self.serve_tcp)):
            if sock:
                sock.settimeout(0.2)
                threading.Thread(target=serve, daemon=True).start()

    def ask(self, data, tcp):
        try:
            query = Query(data)
        except Exception:
            return []
        with self.lock:
            key = (query.name, query.kind, tcp)
            times = self.times.get(key, 0)
            self.times[key] = times + 1
            self.log.append((time.time(), query.name, query.kind, tcp, data[2:]))
        return self.answer(query, tcp, times)

    def serve_udp(self):
        while not self.stopped:
            try:
                data, peer = self.udp.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            for delay, message in self.ask(data, False):
                self.later(delay, lambda m=message, p=peer: self.udp.sendto(m, p))

    def later(self, delay, send):
        def go():
            try:
                send()
            except OSError:
                pass
        if delay:
            threading.Timer(delay, go).start()
        else:
            go()

    def serve_tcp(self):
        while not self.stopped:
            try:
                conn, _ = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self.session, args=(conn,), daemon=True).start()

    def session(self, conn):
        buffer = b""
        conn.settimeout(30)
        try:
            while not self.stopped:
                more = conn.recv(65535)
                if not more:
                    break
                buffer += more
                while len(buffer) >= 2 and len(buffer) >= 2 + int.from_bytes(buffer[:2], "big"):
                    size = int.from_bytes(buffer[:2], "big")
                    data, buffer = buffer[2:2 + size], buffer[2 + size:]
                    for delay, message in self.ask(data, True):
                        if delay:
                            time.sleep(delay)
                        # `None` closes; a tuple is sent as it is, unframed.
                        if message is None:
                            return
                        if isinstance(message, tuple):
                            conn.sendall(message[0])
                        else:
                            conn.sendall(len(message).to_bytes(2, "big") + message)
        except OSError:
            pass
        finally:
            conn.close()

    def stop(self):
        self.stopped = True
        for sock in (self.udp, self.tcp):
            if sock:
                sock.close()
