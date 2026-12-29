#!/usr/bin/env python3
"""Key exchange groups of one haproxy, printed so that two runs can be diffed (catch-up/side.py).

    groups.py OPENSSL35 BINARY MODE [SEED COUNT]     OPENSSL35 is made by openssl35.sh

MODE  server  s_client with many group lists against `bind` lines: group, number of ClientHellos, alert, log
      client  `server` lines: the groups and key shares of the ClientHello, then handshakes with s_server
      peer    handshakes with another haproxy (PEER=binary) as server: ssl_bc_curve
      quic    the same over QUIC: PEER's `bind` lines, BINARY's `server` lines
      cost    [N] microseconds of processor per handshake of BINARY, as server and as client of PEER (release builds, under
              quiet.sh); CURVES=a,b chooses them
      bad     wrong key shares in either direction, and the alert which answers them
      bad12   wrong points in the ClientKeyExchange of TLS 1.2
      random  SEED COUNT: random `curves` lines against random s_client lists
"""
import atexit, os, random, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time

OPENSSL, BINARY, MODE = sys.argv[1], sys.argv[2], sys.argv[3]
HERE = os.path.dirname(os.path.abspath(__file__))
WORK = tempfile.mkdtemp(prefix="groups.")
CHILDREN = []


def cleanup():
    for child in CHILDREN:
        child.kill()
        child.wait()
    shutil.rmtree(WORK, ignore_errors=True)


atexit.register(cleanup)


TAKEN = set()


def free_port():
    """One that is free and was not given out: two listeners of a port would share its connections."""
    while True:
        port = random.SystemRandom().randrange(12000, 32000)
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
        if port not in TAKEN:
            TAKEN.add(port)
            return port


subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30",
                "-subj", "/CN=a.example", "-keyout", f"{WORK}/key", "-out", f"{WORK}/crt"], check=True, capture_output=True)
with open(f"{WORK}/both", "w") as both:
    both.write(open(f"{WORK}/crt").read() + open(f"{WORK}/key").read())
CERT = f"{WORK}/both"

ALL = "MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256:P-384:P-521"
NAMES = ["MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519MLKEM768", "X25519",
         "secp256r1", "secp384r1", "secp521r1", "ffdhe2048", "brainpoolP256r1tls13", "X448", "brainpoolP512r1tls13"]
DEFAULTS = "global\n  log stdout format raw local0\n  tune.ssl.default-dh-param 2048\ndefaults\n  mode http\n  log global\n" \
    "  timeout client 5s\n  timeout connect 3s\n  timeout server 3s\n"


class Haproxy:
    def __init__(self, binary, config, name="h"):
        path = f"{WORK}/{name}.cfg"
        with open(path, "w") as out:
            out.write(config)
        self.lines, self.ready = [], threading.Event()
        self.child = subprocess.Popen([binary, "-db", "-f", path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        CHILDREN.append(self.child)
        threading.Thread(target=self.read, daemon=True).start()
        time.sleep(0.4)
        if self.child.poll() is not None:
            time.sleep(0.2)
            print("did not start:", [re.sub(r"\(\d+\)|\[[^]]*\]|/tmp/\S+?/", "", l) for l in self.lines])
            sys.exit(0)

    def read(self):
        for line in self.child.stdout:
            self.lines.append(line.decode("latin-1").rstrip())

    def take(self, wait=True, front=""):
        """The lines since the last call; with `front`, waits for one of that frontend and gives only those."""
        end = time.time() + (2.0 if wait else 0)
        while not any(re.search(rf"(^|\] ){front}[~/ ]", l) if front else l for l in self.lines) and time.time() < end:
            time.sleep(0.01)
        time.sleep(0.02)
        taken, self.lines = self.lines, []
        return [l for l in taken if not front or re.search(rf"(^|\] ){front}[~/ ]", l)]


def tidy(lines):
    out = []
    for line in lines:
        if "Proxy " in line or "NOTICE" in line or "WARNING" in line:
            continue
        line = re.sub(r"^127\.0\.0\.1:\d+ \[[^]]*\] ", "", line)
        out.append(re.sub(r"/\d+( \d+/\d+/\d+/\d+/\d+)?", "/N", line))
    return out


def s_client(port, args):
    run = subprocess.run([OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-ign_eof", "-msg", "-no_ticket", *args],
                         input=b"GET / HTTP/1.0\r\n\r\n", capture_output=True, timeout=15)
    text = run.stdout.decode("latin-1") + run.stderr.decode("latin-1")
    out = [f"hellos={len(re.findall(r'^>>> .*ClientHello', text, re.M))}"]
    for pattern in [r"Negotiated TLS1\.3 group: (\S+)", r"Server Temp Key: (.*)", r"SSL alert number (\d+)", r"^x-curve: (.*)"]:
        found = re.search(pattern, text, re.M)
        if found:
            out.append(found.group(0).strip())
    if "no kind of" in text or "Call to SSL_CONF_cmd" in text:
        out.append("refused by s_client")
    return " | ".join(out)


def server_config(fronts):
    ports, config = {}, DEFAULTS
    for name, options in fronts.items():
        ports[name] = free_port()
        config += f"frontend {name}\n  bind 127.0.0.1:{ports[name]} ssl crt {CERT} {options}\n" \
                  f"  log-format \"%ft %[ssl_fc_curve] %[ssl_fc_protocol]\"\n" \
                  f"  http-request return status 200 hdr x-curve \"%[ssl_fc_curve]\"\n"
    return ports, config


FRONTS = {
    "all": f"curves {ALL}",
    "default": "",
    "tuples": "curves *MLKEM1024:MLKEM768/X25519:P-256",
    "tuples2": "curves X25519:P-256/SecP384r1MLKEM1024:MLKEM512",
    "prefer": "curves SecP256r1MLKEM768:MLKEM768:X25519 prefer-client-ciphers",
    "alone": "curves MLKEM768",
    "v12": "curves MLKEM768:X25519:P-256 ssl-max-ver TLSv1.2",
    "level4": "curves MLKEM512:MLKEM768:P-256 ssl-min-ver TLSv1.3 ciphers DEFAULT:@SECLEVEL=4",
}


def server():
    ports, config = server_config(FRONTS)
    proxy = Haproxy(BINARY, config)
    lists = [[]] + [["-groups", n] for n in NAMES]
    lists += [["-groups", l] for l in [
        "X25519:MLKEM768", "MLKEM768:X25519", "*MLKEM768:*X25519", "X25519:*SecP256r1MLKEM768", "MLKEM512:MLKEM1024",
        "*X25519:*P-256:MLKEM1024", "P-256:SecP384r1MLKEM1024", "SecP384r1MLKEM1024:*SecP256r1MLKEM768",
        "X25519:P-256:MLKEM768:MLKEM512"]]
    lists += [["-tls1_2"], ["-tls1_2", "-groups", "MLKEM768:P-256"], ["-groups", "MLKEM768", "-tls1_2"]]
    for front in FRONTS:
        for args in lists:
            proxy.take(wait=False)
            answer = s_client(ports[front], args)
            print(front, " ".join(args), "=>", answer, "|| log", tidy(proxy.take(front=front)))


def rand():
    seed, count = int(sys.argv[4]), int(sys.argv[5])
    rng = random.Random(seed)
    names = NAMES[:10] + ["ffdhe2048", "brainpoolP256r1tls13", "X448", "nope"]

    def server_list():
        tuples = []
        for name in rng.sample(names[:-2], rng.randint(1, 6)):
            if not tuples or rng.random() < 0.3:
                tuples.append([])
            tuples[-1].append(("*" if rng.random() < 0.2 else "") + name)
        return "/".join(":".join(t) for t in tuples)

    def client_list():
        chosen = rng.sample(names[:-1], rng.randint(1, 4))
        stars = 0
        for at, name in enumerate(chosen):
            if rng.random() < 0.25 and stars < 4:
                chosen[at], stars = "*" + name, stars + 1
        return ":".join(chosen)

    fronts = {}
    for at in range(12):
        options = f"curves {server_list()}"
        if rng.random() < 0.3:
            options += " prefer-client-ciphers"
        if rng.random() < 0.2:
            options += " ssl-max-ver TLSv1.2"
        fronts[f"f{at}"] = options
    ports, config = server_config(fronts)
    proxy = Haproxy(BINARY, config)
    for at in range(count):
        front = rng.choice(sorted(fronts))
        args = ["-groups", client_list()]
        if rng.random() < 0.15:
            args.append(rng.choice(["-tls1_2", "-tls1_3"]))
        proxy.take(wait=False)
        answer = s_client(ports[front], args)
        print(at, fronts[front], "|", " ".join(args), "=>", answer, "|| log", tidy(proxy.take(front=front)))


def records(connection):
    """The handshake bytes of the first flight."""
    data = b""
    connection.settimeout(3)
    hello = b""
    while True:
        while len(data) < 5 or len(data) < 5 + struct.unpack(">H", data[3:5])[0]:
            more = connection.recv(65536)
            if not more:
                return hello
            data += more
        length = struct.unpack(">H", data[3:5])[0]
        if data[0] != 22:
            data = data[5 + length:]
            continue
        hello, data = hello + data[5:5 + length], data[5 + length:]
        if len(hello) >= 4 and len(hello) >= 4 + int.from_bytes(hello[1:4], "big"):
            return hello


def extensions(message, client):
    """(start of the extensions' length, [(type, start of the content, its length)])."""
    at = 4 + 2 + 32
    at += 1 + message[at]
    if client:
        at += 2 + struct.unpack_from(">H", message, at)[0]
        at += 1 + message[at]
    else:
        at += 3
    total_at, found = at, []
    end = at + 2 + struct.unpack_from(">H", message, at)[0]
    at += 2
    while at < end:
        kind, length = struct.unpack_from(">HH", message, at)
        found.append((kind, at + 4, length))
        at += 4 + length
    return total_at, found


def describe(hello):
    out = {}
    for kind, at, length in extensions(hello, True)[1]:
        body = hello[at:at + length]
        if kind == 10:
            out["groups"] = [f"{g:04x}" for g, in struct.iter_unpack(">H", body[2:])]
        if kind == 51:
            body, shares = body[2:], []
            while body:
                group, size = struct.unpack_from(">HH", body)
                shares.append(f"{group:04x}/{size}")
                body = body[4 + size:]
            out["shares"] = shares
    return f"groups={out.get('groups')} shares={out.get('shares')}"


SERVER_LINES = ["", "curves MLKEM512", "curves MLKEM768", "curves MLKEM1024", "curves SecP256r1MLKEM768",
                "curves SecP384r1MLKEM1024", f"curves {ALL}", "curves *MLKEM768:*X25519:*MLKEM1024:P-256",
                "curves P-256:MLKEM768", "curves X25519:*SecP384r1MLKEM1024",
                "curves *X25519MLKEM768:*X25519:*MLKEM512:*SecP256r1MLKEM768",
                "curves MLKEM768 ssl-max-ver TLSv1.2", "curves MLKEM768:P-256 ssl-max-ver TLSv1.2",
                "curves MLKEM768:MLKEM1024 ssl-min-ver TLSv1.3 ciphers DEFAULT:@SECLEVEL=5"]


def client_config(address_of, lines=SERVER_LINES):
    ports, config = [], DEFAULTS
    for at, options in enumerate(lines):
        ports.append(free_port())
        config += f"listen c{at}\n  bind 127.0.0.1:{ports[at]}\n" \
                  f"  http-response set-header x-curve \"%[ssl_bc_curve]\"\n" \
                  f"  server s 127.0.0.1:{address_of(at)} ssl verify none {options}\n" \
                  f"  log-format \"%ft %ST %ts %[ssl_bc_curve] %[bc_err]\"\n  retries 0\n"
    return ports, config


def get(port):
    with socket.create_connection(("127.0.0.1", port), timeout=8) as c:
        c.sendall(b"GET / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n")
        data = b""
        while more := c.recv(65536):
            data += more
    found = re.search(rb"^x-curve: (.*?)\r?$", data, re.M)
    return f"{data[:12].decode()} {found.group(1).decode() if found else '-'}"


def client():
    listeners = []
    for _ in SERVER_LINES:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        listeners.append(listener)
    ports, config = client_config(lambda at: listeners[at].getsockname()[1])
    proxy = Haproxy(BINARY, config)
    for at, line in enumerate(SERVER_LINES):
        front = socket.create_connection(("127.0.0.1", ports[at]), timeout=8)
        front.sendall(b"GET / HTTP/1.0\r\n\r\n")
        listeners[at].settimeout(3)
        try:
            server_side = listeners[at].accept()[0]
            hello = records(server_side)
            print(repr(line), describe(hello) if hello else "no hello")
            server_side.close()
        except socket.timeout:
            print(repr(line), "no connection")
        front.close()
        listeners[at].close()
    proxy.child.kill()
    groups = [[], ["-groups", "MLKEM512"], ["-groups", "MLKEM768"], ["-groups", "MLKEM1024"],
              ["-groups", "SecP256r1MLKEM768"], ["-groups", "SecP384r1MLKEM1024"], ["-groups", "P-256"],
              ["-groups", "X25519:MLKEM768"], ["-groups", "P-521"], ["-groups", "ffdhe2048"]]
    for args in groups:
        server_port = free_port()
        accepted = subprocess.Popen([OPENSSL, "s_server", "-accept", f"127.0.0.1:{server_port}", "-cert", f"{WORK}/crt",
                                     "-key", f"{WORK}/key", "-www", "-msg", *args], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
        CHILDREN.append(accepted)
        seen = []
        threading.Thread(target=lambda p=accepted, s=seen: s.extend(p.stdout), daemon=True).start()
        time.sleep(0.3)
        ports, config = client_config(lambda at: server_port)
        proxy = Haproxy(BINARY, config)
        for at, line in enumerate(SERVER_LINES):
            seen.clear()
            proxy.take(wait=False)
            answer = get(ports[at])
            time.sleep(0.05)
            text = b"".join(seen).decode("latin-1")
            hellos = len(re.findall(r"^<<< .*ClientHello", text, re.M))
            alert = re.findall(r"<<< .*Alert.*?, (\S.*)", text)
            print(f"{' '.join(args)} <- {line!r}: {answer} hellos={hellos} alert={alert[:1]} {tidy(proxy.take())[:1]}")
        proxy.child.kill()
        accepted.kill()


def peer():
    fronts = {f"f{n}": f"curves {n}" for n in NAMES[:10]}
    fronts["default"] = ""
    fronts["tuples"] = "curves *MLKEM1024:MLKEM768/X25519:P-256"
    ports, config = server_config(fronts)
    Haproxy(os.environ["PEER"], config, "peer")
    for name, port in ports.items():
        mine, config = client_config(lambda at: port)
        proxy = Haproxy(BINARY, config)
        for at, line in enumerate(SERVER_LINES):
            proxy.take(wait=False)
            print(name, repr(line), get(mine[at]), tidy(proxy.take())[:1])
        proxy.child.kill()


def quic():
    fronts = {f"f{n}": f"curves {n}" for n in NAMES[:10]}
    fronts["default"] = ""
    fronts["all"] = f"curves {ALL}"
    ports, config = {}, DEFAULTS.replace("global\n", "global\n  expose-experimental-directives\n", 1)
    for name, options in fronts.items():
        ports[name] = free_port()
        config += f"frontend {name}\n  bind quic4@127.0.0.1:{ports[name]} ssl crt {CERT} alpn h3 {options}\n" \
                  f"  log-format \"%ft %[ssl_fc_curve]\"\n" \
                  f"  http-request return status 200 hdr x-curve \"%[ssl_fc_curve]\"\n"
    server_side = Haproxy(os.environ["PEER"], config, "peer")
    lines = ["", "curves MLKEM512", "curves MLKEM768", "curves MLKEM1024", "curves SecP256r1MLKEM768",
             "curves SecP384r1MLKEM1024", "curves X25519MLKEM768", "curves X25519:*MLKEM1024", "curves P-256:MLKEM768",
             f"curves {ALL}"]
    for name, port in ports.items():
        mine, config = client_config(lambda at: port, [f"alpn h3 {l}" for l in lines])
        config = config.replace("server s 127.", "server s quic4@127.").replace(
            "global\n", "global\n  expose-experimental-directives\n", 1)
        proxy = Haproxy(BINARY, config)
        for at, line in enumerate(lines):
            proxy.take(wait=False)
            server_side.take(wait=False)
            answer = get(mine[at])
            served = tidy(server_side.take(wait="200" in answer, front=name)) if "200" in answer else []
            print(name, repr(line), answer, tidy(proxy.take())[:1], served[:1])
        proxy.child.kill()


def busy(pid):
    return sum(int(open(f"/proc/{pid}/task/{t}/schedstat").read().split()[0]) for t in os.listdir(f"/proc/{pid}/task"))


def cost():
    count = int(sys.argv[4]) if len(sys.argv) > 4 else 2000
    for group in os.environ.get("CURVES", "X25519,X25519MLKEM768,P-256,MLKEM768,SecP256r1MLKEM768").split(","):
        for side in ("server", "client"):
            server_binary, client_binary = (BINARY, os.environ["PEER"]) if side == "server" else (os.environ["PEER"], BINARY)
            ports, config = server_config({"f": f"curves {group}"})
            config = config.replace("global\n", "global\n  nbthread 1\n", 1).replace("log global", "no log")
            server_side = Haproxy(server_binary, config, "s")
            front = free_port()
            config = DEFAULTS.replace("global\n", "global\n  nbthread 1\n", 1).replace("log global", "no log") + \
                f"listen c\n  bind 127.0.0.1:{front}\n  option http-server-close\n" \
                f"  server s 127.0.0.1:{ports['f']} ssl verify none no-ssl-reuse curves {group}\n"
            client_side = Haproxy(client_binary, config, "c")
            measured = (server_side if side == "server" else client_side).child.pid
            with socket.create_connection(("127.0.0.1", front)) as connection:
                def request():
                    connection.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                    data = b""
                    while b"\r\n\r\n" not in data:
                        data += connection.recv(65536)
                    assert b" 200 " in data, data
                for _ in range(50):
                    request()
                began = busy(measured)
                for _ in range(count):
                    request()
                print(f"{group:20} {side}: {(busy(measured) - began) / count / 1000:.0f} us")
            for proxy in (server_side, client_side):
                proxy.child.kill()
                proxy.child.wait()


def key_share(message, client, edit):
    """The hello with the content of the key shares replaced by `edit`(group, share)."""
    total_at, found = extensions(message, client)
    kind, at, length = next(e for e in found if e[0] == 51)
    body = message[at:at + length]
    if client:
        rest, out = body[2:], b""
        while rest:
            group, size = struct.unpack_from(">HH", rest)
            share = edit(group, rest[4:4 + size])
            out += struct.pack(">HH", group, len(share)) + share
            rest = rest[4 + size:]
        new = struct.pack(">H", len(out)) + out
    else:
        group, size = struct.unpack_from(">HH", body)
        share = edit(group, body[4:4 + size])
        new = struct.pack(">HH", group, len(share)) + share
    grown = len(new) - length
    message = bytearray(message[:at] + new + message[at + length:])
    struct.pack_into(">H", message, at - 2, len(new))
    struct.pack_into(">H", message, total_at, struct.unpack_from(">H", message, total_at)[0] + grown)
    message[1:4] = (int.from_bytes(message[1:4], "big") + grown).to_bytes(3, "big")
    return bytes(message)


def record(message):
    out = b""
    for at in range(0, len(message), 16000):
        part = message[at:at + 16000]
        out += b"\x16\x03\x03" + struct.pack(">H", len(part)) + part
    return out


def curve_length(group):
    return {0x11eb: 65, 0x11ed: 97}.get(group, 0)


EDITS = {
    "short": lambda g, s: s[:-1],
    "long": lambda g, s: s + b"\0",
    "empty": lambda g, s: b"",
    "half": lambda g, s: s[:len(s) // 2],
    "ones": lambda g, s: b"\xff" * len(s),
    "zeros": lambda g, s: bytes(len(s)),
    "flip-first": lambda g, s: bytes([s[0] ^ 1]) + s[1:],
    "flip-last": lambda g, s: s[:-1] + bytes([s[-1] ^ 1]),
    "bad-point": lambda g, s: s[:1] + bytes([s[1] ^ 1]) + s[2:],
    "bad-modulus": lambda g, s: s[:curve_length(g)] + b"\xff\xff\xff" + s[curve_length(g) + 3:],
    # A coordinate which is no number of the field.
    "big-x": lambda g, s: s[:1] + b"\xff" * (len(s) // 2) + s[1 + len(s) // 2:],
}
KEMS = ["MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519MLKEM768", "X25519",
        "P-256", "P-384", "P-521"]


def answer_of(connection):
    """What comes back first: the alert, or what kind of record. An alert after the peer's keys changed is encrypted."""
    connection.settimeout(3)
    data = b""
    while True:
        if len(data) >= 6 and data[0] == 20:
            data = data[6:]
            continue
        if len(data) >= 7:
            break
        try:
            more = connection.recv(65536)
        except socket.timeout:
            return "nothing"
        except OSError as error:
            return type(error).__name__
        if not more:
            return "closed"
        data += more
    if data[0] == 21:
        return f"alert {data[6]}"
    return {22: "ServerHello", 23: "encrypted"}.get(data[0], f"record {data[0]}")


def bad12():
    """TLS 1.2: the point of a ClientKeyExchange changed on the way."""
    ports, config = server_config({"all": f"curves {ALL}"})
    proxy = Haproxy(BINARY, config)
    for group in ["X25519", "P-256", "P-384", "P-521"]:
        for name, edit in EDITS.items():
            middle = socket.socket()
            middle.bind(("127.0.0.1", 0))
            middle.listen(1)
            client = subprocess.Popen([OPENSSL, "s_client", "-connect", f"127.0.0.1:{middle.getsockname()[1]}", "-tls1_2",
                                       "-groups", group + ("" if group == "P-256" else ":P-256"),
                                       *os.environ.get("S_CLIENT", "").split()], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL)
            CHILDREN.append(client)
            down = middle.accept()[0]
            proxy.take(wait=False)
            up = socket.create_connection(("127.0.0.1", ports["all"]), timeout=5)
            down.settimeout(5)
            up.sendall(record(records(down)))
            up.settimeout(5)
            flight = b""
            # Up to ServerHelloDone, which ends its own record.
            while b"\x0e\x00\x00\x00" not in flight[-4:]:
                more = up.recv(65536)
                if not more:
                    break
                flight += more
            down.sendall(flight)
            sent = b""
            while len(sent) < 5 or len(sent) < 5 + struct.unpack(">H", sent[3:5])[0]:
                more = down.recv(65536)
                if not more:
                    break
                sent += more
            if len(sent) < 5:
                print("tls12", group, name, "no answer of the client", flight[:8].hex(), len(flight), sent.hex())
                sys.exit(1)
            size = struct.unpack(">H", sent[3:5])[0]
            message = sent[5:5 + size]
            share = edit(int(0), message[5:])
            message = bytes([16]) + (len(share) + 1).to_bytes(3, "big") + bytes([len(share)]) + share
            up.sendall(record(message) + sent[5 + size:])
            got = answer_of(up)
            print("tls12", group, name, got, tidy(proxy.take(wait=True)))
            client.kill()
            down.close()
            up.close()
            middle.close()


def bad():
    ports, config = server_config({"all": f"curves {ALL}"})
    proxy = Haproxy(BINARY, config)
    for group in KEMS:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        captured = subprocess.Popen([OPENSSL, "s_client", "-connect", f"127.0.0.1:{listener.getsockname()[1]}", "-groups",
                                     group], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        CHILDREN.append(captured)
        hello = records(listener.accept()[0])
        captured.kill()
        for name, edit in EDITS.items():
            proxy.take(wait=False)
            with socket.create_connection(("127.0.0.1", ports["all"]), timeout=5) as connection:
                connection.sendall(record(key_share(hello, True, edit)))
                got = answer_of(connection)
            print("to server", group, name, got, tidy(proxy.take(wait=got != "ServerHello")))
    proxy.child.kill()
    for group in KEMS:
        server_port = free_port()
        served = subprocess.Popen([OPENSSL, "s_server", "-accept", f"127.0.0.1:{server_port}", "-cert", f"{WORK}/crt",
                                   "-key", f"{WORK}/key", "-www", "-groups", group], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        CHILDREN.append(served)
        time.sleep(0.3)
        for name, edit in EDITS.items():
            middle = socket.socket()
            middle.bind(("127.0.0.1", 0))
            middle.listen(1)
            mine, config = client_config(lambda at: middle.getsockname()[1], [f"curves *{group}"])
            proxy = Haproxy(BINARY, config)
            front = socket.create_connection(("127.0.0.1", mine[0]), timeout=8)
            front.sendall(b"GET / HTTP/1.0\r\n\r\n")
            middle.settimeout(3)
            down = middle.accept()[0]
            up = socket.create_connection(("127.0.0.1", server_port), timeout=5)
            up.sendall(record(records(down)))
            flight = b""
            up.settimeout(3)
            while len(flight) < 5 or len(flight) < 5 + struct.unpack(">H", flight[3:5])[0]:
                more = up.recv(65536)
                if not more:
                    break
                flight += more
            size = struct.unpack(">H", flight[3:5])[0]
            down.sendall(record(key_share(flight[5:5 + size], False, edit)) + flight[5 + size:])
            got = answer_of(down)
            down.close()
            up.close()
            try:
                front.recv(100)
            except OSError:
                pass
            front.close()
            middle.close()
            print("to client", group, name, got, tidy(proxy.take())[:1])
            proxy.child.kill()
        served.kill()


{"server": server, "client": client, "peer": peer, "bad": bad, "bad12": bad12, "random": rand, "quic": quic, "cost": cost}[MODE]()
