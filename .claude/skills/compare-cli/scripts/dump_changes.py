#!/usr/bin/env python3
"""Long answers which the client reads late, cut off, or while what they list changes.

    dump_changes.py <reference haproxy> <ours> [seed...]

The same for `show ssl sni`, which holds the certificates locked in C so that a change is refused until the reader
has it all, and `show ssl crt-list`, which does not.

For each command: a client asks and does not read, so that the dump stands still a few hundred lines in; another one
deletes, adds and changes objects all over the list; then the first reads on. What was listed (names and states, or
keys and counters) must be the same for both. Then clients which leave in the middle of an answer, after which
`clear table` must leave nothing, and clients which never read, with the growth of VmRSS.
"""
import atexit, os, random, re, shutil, socket, subprocess, sys, tempfile, time

SERVERS, ENTRIES, LINES = 3000, 8000, 4000
CERTS = tempfile.mkdtemp(prefix="changes-certs-")
atexit.register(shutil.rmtree, CERTS, True)


def certificates():
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3000", "-subj", "/CN=cn.test",
                    "-keyout", CERTS + "/key", "-out", CERTS + "/cert"], check=True, capture_output=True)
    both = open(CERTS + "/cert").read() + open(CERTS + "/key").read()
    for i in range(100):
        open(f"{CERTS}/c{i}.pem", "w").write(both)
    open(CERTS + "/new.pem", "w").write(both)


class Proxy:
    def __init__(self, binary, port):
        self.folder = tempfile.mkdtemp(prefix="changes-")
        self.sock = self.folder + "/s"
        servers = "".join(f" server s{i} 127.0.{i // 250}.{1 + i % 250}:80 weight {1 + i % 9}\n" for i in range(SERVERS))
        # A wildcard with a name it is not for, now and then.
        lines = "".join(f"{CERTS}/c{i % 100}.pem " + (f"*.w{i} !x.w{i}" if i % 5 == 0 else f"s{i}.test") + "\n" for i in range(LINES))
        open(self.folder + "/list", "w").write(lines)
        open(self.folder + "/cfg", "w").write(f"""global
 nbthread 1
 maxconn 500
 stats socket {self.sock} level admin
 stats timeout 60s
defaults
 mode http
 timeout connect 5s
 timeout client 60s
 timeout server 60s
frontend f
 bind 127.0.0.1:{port}
 http-request return status 200
frontend tls
 bind 127.0.0.1:{port + 100} ssl crt-list {self.folder}/list
backend t
 stick-table type string len 16 size 100k expire 1h store conn_cnt,gpc0
backend b
{servers}""")
        self.process = subprocess.Popen(["timeout", "120", binary, "-f", self.folder + "/cfg", "-db"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not os.path.exists(self.sock):
            time.sleep(0.02)
        time.sleep(0.3)

    def open(self, command):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(30)
        s.connect(self.sock)
        s.sendall(command.encode() + b"\n")
        return s

    def ask(self, command):
        s = self.open(command)
        data = b""
        while part := s.recv(1 << 16):
            data += part
        s.close()
        return data

    def rss(self):
        pid = int(open(f"/proc/{self.process.pid}/task/{self.process.pid}/children").read().split()[0])
        return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid}/status").read())[1])

    def stop(self):
        self.process.terminate()
        self.process.wait()
        shutil.rmtree(self.folder)


def paused(proxy, command, changes):
    s = proxy.open(command)
    first = s.recv(100)
    time.sleep(0.2)
    said = [proxy.ask(change) for change in changes]
    data = first
    while part := s.recv(1 << 16):
        data += part
    s.close()
    return data, said


def listed(command, data):
    out = []
    for line in data.decode().splitlines():
        if command.startswith("show stat"):
            f = line.split(",")
            out.append(line if len(f) < 2 else f"{f[0]}/{f[1]} {f[17] if len(f) > 17 else ''} {f[18] if len(f) > 18 else ''}")
        elif command.startswith("show servers"):
            f = line.split()
            out.append(" ".join(f[:4] + f[5:8]) if len(f) > 8 else line)
        else:
            out.append(re.sub(r"^0x[0-9a-f]+: | exp=\d+", "", line))
    return out


def server_changes(r):
    changes = []
    for n in r.sample(range(SERVERS), 60):
        kind = r.randrange(3)
        if kind == 0:
            changes.append(f"disable server b/s{n};del server b/s{n}")
        elif kind == 1:
            changes.append(f"set server b/s{n} state maint")
        else:
            changes.append(f"add server b/new{n} 127.0.0.1:{n + 1}")
    # Only what is far from where the dump stands: where that is depends on the sockets' buffers.
    return [c for c in changes if "new" in c or int(re.search(r"/s(\d+)", c)[1]) > SERVERS // 2]


def table_changes(r, keys):
    changes = []
    for key in r.sample(keys[len(keys) * 3 // 4:], 80):
        changes.append(r.choice([f"clear table t key {key}", f"set table t key {key} data.gpc0 {r.randrange(99)}"]))
    return changes


def run(binary, port, seed):
    r = random.Random(seed)
    proxy = Proxy(binary, port)
    out = {}
    fill = [f"set table t key k{i} data.conn_cnt {i % 7} data.gpc0 {i % 3}" for i in range(ENTRIES)]
    for at in range(0, ENTRIES, 200):
        proxy.ask(";".join(fill[at:at + 200]))
    keys = re.findall(r"key=(\S+)", proxy.ask("show table t").decode())
    for command in ["show table t", "show table t data.gpc0 gt 0", "show table t data.conn_cnt eq 3"]:
        data, said = paused(proxy, command, table_changes(r, keys))
        out[command] = listed(command, data) + [repr(said[:5])]
    changes = server_changes(r)
    for command in ["show stat", "show stat typed", "show servers state", "show servers conn", "show stat json"]:
        data, said = paused(proxy, command, changes)
        if command == "show stat":
            out[command] = listed(command, data) + [repr(said)]
        elif command == "show stat typed":
            out[command] = [l.split(":")[0] + ":" + l.rsplit(":", 1)[1] for l in data.decode().splitlines() if ".svname." in l or ".status." in l]
        elif command == "show stat json":
            out[command] = [f"{data.count(b'objType')} {data[-4:]!r}"]
        else:
            out[command] = listed(command, data)
        changes = server_changes(r)
    where = f"{proxy.folder}/list"
    lines = r.sample(range(LINES // 2, LINES), 40)
    changes = [f"del ssl crt-list {where} {CERTS}/c{n % 100}.pem:{n + 1}" for n in lines]
    changes += [f"add ssl crt-list {where} <<\n{CERTS}/new.pem n{n}.test\n" for n in lines[:5]]
    r.shuffle(changes)
    for command in ["show ssl sni", f"show ssl crt-list -n {where}", "show env"]:
        data, said = paused(proxy, command, changes)
        text = data.replace(proxy.folder.encode(), b"X").decode().splitlines()
        if command == "show env":
            text = [l for l in text if not l.startswith(("HAPROXY_", "PWD=", "_="))]
        out[command.replace(where, "list")] = text + [repr(said[:6]).replace(proxy.folder, "X")]
    # Cut off in the middle, then the lock must be free.
    for command in ["show ssl sni", f"show ssl crt-list {where}", "show env"] * 5:
        s = proxy.open(command)
        if r.randrange(2):
            s.recv(r.randrange(1, 30000))
        s.close()
    time.sleep(0.3)
    out["cut off, then add"] = [proxy.ask(f"add ssl crt-list {where} <<\n{CERTS}/new.pem last.test\n").replace(proxy.folder.encode(), b"X")]
    # Cut off in the middle, at once or after some of it.
    for command in ["show table t", "show table t data.gpc0 gt 0", "show stat", "show servers state", "show stat json", "dump stats-file"] * 5:
        s = proxy.open(command)
        for _ in range(r.randrange(3)):
            s.recv(r.randrange(1, 30000))
        s.close()
    time.sleep(0.3)
    proxy.ask("clear table t")
    out["cut off, then clear table"] = proxy.ask("show table t").decode().splitlines()[:3]
    for command in ["show stat", "show stat json", "show servers state", "show ssl sni", f"show ssl crt-list {where}"]:
        before = proxy.rss()
        held = [proxy.open(command) for _ in range(8)]
        time.sleep(1)
        grown = proxy.rss() - before
        alive = proxy.ask("show info").startswith(b"Name:")
        for s in held:
            s.close()
        print(f"{binary}: 8 clients which do not read {command}: {grown} kB, answering: {alive}", file=sys.stderr)
    proxy.stop()
    return out


ref, ours = sys.argv[1], sys.argv[2]
differing = 0
certificates()
for seed in map(int, sys.argv[3:] or ["1"]):
    a, b = run(ref, 22480, seed), run(ours, 22481, seed)
    for command in a:
        if a[command] != b[command]:
            differing += 1
            only = [x for x in a[command] if x not in set(b[command])], [x for x in b[command] if x not in set(a[command])]
            print(f"seed {seed} {command}: differs, {len(a[command])} and {len(b[command])} lines; only C {only[0][:4]}, only ours {only[1][:4]}")
        else:
            print(f"seed {seed} {command}: same, {len(a[command])} lines")
print(f"{differing} differ")
