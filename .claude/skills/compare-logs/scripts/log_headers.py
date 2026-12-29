#!/usr/bin/env python3
"""log_headers.py REF OURS SEED CASES: random `log` lines (format, len, several targets: udp, ring to show events,
stdout), one request each; lines compared with the clock's digits and the pid masked."""
import os, random, re, shutil, socket, subprocess, sys, tempfile, time

ref, ours, seed, count = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
FORMATS = ["rfc3164", "rfc5424", "local", "raw", "priority", "short", "timed", "iso"]
MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"


def port():
    while True:
        n = random.SystemRandom().randrange(21000, 31000)
        try:
            s = socket.socket(); s.bind(("127.0.0.1", n)); s.close(); return n
        except OSError:
            pass


def mask(line, zone_ok=True):
    line = re.sub(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}([+-]\d\d:\d\d)", rb"ISO\1", line)
    line = re.sub(rb"(" + MONTHS.encode() + rb") [ \d]\d \d\d:\d\d:\d\d", b"LEGACY", line)
    line = re.sub(rb"\d\d/(" + MONTHS.encode() + rb")/\d{4}:\d\d:\d\d:\d\d(\.\d{3}| \+0000| [+-]\d{4})", rb"DATE\2", line)
    line = re.sub(rb"DATE\.\d{3}", b"DATE.ms", line)
    line = re.sub(rb"haproxy\[\d+\]", b"haproxy[P]", line)
    line = re.sub(rb" (haproxy|t|(?:tag){10}) \d+ ", rb" \1 P ", line)
    line = re.sub(rb"17\d{8}\.\d{3}", b"EPOCH", line)
    line = re.sub(rb"tag\[\d+\]|(?<= t)\[\d+\]", b"tag[P]", line)
    line = re.sub(rb"t\[\d+\]:", b"t[P]:", line)
    line = re.sub(rb"127\.0\.0\.1:\d+", b"CLIENT", line)
    # a date which `len` has cut
    line = re.sub(rb"\d\d/(" + MONTHS.encode() + rb")/\d{4}:[\d:.]*(?= ?\n?$)", b"CUT", line)
    return line


def make(rng):
    glob = []
    targets = []
    for i in range(rng.randint(1, 4)):
        kind = rng.choice(["udp", "udp", "stdout", "ring"])
        fmt = rng.choice(FORMATS)
        length = rng.choice(["", "", " len %d" % rng.choice([80, 90, 100, 120, 200, 400])])
        targets.append((kind, fmt, length))
    extra = []
    if rng.random() < 0.3:
        extra.append(" log-send-hostname %s" % rng.choice(["h", "a-very-long-host-name.example.org"]))
    if rng.random() < 0.3:
        extra.append(" log-tag %s" % rng.choice(["t", "tag" * 10]))
    zone = rng.choice(["UTC", "Europe/Paris", "Asia/Kolkata", "America/St_Johns", "Pacific/Chatham", "Etc/GMT+12"])
    logfmt = rng.choice(['"%ci [%tr] %ft %b/%s %ST %B %tsc %{+Q}r"', '"%T %Tl %t %trg %trl %Ts.%ms"', '"%ci:%cp %fi %si %sp"',
                         '"%{+E}o %ac/%fc/%bc/%sc/%rc %sq/%bq %U %B %lc %rt"'])
    return extra, targets, zone, logfmt


def run(binary, case, d):
    extra, targets, zone, logfmt = case
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0)); udp.settimeout(2)
    fe, cli = port(), d + "/cli"
    cfg = ["global", " nbthread 1", " stats socket %s level admin" % cli] + extra
    rings = []
    for i, (kind, fmt, length) in enumerate(targets):
        if kind == "udp":
            cfg.append(" log 127.0.0.1:%d%s format %s local%d" % (udp.getsockname()[1], length, fmt, i))
        elif kind == "stdout":
            cfg.append(" log stdout%s format %s local%d" % (length, fmt, i))
        else:
            cfg.append(" log ring@r%d local%d" % (i, i))
            rings.append((i, fmt, length))
    for i, fmt, length in rings:
        cfg += ["ring r%d" % i, " format %s" % fmt, " size 32768"] + ([" maxlen %s" % length.split()[1]] if length else [])
    cfg += ["defaults", " mode http", " timeout client 5s", " timeout server 5s", " timeout connect 5s",
            "frontend fe", " bind 127.0.0.1:%d name l" % fe, " log global", " log-format %s" % logfmt,
            " http-request return status 200"]
    open(d + "/c.cfg", "w").write("\n".join(cfg) + "\n")
    out = open(d + "/out", "w+b")
    p = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], stdout=out, stderr=subprocess.DEVNULL,
                         env=dict(os.environ, TZ=zone))
    try:
        for _ in range(300):
            try:
                s = socket.create_connection(("127.0.0.1", fe), 5); break
            except OSError:
                if p.poll() is not None:
                    return ["exit %d" % p.returncode]
                time.sleep(0.01)
        lines = []
        for n in range(3):
            s.sendall(b"GET /%d HTTP/1.1\r\nhost: a\r\n\r\n" % n)
            got = b""
            while b"\r\n\r\n" not in got:
                got += s.recv(65536)
        s.close()
        time.sleep(0.15)
        udp.setblocking(False)
        while True:
            try:
                lines.append(b"udp " + mask(udp.recv(65536)))
            except OSError:
                break
        for i, fmt, length in rings:
            c = socket.socket(socket.AF_UNIX); c.settimeout(3); c.connect(cli)
            c.sendall(b"show events r%d\n" % i)
            got = b""
            while True:
                x = c.recv(65536)
                if not x:
                    break
                got += x
            lines += [b"ring%d " % i + mask(l) for l in got.split(b"\n") if l and b"Proxy " not in l]
        out.seek(0)
        lines += [b"out " + mask(l) for l in out.read().split(b"\n") if l]
        return lines
    finally:
        p.kill(); p.wait(); udp.close()


rng = random.Random(seed)
top = tempfile.mkdtemp(prefix="hdr-")
differ, total = 0, 0
try:
    for n in range(count):
        case = make(rng)
        a = run(ref, case, top)
        b = run(ours, case, top)
        total += len(a)
        if a != b:
            differ += 1
            if differ <= 5:
                print("DIFF", n, case)
                for x, y in zip(a + [None] * 9, b + [None] * 9):
                    if x != y:
                        print("  ref ", x, "\n  ours", y)
finally:
    shutil.rmtree(top)
print("seed", seed, "cases", count, "lines", total, "differ", differ)
