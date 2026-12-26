#!/usr/bin/env python3
"""Random `show`, `set` and `clear table` commands to the reference and ours, until an answer differs.

tables_random.py <reference haproxy> <ours> <seed> <seconds>

Addresses and remaining times are masked, rates count over a day. `COUNTS=1` prints how many commands of each
action, form and key type succeeded, `HISTORY=n` the commands before a difference. Run several seeds side by side.
"""
import json, socket, sys, random, subprocess, time, re, os, collections, tempfile, shutil
def cli(path, c):
    s=socket.socket(socket.AF_UNIX);s.settimeout(3);s.connect(path);s.sendall(c.encode()+b"\n");d=b''
    try:
        while True:
            x=s.recv(65536)
            if not x: break
            d+=x
    except Exception as e: d+=b'<timeout>'
    return d
ref, ours, seed, secs = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
d = tempfile.mkdtemp(prefix="tables-random-")
STORES = "server_id,gpt0,gpc0,gpc0_rate(1d),conn_cnt,conn_rate(1d),conn_cur,sess_cnt,sess_rate(1d),http_req_cnt,http_req_rate(1d),http_err_cnt,http_err_rate(1d),bytes_in_cnt,bytes_in_rate(1d),bytes_out_cnt,bytes_out_rate(1d),gpc1,gpc1_rate(1d),server_key,http_fail_cnt,http_fail_rate(1d),glitch_cnt,glitch_rate(1d)"
ARR = "gpt(3),gpc(3),gpc_rate(3,1d),server_id,bytes_out_rate(1d),conn_cnt"
TABLES = {
 "tip": ("ip", "size 1000 expire 1d store " + STORES + " brates-factor 3"),
 "tip6": ("ipv6", "size 1000 store " + ARR),
 "tint": ("integer", "size 6 store gpc0,bytes_in_rate(1d),sess_cnt nopurge brates-factor 1024"),
 "tstr": ("string len 9", "size 1000 expire 1d store " + ARR),
 "tbin": ("binary len 5", "size 1000 expire 1d store gpc(2),gpt(1),server_key,server_id"),
}
def conf(sock, port):
    c = f"""global
    nbthread 1
    stats socket {sock}a level admin
    stats socket {sock}o level operator
    stats socket {sock}u level user
defaults
    mode http
    timeout client 30s
    timeout server 30s
    timeout connect 30s
"""
    for n, (t, rest) in TABLES.items():
        c += f"backend {n}\n    stick-table type {t} {rest}\n"
    c += f"backend off\n    disabled\n    stick-table type ip size 10 store gpc0\nbackend none\nfrontend f\n    bind 127.0.0.1:{port}\n    default_backend tip\n"
    return c
socks, procs = [], []
for i, b in enumerate((ref, ours)):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    sk = f"{d}/{i}."
    open(f"{d}/{i}.cfg", "w").write(conf(sk, port))
    procs.append(subprocess.Popen(["timeout", str(secs + 30), b, "-f", f"{d}/{i}.cfg"], stdout=open(f"{d}/{i}.log", "w"), stderr=subprocess.STDOUT))
    socks.append(sk)
time.sleep(1)
r = random.Random(seed)
def key(t):
    n = r.randrange(12)
    if TABLES.get(t, ("",))[0].startswith("ip"):
        return r.choice([f"10.0.{n}.1", f"192.168.0.{n}", "1.2.3.4x", "::ffff:10.0.0.%d" % n, "2001:db8::%x" % n, "::%d.2.3.4" % n, "abc", "1.2", "::", "0.0.0.0"])
    if t == "tint": return r.choice([str(n), str(n * 100003), "-1", "abc", "4294967297", "12x", "+3"])
    return r.choice([f"k{n}", "a" * r.randrange(1, 14), "x=y\\z", "q%d\x7f\x01" % n, "\xc3\xa9%d" % n, "k{n}\t", "%d" % n])
TYPES = ["server_id","gpt0","gpc0","gpc0_rate","conn_cnt","conn_rate","conn_cur","sess_cnt","sess_rate","http_req_cnt","http_req_rate","bytes_in_cnt","bytes_in_rate","bytes_out_cnt","bytes_out_rate","gpc1","gpc1_rate","server_key","server_name","http_fail_cnt","glitch_cnt","gpt","gpc","gpc_rate","nope",""]
def dtype():
    n = r.choice(TYPES)
    if r.random() < (0.6 if n in ("gpt","gpc","gpc_rate") else 0.05):
        n = r.choice([n, "g", "gp", "gpc_", ""]) + r.choice(["[0]", "[1]", "[2]", "[3]", "[99]", "[100]", "[-1]", "[1", "[1]x", "[]", "[ 1]", "[001]"])
    return "data." + n if r.random() < 0.97 else n
def value():
    return r.choice(["0","1","2","5","-1","4294967295","4294967296","18446744073709551615","9223372036854775807","-9223372036854775808","9223372036854775808","1.5","+1","x","-",str(r.randrange(100))])
def op(): return r.choice(["eq","ne","le","ge","lt","gt","eq","gt","=","eqq","e"])
def mask(b):
    b = re.sub(rb"0x[0-9a-f]+:", b"P:", b)
    b = re.sub(rb"exp=(\d+)", lambda m: b"exp=0" if m[1] == b"0" else b"exp=N", b)
    return b
ptrs = [{}, {}]
count = collections.Counter(); hist = []
end = time.time() + secs
ok = True
# One case of a sample: so many commands instead of a time.
steps = int(os.environ.get("STEPS", "0"))
while len(hist) < steps if steps else time.time() < end:
    t = r.choice(list(TABLES) * 4 + ["off", "none", "nosuch"])
    act = r.choice(["show", "show", "set", "set", "set", "clear"])
    form = r.choice(["all", "plain", "key", "key", "key", "ptr", "data", "data", "junk"])
    lvl = r.choice(["a"] * 8 + ["o", "u"])
    words = [act, "table"]
    if form != "all": words.append(t)
    ptr_i = None
    if form == "key":
        words += ["key"] + ([key(t)] if r.random() < 0.97 else [])
    elif form == "ptr":
        ptr_i = r.randrange(5)
        words += ["ptr", "@PTR" if r.random() < 0.85 else r.choice(["0x", "0x1", "12", "0xzz", "0x1g", "0xffffffffffffffffffff"])]
    elif form == "junk":
        words += [r.choice(["keys", "data", "foo", "Key"])] + [value()]
    elif form == "data":
        if act != "set":
            for i in range(r.choice([1,1,1,2,2,3,4,5])):
                w = dtype()
                if i and r.random() < 0.15: w = r.choice(["", "a", "ab", "abc", "abcd", "xxxxx"]) + w[5:] if r.random() < 0.5 else r.choice(["a","ab","abc","abcd"])
                if not w: w = "data."
                if i and len(w) < 5: w = w.ljust(5, "x")
                words += [w, op(), value() if r.random() < 0.6 else "0"]
                if r.random() < 0.05: words.pop()
            if r.random() < 0.05: words.append("extra")
        else:
            words += [dtype(), "1"]
    if act == "set" and form in ("key", "ptr"):
        for i in range(r.choice([0,1,1,1,2,3])):
            words += [dtype() if r.random() < 0.97 else "gpc0", value()]
            if r.random() < 0.03: words.pop()
    if r.random() < 0.02 and lvl == "a": words = ["user;"] + words
    out = []
    for i in (0, 1):
        w = list(words)
        if "@PTR" in w:
            lst = cli(socks[i] + "a", "show table " + t)
            ps = re.findall(rb"^(0x[0-9a-f]+):", lst, re.M)
            w[w.index("@PTR")] = ps[ptr_i % len(ps)].decode() if ps else "0x10"
        line = " ".join(w).replace("user; ", "user; ")
        s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(socks[i] + lvl)
        s.sendall(line.encode("latin-1") + b"\n"); got = b""
        while True:
            x = s.recv(65536)
            if not x: break
            got += x
        s.close()
        out.append(mask(got))
    hist.append((lvl, " ".join(words), out[0]))
    head = out[0].split(b"\n")[0]
    good = head == b"" or head.startswith(b"# table") 
    count[(act, form, TABLES.get(t, (t,))[0].split()[0], "ok" if good else "err")] += 1
    if out[0] != out[1]:
        ok = False
        print("DIFF after", len(hist), "commands", lvl, words)
        print("ref ", out[0][:1500]); print("ours", out[1][:1500])
        for h in hist[-int(os.environ.get("HISTORY", "4")):-1]: print("  before:", h[0], h[1], h[2][:80])
        break
crashed = (procs[0].poll() or 0) < 0
for p in procs: p.terminate(); p.wait()
shutil.rmtree(d, ignore_errors=True)
print("seed", seed, "commands", len(hist), "ok" if ok else "DIFF")
if steps:
    # The point: the reference changed or listed an entry at least once.
    worked = any(a != "none" and w == "ok" and c for (a, f, _, w), c in count.items() if a in ("set", "clear"))
    print("SAMPLE " + json.dumps({"cases": [seed], "reached": [seed] if worked else [],
                                  "differ": [] if ok else [seed], "crashed": [seed] if crashed else []}))
if os.environ.get("COUNTS"):
    types = [v[0].split()[0] for v in TABLES.values()] + ["off", "none", "nosuch"]
    forms = sorted({(a, f) for a, f, _, _ in count})
    print("form/type: succeeded/total")
    for a, f in forms:
        print(f"  {a:5} {f:5}", " ".join(f"{ty}:{count[a,f,ty,'ok']}/{count[a,f,ty,'ok']+count[a,f,ty,'err']}" for ty in types[:6]))
