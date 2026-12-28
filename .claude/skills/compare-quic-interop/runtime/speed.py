#!/usr/bin/env python3
# CPU per request and per GB of one proxy, nbthread 1, the reference in the other places.
# speed.py ROLE BIN [CONNS REQUESTS RATE(0=closed loop) SIZE]; run it from anywhere.
#   listener: BIN has the QUIC bind line    server: BIN connects with `server quic4@`
#   h1, ret: the same over plain HTTP/1 (proxying; `http-request return`), to see what is not QUIC's.
# SIZE 0: a 100 byte `return`; else SIZE bytes from an origin. PROF=1 (PSEC, PTOP) samples BIN with sample.py,
# STRACE=1 counts its system calls, EXTRA adds to `global`, BIND to the QUIC line, BASE moves the ports.
# Handshakes: CLOSE=1 (load.rs) makes each request a connection of its own on the client's side, so a QUIC connection
# each, resumed; with SRV=no-ssl-reuse (added to the client's server line) each is a full handshake.
import sys, os, subprocess, time, json, signal, tempfile
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("W") or tempfile.mkdtemp(prefix="quic-speed-")
certs = HERE + "/../../../../crates/hap-tls/src/client/testdata"
open(W+"/s.pem","w").write(open(certs+"/server.crt").read()+open(certs+"/server.key").read())
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
LG = W + "/load"
B = int(os.environ.get("BASE", "31100"))
FRONT, QUIC, ORIGIN = B, B+1, B+2
glob = "global\n  nbthread 1\n  limited-quic\n  expose-experimental-directives\n  maxconn 2000\n" + os.environ.get("EXTRA","")
dflt = "defaults\n  mode http\n  timeout client 30s\n  timeout server 30s\n  timeout connect 3s\n"
def cfg(role, size):
    body = "  http-request return status 200 content-type text/plain string " + "x"*100 + "\n" if size == 0 else "  default_backend o\nbackend o\n  server o 127.0.0.1:%d\n" % ORIGIN
    lis = glob + dflt + f"frontend f\n  bind quic4@127.0.0.1:{QUIC} ssl crt {W}/s.pem alpn h3 " + os.environ.get("BIND","") + "\n" + body
    cli = glob + dflt + f"frontend g\n  bind 127.0.0.1:{FRONT}\n  default_backend b\nbackend b\n  http-reuse never\n  server s quic4@127.0.0.1:{QUIC} ssl verify none alpn h3 sni str(a.example) " + os.environ.get("SRV","") + "\n"
    return lis, cli
def start(binary, text, name):
    open(f"{W}/{name}.cfg","w").write(text)
    return subprocess.Popen([binary, "-f", f"{W}/{name}.cfg", "-db"], stdout=open(f"{W}/{name}.log","w"), stderr=subprocess.STDOUT)
def cpu(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")",1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
def stime(pid):
    return int(open(f"/proc/{pid}/stat").read().rsplit(")",1)[1].split()[12]) / os.sysconf("SC_CLK_TCK")
def flt(pid):
    return int(open(f"/proc/{pid}/stat").read().rsplit(")",1)[1].split()[7])
def main():
    subprocess.run(["rustc", "-O", "--edition", "2021", "-o", LG, HERE + "/load.rs"], check=True)
    role, binary = sys.argv[1], sys.argv[2]
    conns, total, rate, size = [int(x) for x in (sys.argv[3:7] + ["32","100000","0","0"][len(sys.argv[3:7]):])]
    lis, cli = cfg(role, size)
    procs = []
    for proto, port in (("udp", QUIC), ("tcp", FRONT)):
        if any(l.split()[1].endswith(":%04X" % port) and (proto == "udp" or l.split()[3] == "0A") for l in open("/proc/net/" + proto).readlines()[1:]):
            raise SystemExit("port %d is taken" % port)
    try:
        if size: procs.append(subprocess.Popen([LG,"serve",str(ORIGIN)]))
        if role == "ret":
            test = start(binary, lis.replace("bind quic4@127.0.0.1:%d ssl crt %s/s.pem alpn h3" % (QUIC, W), "bind 127.0.0.1:%d" % FRONT), "test"); other = test
        elif role == "h1":
            lis1 = lis.replace("bind quic4@127.0.0.1:%d ssl crt %s/s.pem alpn h3" % (QUIC, W), "bind 127.0.0.1:%d" % QUIC)
            cli1 = cli.replace("quic4@127.0.0.1:%d ssl verify none alpn h3 sni str(a.example)" % QUIC, "127.0.0.1:%d" % QUIC)
            other = start(REF, lis1, "other"); time.sleep(0.3); test = start(binary, cli1, "test")
        elif role == "listener":
            test = start(binary, lis, "test"); time.sleep(0.3); other = start(REF, cli, "other")
        else:
            other = start(REF, lis, "other"); time.sleep(0.3); test = start(binary, cli, "test")
        procs += [test, other] if test is not other else [test]
        time.sleep(0.5)
        path = "/%d" % size if size else "/a"
        lg = lambda n: json.loads(subprocess.run([LG,"load",str(FRONT),path,str(conns),str(n),str(rate)],capture_output=True,text=True,timeout=600).stdout)
        lg(max(conns, total//20))
        a, o, mf, sy = cpu(test.pid), cpu(other.pid), flt(test.pid), stime(test.pid)
        prof = None
        if os.environ.get("PROF"):
            prof = subprocess.Popen([sys.executable, HERE+"/sample.py", str(test.pid), os.environ.get("PSEC","5"), os.environ.get("PTOP","30")])
        if os.environ.get("STRACE"):
            prof = subprocess.Popen(["strace","-c","-f","-p",str(test.pid),"-o",W+"/strace.txt"]); time.sleep(0.5)
        r = lg(total)
        used, ou, mf = cpu(test.pid)-a, cpu(other.pid)-o, flt(test.pid)-mf
        sy_used = stime(test.pid)-sy
        if prof:
            if os.environ.get("STRACE"): prof.send_signal(signal.SIGINT)
            prof.wait()
        if os.environ.get("STRACE"): print(open(W+"/strace.txt").read())
        if size: r["cpu_s_per_GB"] = round(used / (r["bytes"]/1e9), 2)
        else: r["us_per_req"] = round(used / r["ok"] * 1e6, 1)
        r["other_cpu"] = round(ou,2); r["minflt"] = mf; r["sys_share"] = round(sy_used / max(used, 0.01), 2)
        print(json.dumps(r))
    finally:
        for p in procs:
            p.kill(); p.wait()
main()
