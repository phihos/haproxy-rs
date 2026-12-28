#!/usr/bin/env python3
"""show_fd.py REF OURS [case...]: holds one sort of connection per case, asks `show fd` (CMDS="a;b" asks something
else) of the reference and of ours at once, and diffs the lines of the connections, addresses masked (`--all` prints
everything of one binary: `show_fd.py BINARY --all [case...]`).

Cases: client connections before, between and after requests (new half idle wait pipe body tcp), TLS and HTTP/2 ones
(tls* h2*), a PROXY header (pphalf ppok ppidle), idle connections to the server (idle srv2). Variables: BINDOPT on the
clear `bind` line, BE a line of the backend, SRV server options, TLSSRV=1, H2SRV=1 (with SRV="proto h2"), FCGISRV=1
(with SRV="proto fcgi" BE="use-fcgi-app x"), NT threads. Needs openssl."""
import difflib, os, re, socket, ssl, subprocess, sys, tempfile, threading, time, shutil
HERE = tempfile.mkdtemp(prefix="show-fd-")
REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"
subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=a && cat c.pem k.pem > s.pem",
               shell=True, cwd=HERE, check=True, capture_output=True)

def server(port_holder, tlsctx=None):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(200); port_holder.append(s.getsockname()[1])
    def serve(c):
        buf = b""
        try:
            while True:
                d = c.recv(65536)
                if not d: break
                buf += d
                while b"\r\n\r\n" in buf:
                    head, buf = buf.split(b"\r\n\r\n", 1)
                    if b"/hang" in head: continue
                    c.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        except OSError: pass
    def acc():
        while True:
            c, _ = s.accept()
            if tlsctx:
                try: c = tlsctx.wrap_socket(c, server_side=True)
                except OSError: continue
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=acc, daemon=True).start()

def free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def cli(path, cmd):
    s = socket.socket(socket.AF_UNIX); s.settimeout(8); s.connect(path); s.sendall((cmd+"\n").encode()); s.shutdown(socket.SHUT_WR)
    out = b""
    while m := s.recv(65536): out += m
    return out.decode("latin1")

def get(c, path=b"/"):
    c.settimeout(1); c.sendall(b"GET " + path + b" HTTP/1.1\r\nhost: a\r\n\r\n")
    time.sleep(0.15); c.recv(65536)

def tls(port, alpn=None):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = 0
    if alpn: ctx.set_alpn_protocols(alpn)
    return ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="a")

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0\0\0\x04\0\0\0\0\0"
def h2get(c, sid=1):
    hp = b"\x82\x86\x84\x41\x01a"
    c.sendall(len(hp).to_bytes(3,'big') + b"\x01\x05" + sid.to_bytes(4,'big') + hp)
    time.sleep(0.2); c.recv(65536)

def run(binary, case):
    d = tempfile.mkdtemp(prefix="sfr-", dir=HERE)
    ports = []
    ctx = None
    if os.environ.get('TLSSRV'):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(HERE+'/s.pem')
    server(ports, ctx)
    p = {k: free() for k in ("h","s","t","q")}
    extra_p = None
    if os.environ.get('H2SRV') or os.environ.get('FCGISRV'):
        if os.environ.get('H2SRV'):
            ep = free(); open(d+'/h2.cfg','w').write(f"defaults\n mode http\n timeout client 30s\nfrontend x\n bind 127.0.0.1:{ep} proto h2\n http-request return status 200\n")
            extra_p = subprocess.Popen([REF,'-db','-f',d+'/h2.cfg'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(.3)
        else:
            fl = socket.socket(); fl.bind(('127.0.0.1',0)); fl.listen(20); ep = fl.getsockname()[1]
            def fserve(c):
                import struct
                while True:
                    d_=c.recv(65536)
                    if not d_: break
                    out=b'Status: 200\r\n\r\nok'
                    c.sendall(struct.pack('>BBHHBB',1,6,1,len(out),0,0)+out+struct.pack('>BBHHBB',1,3,1,8,0,0)+b'\0'*8)
            threading.Thread(target=lambda: [threading.Thread(target=fserve,args=(fl.accept()[0],),daemon=True).start() for _ in iter(int,1)],daemon=True).start()
        ports = [ep]
    extra = ""
    if os.environ.get('H2SRV') or os.environ.get('FCGISRV'): ports[0] = ep
    cfg = f"""global
    stats socket {d}/s.sock level admin
    nbthread {os.environ.get('NT','1')}
    expose-experimental-directives
defaults
    mode http
    timeout client 30s
    timeout server 30s
    timeout connect 5s
    timeout http-keep-alive 20s
    timeout http-request 25s
frontend fe
    bind 127.0.0.1:{p['h']} {os.environ.get('BINDOPT','')}
    bind 127.0.0.1:{p['s']} ssl crt {HERE}/s.pem alpn h2,http/1.1
    default_backend be
frontend ftcp
    mode tcp
    bind 127.0.0.1:{p['t']}
    default_backend bt
backend be
    {os.environ.get('BE','')}
    server s1 127.0.0.1:{ports[0]} {os.environ.get('SRV','')}
{'fcgi-app x' if os.environ.get('FCGISRV') else ''}
{' docroot /' if os.environ.get('FCGISRV') else ''}
backend bt
    mode tcp
    server s2 127.0.0.1:{ports[0]}
"""
    open(d+"/a.cfg","w").write(cfg)
    log = open(d+"/log","w")
    h = subprocess.Popen([binary, "-db", "-f", d+"/a.cfg"], stdout=log, stderr=log)
    held = []
    time.sleep(0.3)
    if h.poll() is not None: print(open(d+"/log").read())
    try:
        for _ in range(250):
            if os.path.exists(d+"/s.sock") or h.poll() is not None: break
            time.sleep(0.02)
        time.sleep(0.1)
        H = ("127.0.0.1", p['h'])
        def conn(a=H):
            c = socket.create_connection(a); held.append(c); return c
        if case == "new": conn()
        elif case == "half": conn().sendall(b"GET / HT")
        elif case == "idle": get(conn())
        elif case == "wait": conn().sendall(b"GET /hang HTTP/1.1\r\nhost: a\r\n\r\n")
        elif case == "pipe": c = conn(); c.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\nGET /"); time.sleep(.2); c.recv(999)
        elif case == "body": c = conn(); c.sendall(b"POST /hang HTTP/1.1\r\nhost: a\r\ncontent-length: 10\r\n\r\nabc")
        elif case == "tcp": c = conn(("127.0.0.1", p['t']))
        elif case == "tlshs": conn(("127.0.0.1", p['s']))
        elif case == "tlshalf": conn(("127.0.0.1", p['s'])).sendall(b"\x16\x03\x01\x02\x00\x01\x00")
        elif case == "tlsnew": held.append(tls(p['s']))
        elif case == "tlsidle": c = tls(p['s']); held.append(c); get(c)
        elif case == "h2new": c = tls(p['s'], ["h2"]); held.append(c)
        elif case == "h2pre": c = tls(p['s'], ["h2"]); held.append(c); c.sendall(PREFACE); time.sleep(.2)
        elif case == "h2idle": c = tls(p['s'], ["h2"]); held.append(c); c.sendall(PREFACE); h2get(c)
        elif case == "h2c": c = conn(); c.sendall(PREFACE); h2get(c)
        elif case == "h2cpre": c = conn(); c.sendall(PREFACE); time.sleep(.2)
        elif case == "pphalf": conn().sendall(b"PROXY TCP4 1.2.3.4 ")
        elif case == "ppok": conn().sendall(b"PROXY TCP4 1.2.3.4 1.2.3.5 1 2\r\n")
        elif case == "ppidle": c = conn(); c.sendall(b"PROXY TCP4 1.2.3.4 1.2.3.5 1 2\r\n"); get(c)
        elif case == "srv2": get(conn()); get(conn())
        time.sleep(0.4)
        cmds = os.environ.get("CMDS", "show fd").split(";")
        for c in cmds:
            out = cli(d+"/s.sock", c)
            if not os.environ.get("RAW"):
                for k,v in p.items(): out = out.replace("port=%d "%v, "port=%s "%k).replace(":%d"%v, ":%s"%k)
                out = out.replace(str(ports[0]), "SRVPORT")
                out = re.sub(r"((?:ctx|owner|iocb|task|app|tl|h1s|h2s|fstrm|strm|xprt_ctx|xctx|sd|sc|h1c)=|@|\.subs=)0x[0-9a-f]+", r"\1P", out)
                out = re.sub(r"rport=\d+", "rport=N", out)
                for k,v in p.items(): out = re.sub(r"lport=%d\b"%v, "lport=%s"%k, out)
                out = re.sub(r"lport=(\d\d\d\d\d)", "lport=E", out)
                out = out.replace(d, "D")
            print(f"--- {case} {c}\n{out}", end="")
    finally:
        for c in held:
            try: c.close()
            except OSError: pass
        h.kill(); h.wait()
        if extra_p: extra_p.kill(); extra_p.wait()
        shutil.rmtree(d, ignore_errors=True)

def connections(text):
    for line in text.splitlines():
        if line.startswith("---"):
            yield line
        elif "sock_conn_iocb" in line and "fe=GLOBAL" not in line:
            line = line[line.index("back="):]
            line = re.sub(r"(=|@)(0x[0-9a-f]+|P|\(nil\))(?![0-9a-z])", r"\1P", line)
            line = re.sub(r"lport=(E|\d+)", "lport=X", line)
            yield re.sub(r"tl\.calls=\d+", "tl.calls=N", re.sub(r"\.task=\S+", ".task=P", line))


CASES = "new half idle wait pipe body tcp tlshs tlshalf tlsnew tlsidle h2new h2pre h2idle h2cpre h2c srv2".split()
args = sys.argv[1:]
try:
    if "--all" in args:
        args.remove("--all")
        for c in args[1:] or CASES:
            run(os.path.abspath(args[0]), c)
    else:
        with tempfile.TemporaryFile("w+") as a, tempfile.TemporaryFile("w+") as b:
            sides = [subprocess.Popen([sys.executable, __file__, binary, "--all", *args[2:]], stdout=out)
                     for binary, out in ((args[0], a), (args[1], b))]
            for side in sides:
                side.wait(timeout=600)
            a.seek(0), b.seek(0)
            ref, ours = list(connections(a.read())), list(connections(b.read()))
        for line in difflib.unified_diff(ref, ours, "reference", "ours", lineterm="", n=1):
            print(line)
        print(f"{len(ours)} lines of ours, {sum(1 for x, y in zip(ref, ours) if x == y)} the same in place")
finally:
    shutil.rmtree(HERE, ignore_errors=True)
