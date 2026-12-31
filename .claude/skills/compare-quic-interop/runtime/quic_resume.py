"""Which connections resume against a QUIC bind line, per server-line and bind-line options:
    quic_resume.py <server binary> <base port> [client binary]     (RU=never|always|safe, GAP=seconds between requests)
S e0 is printed per request: resumed/early. Uses <base> and <base+1>.
NAMES=a.test,b.test sends these server names in turn (the client keeps one session per server), and each
request then shows the name the bind line saw."""
import subprocess,sys,time,socket,shutil,os,tempfile
names=os.environ.get("NAMES","").split(",") if os.environ.get("NAMES") else []
srv,base=sys.argv[1],int(sys.argv[2]); cli=sys.argv[3] if len(sys.argv)>3 else "/home/user/upstream/ref/haproxy"
work=tempfile.mkdtemp(); shutil.copy("/home/user/upstream/ref/reg-tests/ssl/certs/common.pem",work+"/c.pem")
glob="global\n  limited-quic\n  expose-experimental-directives\n  log stdout format raw daemon\n  nbthread 1\ndefaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n"
def one(bopts,sopts,reuse,tcp=False,glob2=""):
    b=f"127.0.0.1:{base}" if tcp else f"quic4@127.0.0.1:{base}"
    open(work+"/s.cfg","w").write(glob.replace("nbthread 1","nbthread 1"+glob2)+f"frontend f\n  bind {b} ssl crt {work}/c.pem alpn {'h2' if tcp else 'h3'} {bopts}\n  log-format \"S %[ssl_fc_is_resumed] early=%[ssl_fc_has_early]{' %[ssl_fc_sni]' if names else ''}\"\n  http-request return status 200\n")
    a=f"127.0.0.1:{base}" if tcp else f"quic4@127.0.0.1:{base}"
    open(work+"/c.cfg","w").write(glob+f"frontend g\n  bind 127.0.0.1:{base+1}\n  log-format X\n  default_backend b\nbackend b\n  http-reuse {reuse}\n  option httpclose\n  server s {a} ssl verify none sni {'req.hdr(host)' if names else 'str(a.example)'} alpn {'h2' if tcp else 'h3'} {sopts}\n")
    ps=subprocess.Popen(["timeout","30",srv,"-db","-f",work+"/s.cfg"],stdout=subprocess.PIPE,stderr=open(work+"/s.err","w"),text=True)
    time.sleep(.4)
    pc=subprocess.Popen(["timeout","30",cli,"-db","-f",work+"/c.cfg"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    time.sleep(.4)
    for i in range(7):
        try:
            c=socket.create_connection(("127.0.0.1",base+1),3); c.settimeout(3); c.sendall(b"GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (names[i % len(names)] if names else "a").encode()); c.recv(999); c.close()
        except OSError: pass
        time.sleep(float(os.environ.get("GAP",".3")))
    pc.terminate(); ps.terminate(); pc.wait()
    out=ps.communicate()[0]
    if os.environ.get("DBG"): print(out[-600:], open(work+"/s.err").read()[-600:])
    print(("tcp " if tcp else "quic"),repr(bopts),repr(sopts),glob2.strip(),"|"," ".join(l[2:].replace("early=","e") .replace(" ","/") for l in out.splitlines() if l.startswith("S ")))
for tcp in (False,True):
    for b,s in (("no-tls-tickets",""),("no-tls-tickets allow-0rtt",""),("no-tls-tickets allow-0rtt","allow-0rtt"),("allow-0rtt","allow-0rtt"),("","")):
        one(b,s,os.environ.get("RU","never"),tcp)
shutil.rmtree(work)
