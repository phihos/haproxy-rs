import socket,subprocess,time,tempfile,threading,collections,ssl,sys,os
# Which connections each rate limit counts, and what show stat and show info say after
# rules have refused a flood: run from the worktree, both binaries side by side.
def port():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
d=tempfile.mkdtemp()
subprocess.run(f"openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=a -keyout {d}/k -out {d}/c 2>/dev/null; cat {d}/c {d}/k > {d}/p",shell=True,check=True)
for kw,tls,rule in [("maxconnrate",0,"connection"),("maxsessrate",0,"connection"),("maxsessrate",0,"session"),("maxsslrate",1,"connection"),("maxsessrate",1,"session")]:
  for binary in ("/home/user/upstream/ref/haproxy","target/debug/haproxy"):
    fe=port(); cli=d+"/cli%d"%fe
    b=f"bind 127.0.0.1:{fe}"+(f" ssl crt {d}/p" if tls else "")
    cfg=d+"/h.cfg"; open(cfg,"w").write(f"global\n nbthread 1\n {kw} 20\n stats socket {cli}\ndefaults\n mode http\n timeout client 3s\nfrontend f\n {b}\n tcp-request {rule} reject if {{ src 127.0.0.2 }}\n http-request return status 200\n")
    p=subprocess.Popen([binary,"-db","-f",cfg],stdout=-3,stderr=-3); time.sleep(.5)
    def ask(src):
        t=time.time()
        try: c=socket.create_connection(("127.0.0.1",fe),3,(src,0))
        except OSError as e: return type(e).__name__,time.time()-t
        try:
            if tls:
                x=ssl.create_default_context(); x.check_hostname=False; x.verify_mode=0; c=x.wrap_socket(c)
            c.sendall(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"); r=c.recv(99)[9:12].decode()
        except OSError as e: r=type(e).__name__
        c.close(); return r,time.time()-t
    n=0; stop=time.time()+2
    while time.time()<stop: ask("127.0.0.2"); n+=1; time.sleep(.004)
    good=[ask("127.0.0.1") for _ in range(5)]
    def cmd(c):
        s=socket.socket(socket.AF_UNIX); s.connect(cli); s.sendall(c); o=b""
        while (x:=s.recv(65536)): o+=x
        return o.decode()
    st=cmd(b"show stat\n").splitlines(); h=st[0][2:].split(","); row=dict(zip(h,st[1].split(",")))
    info=dict(l.split(": ",1) for l in cmd(b"show info\n").splitlines() if ": " in l)
    print(kw,tls,rule,"ref " if "ref" in binary else "ours","rejected",n,"good max %.2f"%max(g[1] for g in good),[g[0] for g in good],
      {k:row[k] for k in ("stot","conn_tot","dcon","dses","conn_rate_max","rate_max")},{k:info.get(k) for k in ("CumConns","MaxConnRate","MaxSessRate","MaxSslRate")})
    p.kill(); p.wait()
