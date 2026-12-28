#!/usr/bin/env python3
"""`commit ssl cert` of a server line's client certificate while a connection to an HTTP/2 server lives, per
`http-reuse` mode: who the server sees, and what is reused, also with a request half sent while the certificate
is committed. `python3 -B h2bcert.py BINARY`."""
import sys,os,socket,subprocess,time,re,tempfile,difflib,shutil
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port
R=os.environ.get('REF','/home/user/upstream/ref/haproxy')
d=tempfile.mkdtemp()
for n in ("one","two","srv"):
    subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -keyout {d}/k -out {d}/c -days 1 -subj /CN={n} 2>/dev/null; cat {d}/c {d}/k > {d}/{n}.pem".format(d=d,n=n),shell=True,check=True)
def cli(path,cmd):
    s=socket.socket(socket.AF_UNIX); s.connect(path); s.sendall(cmd.encode()+b"\n"); o=b""
    while True:
        p=s.recv(65536)
        if not p: break
        o+=p
    return o.decode()
def run(b,reuse,flight):
    op,fe=free_port(),free_port()
    shutil.copy(d+"/one.pem",d+"/client%d.pem"%fe)
    open(d+"/o","w").write('global\n log stdout format raw daemon\ndefaults\n mode http\n log global\n timeout client 5s\n timeout server 5s\n timeout connect 1s\nlisten o\n bind 127.0.0.1:%d ssl crt %s/srv.pem ca-file %s/one.pem ca-file %s/two.pem verify optional crt-ignore-err all alpn h2\n log-format "O %%HP cn=%%[ssl_c_s_dn(cn)] stream=%%rc"\n http-request wait-for-body time 3s\n http-request return status 200 string ok content-type text/plain\n'%(op,d,d,d))
    open(d+"/p","w").write('global\n nbthread 1\n log stdout format raw daemon\n stats socket %s/s%d level admin\ndefaults\n mode http\n log global\n timeout client 5s\n timeout server 5s\n timeout connect 1s\nfrontend f\n bind 127.0.0.1:%d\n default_backend b\n log-format "P %%HP %%ST %%tsc r=%%[bc_reused] s=%%[bs.id]"\nbackend b\n http-reuse %s\n server s1 127.0.0.1:%d ssl verify none alpn h2 crt %s/client%d.pem\n'%(d,fe,fe,reuse,op,d,fe))
    po=subprocess.Popen([R,"-db","-f",d+"/o"],stdout=open(d+"/lo","w"),stderr=subprocess.STDOUT); time.sleep(0.2)
    pp=subprocess.Popen([b,"-db","-f",d+"/p"],stdout=open(d+"/lp","w"),stderr=subprocess.STDOUT); time.sleep(0.5)
    out=[]
    c=socket.create_connection(("127.0.0.1",fe),timeout=3)
    def req(path,s=None):
        s=s or c
        try:
            s.sendall(b"GET %s HTTP/1.1\r\nhost: a\r\n\r\n"%path.encode()); g=b""
            while not g.endswith(b"ok"):
                x=s.recv(4096)
                if not x: break
                g+=x
            out.append(path+" "+repr(g.split(b"\r\n")[0]))
        except OSError as e: out.append(path+" "+type(e).__name__)
        time.sleep(0.1)
    try:
        req("/1"); req("/2")
        if flight:
            # A request of which half has gone out while the certificate changes.
            c1=socket.create_connection(("127.0.0.1",fe),timeout=3)
            c1.sendall(b"POST /flight HTTP/1.1\r\nhost: a\r\ncontent-length: 8\r\n\r\nhalf"); time.sleep(0.2)
        sk=d+"/s%d"%fe
        pem=open(d+"/two.pem").read().replace("\n\n","\n")
        out.append(cli(sk,"set ssl cert %s/client%d.pem <<\n%s"%(d,fe,pem)).replace(d,"D").replace(str(fe),"FE").strip())
        out.append(cli(sk,"commit ssl cert %s/client%d.pem"%(d,fe)).replace(d,"D").replace(str(fe),"FE").strip())
        req("/3")
        if flight:
            c1.sendall(b"rest"); g=b""
            while not g.endswith(b"ok"):
                x=c1.recv(4096)
                if not x: break
                g+=x
            out.append("flight "+repr(g.split(b"\r\n")[0])); time.sleep(0.1); req("/5",c1)
        c2=socket.create_connection(("127.0.0.1",fe),timeout=3); req("/4",c2)
        for row in cli(sk,"show stat b 4 -1").splitlines():
            if ",s1," in row:
                names=cli(sk,"show stat b 4 -1").splitlines()[0][2:].split(","); m=dict(zip(names,row.split(",")))
                out.append(" ".join("%s=%s"%(k,m.get(k)) for k in ("stot","connect","reuse","idle_conn_cur","safe_conn_cur","used_conn_cur")))
    finally:
        time.sleep(0.2); pp.kill(); po.kill(); pp.wait(); po.wait()
    for f in ("lp","lo"):
        out+=[re.sub(r"\(\d+\)","",x) for x in open(d+"/"+f).read().splitlines() if x.startswith(("P ","O "))]
    return out
bad=0
for reuse,flight in [(r,f) for f in (False,True) for r in ("never","safe","aggressive","always")]:
    a,b=run(R,reuse,flight),run(sys.argv[1],reuse,flight)
    if a!=b: bad+=1; print("==="+reuse+(" in flight" if flight else "")); print("\n".join(list(difflib.unified_diff(a,b,lineterm="",n=0))[2:]))
    else: print(reuse,"in flight" if flight else "",[x for x in a if x.startswith(("O ","stot"))])
print("8 cases",bad,"differ"); shutil.rmtree(d)
