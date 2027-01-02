import socket,subprocess,sys,threading,time,os,tempfile,re
b=sys.argv[1]
def free():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen(64); sp=srv.getsockname()[1]
T0=time.time(); ev=[]
def serve(c):
    d=b""
    while True:
        x=c.recv(65536)
        if not x: return
        d+=x
        if d.startswith(b"GET") and b"\r\n\r\n" in d:
            time.sleep(1.0); c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); return c.close()
        if b"tail" in d:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); return c.close()
def acc():
    while True:
        c,_=srv.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
threading.Thread(target=acc,daemon=True).start()
port=free(); W=tempfile.mkdtemp()
retry=os.environ.get("RETRY","")
open(W+"/c","w").write(f"global\n nbthread 1\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\nfrontend f\n bind 127.0.0.1:{port}\n filter trace name T quiet\n default_backend b\nbackend b\n{retry} server s 127.0.0.1:{sp} maxconn 1\n".replace("quiet",""))
p=subprocess.Popen([b,"-db","-f",W+"/c"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
def rd():
    for l in p.stdout:
        ev.append(l.decode(errors="replace").rstrip())
threading.Thread(target=rd,daemon=True).start()
time.sleep(0.4)
a=socket.create_connection(('127.0.0.1',port)); a.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
time.sleep(0.2)
c=socket.create_connection(('127.0.0.1',port)); c.sendall(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 8\r\n\r\n")
time.sleep(0.2); ev.append("-- client sends first half"); c.sendall(b"head")
time.sleep(0.2); ev.append("-- client sends second half"); c.sendall(b"tail")
time.sleep(0.2); ev.append("-- (server releases first at 1.2s)")
time.sleep(1.2)
p.kill(); p.wait()
for l in ev:
    m=re.sub(r"0x[0-9a-f]+","X",l)
    if l.startswith("--") or re.search(r"payload|forward|end_headers|http_headers|process_server|backend_set|http_end|channel_start|channel_end|stream_start|tcp_payload",m): print(m[:220])
import shutil; shutil.rmtree(W)
