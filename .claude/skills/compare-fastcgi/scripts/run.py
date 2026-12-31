#!/usr/bin/env python3
# run.py <cfg> <which: ref|ours> <cases.py>
# The configuration names FEPORT and APPPORT. A cases file sets CASES to a list of
# (name, request): bytes, a list of parts for one connection, or a tuple of
# requests sent at once on connections of their own.
# REF is the reference's directory, OURS the binary, WORK where files go.
import sys, socket, subprocess, time, os, re
HERE=os.path.dirname(os.path.abspath(__file__))
D=os.environ.get('WORK','/tmp/compare-fastcgi')
os.makedirs(D,exist_ok=True)
BIN={'ref':os.environ.get('REF','../upstream/ref')+'/haproxy','ours':os.environ.get('OURS','target/debug/haproxy')}
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def listening(port):
    return any(l.split()[3]=='0A' and l.split()[1].endswith(':%04X'%port) for l in open('/proc/net/tcp').readlines()[1:])
def run(cfg,which,cases,wait=0.6):
    fe,ap=free(),free()
    text=open(cfg).read().replace('FEPORT',str(fe)).replace('APPPORT',str(ap))
    open(f'{D}/{which}.cfg','w').write(text)
    applog=f'{D}/{which}.app.log'; open(applog,'w').close()
    app=subprocess.Popen(['python3',HERE+'/app.py',str(ap),applog])
    hl=open(f'{D}/{which}.ha.log','w')
    ha=subprocess.Popen([BIN[which],'-db','-f',f'{D}/{which}.cfg'],stdout=hl,stderr=hl)
    time.sleep(wait)
    for _ in range(100):  # a busy machine takes longer to start it; looking does not connect
        if listening(fe) or ha.poll() is not None: break
        time.sleep(0.1)
    res=[]
    try:
        def one(req):
            c=socket.create_connection(('127.0.0.1',fe),timeout=20)
            got=b''
            try:
                if isinstance(req,list):
                    for part in req: c.sendall(part); time.sleep(0.1)
                else: c.sendall(req)
                c.settimeout(20)
                while True:
                    d=c.recv(65536)
                    if not d: break
                    got+=d
            except OSError as e: got+=b' !'+type(e).__name__.encode()
            c.close(); return got
        import threading
        for name,req in cases:
            if isinstance(req,tuple):
                # requests at once, a tenth of a second apart
                got=[None]*len(req); ts=[]
                for k,r in enumerate(req):
                    t=threading.Thread(target=lambda k=k,r=r: got.__setitem__(k,one(r))); t.start(); ts.append(t); time.sleep(0.1)
                for t in ts: t.join()
                for k,g in enumerate(got): res.append((f'{name}{k}',g))
            else:
                res.append((name,one(req)))
            time.sleep(0.05)
    finally:
        time.sleep(0.2)
        ha.kill(); ha.wait(); app.kill(); app.wait()
    return res, open(applog).read(), open(f'{D}/{which}.ha.log','rb').read().decode('latin1'), fe, ap
def norm(t,fe,ap):
    t=re.sub(r'(?m)^\d+\.\d\d ','',t)
    t=t.replace(str(fe),'FE').replace(str(ap),'AP')
    t=re.sub(r'(REMOTE_PORT) b\'\d+\'',r'\1 X',t)
    t=re.sub(r'127.0.0.1:\d+','127.0.0.1:P',t)
    t=re.sub(r'\w{3}, \d\d \w{3} \d{4} \d\d:\d\d:\d\d GMT','DATE',t)
    t=re.sub(r'\[\d\d/\w{3}/\d{4}:[\d:.]+\]','[T]',t)
    t=re.sub(r'\d+/\d+/\d+/\d+/\d+ ','T/T ',t)
    t=re.sub(r' \d+/\d+/-1/-?\d+/\d+ ',' T ',t)
    return t
if __name__=='__main__':
    ns={}; exec(open(sys.argv[3]).read(),ns)
    r=run(sys.argv[1],sys.argv[2],ns['CASES'])
    for n,g in r[0]: print(n,g)
    print(r[1]); print(r[2])
