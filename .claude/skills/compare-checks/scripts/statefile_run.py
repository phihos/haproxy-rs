import os, subprocess, sys, time, socket, tempfile, shutil, re, signal, random
# The binaries, as absolute paths: each haproxy runs in a directory of its own.
REF=os.environ.get('REF','')
OURS=os.environ.get('OURS','')

def cli(path, cmd):
    s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(path)
    s.sendall((cmd+'\n').encode()); out=b''
    while True:
        d=s.recv(65536)
        if not d: break
        out+=d
    s.close(); return out.decode('latin1')

class Proc:
    def __init__(self, binary, cfg, d):
        self.sock=d+'/cli.sock'
        if os.path.exists(self.sock): os.unlink(self.sock)
        self.log=open(d+'/err','wb')
        self.p=subprocess.Popen([binary,'-f',cfg,'-db'],stdout=self.log,stderr=self.log,cwd=d)
        for _ in range(300):
            if os.path.exists(self.sock):
                try: cli(self.sock,'show info'); return
                except OSError: pass
            if self.p.poll() is not None: return
            time.sleep(0.01)
    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGKILL); self.p.wait()
        self.log.close()

def check(binary, cfg, d):
    r=subprocess.run([binary,'-c','-f',cfg],capture_output=True,timeout=10,cwd=d)
    return (r.returncode, norm((r.stdout+r.stderr).decode('latin1'), d))

def norm(t, d=None):
    t=re.sub(r'\(\d+\) : ','() : ',t)
    t=re.sub(r'\[NOTICE\] .*haproxy version.*\n','',t)
    t=re.sub(r'\[NOTICE\] .*path to executable.*\n','',t)
    t=re.sub(r'.*started as the root user.*\n','',t)
    if d: t=t.replace(d,'DIR')
    return t

def state(sock):
    out=[]
    for line in cli(sock,'show servers state').split('\n'):
        f=line.split(' ')
        if len(f)>20 and f[0].isdigit():
            f[9]='T'+f[9]
        out.append(' '.join(f))
    return '\n'.join(out)

def stat(sock):
    lines=cli(sock,'show stat').split('\n')
    head=lines[0].lstrip('# ').split(',')
    want=['pxname','svname','status','weight','act','bck','chkfail','chkdown','lastchg','downtime','check_status','check_code','econ','check_fall','check_rise','check_health','agent_status','addr','uweight','slim','agent_health','check_desc','throttle','last_chk','last_agt']
    out=[]
    for l in lines[1:]:
        if not l: continue
        f=l.split(',')
        row=[]
        for w in want:
            if w in head:
                v=f[head.index(w)] if head.index(w)<len(f) else ''
                if w in ('lastchg','downtime') and v: v='T'+v
                row.append(w+'='+v)
        out.append(','.join(row))
    return '\n'.join(out)

def same(a,b):
    if a==b: return True
    x=re.split(r'T(-?\d+)',a); y=re.split(r'T(-?\d+)',b)
    return len(x)==len(y) and all(abs(int(p)-int(q))<=2 if i%2 else p==q for i,(p,q) in enumerate(zip(x,y)))
