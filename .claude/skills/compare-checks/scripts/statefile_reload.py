#   REF=... OURS=... python3 -B statefile_reload.py 0 64
# State dumped by one binary after CLI commands, loaded by both after the
# configuration changed; compared over some seconds with fast checks.
import tempfile, random, socket, os, sys, shutil, time, threading, concurrent.futures as cf
from statefile_run import *

def listener():
    s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(512)
    def loop():
        while True:
            c,_=s.accept()
            def serve(c):
                try:
                    c.settimeout(3)
                    if c.recv(100): c.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n')
                except OSError: pass
                c.close()
            threading.Thread(target=serve,args=(c,),daemon=True).start()
    threading.Thread(target=loop,daemon=True).start()
    return s.getsockname()[1]
UP=listener(); UP2=listener()
DOWN=1

def servers(r, n):
    out=[]
    for i in range(n):
        p=r.choice([UP,UP,UP2,DOWN])
        o=[]
        if r.random()<0.75: o.append('check inter 1s rise 2 fall 3')
        if r.random()<0.15: o.append('disabled')
        if r.random()<0.4: o.append('weight %d'%r.choice([0,1,10,50]))
        if r.random()<0.15 and i: o.append('backup')
        if r.random()<0.1: o.append('slowstart 30s')
        if r.random()<0.1: o.append('agent-check agent-port %d agent-inter 100s'%DOWN)
        out.append(['s%d'%i,'127.0.0.1',p,o])
    return out

def render(bes, d, base):
    c='global\n    stats socket %s/cli.sock level admin\n    spread-checks 0\n'%d
    if base: c+='    server-state-file %s/state\n'%d
    c+='defaults\n    mode http\n    timeout connect 1s\n    timeout client 10s\n    timeout server 10s\n    option httpchk\n'
    if base: c+='    load-server-state-from-file global\n'
    for name,srvs in bes:
        c+='backend %s\n'%name
        for n,a,p,o in srvs: c+='    server %s %s:%d %s\n'%(n,a,p,' '.join(o))
    return c

def mutate(r, bes):
    bes=[(n,[[a,b,c,list(d)] for a,b,c,d in s]) for n,s in bes]
    for name,s in bes:
        for _ in range(r.choice([0,0,1,2])):
            k=r.choice(['gone','add','rename','order','addr','port','weight','disabled','check','backup'])
            if not s: break
            i=r.randrange(len(s))
            if k=='gone' and len(s)>1: del s[i]
            elif k=='add': s.append(['n%d'%r.randrange(100),'127.0.0.1',UP,['check inter 1s']])
            elif k=='rename': s[i][0]='r%d'%r.randrange(100)
            elif k=='order': r.shuffle(s)
            elif k=='addr': s[i][1]=r.choice(['127.0.0.2','localhost'])
            elif k=='port': s[i][2]=r.choice([UP,UP2,DOWN])
            elif k=='weight': s[i][3]=[x for x in s[i][3] if not x.startswith('weight')]+['weight 7']
            elif k=='disabled':
                if 'disabled' in s[i][3]: s[i][3].remove('disabled')
                else: s[i][3].append('disabled')
            elif k=='check':
                c=[x for x in s[i][3] if x.startswith('check')]
                if c: s[i][3].remove(c[0])
                else: s[i][3].insert(0,'check inter 1s')
            elif k=='backup':
                if 'backup' in s[i][3]: s[i][3].remove('backup')
                else: s[i][3].append('backup')
    return bes

def commands(r, bes):
    out=[]
    for name,s in bes:
        for n,_,_,_ in s:
            if r.random()<0.6:
                t='%s/%s'%(name,n)
                out.append(r.choice(['disable server '+t,'set server %s state drain'%t,'set server %s state maint'%t,
                 'set server %s state ready'%t,'enable server '+t,'set weight %s %d'%(t,r.choice([0,3,200])),
                 'disable health '+t,'disable agent '+t,'set server %s addr 127.0.0.3'%t,'set server %s port %d'%(t,UP2),
                 'set server %s health down'%t,'set server %s health stopping'%t,'set server %s check-port %d'%(t,UP2),
                 'set server %s agent down'%t,'shutdown sessions server '+t]))
    return out

def one(seed, keep=False):
    r=random.Random(seed)
    d=tempfile.mkdtemp(prefix='rt-%d-'%seed)
    bes=[('be%d'%i, servers(r,r.randint(1,4))) for i in range(r.randint(1,2))]
    writer=r.choice([REF,OURS])
    other=OURS if writer==REF else REF
    open(d+'/a.cfg','w').write(render(bes,d,False))
    dumps=[]
    cmds=commands(r,bes)
    wait=r.choice([0.2,1.3,3.5])
    for b in (REF,OURS):
        p=Proc(b,d+'/a.cfg',d)
        time.sleep(wait)
        for c in cmds: cli(p.sock,c)
        time.sleep(0.1)
        dumps.append(cli(p.sock,'show servers state'))
        p.stop()
    def mask(t):
        out=[]
        for l in t.split('\n'):
            f=l.split(' ')
            if len(f)>20 and f[0].isdigit(): f[9]='T'; f[5]=f[5]
            out.append(' '.join(f))
        return '\n'.join(out)
    diffs=[]
    if mask(dumps[0])!=mask(dumps[1]): diffs.append(('dump',mask(dumps[0]),mask(dumps[1])))
    dump=dumps[0] if writer==REF else dumps[1]
    open(d+'/state','w').write(dump)
    new=mutate(r,bes)
    open(d+'/b.cfg','w').write(render(new,d,True))
    a=check(REF,d+'/b.cfg',d); b=check(OURS,d+'/b.cfg',d)
    if a!=b: diffs.append(('check',a[1],b[1]))
    got=[None,None]
    def go(i,binary):
        e=tempfile.mkdtemp(dir=d)
        cfg=render(new,e,False).replace('defaults\n','    server-state-file %s/state\ndefaults\n    load-server-state-from-file global\n'%d,1)
        open(e+'/c.cfg','w').write(cfg)
        p=Proc(binary,e+'/c.cfg',e); out=[]
        t0=time.time()
        try:
            for at in (0.4,1.6,3.6,6.6):
                time.sleep(max(0,t0+at-time.time()))
                st=state(p.sock)
                out.append((st, stat(p.sock)))
            log=norm(open(e+'/err','rb').read().decode('latin1'),e).replace(d,'D')
            log=re.sub(r'\d+ms|in \d+ ?ms','Xms',log)
        finally: p.stop()
        got[i]=(out,log)
    ts=[threading.Thread(target=go,args=(i,b)) for i,b in enumerate((REF,OURS))]
    for t in ts: t.start()
    for t in ts: t.join()
    if got[0] and got[1]:
        for n,(x,y) in enumerate(zip(got[0][0],got[1][0])):
            for k,name in enumerate(['state','stat']):
                if not same(x[k],y[k]): diffs.append(('%s@%d'%(name,n),x[k],y[k])); break
            else: continue
            break
        if sorted(got[0][1].split('\n'))!=sorted(got[1][1].split('\n')): diffs.append(('log',got[0][1],got[1][1]))
    else: diffs.append(('crash',str(got[0])[:100],str(got[1])[:100]))
    if not (keep and diffs): shutil.rmtree(d)
    return seed,d,diffs

if __name__=='__main__':
    lo,hi=int(sys.argv[1]),int(sys.argv[2])
    bad=0; kinds={}
    with cf.ThreadPoolExecutor(8) as ex:
        for seed,d,diffs in ex.map(one,range(lo,hi)):
            if diffs:
                bad+=1
                for k,a,b in diffs: kinds.setdefault(k,[]).append(seed)
    print('bad',bad,'of',hi-lo,{k:v[:8] for k,v in kinds.items()})
