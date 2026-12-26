# Random configurations with hand-made, partly damaged state files: -c, then
# `show servers state`, `show stat` and what each says at the start.
#   REF=... OURS=... python3 -B statefile_fields.py 0 300
# `one(seed, keep=True)` keeps the directory of a case.
import tempfile, random, socket, os, sys, shutil, subprocess, time, concurrent.futures as cf
from statefile_run import *

sink=socket.socket(); sink.bind(('127.0.0.1',0)); sink.listen(1024); SP=sink.getsockname()[1]
NAMES=['s1','s2','s3','s4']

def server(r, be, i, names):
    opts=[]
    addr='127.0.0.1:%d'%SP
    if r.random()<0.1: addr='localhost:%d'%SP
    if r.random()<0.05: addr='127.0.0.1'
    if r.random()<0.6:
        opts.append('check inter 100s')
        if r.random()<0.4: opts.append('rise %d fall %d'%(r.randint(1,4),r.randint(1,4)))
    if r.random()<0.2: opts.append('agent-check agent-port %d agent-inter 100s'%SP)
    if r.random()<0.2: opts.append('disabled')
    if r.random()<0.4: opts.append('weight %d'%r.choice([0,1,5,10,256]))
    if r.random()<0.2 and i: opts.append('backup')
    if r.random()<0.15: opts.append('slowstart %ds'%r.choice([10,1000]))
    if r.random()<0.12: opts.append('init-state %s'%r.choice(['down','fully-down','up','fully-up','none']))
    if r.random()<0.05: opts.append('id %d'%(10+i))
    if r.random()<0.05: opts.append('on-marked-down shutdown-sessions')
    if i and r.random()<0.15 and not any(x.startswith(('check','init-state')) for x in opts):
        t=names[r.randrange(i)]
        opts.append('track %s/%s'%(be[0],t))
    return '    server %s %s %s'%(names[i],addr,' '.join(opts))

def proxies(r):
    bes=[]
    for b in range(r.randint(1,3)):
        name='be%d'%b
        names=NAMES[:r.randint(1,4)]
        bes.append((name,names))
    return bes

def config(r, bes, d, mode, seed_state):
    cfg='global\n    stats socket DIR/cli.sock level admin\n    spread-checks 0\n'
    if mode=='global': cfg+='    server-state-file st\n    server-state-base DIR\n'
    cfg+='defaults\n    mode http\n    timeout connect 100s\n    timeout check 100s\n    timeout client 10s\n    timeout server 10s\n    option httpchk\n'
    if mode=='local': cfg+='    load-server-state-from-file local\n'
    else: cfg+='    load-server-state-from-file global\n'
    for n,(be,names) in enumerate(bes):
        cfg+='backend %s\n'%be
        if mode=='local': cfg+='    server-state-file-name DIR/st_%s\n'%be
        rs=random.Random(seed_state+n*7)
        for i in range(len(names)):
            cfg+=server(rs,(be,),i,names)+'\n'
    return cfg.replace('DIR',d)

def fields(r, be, beid, sname, sid):
    def pick(good, bad, p=0.03):
        return r.choice(bad) if r.random()<p else good
    f=[str(beid), be, str(sid), sname,
       pick(r.choice(['-','127.0.0.1','127.0.0.2','::1','10.0.0.1','foo','[::1]']),['x y']),
       pick(r.choice('0123'),['4','9','-1','x','']),
       pick(str(r.choice([0,0,0,0,1,4,5,8,12,2,16,32,64,0x49,3])),['7','zz','256']),
       pick(str(r.choice([0,1,5,10,100,256])),['257','-1','a']),
       pick(str(r.choice([0,1,5,10,100,256])),['300','b']),
       pick(str(r.choice([0,3,100,1000,100000])),['q','-5']),
       pick(str(r.choice([1,3,6,8,15,17,20])),['0','21','65537','y']),
       pick(r.choice('01234'),['5','-1']),
       pick(str(r.choice([0,1,2,3,4,100,-1])),['z']),
       pick(str(r.choice([6,6,2,0,7,14,15,22,30])),['32','-1']),
       pick(str(r.choice([0,22,6,2,30])),['32','k']),
       pick('0',['2']),
       pick('0',['3']),
       pick(r.choice(['-','localhost','-']),['a_b!','other.example']),
       pick(str(r.choice([SP,SP,0,80,8080])),['70000','abc']),
       pick('-',['_http._tcp.x']),
       ]
    extra=[pick(r.choice(['-1','0','1']),['x']), pick(r.choice(['0','0','0','81','99999','zz']),['-1']), pick(r.choice(['-','-','-','127.0.0.3']),['bad']), pick(r.choice(['-','-','127.0.0.4','nohost.invalid']),['1.2.3']), pick(r.choice(['0','0','90','70000','q']),['-1'])]
    n=r.choice([25,25,25,20,21,22,23])
    return (f+extra)[:n]

def statefile(r, bes, be_filter=None):
    lines=['1','# comment']
    for n,(be,names) in enumerate(bes):
        if be_filter is not None and be!=be_filter: continue
        for i,s in enumerate(names):
            if r.random()<0.15: continue
            bn=be; bid=n+2; sn=s
            if r.random()<0.05: bn='gone'
            if r.random()<0.05: bid=77
            if r.random()<0.05: sn='renamed'
            lines.append(' '.join(fields(r,bn,bid,sn,i+1)))
    r.shuffle(lines) if False else None
    if r.random()<0.05: lines.insert(r.randrange(1,len(lines)+1), 'junk line')
    if r.random()<0.05 and len(lines)>2: lines.append(lines[-1])
    t='\n'.join(lines)+'\n'
    if r.random()<0.05: t=t[:r.randrange(len(t))]
    if r.random()<0.03: t=r.choice(['','2\n','1','x\n'])+t[2:]
    return t

def one(seed, start=True, keep=False):
    r=random.Random(seed)
    bes=proxies(r); mode=r.choice(['global','global','local'])
    res={}
    base=tempfile.mkdtemp(prefix='ss-%d-'%seed)
    st={}
    if mode=='global': st['st']=statefile(r,bes)
    else:
        for be,_ in bes:
            st['st_'+be]=statefile(r,bes,be if r.random()<0.9 else None)
    cfg=config(r,bes,base,mode,seed)
    for k,v in st.items(): open(base+'/'+k,'w').write(v)
    open(base+'/c.cfg','w').write(cfg)
    diffs=[]
    a=check(REF,base+'/c.cfg',base); b=check(OURS,base+'/c.cfg',base)
    if a!=b: diffs.append(('check',a,b))
    if start and a[0]==0:
        got=[]
        for binary in (REF,OURS):
            p=Proc(binary,base+'/c.cfg',base)
            try:
                time.sleep(0.4)
                if p.p.poll() is None:
                    got.append((state(p.sock), stat(p.sock), norm(open(base+'/err','rb').read().decode('latin1'),base)))
                else: got.append(('dead %s'%p.p.returncode, norm(open(base+'/err','rb').read().decode('latin1'),base),''))
            except Exception as e: got.append((repr(e),'',''))
            finally: p.stop()
        for i,name in enumerate(['state','stat','log']):
            if not same(got[0][i],got[1][i]): diffs.append((name,got[0][i],got[1][i]))
    if not (keep and diffs): shutil.rmtree(base)
    return seed,base,diffs

if __name__=='__main__':
    import difflib
    lo,hi=int(sys.argv[1]),int(sys.argv[2])
    bad=0; kinds={}; t0=time.time()
    with cf.ThreadPoolExecutor(8) as ex:
        for seed,base,diffs in ex.map(lambda s: one(s), range(lo,hi)):
            if diffs:
                bad+=1
                for k,a,b in diffs:
                    kinds.setdefault(k,[]).append(seed)
    print('bad',bad,'of',hi-lo,{k:v[:8] for k,v in kinds.items()}, time.time()-t0)
