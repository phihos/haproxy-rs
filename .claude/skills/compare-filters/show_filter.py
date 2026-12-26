#!/usr/bin/env python3
"""Random `filter-config`, `filter-enable`, `filter-disable`, `filter-sequence`,
implied and `filter` declarations: compares what -c says, and for accepted
configurations every `show filter` command, over sockets of each level.

    python3 -B show_filter.py <reference haproxy> <our haproxy> <first seed> <end> [--print]

Runs for LIMIT seconds (90) with eight workers and prints how many
configurations the reference accepted; `--print` shows the one of the first seed."""
import random,subprocess,sys,os,socket,tempfile,shutil,time,re,concurrent.futures as cf
REF,OURS=(os.path.abspath(p) for p in (sys.argv+['','',''])[1:3])
CLASSES=['trace','decomp-req','decomp-res','cache-store','spoe','lua','http-comp-req','http-comp-res','bwlim-in','bwlim-out','fcgi']
MULTI={'trace','cache-store','spoe','lua','bwlim-in','bwlim-out'}
IDS={'trace':['a','b','c'],'cache-store':['c1','c2'],'spoe':['e1','e2'],'lua':['l1','l2'],
     'bwlim-in':['x','y','z'],'bwlim-out':['u','v','w'],'fcgi':['app','app2']}
SIDES=['global','request','response']
LUA='''
local F={}
F.id="f"
F.flags=0
function F:new() local o={} setmetatable(o,self) self.__index=self return o end
core.register_filter("l1",F,function(f,args) return f end)
core.register_filter("l2",F,function(f,args) return f end)
'''
SPOE='''[%s]
spoe-agent a
    messages m
    use-backend agents
    timeout processing 1s
spoe-message m
    args src
    event on-frontend-http-request
'''
def cid(r,cls):
    if cls in MULTI or cls=='fcgi': return r.choice(IDS[cls])
    return r.choice(['','','','','q'])
def confline(r,cls,i):
    s='filter-config '+cls
    if i and not (r.random()<0.01): s+=' id '+i
    if r.random()<0.6: s+=' enabled'
    if cls.startswith('bwlim'): s+=r.choice([' default-limit 1k default-period 1s',' key src table tbl limit 1k'])
    if cls=='spoe': s+=' engine %s config {dir}/%s.conf'%(i or 'e1', i or 'e1')
    if r.random()<0.01: s+=' junk'
    return s
def ref(r,used,p_missing=0.05):
    if used and r.random()>p_missing: cls,i=r.choice(used)
    else:
        cls=r.choice(CLASSES); i=cid(r,cls)
    if cls in MULTI and r.random()<0.05: i=''
    elif r.random()<0.3 and cls not in MULTI: i=''
    return cls+('/'+i if i else '')
def directives(r,used,kind,defaults):
    out=[]
    for _ in range(r.choice([0,1,2,3,4,5,6])):
        cls=r.choice(CLASSES)
        if cls=='fcgi' and kind=='fe' and r.random()<0.9: continue
        if cls.startswith('decomp') and r.random()<0.9 and ((cls=='decomp-req' and kind=='be') or (cls=='decomp-res' and kind=='fe')): continue
        i=cid(r,cls)
        if cls=='fcgi' and r.random()<0.95: i='app'
        if (cls,i) in used and r.random()<0.9: continue
        if cls not in MULTI and any(c==cls for c,_ in used) and r.random()<0.9: continue
        used.append((cls,i)); out.append(confline(r,cls,i))
    others=[]
    if r.random()<0.35 and used:
        others.append('filter-enable '+' '.join(ref(r,used,0.03) for _ in range(r.choice([1,1,2,3]))))
    if r.random()<0.3 and used:
        others.append('filter-disable '+' '.join(ref(r,used,0.03) for _ in range(r.choice([1,1,2]))))
    for _ in range(r.choice([0,0,1,1,2,3])):
        if not used: break
        side=r.choice(SIDES)
        seqs=[]
        for _ in range(r.choice([1,1,2,3])):
            a=ref(r,used,0.2); b=ref(r,used,0.3)
            if a.split('/')[0]==b.split('/')[0] and r.random()<0.5: continue
            seqs.append('%s:%s(%s)'%(a,r.choice(['before','after']),b))
        if seqs: others.append('filter-sequence %s %s'%(side,' '.join(seqs)))
    return out+others
def implicit(r,kind,isdef):
    out=[]
    if r.random()<0.25:
        out.append('compression algo gzip')
        if r.random()<0.4: out.append('compression direction '+r.choice(['request','response','both']))
        if r.random()<0.3: out.append('compression algo-req gzip')
    if r.random()<0.25:
        if kind!='be' and r.random()<0.8: out.append('decompression algo-req gzip')
        if kind!='fe' and r.random()<0.8: out.append('decompression algo-res deflate')
    if r.random()<0.15:
        n=r.choice(['c1','c2'])
        if not isdef:
            out.append('http-request cache-use '+n); 
            if r.random()<0.5: out.append('http-response cache-store '+r.choice(['c1','c2']))
    return out
def legacy(r,kind):
    pool=['filter trace','filter comp-req','filter comp-res','filter compression','filter bwlim-in n default-limit 1k default-period 1s']
    if kind!='be': pool.append('filter decomp-req')
    if kind!='fe': pool+=['filter decomp-res','filter cache c1','filter fcgi-app app']
    return [r.choice(pool) for _ in range(r.choice([1,1,2]))]
def make(seed):
    r=random.Random(seed)
    L=['global','  stats socket {dir}/s.sock level admin','  stats socket {dir}/o.sock level operator','  stats socket {dir}/u.sock level user']
    if r.random()<0.6: L.append('  lua-load {dir}/f.lua')
    if r.random()<0.05: L.append('  filter-api downgrade-to-legacy')
    base=['  mode http','  timeout client 1s','  timeout server 1s','  timeout connect 1s']
    defs=[]; 
    for n in range(r.choice([0,1,1,2])):
        kind=r.choice(['fe','be','li'])
        d={'name':'d%d'%n,'used':[], 'kind':kind,'legacy':False}
        body=list(base)
        body+=['  '+x for x in implicit(r,'li',True)]
        if r.random()<0.7: body+=['  '+x for x in directives(r,d['used'],kind,True)]
        L.append('defaults d%d'%n); L+=body; defs.append(d)
    L+=['defaults anon'] + base if not defs else ['defaults plain']+base
    names=[]
    for n in range(r.choice([1,2,3])):
        name='p%d'%n
        d=r.choice(defs+[None]) if defs else None
        kind=d['kind'] if d else r.choice(['fe','be','li','li'])
        kw={'fe':'frontend','be':'backend','li':'listen'}[kind]
        if kind=='fe' and r.random()<0.15 and 'p0' in names: name='p0'
        L.append('%s %s from %s'%(kw,name,d['name'] if d else ('plain' if defs else 'anon')))
        body=[]
        if kind!='be': body.append('  bind unix@{dir}/%s%d.sock'%(name,n))
        if r.random()<0.07: body.append('  disabled')
        used=list(d['used']) if d else []
        imp=implicit(r,kind,False)
        body+=['  '+x for x in imp]
        fcgi=kind!='fe' and (r.random()<0.12 or any(c=='fcgi' for c,_ in used))
        if r.random()<0.12:
            body+=['  '+x for x in legacy(r,kind)]
        elif r.random()<0.85:
            ds=['  '+x for x in directives(r,used,kind,False)]
            fcgi = fcgi or (kind!='fe' and any(c=='fcgi' for c,_ in used))
            body+=ds
        if fcgi and r.random()<0.9:
            body.insert(r.randrange(1 if body else 0,len(body)+1),'  use-fcgi-app app')
        if kind!='fe': body.append('  server s 127.0.0.1:1'+(' proto fcgi' if fcgi else ''))
        L+=body; names.append(name)
    L+=['backend agents','  mode spop','  timeout server 1s','  timeout connect 1s','  server a 127.0.0.1:1',
        'backend tbl','  mode http','  timeout server 1s','  timeout connect 1s','  stick-table type ip size 10 store bytes_in_rate(1s),bytes_out_rate(1s)',
        'cache c1','  total-max-size 1','cache c2','  total-max-size 1','fcgi-app app','  docroot /tmp','fcgi-app app2','  docroot /tmp']
    cmds=['show filter classes','show filter classes global','show filter classes request','show filter classes response',
          r.choice(['show filter classes all','show filter classes Global','show filter classes request x']),
          'show filter instances','show filter instance','show filter instances nope','show filter instances GLOBAL','show filter instances agents request',
          'show filter instance p0','show filter instances #%d'%r.randrange(0,8),'show filter instances p0 bad','show filter','show filter instances p0 request extra',
          'show filter instance nope trace']
    targets=sorted(set(names))+[d['name'] for d in defs]+r.sample(['plain','anon','GLOBAL'],1)
    for t in targets:
        cmds.append('show filter instances '+t)
        cmds.append('show filter instances %s %s'%(t,r.choice(SIDES+['x'])))
        for c in CLASSES:
            cmds.append('show filter instance %s %s'%(t,c))
            for i in IDS.get(c,['q'])[:2]:
                if r.random()<0.5: cmds.append('show filter instance %s %s/%s'%(t,c,i))
        cmds.append('show filter instance %s %s'%(t,r.choice(['nope','nope/a','trace/','/a','/','trace/a/b','Trace','trace/zz'])))
    return '\n'.join(L)+'\n',cmds
def setup(seed):
    d=tempfile.mkdtemp(prefix='show_filter')
    cfg,cmds=make(seed)
    open(d+'/c.cfg','w').write(cfg.replace('{dir}',d))
    open(d+'/f.lua','w').write(LUA)
    for e in ['e1','e2']: open(d+'/%s.conf'%e,'w').write(SPOE%e)
    return d,cfg,cmds
def norm(b,d):
    t=b.decode('latin1').replace(d,'D')
    t=re.sub(r'\(\d+\) ','',t)
    return '\n'.join(l for l in t.split('\n') if ('ALERT' in l or 'WARNING' in l) and 'started as the root' not in l)
def ask(path,cmd):
    s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(path); s.sendall(cmd.encode()+b'\n'); s.shutdown(1)
    o=b''
    while True:
        x=s.recv(65536)
        if not x: break
        o+=x
    s.close(); return o
def run(seed):
    res={}
    for b in (REF,OURS):
        d,cfg,cmds=setup(seed)
        try:
            c=subprocess.run([b,'-c','-f',d+'/c.cfg'],capture_output=True,timeout=10)
            rc=(c.returncode,norm(c.stderr+c.stdout,d))
            ans=[]
            if c.returncode==0:
                h=subprocess.Popen([b,'-db','-f',d+'/c.cfg'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    for _ in range(200):
                        if os.path.exists(d+'/u.sock') or h.poll() is not None: break
                        time.sleep(0.02)
                    time.sleep(0.05)
                    if h.poll() is not None: ans=['did not start %s'%h.returncode]
                    else:
                        r2=random.Random(seed+7)
                        for cmd in cmds:
                            sock=r2.choice(['s']*20+['o','u'])
                            ans.append(sock+' '+cmd+'\n'+ask(d+'/%s.sock'%sock,cmd).decode('latin1').replace(d,'D'))
                finally:
                    h.kill(); h.wait()
            res[b]=(rc,ans)
        except Exception as e:
            res[b]=((-99,str(e)),[])
        finally:
            shutil.rmtree(d,ignore_errors=True)
    a,o=res[REF],res[OURS]
    n_ans=len(a[1])
    listed=sum(1 for x in a[1] if 'class:' in x or re.search(r'(global|request|response): [a-z]',x.split('\n',1)[1] if '\n' in x else ''))
    diff=None
    if a[0][0]!=o[0][0]: diff=('status',a[0],o[0])
    elif a[0][1]!=o[0][1]: diff=('messages',a[0][1],o[0][1])
    elif a[1]!=o[1]:
        for x,y in zip(a[1],o[1]):
            if x!=y: diff=('answer',x,y); break
        else: diff=('count',len(a[1]),len(o[1]))
    return seed,a[0][0],n_ans,listed,diff
if __name__=='__main__':
    if len(sys.argv)<5: sys.exit(__doc__)
    lo,hi=int(sys.argv[3]),int(sys.argv[4])
    if len(sys.argv)>5:
        d,cfg,cmds=setup(lo); print(cfg); shutil.rmtree(d); sys.exit()
    start=time.time(); n=acc=answers=listed=0; diffs=[]; codes={}
    with cf.ThreadPoolExecutor(8) as ex:
        it=iter(range(lo,hi)); pend=set()
        for s in it:
            pend.add(ex.submit(run,s))
            if len(pend)>=8:
                done,pend=cf.wait(pend,return_when=cf.FIRST_COMPLETED)
                for f in done:
                    seed,rc,na,li,df=f.result(); n+=1; codes[rc]=codes.get(rc,0)+1; answers+=na; listed+=li; acc+=rc==0
                    if df: diffs.append((seed,df))
            if time.time()-start>float(os.environ.get('LIMIT','90')): break
        for f in pend:
            seed,rc,na,li,df=f.result(); n+=1; codes[rc]=codes.get(rc,0)+1; answers+=na; listed+=li; acc+=rc==0
            if df: diffs.append((seed,df))
    print('configs',n,'accepted by ref',acc,'codes',codes,'answers',answers,'with instances',listed,'differing',len(diffs))
    seen={}
    for seed,df in sorted(diffs):
        key=(df[0],re.sub(r'[\d]+','',str(df[1]))[-90:] if df[0]!='answer' else df[1].split()[1:4].__str__())
        seen.setdefault(key,[]).append(seed)
    for key,seeds in list(seen.items())[:12]:
        seed=seeds[0]; df=dict(diffs)[seed]
        print('----',len(seeds),'seeds',seeds[:6],df[0]); print(' REF:',str(df[1])[:600]); print(' OUR:',str(df[2])[:600])
