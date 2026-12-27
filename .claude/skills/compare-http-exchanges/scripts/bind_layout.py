#!/usr/bin/env python3
"""Random `bind` lines (shards, thread, id, name, cc, tcp-ss; 1 to 3 thread groups) on both binaries: `show stat`
with socket-stats, Maxsock/Maxconn and what the start prints. usage: bind_layout.py SEED COUNT <reference> <ours>
A case which differs runs again without its `id` words, and is counted apart if it then agrees."""
import random,re,subprocess,socket,time,sys,os,tempfile
R=random.Random(int(sys.argv[1])); ref,ours=sys.argv[3:5]
def ask(p,c):
    s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(p); s.sendall(c); o=b''
    while (x:=s.recv(65536)): o+=x
    return o.decode()
def conf():
    tg=R.choice([1,1,2,3]); nt=R.choice([n for n in(1,2,3,4,6,8) if n>=tg])
    g=f' nbthread {nt}\n thread-groups {tg}\n'
    if R.random()<.3: g+=' tune.listener.default-shards '+R.choice(['by-process','by-thread','by-group'])+'\n'
    if R.random()<.15: g+=' noreuseport\n'
    fe=''; port=[21000]
    for f in range(R.randint(1,3)):
        fe+=f'frontend f{f}\n option socket-stats\n'
        ids=set()
        for b in range(R.randint(1,3)):
            n=R.choice([1,1,2,3]); p=port[0]; port[0]+=n
            a=R.choice([f'127.0.0.1:{p}'+(f'-{p+n-1}' if n>1 else '')]*4+[f'127.0.0.1:{p},127.0.0.2:{p}',f'unix@T/s{f}{b}'])
            o=''
            if R.random()<.5: o+=' shards '+R.choice(['1','2','3','5','by-thread','by-group'])
            if R.random()<.3: o+=' thread '+R.choice(['1','all','odd','even','1/all','1/1','1-2',f'{tg}/all'])
            if R.random()<.3:
                i=R.randint(1,9)
                if i not in ids: ids.add(i); o+=f' id {i}'
            if R.random()<.2: o+=f' name n{b}'
            if R.random()<.3: o+=R.choice([' nice 5',' cc reno',' cc cubic',' tcp-ss 1',' cc nonesuch'])
            fe+=f' bind {a}{o}\n'
    return g,fe
def run(b,g,fe):
    d=tempfile.mkdtemp(dir='/tmp')
    open(d+'/c','w').write(f'global\n stats socket {d}/s level admin\n{g}defaults\n mode http\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n{fe}'.replace('T/s',d+'/s_'))
    q=subprocess.Popen([b,'-db','-f',d+'/c'],stderr=open(d+'/e','w'),stdout=subprocess.DEVNULL)
    for _ in range(40):
        time.sleep(.05)
        if os.path.exists(d+'/s') or q.poll() is not None: break
    time.sleep(.15); r=[q.poll()]
    if q.poll() is None:
        st=ask(d+'/s',b'show stat\n').splitlines(); r.append([tuple(l.split(',')[i] for i in(0,1,27,28,32)) for l in st if l and l[0]!='#'])
        r.append([l for l in ask(d+'/s',b'show info\n').splitlines() if l.split(':')[0] in('Maxsock','Maxconn','Ulimit-n','Nbthread')])
    q.kill(); q.wait(); r.append(open(d+'/e').read().replace(d,'D').replace(b,'B'))
    subprocess.run(['rm','-rf',d]); return r
def both(g,fe):
    a,b=run(ref,g,fe),run(ours,g,fe)
    for r in (a,b): r[-1]=[re.sub(r'\(\d+\)','',x) for x in r[-1].split('\n')]
    return a,b
N=int(sys.argv[2]); up=0; ids=[]; other=[]
for i in range(N):
    g,fe=conf(); a,b=both(g,fe); up+=len(a)>2
    if a==b: continue
    c,d=both(g,re.sub(r' id \d+','',fe))
    if c==d: ids.append(i); continue
    other.append(i)
    if len(other)<6: print('DIFF',i,g,fe); [print('  ref ',x,'\n  ours',y) for x,y in zip(a,b) if x!=y]
print(len(ids)+len(other),'of',N,'differ,',up,'ran; agree without id:',len(ids),ids,'; others:',len(other),other)
