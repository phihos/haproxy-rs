"""Random administrative states, weights and health of servers, some of which track others, over the CLI: the answers, the
warnings of each step and the final states of both must be equal.

    admin_states.py <reference haproxy> <our haproxy> <empty directory> <seed>
"""
import subprocess,socket,sys,os,time,re,random,difflib
BIN=[os.path.realpath(b) for b in sys.argv[1:3]]; D=os.path.realpath(sys.argv[3]); os.makedirs(D,exist_ok=True); os.chdir(D)
CFG=f"""global
 stats socket {D}/s.sock level admin
 log stdout format raw local0
defaults
 log global
 mode http
 timeout connect 1s
 timeout server 1s
 timeout client 1s
 default-server init-addr none
frontend f
 bind {D}/f.sock
 use_backend b if FALSE
backend b
 option redispatch
 server a 127.0.0.1:1
 server c 127.0.0.1:1 check inter 1h
 server d x.invalid:80 backup
 server e 127.0.0.1:1 track b/c on-marked-down shutdown-sessions
backend k
 server k 127.0.0.1:1 track b/c
 server l 127.0.0.1:1 track k/k slowstart 10s
"""
open('c.cfg','w').write(CFG)
def cli(c):
    s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect('s.sock'); s.sendall(c.encode()+b'\n'); o=b''
    while x:=s.recv(65536): o+=x
    return o.decode()
def run(b,cmds):
    p=subprocess.Popen([b,'-f','c.cfg'],stdout=open('o','w'),stderr=subprocess.STDOUT); time.sleep(.6); out=[]; pos=os.path.getsize('o')
    for c in cmds:
        r=cli(c); time.sleep(.01); t=open('o').read(); new=t[pos:]; pos=len(t)
        out.append(f'> {c}\n{r.strip()}\n'+re.sub(r' *\(\d+\) :',' :',new))
    st=[' '.join(l.split()[:7]) for l in cli('show servers state').splitlines()]; p.kill(); p.wait()
    return out+st
seed=int(sys.argv[4]); random.seed(seed)
SV=['b/a','b/c','b/d','b/e','k/k','k/l']
cmds=[]
for _ in range(400):
    s=random.choice(SV); cmds.append(random.choice([f'set server {s} state '+random.choice(['ready','drain','maint'])]*6+[f'set server {s} weight '+random.choice(['0','1','50%'])]*2+[f'disable server {s}',f'enable server {s}']+(['set server b/c health '+random.choice(['up','down','stopping'])]*3)+['set server b/d addr 127.0.0.1 port 9']*(random.random()<.1)))
r=[run(b,cmds) for b in BIN]
kinds={re.sub(r'[a-z]/[a-z]|\d+','N',l.split(' : ',1)[-1])[:110] for x in r[0] for l in x.split('\n') if 'WARNING' in l}
bad=[(a,b) for a,b in zip(*r) if a!=b]
print('seed',seed,'steps',len(cmds),'differ',len(bad),'kinds',len(kinds))
for a,b in bad[:3]: print('\n'.join(difflib.unified_diff(a.split('\n'),b.split('\n'),n=1,lineterm='')))
if seed==1: print('\n'.join(sorted(kinds)))
