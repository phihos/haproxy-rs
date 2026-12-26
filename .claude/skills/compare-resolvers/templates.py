#!/usr/bin/env python3
"""5000 servers of server-templates sharing one name: queries sent, CPU and
memory, while the answers stay or change.

    templates.py a|dup|srv BINARY 0|1

a: one A name; dup: the same with allow-dup-ip, so that all take an address;
srv: an SRV name of 100 records. 1: every answer differs from the last."""
import sys,time,os,tempfile,resource
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from dns import *
from run import Proxy
resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
mode=sys.argv[1]; binary=sys.argv[2]; change=int(sys.argv[3])
start=time.time()
def ans(q,tcp,times):
    gen = int((time.time()-start)*10) if change else 0
    if q.kind==SRV:
        return [(0,reply(q,[srv(q.name,"t%d.test"%i,80+((i+gen)%3)) for i in range(gen%7, 100+gen%7)],
                        additional=[a("t%d.test"%i,"127.%d.%d.%d"%(1+gen%3,i//200,1+i%200)) for i in range(gen%7,100+gen%7)]))]
    if q.kind==A:
        return [(0,reply(q,[a(q.name,"127.0.%d.%d"%(gen%5,i+1)) for i in range(4)]))]
    return [(0,reply(q,[]))]
s=Server(ans,tcp=False)
name={'a':'one.test:80','dup':'one.test:80','srv':'_x.test'}[mode]
opts='resolve-opts allow-dup-ip' if mode=='dup' else ''
cfg="""global
    stats socket @cli@ level admin
    stats timeout 1m
    maxconn 1000
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
resolvers dns
    nameserver ns 127.0.0.1:%d
    accepted_payload_size 8192
    timeout resolve 200ms
    timeout retry 200ms
    hold valid 100ms
    hold obsolete 0
backend be
    balance roundrobin
    server-template s 5000 %s resolvers dns init-addr none %s
""" % (s.port, name, opts)
d=tempfile.mkdtemp()
t=time.time()
p=Proxy(binary,d,cfg)
def stat():
    f=open('/proc/%d/stat'%p.process.pid).read().split(') ')[1].split()
    rss=[l for l in open('/proc/%d/status'%p.process.pid) if l.startswith('VmRSS')][0].split()[1]
    return (int(f[11])+int(f[12]))/os.sysconf('SC_CLK_TCK'), int(rss)//1024
time.sleep(3)
c0,r0=stat(); q0=len(s.log)
out=[]
for i in range(3):
    time.sleep(8); c,r=stat(); out.append((round(c-c0,2),r)); c0=c
print(mode,binary.split('/')[-3] if '/' in binary else binary,'change',change,'rss0',r0,'cpu per 8s,rss',out,'queries in 24s',len(s.log)-q0)
t=time.time(); st=p.cli('show servers state'); print('  state lines',st.count('\n'),'with addr',sum(1 for l in st.split('\n') if ' 127.' in l),'cli time',round(time.time()-t,2))
p.stop(); s.stop()
