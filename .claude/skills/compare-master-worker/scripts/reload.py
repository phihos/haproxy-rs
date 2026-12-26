#!/usr/bin/env python3
"""Reloads a master N times (SIGUSR2) under load from 12 clients, a quarter of them keeping their connection.

  reload.py BINARY N

Prints what the clients saw (a refused or reset connection is a fault; the reference too closes some kept ones),
and the master's memory and descriptors after 5 reloads and after N. Port 18431 must be free.
"""
import subprocess,socket,time,sys,os,signal,threading,collections,shutil,tempfile
H=os.path.abspath(sys.argv[1]); N=int(sys.argv[2]); env={'PATH':'/usr/bin:/bin'}
os.chdir(tempfile.mkdtemp(prefix='mwl'))
CONFIG='''global
    nbthread 2
    stats socket unix@stats.sock level admin expose-fd listeners
defaults
    mode http
    timeout connect 5s
    timeout client 5s
    timeout server 5s
frontend fe
    bind 127.0.0.1:18431
    http-request return status 200
'''
for f in ['stats.sock','master.sock','pid']:
    try: os.unlink(f)
    except OSError: pass
open('a.cfg','w').write(CONFIG)
p=subprocess.Popen([H,'-W','-S','unix@master.sock','-f','a.cfg','-p','pid'],env=env,stdout=open('out','w'),stderr=open('err','w'))
stop=False; errors=collections.Counter(); ok=[0]; lock=threading.Lock()
def client(keep):
    s=None
    while not stop:
        try:
            if s is None:
                s=socket.create_connection(('127.0.0.1',18431),timeout=5)
            s.sendall(b'GET / HTTP/1.1\r\nhost: a\r\n\r\n')
            d=s.recv(4096)
            if not d:
                raise OSError('closed-'+('reused' if keep else 'new'))
            with lock: ok[0]+=1
            if not keep or b'connection: close' in d.lower(): s.close(); s=None
            else: time.sleep(0.05)
        except Exception as e:
            with lock: errors[type(e).__name__+':'+str(e)[:40]]+=1
            if s: s.close()
            s=None
    if s: s.close()
def rss(pid):
    for l in open('/proc/%d/status'%pid):
        if l.startswith('VmRSS'): return int(l.split()[1])
def fds(pid): return len(os.listdir('/proc/%d/fd'%pid))
try:
    time.sleep(0.6)
    ts=[threading.Thread(target=client,args=(i%4==0,)) for i in range(12)]
    for t in ts: t.start()
    for i in range(N):
        os.kill(p.pid,signal.SIGUSR2); time.sleep(0.4)
        if i==4: base=(rss(p.pid),fds(p.pid))
    time.sleep(1)
    stop=True
    for t in ts: t.join()
    print('ok',ok[0],'errors',dict(errors))
    print('master rss/fds after 5:',base,'after',N,':',(rss(p.pid),fds(p.pid)))
    print(open('pid').read().strip()==str(p.pid))
    s=socket.socket(socket.AF_UNIX); s.connect('master.sock'); s.sendall(b'show proc\n'); s.shutdown(1); 
    print(s.recv(65536).decode())
finally:
    p.terminate()
    try: print('exit',p.wait(8))
    except Exception: p.kill(); print('killed')
    seen=collections.Counter()
    for line in open('err'):
        if 'ALERT' in line or ('WARNING' in line and 'Former' not in line and 'root user' not in line and 'stopped' not in line): seen[line.split(':',1)[1][:150]]+=1
    print(seen)
    shutil.rmtree(os.getcwd())
