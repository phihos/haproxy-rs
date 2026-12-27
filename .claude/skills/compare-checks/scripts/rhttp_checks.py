#!/usr/bin/env python3
"""Health checks of a `server rhttp@` before and after its device connects and goes.

    python3 -B rhttp_checks.py OUR_BINARY     # REF for the reference

The edge is the binary under test, the device always the reference. What the check says
without a connection is the `errno` left by what ran before.
"""
import os, re, shutil, signal, socket, subprocess, sys, tempfile, time

W = tempfile.mkdtemp(prefix='rhttpchk')
R = os.environ.get('REF', '/home/user/upstream/ref/haproxy')

def port():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def run(binary, how, check=' check inter 300ms fall 10'):
    priv=port(); pub=port()
    open(W+'/edge.cfg','w').write(f'''global
    expose-experimental-directives
    nbthread 1
defaults
    mode http
    timeout client 20s
    timeout connect 2s
    timeout server 20s
    log stdout format raw local0
    option log-health-checks
frontend pub
    bind 127.0.0.1:{pub}
    use_backend be-reverse
backend be-reverse
    option httpchk
    server dev rhttp@ proto h2{check}
frontend priv
    bind 127.0.0.1:{priv} proto h2
    tcp-request session attach-srv be-reverse/dev
''')
    open(W+'/dev.cfg','w').write(f'''global
    expose-experimental-directives
defaults
    mode http
    timeout client 20s
    timeout connect 2s
    timeout server 20s
frontend f
    bind rhttp@be-pre/srv nbconn 1
    http-request return status 200
backend be-pre
    server srv 127.0.0.1:{priv} proto h2
''')
    log=open(W+'/edge.log','wb')
    e=subprocess.Popen([binary,'-f',W+'/edge.cfg','-db'],stdout=log,stderr=subprocess.DEVNULL)
    time.sleep(0.1)
    d=None
    if how != 'never':
        d=subprocess.Popen([R,'-f',W+'/dev.cfg','-db'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    if d and how=='kill': d.kill(); 
    if d and how=='term': d.terminate()
    if d and how=='usr1': d.send_signal(signal.SIGUSR1)
    time.sleep(1.2)
    e.kill(); e.wait()
    if d: d.kill(); d.wait()
    out=[re.sub(r'duration: \d+ms','duration: X',l) for l in open(W+'/edge.log').read().splitlines() if 'Health' in l]
    res=[]
    for l in out:
        l=re.sub(r'.*reason: ','',l)
        if not res or res[-1]!=l: res.append(l)
    return res
for how in ('never', 'kill', 'term'):
    ref, ours = run(R, how), run(sys.argv[1], how)
    print(how, 'same' if ref == ours else 'DIFFERS\n  ref  %s\n  ours %s' % (ref, ours))
shutil.rmtree(W)
