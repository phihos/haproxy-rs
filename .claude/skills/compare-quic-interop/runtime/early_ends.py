"""Every kind of end of requests over QUIC to a server, with early data, under load: what clients get, memory and
descriptors of the serving and of the connecting proxy.
    CB=<connecting binary> [NO0=1: without allow-0rtt] [N=24: clients] early_ends.py <serving binary> <base port> <seconds>
Uses <base> to <base>+5, UDP and TCP: keep it below 32768 (`ip_local_port_range`), and 10 apart for runs side by side."""
import sys,os,subprocess,time,socket,threading,tempfile,collections
B,base,secs=sys.argv[1],int(sys.argv[2]),float(sys.argv[3]); CB=os.environ['CB']; NO=os.environ.get('NO0')
C='/home/user/upstream/ref/reg-tests/ssl/certs/common.pem'
w=tempfile.mkdtemp()
D='''defaults
  mode http
  timeout connect 2s
  timeout client 1s
  timeout server 1s
'''
open(w+'/s','w').write(f'''global
  nbthread 2
  limited-quic
  tune.lua.bool-sample-conversion normal
{D}frontend f
  bind quic4@127.0.0.1:{base} ssl crt {C} alpn h3 no-tls-tickets allow-0rtt
  bind quic4@127.0.0.1:{base+1} ssl crt {C} alpn h3 allow-0rtt
  http-request reject if {{ path /reject }}
  http-request silent-drop if {{ path /silent }}
  http-request deny if {{ path /deny }}
  http-request return status 200 content-type text/plain string x if {{ path /ok }}
  default_backend n
backend n
  http-request set-timeout server 3s
  server s 127.0.0.1:{base+5}
''')
open(w+'/c','w').write(f'''global
  nbthread 2
  limited-quic
  expose-experimental-directives
{D}frontend g
  bind 127.0.0.1:{base+2}
  use_backend b2 if {{ hdr(x-b) 2 }}
  default_backend b
backend b
  http-reuse never
  option httpclose
  retry-on 0rtt-rejected conn-failure
  server s quic4@127.0.0.1:{base} ssl verify none alpn h3 sni str(a.example) allow-0rtt
backend b2
  http-reuse never
  option httpclose
  server s quic4@127.0.0.1:{base+1} ssl verify none alpn h3 sni str(a.example) allow-0rtt
''')
# a server which takes connections and says nothing
q=socket.create_server(('127.0.0.1',base+5),backlog=512); held=collections.deque()
def hold():
    while True:
        try: held.append(q.accept()[0])
        except OSError: return
        while len(held)>40: held.popleft().close()
threading.Thread(target=hold,daemon=True).start()
if NO:
    for n in 'sc':
        t=open(w+'/'+n).read().replace(' allow-0rtt','').replace('0rtt-rejected ',''); open(w+'/'+n,'w').write(t)
ps=[subprocess.Popen([B if n=='s' else CB,'-db','-f',w+'/'+n],stdout=subprocess.DEVNULL,stderr=open(w+'/e'+n,'w')) for n in 'sc']
time.sleep(1)
end=time.time()+secs; res=collections.Counter()
def run(n):
    i=n
    while time.time()<end:
        i+=1; kind=['ok','ok','ok','reject','silent','deny','hang','leave','post'][i%9]
        try:
            c=socket.create_connection(('127.0.0.1',base+2),3); c.settimeout(5)
            p='/'+{'leave':'hang','post':'ok'}.get(kind,kind); b=b'x'*3000 if kind=='post' else b''
            c.sendall(f'{"POST" if b else "GET"} {p} HTTP/1.1\r\nHost: a\r\nX-B: {1+i%2}\r\nContent-Length: {len(b)}\r\n\r\n'.encode()+b)
            if kind=='leave': time.sleep(.02); c.close(); res[kind,'']+=1; continue
            d=c.recv(9999); res[kind,d[9:12].decode() or 'none']+=1; c.close()
        except OSError as e: res[kind,type(e).__name__]+=1
def m():
    o=[]
    for p in ps:
        if p.poll() is not None: o.append(f'EXIT {p.poll()}'); continue
        r=[l for l in open(f'/proc/{p.pid}/status') if l.startswith('VmRSS')][0].split()[1]
        o.append(f'{int(r)//1024}MB/{len(os.listdir(f"/proc/{p.pid}/fd"))}fd')
    return ' '.join(o)
ts=[threading.Thread(target=run,args=(n*5,)) for n in range(int(os.environ.get("N","24")))]
print('start',m())
for t in ts: t.start()
while time.time()<end: time.sleep(secs/5); print('  %4.0f server/client'%(secs-end+time.time()),m(),sum(res.values()))
for t in ts: t.join()
time.sleep(5); print("idle ",m()); time.sleep(float(os.environ.get("PAUSE","0"))); print("late",m()); os.environ.get("SS") and print(subprocess.run("ss -uapn | grep pid=%d," % ps[1].pid,shell=True,capture_output=True,text=True).stdout); print(dict(sorted(res.items())))
for p in ps: p.terminate()
time.sleep(1)
print('ends',[p.poll() for p in ps],[open(w+'/e'+n).read()[-200:] for n in 'sc'])
for p in ps:
    if p.poll() is None: p.kill()
