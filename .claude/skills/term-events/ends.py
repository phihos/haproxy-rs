import socket, subprocess, sys, time, threading, os, struct, resource
# usage: ends.py HAPROXY http|tcp [case...]
# Prints term_events of each way a connection can end; diff the reference with ours.
# Writes its configuration and stderr next to itself: copy it to a scratch directory first.
# `TLS=1` puts TLS on the client's side and on the server's lines (needs s.pem beside it): the `x` events.
BIN=sys.argv[1]; MODE=sys.argv[2]
D=os.path.dirname(os.path.abspath(__file__))
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def rst(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii',1,0)); c.close()
def wrapped(c):
    return sx.wrap_socket(c,server_side=True) if TLS else c
def server(behaviour):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',0)); s.listen(50)
    def one(c):
        try:
            c.settimeout(3); c=wrapped(c)
            d=b''
            if behaviour=='close-now': c.close(); return
            if behaviour=='rst-now': rst(c); return
            d=c.recv(65536)
            if behaviour=='ok':
                while d:
                    c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi'); d=c.recv(65536)
                c.close()
            elif behaviour=='ok-close': c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi'); c.close()
            elif behaviour=='close': c.close()
            elif behaviour=='rst': rst(c)
            elif behaviour=='silent': time.sleep(1.5); c.close()
            elif behaviour=='junk': c.sendall(b'junk\r\n\r\n'); time.sleep(.3); c.close()
            elif behaviour=='short': c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nhi'); time.sleep(.1); c.close()
            elif behaviour=='short-rst': c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nhi'); time.sleep(.1); rst(c)
            elif behaviour=='short-stall': c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nhi'); time.sleep(1.5); c.close()
            elif behaviour=='head-part': c.sendall(b'HTTP/1.1 200 OK\r\nCont'); time.sleep(.1); c.close()
            elif behaviour=='nolen': c.sendall(b'HTTP/1.1 200 OK\r\n\r\nhi'); time.sleep(.1); c.close()
        except Exception: pass
    def run():
        while True:
            c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
    threading.Thread(target=run,daemon=True).start()
    return s.getsockname()[1]

SRV=['ok','ok-close','close','close-now','rst','rst-now','silent','junk','short','short-rst','short-stall','head-part','nolen']
ports={b:server(b) for b in SRV}
dead=free()
fe=free()
TLS=os.environ.get('TLS')
if TLS:
    import ssl
    sx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sx.load_cert_chain(D+'/s.pem')
    cx=ssl.create_default_context(); cx.check_hostname=False; cx.verify_mode=ssl.CERT_NONE
tports={}
lg=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lg.bind(('127.0.0.1',0))
cfg=f"""global
  log 127.0.0.1:{lg.getsockname()[1]} local0
  nbthread 1
defaults
  mode {MODE}
  log global
  timeout connect 500ms
  timeout client 700ms
  timeout server 700ms
  timeout http-keep-alive 700ms
frontend fe
  bind 127.0.0.1:{fe}{' ssl crt '+D+'/s.pem' if TLS else ''}
"""
if MODE=='http':
    cfg+='''  log-format "%[capture.req.uri] %ts %[term_events]"
  http-request deny deny_status 403 if { path /deny }
  http-request return status 200 content-type text/plain string x if { path /return }
  http-request redirect location /x if { path /redirect }
  http-request tarpit if { path /tarpit }
  http-request reject if { path /reject }
  http-request silent-drop if { path /silent-drop }
  monitor-uri /mon
  timeout tarpit 200ms
  http-response deny if { capture.req.uri -m beg /rdeny }
'''
    for b in SRV: cfg+=f"  use_backend be_{b} if {{ path_beg /s/{b} }}\n"
    cfg+="  use_backend be_dead if { path_beg /s/dead }\n  default_backend be_ok\n"
else:
    cfg+='  log-format "%ts %[term_events]"\n  tcp-request connection reject if { src 127.0.0.9 }\n  default_backend be_ok\n'
for b in SRV: cfg+=f"backend be_{b}\n  server s 127.0.0.1:{ports[b]}{' ssl verify none' if TLS else ''}\n"
if MODE=='tcp':
    for b in SRV+['dead']: tports[b]=free(); cfg+=f'frontend fe_{b}\n  bind 127.0.0.1:{tports[b]}\n  log-format "%ts %[term_events]"\n  default_backend be_{b}\n'
cfg+=f"backend be_dead\n  server s 127.0.0.1:{dead}\n  retries 1\n"
open(D+f'/{MODE}.cfg','w').write(cfg)
p=subprocess.Popen([BIN,'-db','-f',D+f'/{MODE}.cfg'],stdout=subprocess.DEVNULL,stderr=open(D+"/err","w"))
time.sleep(.5)
if p.poll() is not None: print(open(D+"/err").read()); sys.exit(1)
lg.settimeout(0.3)
def logs(wait):
    out=[]; end=time.time()+wait
    while time.time()<end:
        try: d=lg.recv(65536).decode(errors='replace')
        except socket.timeout:
            if out: break
            continue
        out.append(d.split(']: ',1)[-1].strip())
    return out
def conn():
    c=socket.create_connection(('127.0.0.1',fe)); c.settimeout(3); return cx.wrap_socket(c) if TLS else c
def rd(c):
    try: return c.recv(65536)
    except Exception: return b''
def rdall(c):
    while rd(c): pass
def req(u,extra=b'',ver=b'1.1'): return b'GET '+u.encode()+b' HTTP/'+ver+b'\r\nHost: a\r\n'+extra+b'\r\n'
def post(u,n,body): return b'POST '+u.encode()+b' HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n'%n+body
def c_case(name):
    c=conn()
    if name=='nothing-close': c.close()
    elif name=='nothing-rst': time.sleep(.1); rst(c)
    elif name=='nothing-shutw': c.shutdown(socket.SHUT_WR); rdall(c)
    elif name=='nothing-wait': rdall(c)
    elif name=='part-close': c.sendall(b'GET /par'); time.sleep(.1); c.close()
    elif name=='part-rst': c.sendall(b'GET /par'); time.sleep(.1); rst(c)
    elif name=='part-shutw': c.sendall(b'GET /par'); time.sleep(.1); c.shutdown(socket.SHUT_WR); rdall(c)
    elif name=='part-wait': c.sendall(b'GET /par'); rdall(c)
    elif name=='bad': c.sendall(b'G T / HTTP/1.1\r\n\r\n'); rdall(c)
    elif name=='get-then-close': c.sendall(req('/g')); rd(c); time.sleep(.2); c.close()
    elif name=='get-then-rst': c.sendall(req('/g')); rd(c); time.sleep(.2); rst(c)
    elif name=='get-then-idle': c.sendall(req('/g')); rdall(c)
    elif name=='get-close-hdr': c.sendall(req('/g',b'Connection: close\r\n')); rdall(c)
    elif name=='get-10': c.sendall(req('/g',ver=b'1.0')); rdall(c)
    elif name=='get-part2': c.sendall(req('/g')); rd(c); c.sendall(b'GET /par'); time.sleep(.1); c.close()
    elif name=='get-shutw': c.sendall(req('/g')); c.shutdown(socket.SHUT_WR); rdall(c)
    elif name.startswith('r:'): c.sendall(req(name[2:])); rdall(c)
    elif name.startswith('rc:'): c.sendall(req(name[3:])); time.sleep(.2); c.close()
    elif name.startswith('rr:'): c.sendall(req(name[3:])); time.sleep(.2); rst(c)
    elif name.startswith('rh:'): c.sendall(req(name[3:])); time.sleep(.2); c.shutdown(socket.SHUT_WR); rdall(c)
    elif name=='post-short-close': c.sendall(post('/g',10,b'abc')); time.sleep(.2); c.close()
    elif name=='post-short-rst': c.sendall(post('/g',10,b'abc')); time.sleep(.2); rst(c)
    elif name=='post-short-shutw': c.sendall(post('/g',10,b'abc')); time.sleep(.2); c.shutdown(socket.SHUT_WR); rdall(c)
    elif name=='post-short-wait': c.sendall(post('/g',10,b'abc')); rdall(c)
    elif name=='post-full': c.sendall(post('/g',3,b'abc')); rd(c); c.close()
    elif name=='bad-chunk': c.sendall(b'POST /g HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n'); rdall(c)
    elif name=='close': c.close()
    elif name=='rst': time.sleep(.1); rst(c)
    elif name=='data-close': c.sendall(b'hello'); rd(c); c.close()
    elif name=='data-rst': c.sendall(b'hello'); rd(c); rst(c)
    elif name=='data-shutw': c.sendall(b'hello'); c.shutdown(socket.SHUT_WR); rdall(c)
    elif name=='data-wait': c.sendall(b'hello'); rdall(c)
    elif name.startswith('t:'):
        c.close(); kind,b=name[2:].split(':')
        c=socket.create_connection(('127.0.0.1',tports[b])); c.settimeout(3); c.sendall(b'hello')
        if kind=='w': rdall(c)
    c.close()
HTTP=['nothing-close','nothing-rst','nothing-shutw','nothing-wait','part-close','part-rst','part-shutw','part-wait','bad','get-then-close','get-then-rst','get-then-idle','get-close-hdr','get-10','get-part2','get-shutw','post-full','post-short-close','post-short-rst','post-short-shutw','post-short-wait','bad-chunk']
HTTP+=['r:/deny','r:/return','r:/redirect','r:/tarpit','r:/reject','r:/silent-drop','r:/mon','rc:/deny']
HTTP+=['r:/s/'+b for b in SRV+['dead']]+['rc:/s/silent','rr:/s/silent','rh:/s/silent','rc:/s/short-stall','rr:/s/short-stall','r:/rdeny']
TCP=['close','rst','data-close','data-rst','data-shutw','data-wait','t:w:close','t:w:close-now','t:w:rst','t:w:silent','t:w:ok-close','t:w:dead','t:c:silent']
cases=sys.argv[3:] or (HTTP if MODE=='http' else TCP)
for n in cases:
    c_case(n)
    l=logs(2.5)
    print(n, ' | '.join(x for x in l if 'Server ' not in x and 'Proxy' not in x and 'backend' not in x) )
p.kill(); p.wait()
