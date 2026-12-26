import socket, subprocess, sys, time, threading, os, ssl, struct
# usage: h2tls.py HAPROXY [case...]: HTTP/2, TLS and PROXY ends. Needs s.pem (certificate and key) next to it.
exec(open(os.path.dirname(os.path.abspath(__file__))+'/h2c.py').read())
BIN=sys.argv[1]; D=os.path.dirname(os.path.abspath(__file__))
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def rst(c): c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii',1,0)); c.close()
def server(b):
    s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(50)
    def one(c):
        try:
            c.settimeout(3); d=c.recv(65536)
            if b=='ok':
                while d: c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi'); d=c.recv(65536)
            elif b=='close': pass
            elif b=='silent': time.sleep(1.5)
            c.close()
        except Exception: pass
    def run():
        while True:
            c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
    threading.Thread(target=run,daemon=True).start(); return s.getsockname()[1]
ports={b:server(b) for b in ['ok','close','silent']}
fe,fs,fp,dead=free(),free(),free(),free()
lg=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lg.bind(('127.0.0.1',0))
cfg=f"""global
  log 127.0.0.1:{lg.getsockname()[1]} local0
  nbthread 1
defaults
  mode http
  log global
  timeout connect 500ms
  timeout client 700ms
  timeout server 700ms
  log-format "%[capture.req.uri] %ts %[term_events]"
  error-log-format "err %[fc_err_name] %[term_events]"
frontend fe
  bind 127.0.0.1:{fe} proto h2
  bind 127.0.0.1:{fs} ssl crt {D}/s.pem alpn h2,http/1.1
  bind 127.0.0.1:{fp} accept-proxy
  http-request deny if {{ path /deny }}
  use_backend close if {{ path /close }}
  use_backend silent if {{ path /silent }}
  use_backend blackhole if {{ path /blackhole }}
  default_backend ok
backend ok
  server s 127.0.0.1:{ports['ok']}
backend close
  server s 127.0.0.1:{ports['close']}
backend silent
  server s 127.0.0.1:{ports['silent']}
backend blackhole
  server s 192.0.2.1:80
  retries 0
"""
open(D+'/q.cfg','w').write(cfg)
p=subprocess.Popen([BIN,'-db','-f',D+'/q.cfg'],stdout=subprocess.DEVNULL,stderr=open(D+'/qerr','w'))
time.sleep(.5)
if p.poll() is not None: print(open(D+'/qerr').read()); sys.exit(1)
lg.settimeout(.3)
def logs():
    out=[]; end=time.time()+2.5
    while time.time()<end:
        try: d=lg.recv(65536).decode(errors='replace')
        except socket.timeout:
            if out: break
            continue
        x=d.split(']: ',1)[-1].strip()
        if '{' in x: out.append(x)
    return ' | '.join(out)
def tcp(port):
    c=socket.create_connection(('127.0.0.1',port)); c.settimeout(3); return c
def rdall(c):
    try:
        while c.recv(65536): pass
    except Exception: pass
def tls(port,alpn):
    x=ssl.create_default_context(); x.check_hostname=False; x.verify_mode=0; x.set_alpn_protocols([alpn])
    return x.wrap_socket(tcp(port))
for n in sys.argv[2:] or ['h2:/ok','h2:/deny','h2:/close','h2:/silent','h2:/blackhole','h2rst:/silent','h2close:/silent','h2sockclose:/silent','h2sockrst:/silent',
  'tls1:/ok','tls1:/close','tls1:/deny','tls1rclose:/silent','tls2:/ok','tls:hsclose','tls:junk','tls:nothing','pp:bad','pp:close','pp:part','pp:ok']:
    k,u=n.split(':')
    if k.startswith('h2'):
        h2case(tcp(fe),k,u)
    elif k=='tls2':
        h2case(tls(fs,'h2'),'h2',u)
    elif k=='tls1':
        c=tls(fs,'http/1.1'); c.sendall(f'GET {u} HTTP/1.1\r\nHost: a\r\n\r\n'.encode()); c.recv(100) if u=='/ok' else rdall(c); c.close()
    elif k=='tls1rclose':
        c=tls(fs,'http/1.1'); c.sendall(f'GET {u} HTTP/1.1\r\nHost: a\r\n\r\n'.encode()); time.sleep(.2); c.close()
    elif k=='tls':
        c=tcp(fs)
        if u=='hsclose': c.sendall(b'\x16\x03\x01\x02\x00\x01'); time.sleep(.1); c.close()
        elif u=='junk': c.sendall(b'GET / HTTP/1.1\r\n\r\n'); rdall(c)
        else: c.close()
    elif k=='pp':
        c=tcp(fp)
        if u=='bad': c.sendall(b'GET / HTTP/1.1\r\n\r\n'); rdall(c)
        elif u=='close': c.close()
        elif u=='part': c.sendall(b'PROXY TCP4 '); time.sleep(.1); c.close()
        else: c.sendall(b'PROXY TCP4 1.2.3.4 1.2.3.4 1 2\r\nGET /ok HTTP/1.1\r\nHost: a\r\n\r\n'); c.recv(100); c.close()
    print(n, logs(), flush=True)
p.kill(); p.wait()
