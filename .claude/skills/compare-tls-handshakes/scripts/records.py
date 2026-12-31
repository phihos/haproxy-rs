"""records.py BINARY [--ktls]: lengths of the records of application data which a client receives over HTTP/1.1, by
suite, version, body size, tune.ssl.*maxrecord and tune.bufsize; one line a case. Bodies of 1 MB and more split by how
the reads fell: compare several runs. `--ktls` (in vm.sh, the reference of ktls-reference.sh) lets the kernel write."""
import os,socket,ssl,subprocess,sys,tempfile,time,shutil,collections
b=sys.argv[1]; W=tempfile.mkdtemp(prefix='rec-'); REF='/home/user/upstream/ref/haproxy'
ktls='--ktls' in sys.argv
subprocess.run(f"openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -keyout {W}/k -out {W}/c 2>/dev/null && cat {W}/c {W}/k >{W}/p",shell=True,check=True)
def free():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
def up(binary,cfg,name,port):
    open(f'{W}/{name}','w').write(cfg); p=subprocess.Popen([binary,'-db','-f',f'{W}/{name}'],stdout=-3,stderr=subprocess.PIPE)
    for _ in range(100):
        try: socket.create_connection(('127.0.0.1',port),1).close(); return p
        except OSError:
            if p.poll() is not None: raise SystemExit(p.stderr.read())
            time.sleep(.05)
    raise SystemExit('no start')
o=free()
base="defaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 5s\n"
op=up(REF,"global\n"+base+f"frontend s\n mode haterm\n bind 127.0.0.1:{o}\n",'o.cfg',o)
SUITES13=['TLS_AES_128_GCM_SHA256','TLS_AES_256_GCM_SHA384','TLS_CHACHA20_POLY1305_SHA256','TLS_AES_128_CCM_SHA256']
SUITES12=['ECDHE-RSA-AES128-GCM-SHA256','ECDHE-RSA-AES256-GCM-SHA384','ECDHE-RSA-CHACHA20-POLY1305','DHE-RSA-AES128-GCM-SHA256','ECDHE-RSA-AES128-SHA256','ECDHE-RSA-AES256-SHA','AES128-GCM-SHA256','AES256-SHA256']
binds=[]
for s in SUITES13[:3]: binds.append((s,f'ssl-min-ver TLSv1.3 ciphersuites {s}'))
for s in SUITES12[:3]: binds.append((s,f'ssl-max-ver TLSv1.2 ciphers {s}'))
variants={'plain':'','max1400':' tune.ssl.maxrecord 1400\n','hard5000':' tune.ssl.hard-maxrecord 5000\n','hard20000':' tune.ssl.hard-maxrecord 20000\n','bufsize32k':' tune.bufsize 32768\n'}
if ktls: variants={'plain':''}
if ktls: binds=[(n,w+' ktls on') for n,w in [binds[0],binds[1],binds[3],binds[4]]]
for vn,g in variants.items():
    ports={n:free() for n,_ in binds}
    cfg="global\n expose-experimental-directives\n"*ktls+("global\n" if not ktls else "")+g+base+"frontend f\n"+''.join(f" bind 127.0.0.1:{ports[n]} ssl crt {W}/p {w} alpn h2,http/1.1\n" for n,w in binds)+f" default_backend bk\nbackend bk\n server s 127.0.0.1:{o}\n"
    p=up(b,cfg,'p.cfg',ports[binds[0][0]])
    for n,w in (binds if vn=='plain' else binds[:2]+binds[-1:]):
        for size in ((1000,16385,100000,1<<20) if ktls else (1000,15360,16384,16385,32768,100000,1<<20,5<<20)):
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE; ctx.set_ciphers('ALL:@SECLEVEL=0'); ctx.set_alpn_protocols(['http/1.1'])
            inc,out=ssl.MemoryBIO(),ssl.MemoryBIO(); o_=ctx.wrap_bio(inc,out,server_hostname='localhost')
            s=socket.create_connection(('127.0.0.1',ports[n]),10); s.settimeout(10)
            wire=bytearray()
            def pump():
                d=out.read()
                if d: s.sendall(d)
            try:
                while True:
                    try: o_.do_handshake(); break
                    except ssl.SSLWantReadError:
                        pump(); d=s.recv(65536); inc.write(d)
                        if not d: raise OSError('closed')
                pump(); o_.write(f'GET /?s={size} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n'.encode()); pump()
                start=None
                while True:
                    d=s.recv(65536)
                    if not d: break
                    wire+=d
                lens=[]; i=0
                while i+5<=len(wire):
                    l=int.from_bytes(wire[i+3:i+5],'big'); lens.append((wire[i],l)); i+=5+l
                c=collections.Counter(l for t,l in lens if t==23)
                print(vn,n,size,'records',sum(c.values()),dict(sorted(c.items(),key=lambda x:-x[1])[:6]))
            except (OSError,ssl.SSLError) as e: print(vn,n,size,'error',type(e).__name__)
            s.close()
    p.terminate(); p.wait()
op.terminate(); op.wait(); shutil.rmtree(W)
