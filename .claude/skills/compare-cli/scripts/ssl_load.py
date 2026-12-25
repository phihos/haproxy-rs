"""Handshakes while a certificate is replaced over the CLI.

    python3 -B ssl_load.py <haproxy> <entries> <commits> <clients> <port>

`entries` lines of a crt-list use the certificate, so that a commit takes long.
Every handshake must get a certificate with its own chain, and after a commit
the new one. A client of a commit which leaves ends the transaction. Half open
connections are held all along. The keys are made by
compare-tls-handshakes/scripts/pki.sh, anew for each run."""

import os, shutil, socket, ssl, subprocess, sys, tempfile, threading, time, random
from pathlib import Path
PKI=Path(__file__).resolve().parents[2]/'compare-tls-handshakes/scripts/pki.sh'
P=tempfile.mkdtemp()
subprocess.run(['sh', str(PKI), P], check=True, capture_output=True)
def cli(d, cmd, wait=True):
    s=socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect(d+'/s.sock'); s.sendall(cmd.encode()+b'\n'); s.shutdown(socket.SHUT_WR)
    out=b''
    while m:=s.recv(65536): out+=m
    return out.decode('latin1')
def main(binary, entries, commits, clients, port):
    d=tempfile.mkdtemp()
    for f in os.listdir(P): shutil.copy(P+'/'+f, d)
    A=open(P+'/default.pem').read(); B=open(P+'/www.crt').read()+open(P+'/root.crt').read()+open(P+'/www.key').read()
    open(d+'/s.pem','w').write(A)
    open(d+'/l.txt','w').write(''.join(f'{d}/s.pem [alpn h2,http/1.1] n{i}.test\n' for i in range(entries)))
    open(d+'/c.cfg','w').write(f'''global
  stats socket {d}/s.sock level admin
  nbthread 4
defaults
  mode http
  timeout connect 2s
  timeout client 5s
  timeout server 5s
frontend fe
  bind 127.0.0.1:{port} ssl crt {d}/s.pem crt-list {d}/l.txt
  http-request return status 200
''')
    p=subprocess.Popen([binary,'-db','-f',d+'/c.cfg'], stdout=subprocess.DEVNULL, stderr=open(d+'/err','w'))
    for _ in range(500):
        if os.path.exists(d+'/s.sock'): break
        time.sleep(0.05)
    time.sleep(0.3)
    der=lambda pem: ssl.PEM_cert_to_DER_cert(pem.split('-----END CERTIFICATE-----')[0]+'-----END CERTIFICATE-----\n')
    certs={der(A):(0,1), der(B):(1,2)}
    started=[0]; done=[0]; stop=[False]; bad=[]; count=[0]; slow=[0.0]
    def client(i):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.load_verify_locations(P+'/root.crt')
        if i%2: ctx.maximum_version=ssl.TLSVersion.TLSv1_2
        while not stop[0]:
            g0=done[0]; t=time.time()
            try:
                with socket.create_connection(('127.0.0.1',port),timeout=10) as raw, ctx.wrap_socket(raw, server_hostname=f'n{random.randrange(max(entries,1))}.test') as s:
                    leaf=s.getpeercert(True); chain=len(s._sslobj.get_unverified_chain())
                    g1=started[0]
                    s.sendall(b'GET / HTTP/1.0\r\n\r\n'); s.recv(100)
            except Exception as e:
                bad.append(repr(e)[:150]); continue
            slow[0]=max(slow[0],time.time()-t); count[0]+=1
            which,length=certs[leaf]
            if chain!=length: bad.append(f'chain {chain} of {which}')
            if not any(k%2==which for k in range(g0,g1+1)): bad.append(f'old cert {which} between {g0} and {g1}')
    def staller():
        keep=[]
        while not stop[0]:
            s=socket.create_connection(('127.0.0.1',port)); s.sendall(b'\x16\x03\x01\x01\x00\x01'); keep.append(s)
            if len(keep)>50: keep.pop(0).close()
            time.sleep(0.02)
    ts=[threading.Thread(target=client,args=(i,)) for i in range(clients)]+[threading.Thread(target=staller)]
    for t in ts: t.start()
    locked=0; worst=0
    for n in range(commits):
        pem=B if n%2==0 else A
        out=cli(d, f'set ssl cert {d}/s.pem <<\n{pem.strip()}\n')
        assert 'Transaction created' in out, out
        started[0]=n+1
        t=time.time()
        if entries>100 and n%5==0:
            r=[]
            c=threading.Thread(target=lambda: r.append(cli(d,f'commit ssl cert {d}/s.pem'))); c.start()
            while c.is_alive():
                if 'currently locked' in cli(d,'show ssl cert'): locked+=1
                time.sleep(0.005)
            out=r[0]
            if 'currently locked' in out:
                # The `show` came first and held the lock.
                out=cli(d, f'commit ssl cert {d}/s.pem')
        else:
            out=cli(d, f'commit ssl cert {d}/s.pem')
        worst=max(worst,time.time()-t)
        assert 'Success!' in out, out
        done[0]=n+1
        time.sleep(0.02)
    time.sleep(0.5); stop[0]=True
    for t in ts: t.join()
    # a client that leaves in the middle of a commit takes the transaction with it
    cli(d, f'set ssl cert {d}/s.pem <<\n{A.strip()}\n')
    s=socket.socket(socket.AF_UNIX); s.connect(d+'/s.sock'); s.sendall(f'commit ssl cert {d}/s.pem\n'.encode()); s.recv(5); s.close()
    time.sleep(2)
    print('after leaving:', repr(cli(d,'show ssl cert')[:80]), repr(cli(d,f'abort ssl cert {d}/s.pem')[:60]))
    rss=open(f'/proc/{p.pid}/status').read().split('VmRSS:')[1].split('\n')[0].strip()
    p.terminate(); p.wait()
    e=open(d+'/err').read()
    print(f'handshakes {count[0]} bad {len(bad)} {bad[:5]} slowest {slow[0]:.3f}s commit worst {worst:.3f}s locked-answers {locked} rss {rss} panic={"panic" in e}')
    shutil.rmtree(d)
try:
    main(sys.argv[1], *map(int,sys.argv[2:6]))
finally:
    shutil.rmtree(P)
