"""Many stalled, aborted, one-byte and half-closed peers through spliced proxies; prints pipes,
descriptors, CPU and memory. Once per proxy.

    splice_stall.py BINARY SECONDS_PER_KIND        # GLOBAL="maxpipes 1" for the fallback
"""
import asyncio, os, socket, subprocess, sys, tempfile, time, random, struct, resource
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
BIN=sys.argv[1]; SECS=int(sys.argv[2])
D=tempfile.mkdtemp(prefix='splice-')
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
fh,ft,sp=free(),free(),free()
tag=f'{D}/st{os.getpid()}'; sock=tag+'.sock'; cfg=tag+'.cfg'
open(cfg,'w').write(f'''global
  stats socket {sock} level admin
  nbthread 4
  {os.environ.get("GLOBAL","")}
defaults
  timeout connect 2s
  timeout client 1s
  timeout server 1s
  option splice-request
  option splice-response
listen h
  mode http
  bind 127.0.0.1:{fh}
  server s 127.0.0.1:{sp}
listen t
  mode tcp
  bind 127.0.0.1:{ft}
  server s 127.0.0.1:{sp}
''')
N=2_000_000; data=os.urandom(N)
def rst(w):
    s=w.get_extra_info('socket')
    try: s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii',1,0))
    except OSError: pass
    w.transport.abort()
async def serve(r,w):
    try:
        hd=await asyncio.wait_for(r.readuntil(b'\r\n\r\n'),5)
        mode=hd.split()[1][1:].decode()
        async def drain_in():
            while await r.read(65536):
                if 'noread' in mode: await asyncio.sleep(3)
                if 'slowread' in mode: await asyncio.sleep(0.05)
        t=asyncio.create_task(drain_in()) if mode!='noread' else None
        if mode=='chunk':
            w.write(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n')
            for i in range(20):
                w.write(b'%x\r\n'%100000+data[:100000]+b'\r\n'); await w.drain()
            w.write(b'0\r\n\r\n')
        elif mode=='byte':
            w.write(b'HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n')
            for i in range(40):
                w.write(b'x'); await w.drain(); await asyncio.sleep(0.02)
        else:
            w.write(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n'%N)
            cut=random.randrange(N) if mode=='cut' else N
            w.write(data[:cut]); await w.drain()
            if mode=='cut': rst(w) if random.random()<0.5 else w.close(); return
        await w.drain()
        if t: await asyncio.wait_for(t,3)
    except Exception: pass
    finally:
        try: w.close()
        except Exception: pass
done={}
async def client(port,kind):
    try:
        if kind=='stall':
            s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); s.setblocking(False)
            await asyncio.get_running_loop().sock_connect(s,('127.0.0.1',port))
            r,w=await asyncio.open_connection(sock=s, limit=1024)
        else:
            r,w=await asyncio.open_connection('127.0.0.1',port)
        path={'stall':'big','abort':'big','big':'big','cut':'cut','chunk':'chunk','chunkabort':'chunk','byte':'byte',
              'up':'x','upabort':'x','upnoread':'noread','upbyte':'x','half':'big'}[kind]
        if kind.startswith('up'):
            n=N if kind!='upbyte' else 40
            w.write(b'POST /%s HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n'%(path.encode(),n))
            if kind=='upbyte':
                for i in range(40): w.write(b'y'); await w.drain(); await asyncio.sleep(0.02)
            elif kind=='upabort':
                w.write(data[:random.randrange(N)]); await asyncio.wait_for(w.drain(),2); rst(w) if random.random()<0.5 else w.close(); return
            else: w.write(data)
        else:
            w.write(b'GET /%s HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n'%path.encode())
            if kind=='half': w.write_eof()
        if kind=='stall':
            await asyncio.sleep(2.5); rst(w); return
        total=0
        while True:
            x=await asyncio.wait_for(r.read(65536),6)
            if not x: break
            total+=len(x)
            if kind in ('abort','chunkabort') and total>random.randrange(1,500000): rst(w); return
        w.close()
    except Exception as e: done[type(e).__name__]=done.get(type(e).__name__,0)+1
async def cli(cmd):
    r,w=await asyncio.open_unix_connection(sock); w.write(cmd.encode()+b'\n'); out=await r.read(); w.close(); return out.decode()
async def main():
    server=await asyncio.start_server(serve,'127.0.0.1',sp,backlog=1024)
    p=subprocess.Popen([BIN,'-f',cfg,'-db'],stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
    def stat():
        f=open(f'/proc/{p.pid}/stat').read().split(') ')[1].split()
        rss=int(open(f'/proc/{p.pid}/status').read().split('VmRSS:')[1].split()[0])
        return (int(f[11])+int(f[12]))/os.sysconf('SC_CLK_TCK'), rss
    def fds():
        l=[]
        for f in os.listdir(f'/proc/{p.pid}/fd'):
            try: l.append(os.readlink(f'/proc/{p.pid}/fd/{f}'))
            except OSError: pass
        return len(l), sum('pipe' in x for x in l), sum('socket' in x for x in l)
    async def info():
        i=await cli('show info')
        return ' '.join(l for l in i.split('\n') if l.split(':')[0] in ('PipesUsed','PipesFree','CurrConns','CumReq','TotalSplicedBytesOut'))
    try:
        await asyncio.sleep(0.5)
        print('start',fds(),stat())
        for kinds in [['abort','cut','upabort','chunkabort'],['big','chunk','up','half'],['stall','upnoread'],['byte','upbyte']]:
            end=time.time()+SECS; n=0; c0,_=stat()
            async def worker():
                nonlocal n
                while time.time()<end:
                    await client(random.choice([fh,ft]), random.choice(kinds)); n+=1
            ws=[asyncio.create_task(worker()) for _ in range(40)]
            await asyncio.sleep(SECS/2); mid=await info()
            await asyncio.gather(*ws)
            await asyncio.sleep(3)
            c1,rss=stat()
            print(kinds,'requests',n,'cpu %.2f'%(c1-c0),'rss',rss,'fds/pipe/sock',fds(),'\n   mid',mid,'\n   end',await info())
        if 'stall':
            conns=[asyncio.create_task(client(random.choice([fh,ft]),'stall')) for _ in range(200)]
            await asyncio.sleep(0.7); c0,_=stat(); await asyncio.sleep(0.6); c1,_=stat()
            print('200 stalled: cpu in 0.6s %.2f'%(c1-c0), await info(), fds())
            await asyncio.gather(*conns); await asyncio.sleep(2); print('after',await info(),fds(),done)
    finally:
        p.terminate(); p.wait(); os.unlink(cfg)
asyncio.run(main())
