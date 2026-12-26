#!/usr/bin/env python3
# Fake FastCGI application: app.py <port> <logfile>. Every record and parameter it
# gets goes to the log. The query string "b=<name>" chooses the answer of a request
# (see respond); the environment chooses what a connection does:
#   FCGI_MPXS_CONNS, FCGI_MAX_REQS   values for GET_VALUES
#   GVMODE=never|id1|stdout|unknown|badpair|huge|empty|mpx0|reqs|zero|half|slow
#   PROXYLINE=1        expect a PROXY protocol v1 line first
#   TLSAPP=1 [ALPN=1]  TLS with c.pem and k.pem of the current directory
import sys, socket, struct, threading, time, os, urllib.parse
port=int(sys.argv[1]); logf=open(sys.argv[2],'a'); lock=threading.Lock()
def log(*a):
    with lock:
        logf.write('%.2f '%(time.time()%100)+' '.join(str(x) for x in a)+'\n'); logf.flush()
def rec(t,i,c,pad=0,ver=1):
    return struct.pack('>BBHHBB',ver,t,i,len(c),pad,0)+c+b'\0'*pad
def decode(b):
    out=[]; p=0
    while p<len(b):
        def ln():
            nonlocal p
            if b[p]<128: v=b[p]; p+=1
            else: v=struct.unpack('>I',b[p:p+4])[0]&0x7fffffff; p+=4
            return v
        n=ln(); v=ln()
        out.append((b[p:p+n],b[p+n:p+n+v])); p+=n+v
    return out
def out(c,i,data,pad=0):
    b=b''
    for k in range(0,len(data),60000):
        b+=rec(6,i,data[k:k+60000],pad)
    pending[(c,i)]=pending.get((c,i),b'')+b
pending={}
def flush(c,i):
    b=pending.pop((c,i),b'')
    if b: c.sendall(b)
def respond(c,i,params,body):
    q=params.get(b'QUERY_STRING',b'').decode('latin1')
    opts=dict(urllib.parse.parse_qsl(q))
    b=opts.get('b','ok')
    hdr=b'Content-Type: text/plain\r\n'
    end=rec(3,i,struct.pack('>IB3x',0,0))
    fin=rec(6,i,b'')
    if b=='ok':
        out(c,i,hdr+b'\r\nhello')
    elif b=='echo':
        out(c,i,hdr+b'\r\n'+body)
    elif b=='clen':
        out(c,i,hdr+b'Content-Length: 5\r\n\r\nhello')
    elif b=='short':
        out(c,i,hdr+b'Content-Length: 50\r\n\r\nhello')
    elif b=='long':
        out(c,i,hdr+b'Content-Length: 2\r\n\r\nhello')
    elif b=='status':
        out(c,i,b'Status: '+opts.get('s','404 Not Found').encode()+b'\r\n'+hdr+b'\r\nx')
    elif b=='loc':
        out(c,i,b'Location: http://x/y\r\n\r\n')
    elif b=='raw':
        out(c,i,bytes.fromhex(opts['h']))
    elif b=='raw2':
        c.sendall(bytes.fromhex(opts['h'])); log('rawsent',opts['h'][:16]); return True
    elif b=='shut':
        c.sendall(bytes.fromhex(opts['h'])); c.shutdown(socket.SHUT_RDWR); return False
    elif b=='nl':
        out(c,i,b'Content-Type: a\n\nbare')
    elif b=='stderr':
        c.sendall(rec(7,i,b'first line\nsecond\x01\xff line\n'))
        c.sendall(rec(7,i,b''))
        out(c,i,hdr+b'\r\nhello')
    elif b=='split':
        data=rec(6,i,hdr+b'\r\nsplit body here',7)+fin+end
        for k in data:
            c.sendall(bytes([k])); time.sleep(0.001)
        return True
    elif b=='noend':
        out(c,i,hdr+b'\r\nhello'); c.sendall(pending.pop((c,i),b'')+fin); c.close(); return False
    elif b=='close':
        c.close(); return False
    elif b=='partial':
        # close() alone waits for the thread which reads, so whether an end arrives at once went by timing.
        out(c,i,hdr+b'\r\nhel'); flush(c,i); c.shutdown(socket.SHUT_WR); return False
    elif b=='endonly':
        c.sendall(end); return True
    elif b=='endfirst':
        # In one write: with two, what the proxy reads at once went by timing.
        out(c,i,hdr+b'\r\nhel'); c.sendall(pending.pop((c,i),b'')+end); return True
    elif b=='other':
        c.sendall(rec(6,i+5,b'junk')+rec(3,i+7,b'\0'*8)+rec(12,i,b'zz'))
        out(c,i,hdr+b'\r\nhello')
    elif b=='proto':
        c.sendall(rec(3,i,struct.pack('>IB3x',0,int(opts.get('p','1'))))); return True
    elif b=='garbage':
        c.sendall(b'garbage garbage garbage'); return True
    elif b=='slow':
        time.sleep(float(opts.get('t','30'))); out(c,i,hdr+b'\r\nlate')
    elif b=='never':
        time.sleep(1000)
    elif b=='big':
        n=int(opts['n']); data=bytes((k*7)%251 for k in range(n))
        out(c,i,hdr+b'\r\n'+data, int(opts.get('p','0')))
    c.sendall(pending.pop((c,i),b'')+fin+end)
    return True
def read(c,n):
    b=b''
    while len(b)<n:
        d=c.recv(n-len(b))
        if not d: raise EOFError
        b+=d
    return b
def serve(c,n):
    reqs={}
    try:
        if os.environ.get('PROXYLINE'):
            line=b''
            while not line.endswith(b'\r\n'): line+=read(c,1)
            log('conn',n,'proxyline',line)
        while True:
            v,t,i,l,p,_=struct.unpack('>BBHHBB',read(c,8))
            data=read(c,l); read(c,p)
            log('conn',n,'rec v=%d t=%d id=%d len=%d'%(v,t,i,l), data.hex() if t in(1,2,9) else '')
            if t==9:
                vals=b''
                for k,v2 in decode(data):
                    val=os.environ.get(k.decode(),None)
                    if val is None: val={'FCGI_MPXS_CONNS':'1','FCGI_MAX_REQS':'10','FCGI_MAX_CONNS':'10'}.get(k.decode(),'')
                    vals+=bytes([len(k),len(val)])+k+val.encode()
                gv=os.environ.get('GVMODE')
                out=rec(10,0,vals)
                if gv=='never': out=b''
                elif gv=='id1': out=rec(10,1,vals)
                elif gv=='stdout': out=rec(6,0,b'x')+out
                elif gv=='unknown': out=rec(11,0,bytes([9,0,0,0,0,0,0,0]))
                elif gv=='badpair': out=rec(10,0,b'\x7f\x01ab')
                elif gv=='huge': out=rec(10,0,vals+bytes([1,0x80,0,0,0,0])[:2]*9000)
                elif gv=='empty': out=rec(10,0,b'')
                elif gv=='mpx0': out=rec(10,0,bytes([15,1])+b'FCGI_MPXS_CONNS0')
                elif gv=='reqs': out=rec(10,0,bytes([13,3])+b'FCGI_MAX_REQS2xy'+bytes([15,1])+b'FCGI_MPXS_CONNS1')
                elif gv=='zero': out=rec(10,0,bytes([13,1])+b'FCGI_MAX_REQS0'+bytes([15,1])+b'FCGI_MPXS_CONNS1')
                elif gv=='half': c.sendall(out[:5]); c.shutdown(socket.SHUT_WR); continue
                elif gv=='slow':
                    for x in out: c.sendall(bytes([x])); time.sleep(0.01)
                    continue
                c.sendall(out)
            elif t==1: reqs[i]={'flags':data[2],'params':b'','body':b''}
            elif t==4:
                if l: reqs[i]['params']+=data
                else:
                    ps=decode(reqs[i]['params'])
                    for k,v2 in ps: log('conn',n,'param',i,k.decode('latin1'),repr(v2))
                    reqs[i]['p']=dict(ps)
            elif t==5:
                if l: reqs[i]['body']+=data
                else:
                    r=reqs.pop(i)
                    log('conn',n,'body',i,len(r['body']),r['body'][:100].hex())
                    def go(i=i,r=r):
                        try:
                            keep=respond(c,i,r['p'],r['body'])
                            if keep and not r['flags']&1: c.shutdown(socket.SHUT_WR); log('conn',n,'closed-no-keep')
                        except OSError as e: log('conn',n,'err',e)
                    threading.Thread(target=go,daemon=True).start()
            elif t==2:
                log('conn',n,'abort',i); reqs.pop(i,None)
    except (EOFError,OSError) as e:
        log('conn',n,'end',type(e).__name__)
    finally:
        c.close()
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',port)); s.listen(512)
n=0
while True:
    c,_=s.accept(); n+=1
    if os.environ.get('TLSAPP'):
        import ssl
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain('c.pem','k.pem')
        if os.environ.get('ALPN'): ctx.set_alpn_protocols(['fcgi','http/1.1'])
        try: c=ctx.wrap_socket(c,server_side=True)
        except Exception as e: log('conn',n,'tlserr',type(e).__name__); continue
        log('conn',n,'tls',c.version(),c.selected_alpn_protocol())
    log('conn',n,'open'); threading.Thread(target=serve,args=(c,n),daemon=True).start()
