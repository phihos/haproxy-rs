"""Clients (CASES) and servers (SERVERS) of h1_traces.py, one exchange each."""
import socket, time, struct
def rst(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii',1,0)); c.close()
def read_head(c, buf=b''):
    while b'\r\n\r\n' not in buf:
        d = c.recv(4096)
        if not d: return None, b''
        buf += d
    h, rest = buf.split(b'\r\n\r\n',1)
    return h, rest
def server_default(c):
    buf = b''
    c.settimeout(3)
    try:
        while True:
            h, rest = read_head(c, buf)
            if h is None: break
            low = h.lower()
            if b'content-length:' in low:
                n = int(low.split(b'content-length:')[1].split(b'\r\n')[0])
                while len(rest) < n: rest += c.recv(4096)
                rest = rest[n:]
            elif b'chunked' in low:
                while b'0\r\n\r\n' not in rest: rest += c.recv(4096)
                rest = rest.split(b'0\r\n\r\n',1)[1]
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: b\r\n\r\nok')
            buf = rest
    except OSError: pass
    c.close()
def recv_resp(c, n=1):
    buf=b''
    c.settimeout(3)
    try:
        while buf.count(b'\r\n\r\nok') < n:
            d=c.recv(4096)
            if not d: break
            buf+=d
    except OSError: pass
    return buf
def recv_all(c):
    c.settimeout(3)
    b=b''
    try:
        while True:
            d=c.recv(4096)
            if not d: break
            b+=d
    except OSError: pass
    return b
def conn(p):
    return socket.create_connection(('127.0.0.1',p),3)
def kal(p):
    c=conn(p)
    c.sendall(b'GET /a HTTP/1.1\r\nHost: h\r\n\r\n'); recv_resp(c)
    time.sleep(0.15); c.close()
def kal2(p):
    c=conn(p)
    for i in range(2):
        c.sendall(b'GET /a HTTP/1.1\r\nHost: h\r\n\r\n'); recv_resp(c); time.sleep(0.15)
    c.close()
CASES = {'kal': kal, 'kal2': kal2}
SERVERS = {}
CONF = {}

REQ=b'GET /a HTTP/1.1\r\nHost: h\r\n\r\n'
def one(req, wait=0.2, end=True):
    def f(p):
        c=conn(p); c.sendall(req); recv_resp(c); time.sleep(wait)
        if end: c.close()
    return f
def allread(req):
    def f(p):
        c=conn(p); c.sendall(req); recv_all(c); c.close()
    return f
def pipe(p):
    c=conn(p); c.sendall(REQ*3); recv_resp(c,3); time.sleep(0.2); c.close()
def postlen(p):
    one(b'POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello')(p)
def postlate(p):
    c=conn(p); c.sendall(b'POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhe'); time.sleep(0.2); c.sendall(b'llo'); recv_resp(c); time.sleep(0.2); c.close()
def chunked(p):
    c=conn(p); c.sendall(b'POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n'); time.sleep(0.2); c.sendall(b'3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n'); recv_resp(c); time.sleep(0.2); c.close()
def half(p):
    c=conn(p); c.sendall(b'GET /a HTTP/1.1\r\nHo'); time.sleep(0.2); c.sendall(b'st: h\r\n\r\n'); recv_resp(c); time.sleep(0.2); c.close()
def half_close(p):
    c=conn(p); c.sendall(b'GET /a HTTP/1.1\r\nHo'); time.sleep(0.2); c.close()
def half_to(p):
    c=conn(p); c.sendall(b'GET /a HTTP/1.1\r\nHo'); recv_all(c); c.close()
def silent_to(p):
    c=conn(p); recv_all(c); c.close()
def silent_close(p):
    c=conn(p); time.sleep(0.2); c.close()
def kalto(p):
    c=conn(p); c.sendall(REQ); recv_resp(c); recv_all(c); c.close()
bad = allread(b'GET /a HTTP/1.1\r\nHo st: h\r\n\r\n')
badline = allread(b'G(T /a HTTP/1.1\r\n\r\n')
h10 = allread(b'GET /a HTTP/1.0\r\n\r\n')
h10kal = one(b'GET /a HTTP/1.0\r\nConnection: keep-alive\r\n\r\n')
connclose = allread(b'GET /a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n')
def creset(p):
    c=conn(p); c.sendall(REQ); time.sleep(0.2); rst(c)
def creset_idle(p):
    c=conn(p); c.sendall(REQ); recv_resp(c); time.sleep(0.2); rst(c)
def creset_body(p):
    c=conn(p); c.sendall(b'POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 50\r\n\r\nhello'); time.sleep(0.2); rst(c)
def cclose_body(p):
    c=conn(p); c.sendall(b'POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 50\r\n\r\nhello'); time.sleep(0.2); c.close()
def cclose_wait(p):
    c=conn(p); c.sendall(REQ); time.sleep(0.2); c.close(); time.sleep(0.5)
def upgrade(p):
    c=conn(p); c.sendall(b'GET /a HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: foo\r\n\r\n'); c.settimeout(2); c.recv(4096); c.sendall(b'ping'); c.recv(10); time.sleep(0.2); c.close(); time.sleep(0.2)
def connect(p):
    c=conn(p); c.sendall(b'CONNECT h:1 HTTP/1.1\r\nHost: h:1\r\n\r\n'); c.settimeout(2); c.recv(4096); c.sendall(b'ping'); c.recv(10); time.sleep(0.2); c.close(); time.sleep(0.2)
def expect(p):
    c=conn(p); c.sendall(b'POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n'); c.settimeout(2); c.recv(4096); c.sendall(b'hi'); recv_resp(c); time.sleep(0.2); c.close()
CASES.update(dict(pipe=pipe, postlen=postlen, postlate=postlate, chunked=chunked, half=half, half_close=half_close, half_to=half_to,
  silent_to=silent_to, silent_close=silent_close, kalto=kalto, bad=bad, badline=badline, h10=h10, h10kal=h10kal, connclose=connclose,
  creset=creset, creset_idle=creset_idle, creset_body=creset_body, cclose_body=cclose_body, cclose_wait=cclose_wait, upgrade=upgrade, connect=connect, expect=expect))

def srv(resp, then='close', delay=0, readfirst=True):
    def f(c):
        c.settimeout(3)
        try:
            if readfirst: read_head(c)
            time.sleep(delay)
            if resp: c.sendall(resp)
            if then=='rst': time.sleep(0.1); rst(c); return
            if then=='hold': recv_all(c)
        except OSError: pass
        c.close()
    return f
def tunnel_srv(c):
    c.settimeout(3)
    try:
        h,_=read_head(c)
        c.sendall(b'HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: foo\r\n\r\n' if not h.startswith(b'CONNECT') else b'HTTP/1.1 200 OK\r\n\r\n')
        d=c.recv(10); c.sendall(d); c.recv(10)
    except OSError: pass
    c.close()
SERVERS.update(upgrade=tunnel_srv, connect=tunnel_srv)
for name, s in [('s_reset', srv(b'', 'rst')), ('s_close', srv(b'')), ('s_timeout', srv(b'', 'hold')),
    ('s_bad', srv(b'HTTP/1.1 2x0 OK\r\n\r\n', 'hold')), ('s_partial', srv(b'HTTP/1.1 200 OK\r\nContent-Len', 'close')),
    ('s_closedelim', srv(b'HTTP/1.1 200 OK\r\n\r\nok')), ('s_chunked', srv(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n','hold')),
    ('s_short', srv(b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nok')), ('s_body_rst', srv(b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nok', 'rst')),
    ('s_100', srv(b'HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok','hold'))]:
    CASES[name]=allread(b'GET /a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n'); SERVERS[name]=s
CASES['s_down']=allread(REQ)

def srv_late(resp, then='close'):
    def f(c):
        c.settimeout(3)
        try:
            read_head(c); c.sendall(resp); time.sleep(0.15)
        except OSError: pass
        c.close()
    return f
for name, s in [('l_short', srv_late(b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nok')), ('l_closedelim', srv_late(b'HTTP/1.1 200 OK\r\n\r\nok'))]:
    CASES[name]=allread(b'GET /a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n'); SERVERS[name]=s

def pt_srv(mode):
    def f(c):
        c.settimeout(3)
        try:
            if mode=='echo':
                d=c.recv(100); c.sendall(b'pong'); 
                while c.recv(100): pass
            elif mode=='first':
                c.sendall(b'bye'); time.sleep(0.1)
            elif mode=='reset':
                c.recv(100); c.sendall(b'pong'); time.sleep(0.1); rst(c)
        except OSError: pass
        c.close()
    return f
def pt_cli(mode):
    def f(p):
        c=conn(p)
        if mode=='cfirst':
            c.sendall(b'ping'); time.sleep(0.2); c.close()
        elif mode=='sfirst':
            recv_all(c); c.close()
        elif mode=='half':
            c.sendall(b'ping'); time.sleep(0.2); c.shutdown(socket.SHUT_WR); recv_all(c); c.close()
        elif mode=='creset':
            c.sendall(b'ping'); time.sleep(0.2); rst(c)
        elif mode=='sreset':
            c.sendall(b'ping'); recv_all(c); c.close()
        elif mode=='idle':
            c.sendall(b'ping'); recv_all(c); c.close()
    return f
for name,cm,sm in [('pt_cfirst','cfirst','echo'),('pt_sfirst','sfirst','first'),('pt_half','half','echo'),('pt_creset','creset','echo'),('pt_sreset','sreset','reset'),('pt_to','idle','echo')]:
    CASES[name]=pt_cli(cm); SERVERS[name]=pt_srv(sm)
