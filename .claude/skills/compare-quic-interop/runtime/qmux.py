# A QMux peer for scripts (HTTP/3 over TCP, `proto qmux`): records, frames and
# QPACK literals to say anything with, right or wrong, and to read what comes
# back. `from qmux import *`, then for a request:
#   s.sendall(tp() + rec(CONTROL) + rec(stream(0, request(), True)))
#   show(recv_all(s)[0])
import socket, ssl, time, struct, subprocess, os, signal
TPT=0x3f5153300d0a0d0a
def vi(v):
    if v < 64: return bytes([v])
    if v < 16384: return struct.pack('>H', v | 0x4000)
    if v < 1<<30: return struct.pack('>I', v | 0x80000000)
    return struct.pack('>Q', v | 0xC000000000000000)
def dv(b, p):
    n = 1 << (b[p] >> 6)
    v = b[p] & 0x3f
    for i in range(1, n): v = v << 8 | b[p+i]
    return v, p+n
def rec(payload, size=None): return (vi(len(payload)) if size is None else size) + payload
def tp(params=None, raw=None):
    if raw is None:
        if params is None: params = {1:30000, 4:1<<20, 5:1<<18, 6:1<<18, 7:1<<18, 8:100, 9:3}
        raw = b''.join(vi(k)+vi(len(vi(v)))+vi(v) for k,v in params.items())
    return rec(vi(TPT)+vi(len(raw))+raw)
def stream(id, data, fin=False, off=None, length=True):
    t = 8 | (1 if fin else 0) | (2 if length else 0) | (4 if off is not None else 0)
    return vi(t)+vi(id)+(vi(off) if off is not None else b'')+(vi(len(data)) if length else b'')+data
def h3frame(t, p): return vi(t)+vi(len(p))+p
def lit(name, value):
    def s(x, bits, first):
        m=(1<<bits)-1
        if len(x)<m: return bytes([first|len(x)])+x
        out=[first|m]; n=len(x)-m
        while n>=128: out.append(n%128+128); n//=128
        out.append(n); return bytes(out)+x
    return s(name,3,0x20)+s(value,7,0)
def request(method=b'GET', path=b'/', authority=b'localhost', extra=()):
    h=b'\0\0'
    h+=lit(b':method',method)+lit(b':scheme',b'https')+lit(b':authority',authority)+lit(b':path',path)
    for n,v in extra: h+=lit(n,v)
    return h3frame(1,h)
CONTROL = stream(2, b'\0'+h3frame(4,b''))
def names(t):
    return {0:'PADDING',4:'RESET_STREAM',5:'STOP_SENDING',0x10:'MAX_DATA',0x11:'MAX_STREAM_DATA',0x12:'MAX_STREAMS_BIDI',0x13:'MAX_STREAMS_UNI',0x14:'DATA_BLOCKED',0x15:'STREAM_DATA_BLOCKED',0x16:'STREAMS_BLOCKED_BIDI',0x17:'STREAMS_BLOCKED_UNI',0x1c:'CONNECTION_CLOSE',0x1d:'CONNECTION_CLOSE_APP'}.get(t,hex(t))
def frames(p):
    out=[];i=0
    while i<len(p):
        t,i=dv(p,i)
        if t==TPT:
            l,i=dv(p,i); raw=p[i:i+l]; i+=l
            out.append(('TP',l,raw.hex())); continue
        if 8<=t<=15:
            sid,i=dv(p,i); off=0
            if t&4: off,i=dv(p,i)
            if t&2: l,i=dv(p,i)
            else: l=len(p)-i
            d=p[i:i+l]; i+=l
            out.append(('STREAM%x'%t,sid,off,l,d[:200])); continue
        n={4:3,5:2,0x10:1,0x11:2,0x12:1,0x13:1,0x14:1,0x15:2,0x16:1,0x17:1}
        if t in n:
            v=[]
            for _ in range(n[t]):
                x,i=dv(p,i); v.append(x)
            out.append((names(t),)+tuple(v)); continue
        if t in (0x1c,0x1d):
            c,i=dv(p,i)
            if t==0x1c: _,i=dv(p,i)
            l,i=dv(p,i); out.append((names(t),c,p[i:i+l])); i+=l; continue
        out.append(('?',hex(t),p[i:])); break
    return out
def records(buf):
    """-> [(lenbytes, payload)], rest"""
    out=[];i=0
    while i<len(buf):
        n=1<<(buf[i]>>6)
        if i+n>len(buf): break
        l,j=dv(buf,i)
        if j+l>len(buf): break
        out.append((n,buf[j:j+l])); i=j+l
    return out, buf[i:]
def recv_all(s, t=1.0, stop=None):
    s.settimeout(t); buf=b''; end='open'
    deadline=time.time()+t
    while True:
        try:
            d=s.recv(65536)
            if not d: end='eof'; break
            buf+=d
        except socket.timeout: break
        except ssl.SSLError as e: end='sslerr %s'%e; break
        except OSError as e: end='reset'; break
        if stop and stop(buf): break
    return buf,end
def show(buf, t=None):
    r,rest=records(buf)
    for n,p in r: print('  rec', n, len(p), frames(p))
    if rest: print('  rest', rest[:50].hex())
    if t: print('  end', t)
def connect(port):
    s = socket.create_connection(('127.0.0.1', port), 2)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s
