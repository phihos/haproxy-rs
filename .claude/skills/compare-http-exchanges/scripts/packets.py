#!/usr/bin/env python3
"""Segments and time of requests on one kept connection, with Nagle on as clients have it.

  packets.py PORT     a proxy at 127.0.0.1:PORT whose server answers 200 with a body ending `ok`

For GET, a POST in one write and in two, an upload in writes of 100 bytes and one of 1 MB: segments per request
in each direction (TCP_INFO of the client's socket) and the time. An acknowledgement the proxy holds back
shows as a segment less; one it should give and does not, as 40 ms in `post2` and `upload`."""
import socket,struct,time,sys,statistics
PORT=int(sys.argv[1])
def segs(c):
    i=c.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,192)
    return struct.unpack_from('II',i,136)  # out, in
def answer(c):
    buf=b''
    while b'\r\n\r\n' not in buf or not buf.endswith(b'ok'):
        d=c.recv(65536)
        assert d, buf
        buf+=d
def post(n): return b'POST / HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\n\r\n'%n
kinds={'get':[b'GET / HTTP/1.1\r\nhost: a\r\n\r\n'],
 'post1':[post(100)+b'a'*100],
 'post2':[post(100),b'a'*100],
 'upload':[post(20000)]+[b'a'*100]*200,
 'big':[post(1000000)+b'a'*1000000]}
for name,parts in kinds.items():
    c=socket.create_connection(('127.0.0.1',PORT)); c.settimeout(5)
    n={'upload':20,'big':20}.get(name,200)
    for _ in range(3): 
        for p in parts: c.sendall(p)
        answer(c)
    time.sleep(0.1); o,i=segs(c); times=[]
    for _ in range(n):
        t=time.perf_counter()
        for p in parts: c.sendall(p)
        answer(c)
        times.append(time.perf_counter()-t)
    time.sleep(0.1); o2,i2=segs(c)
    times.sort()
    print('%-7s client->proxy %6.2f proxy->client %6.2f  ms p50 %7.3f p99 %7.3f'%(name,(o2-o)/n,(i2-i)/n,times[n//2]*1e3,times[int(n*.99)]*1e3))
    c.close()
