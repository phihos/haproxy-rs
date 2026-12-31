#!/usr/bin/env python3
"""sorted.py REF.out OURS.out [show]: diff.py's two outputs with what goes by timing taken out, so that a count of zero
means equal: the clients' answers in order, what each connection of the application got as a multiset (which connection
a request takes, and how the lines of several interleave, differ from run to run) and haproxy's lines sorted, without
times. Lines which only the reference's and ours path make differ (start-up notices) are still counted."""
import sys,re,collections
def load(p):
    t=open(p,errors='replace').read()
    cases,rest=t.split('--APP\n',1); app,ha=rest.split('--HA\n',1)
    conns={}
    for l in app.splitlines():
        m=re.match(r'conn (\d+) (.*)',l)
        if m: conns.setdefault(int(m[1]),[]).append(m[2])
    ha=sorted(re.sub(r'\d+/\d+/\d+/\d+/\d+( )|\d+/\d+/\d+/\d+/\d+ ', 'T ', l) for l in ha.splitlines())
    ha=[re.sub(r'\b\d+/\d+/\d+/\d+/\d+\b','CONNS',l) for l in ha]
    return cases.splitlines(), collections.Counter('|'.join(v) for v in conns.values()), collections.Counter(x for v in conns.values() for x in v), ha
a,b=load(sys.argv[1]),load(sys.argv[2])
import difflib
def cnt(x,y): return sum(((x-y)+(y-x)).values())
d=[l for l in difflib.unified_diff(a[0],b[0],lineterm='',n=0) if l[:1] in '+-' and l[:3] not in ('+++','---')]
print('cases differ',len(d),' app conns differ',cnt(a[1],b[1]),' app lines',cnt(a[2],b[2]),' ha',cnt(collections.Counter(a[3]),collections.Counter(b[3])))
if len(sys.argv)>3:
    for l in d[:12]: print(l[:400])
    for k,v in ((a[2]-b[2])).most_common(8): print('ref only',v,k[:200])
    for k,v in ((b[2]-a[2])).most_common(8): print('ours only',v,k[:200])
    x=collections.Counter(a[3]);y=collections.Counter(b[3])
    for k in list(x-y)[:6]: print('ref ha',k[:300])
    for k in list(y-x)[:6]: print('our ha',k[:300])
