#!/usr/bin/env python3
"""Inclusive instructions per request of one or two pairs of dumps which `KEEP=prefix qcg.py` left, side by side.

    inclusive.py PREFIX [PREFIX2] [LINES] [N=2000]
Says which call tree a change moved, which the totals by crate of qcg.py do not."""
import os, re, sys, subprocess
def read(p):
    out=subprocess.run(['callgrind_annotate','--inclusive=yes','--threshold=100',p],capture_output=True,text=True).stdout
    d={}
    for l in out.split('\n'):
        m=re.match(r'\s*([\d,]+) \([ \d.]+%\)\s+(.*)',l)
        if m and '=>' not in m.group(2):
            name=re.sub(r'^\S*?:(?!:)','',m.group(2)).split(' [')[0]
            d[name]=max(d.get(name,0),int(m.group(1).replace(',','')))
    return d
def per(pref,n=int(os.environ.get('N','2000'))):
    a,b=read(pref+'.low'),read(pref+'.high'); return {k:(b[k]-a.get(k,0))/n for k in b}
A=per(sys.argv[1])
B=per(sys.argv[2]) if len(sys.argv)>2 else None
keys=sorted(set(A)|set(B or {}),key=lambda k:-max(A.get(k,0),(B or {}).get(k,0)))
for k in keys[:int(sys.argv[3]) if len(sys.argv)>3 else 70]:
    print(f"{A.get(k,0):8.0f} {B.get(k,0) if B else 0:8.0f} {k[:170]}")
