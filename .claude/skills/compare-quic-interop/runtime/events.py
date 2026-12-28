#!/usr/bin/env python3
"""Another event than instructions per request, of the dumps `KEEP=PREFIX qcg.py` left: total and by function.

    VALGRIND_OPTS=--cache-sim=yes KEEP=PREFIX qcg.py BIN 2000
    events.py PREFIX 2000 [EVENT=I1mr [TOP]]"""
import collections,re,sys
def parse(path,ev):
    names={}; own=collections.Counter(); cur=None; col=None; skip=False
    def nm(s):
        m=re.match(r'\((\d+)\)\s*(.*)',s)
        if m:
            if m[2]: names[m[1]]=m[2]
            return names.get(m[1],m[1])
        return s
    for line in open(path):
        if line.startswith('events:'): col=line.split()[1:].index(ev)+1
        elif line.startswith('fn='): cur=nm(line[3:].rstrip('\n'))
        elif line.startswith('cfn='): nm(line[4:].rstrip('\n'))
        elif line.startswith('calls='): skip=True
        elif line[:1].isdigit() or line[:1] in '+-*':
            if skip: skip=False; continue
            p=line.split()
            if len(p)>col: own[cur]+=int(p[col])
    return own
pre,N=sys.argv[1],int(sys.argv[2]); ev=sys.argv[3] if len(sys.argv)>3 else 'I1mr'
a=parse(pre+'.low',ev); b=parse(pre+'.high',ev); b.subtract(a)
print(ev,'per request', sum(b.values())/N)
for f,k in b.most_common(int(sys.argv[4]) if len(sys.argv)>4 else 25):
    print(f"{k/N:8.1f}  {re.sub(r'hap_quic::|hap_proxy::|hap_http::|alloc::|core::|collections::','',f)[:170]}")
