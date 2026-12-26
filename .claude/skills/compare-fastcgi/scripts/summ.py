#!/usr/bin/env python3
# summ.py <ref.out|ours.out>: the requests each connection of the application got.
import sys,re
conns={}
for l in open(sys.argv[1]).read().split('--APP\n')[1].split('--HA')[0].splitlines():
    m=re.match(r"conn (\d+) (open|abort.*|end .*|param \d+ QUERY_STRING b'(.*)'|rec v=1 t=9.*)",l)
    if not m: continue
    c=int(m[1]); w=m[2]
    if w.startswith('param'): w='id%s:%s'%(w.split()[1],m[3])
    elif w.startswith('rec'): w='get-values'
    elif w=='open': continue
    else: w=w.split()[0]
    conns.setdefault(c,[]).append(w)
for c in sorted(conns): print(c,' '.join(conns[c]))
