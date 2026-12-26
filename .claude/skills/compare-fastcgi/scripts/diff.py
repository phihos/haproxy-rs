#!/usr/bin/env python3
# diff.py <cfg> <cases.py> [lines shown]: client answers, the application's log
# and haproxy's output of both, normalised and compared (see run.py).
import sys, difflib, os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from run import run, norm, D
ns={}; exec(open(sys.argv[2]).read(),ns)
out={}
for w in ('ref','ours'):
    res,app,ha,fe,ap=run(sys.argv[1],w,ns['CASES'])
    text=''.join(f'CASE {n} {g!r}\n' for n,g in res)+'--APP\n'+app+'--HA\n'+ha
    out[w]=norm(text,fe,ap)
    open(f'{D}/{w}.out','w').write(out[w])
d=list(difflib.unified_diff(out['ref'].splitlines(),out['ours'].splitlines(),'ref','ours',lineterm='',n=2))
print('\n'.join(d[:int(sys.argv[3]) if len(sys.argv)>3 else 150])); print(len(d),'diff lines')
