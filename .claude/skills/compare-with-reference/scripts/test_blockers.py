#!/usr/bin/env python3
"""What stops the reference tests that do not pass yet: their configurations are started with our binary, and the alerts
counted. Second column: the tests which stop at nothing else. Then the tests whose configurations start.

    cargo build && python3 -B .claude/skills/compare-with-reference/scripts/test_blockers.py [name-part]
"""
import collections
import concurrent.futures as cf
import glob
import os
import re
import subprocess
import sys
import tempfile

T = '/home/user/upstream/ref/'
O = os.path.abspath('target/debug/haproxy')
passing=set(open('port/parity/passing.txt').read().split())
def confs(s):
    for m in re.finditer(r'haproxy\s+\w+[^\n{]*-conf(?:-OK)?\s*\{',s):
        d,i=1,m.end()
        while d and i<len(s): d+={'{':1,'}':-1}.get(s[i],0); i+=1
        yield s[m.end():i-1]
def one(f):
    n=f[len(T):]; out=set()
    if n in passing: return n,None
    s=open(f,errors='replace').read()
    for k,c in enumerate(confs(s)):
        p=[21000]
        def port(m): p[0]+=1; return '127.0.0.1:%d'%p[0]
        c=re.sub(r'fd@\$\{\w+\}',port,c); c=re.sub(r'\$\{\w+_sock\}|\$\{\w+_addr\}:\$\{\w+_port\}',port,c); c=c.replace('${testdir}',os.path.dirname(f)).replace('${tmpdir}','/tmp')
        with tempfile.NamedTemporaryFile('w',suffix='.cfg') as t:
            t.write(""+c); t.flush()
            r=subprocess.run([O,'-c','-f',t.name],capture_output=True,text=True,timeout=10,cwd=os.path.dirname(f))
            a=[l for l in r.stderr.splitlines() if 'ALERT' in l and 'Fatal' not in l and 'Error(s)' not in l]
            if not r.returncode:
                try: r=subprocess.run(['timeout','1',O,'-f',t.name],capture_output=True,text=True,cwd=os.path.dirname(f)); a=[l for l in r.stderr.splitlines() if 'ALERT' in l]
                except Exception: pass
            for l in a:
                l=re.sub(r'\[ALERT\]\s+\(\d+\) : ','',l); l=re.sub(r"(config : )?(parsing )?\[[^\]]*\]\s*:?",'',l); l=re.sub(r"(proxy|listen|frontend|backend|server|line) '[^']*'",r"\1 _",l); l=re.sub(r'\d+','N',l)
                out.add(l.strip()[:130])
    return n,out
fs = [f for f in glob.glob(T + 'reg-tests/**/*.vtc', recursive=True) if not sys.argv[1:] or sys.argv[1] in f]
c=collections.Counter(); free=[]; sole=collections.Counter()
with cf.ThreadPoolExecutor(2) as ex:
    for n,o in ex.map(one,fs):
        if o is None: continue
        if not o: free.append(n)
        for x in o: c[x]+=1
        if len(o)==1: sole[next(iter(o))]+=1
print(len(fs),'tests',len(free),'start and fail otherwise')
for x,k in c.most_common(40): print(k,sole[x],x)
print('\nstart, but fail:', *sorted(free))
