#!/usr/bin/env python3
"""Which TRACE_ calls of the QUIC, mux and HTTP/3 sources have no line in our trace modules, by level and function.

    trace_coverage.py REFERENCE_DIR [--calls]

It reads the line numbers which crates/hap-proxy/src/trace/quic/ names, so it errs on the side of "covered"."""
import re,glob,collections,sys,os
R=sys.argv[1].rstrip('/')+'/src/'
H=os.path.join(os.path.dirname(os.path.abspath(__file__)),'../../../../crates/hap-proxy/src/trace/quic/')
cited=collections.defaultdict(set)
pre={'transport':None,'h3':'h3.c','qcm':'mux_quic.c'}
for f in glob.glob(H+'*.rs'):
    s=open(f).read(); name=f.split('/')[-1][:-3]
    for m in re.finditer(r'src/([a-z0-9_]+\.c):(\d+)',s): cited[m[1]].add(int(m[2]))
    default=pre.get(name)
    if default:
        for m in re.finditer(r'(?:fun!|at!)\(([^;]*?)\)',s,re.S):
            for n in re.findall(r'\b(\d{2,4})\b',m[1]): cited[default].add(int(n))
        for m in re.finditer(r'(?:STATE|PROTO|USER|ERROR|DEVELOPER|DATA), [^,]+, "?(\d{2,4})"?, ',s): cited[default].add(int(m[1]))
        for m in re.finditer(r'(?:=|,) "[a-z0-9_]+", [^,]+, "(\d+)", "(\d+)"',s): cited[default].update((int(m[1]),int(m[2])))
calls=[]
for src,files in (('qcm',['mux_quic.c']),('h3',['h3.c']),('quic',sorted(x.split('/')[-1] for x in glob.glob(R+'quic_*.c')+[R+'xprt_quic.c']))):
    miss=collections.defaultdict(collections.Counter); tot=collections.Counter(); got=collections.Counter()
    for f in files:
        lines=open(R+f).read().split('\n')
        fn='?'
        for i,l in enumerate(lines,1):
            m=re.match(r'^(?:static )?(?:inline )?[A-Za-z_].*?\b([a-z_0-9]+)\(',l)
            if m and not l.rstrip().endswith(';'): fn=m[1]
            m=re.search(r'\bTRACE_(ERROR|USER|PROTO|STATE|DATA|DEVEL|PRINTF|POINT|ENTER|LEAVE)\b(?!_)\(?',l)
            if not m or l.lstrip().startswith(('#','*','/*')) or f=='quic_trace.c': continue
            k=m[1]
            if k=='PRINTF': k='ERROR' if 'ERROR' in l else 'USER' if 'USER' in l else 'PROTO' if 'PROTO' in l else 'STATE' if 'STATE' in l else 'DEVEL'
            c='eu' if k in('ERROR','USER') else 'ps' if k in('PROTO','STATE') else 'dev'
            tot[c]+=1
            if i in cited[f] : got[c]+=1
            else: miss[c][fn]+=1; calls.append((c,f,i,fn,l.strip()))
    if '--calls' in sys.argv: continue
    print('==',src,'total',dict(tot),'covered',dict(got))
    for c in ('eu','ps','dev'):
        print(' ',c,sum(miss[c].values()),' '.join(f'{k}:{v}' for k,v in sorted(miss[c].items())))
# The calls of level error and user which can happen in ours and have no line, and those which nobody has
# decided about. trace_settled.txt says of the others why they cannot.
if '--calls' in sys.argv:
    settled={}
    for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'trace_settled.txt')):
        if l.startswith('#'): continue
        at,fn,verdict,why=l.rstrip('\n').split(' ',3)
        f,line=at.split(':'); settled[f,int(line)]=(fn,verdict,why)
    for c,f,i,fn,text in calls:
        if c!='eu': continue
        # A moved line of the reference shows as unsettled, by its function.
        known=settled.get((f,i))
        if known and known[0]!=fn: known=None
        if not known: print(f'{f}:{i} {fn} UNSETTLED | {text[:150]}')
        elif known[1]=='left': print(f'{f}:{i} {fn} left: {known[2]}')
