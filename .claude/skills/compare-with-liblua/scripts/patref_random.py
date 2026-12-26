"""Random Patref calls on a map, a list and an address map: patref_random.py <ref> <ours> <seed> <dir>

Binaries by absolute path. A seed is one run; `differ 0` is the aim."""
import random,subprocess,sys,time,os,re
seed=int(sys.argv[3]); random.seed(seed); D=f'{sys.argv[4]}/pr{seed}'; os.makedirs(D,exist_ok=True); os.chdir(D)
open('m.map','w').write('a 1\nb 2\na 3\nc 4\n'); open('l.lst','w').write('a\nb\na\n'); open('i.map','w').write('10.0.0.0/8 x\n10.0.0.0/8 z\n192.168.1.1 y\n')
K={'m':['a','b','c','d','e',''],'l':['a','b','c','d'],'i':['10.0.0.0/8','10.0.0.1','192.168.1.1','::1','junk','10.0.0.0/255.0.0.0']}
L=[]
for f in 'mli':
    for o in '12': L.append(f'local {f}{o} = core.get_patref("{ {"m":"m.map","l":"l.lst","i":"i.map"}[f]}")')
def q(s): return '"'+s+'"'
for n in range(500):
    f=random.choice('mmli'); r=f+random.choice('12'); k=q(random.choice(K[f])); v=q(random.choice(['1','x','','long value'])); o=random.random()
    if o<.09: e=f'{r}:prepare()'
    elif o<.17: e=f'{r}:commit()'
    elif o<.23: e=f'{r}:giveup()'
    elif o<.25: e=f'{r}:purge()'
    elif o<.40: e=f'{r}:add({k})' if f=='l' else f'{r}:add({k},{v})'
    elif o<.52: e=f'{r}:del({k})'
    elif o<.70: e=f'{r}:set({k},{v}{random.choice(["",",true",",false"])})'
    elif o<.78 and f=='m': e=f'{r}:add_bulk({{{random.choice("xyz")}={v}}})'
    elif o<.9: e=f'{r}[{k}]'
    else: e=f'core.concat and dump({r})'
    L.append(f'p({n}, pcall(function() return {e} end))')
src='''local function p(n, ...) local t={...}; local s=tostring(n); for i=1,select("#",...) do s=s.." "..tostring(t[i]) end; io.write(s.."\\n") end
local function dump(r) local any=false; local s=""; if r["a"]==nil and r["b"]==nil and r["c"]==nil and r["10.0.0.0/8"]==nil then return "skip" end
 for k,v in pairs(r) do s=s..k.."="..tostring(v)..";" end return s end
core.register_task(function()
'''+'\n'.join('do end '+l for l in L)+'\nio.write("END\\n") io.flush() end)\n'
src=src.replace('do end local','local')
open('t.lua','w').write(src)
open('c.cfg','w').write('''global
 lua-load t.lua
defaults
 mode http
 timeout client 1s
 timeout server 1s
 timeout connect 1s
frontend f
 bind /%s/f.sock
 http-request deny if { hdr(a),map(m.map) -m found } { hdr(a),map_ip(i.map) -m found } { hdr(a) -f l.lst }
'''%D.strip('/'))
o=[]; p0=None
for b in sys.argv[1:3]:
    with open('o','w') as f: p=subprocess.Popen([b,'-f','c.cfg'],stdout=f,stderr=subprocess.STDOUT)
    for _ in range(100):
        time.sleep(.05)
        if 'END\n' in open('o').read() or p.poll() is not None: break
    if not o: p0=p.poll()
    p.kill(); p.wait(); o.append(re.sub(r'\(\d+\)','',open('o').read()).split('\n'))
x=[(a,b) for a,b in zip(*o) if a!=b and 'path to' not in a and 'version' not in a and 'main()' not in a]
print('seed',seed,len(o[0]),len(o[1]),'END' in o[0],'differ',len(x),x[:3], sum('attempt' in l for l in o[0]))
# The point: the reference's task made all its calls.
import json
print('SAMPLE '+json.dumps({'cases':[seed],'reached':[seed] if 'END' in o[0] else [],'differ':[seed] if x or len(o[0])!=len(o[1]) else [],'crashed':[seed] if (p0 or 0)<0 else []}))
