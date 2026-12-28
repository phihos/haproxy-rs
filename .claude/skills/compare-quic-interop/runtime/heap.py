#!/usr/bin/env python3
"""Whose the heap is at the peak of a massif file: bytes by the first three frames which are not the allocator's.

    heap.py MASSIF_FILE [N]

Massif works under haproxy with `chroot /` in `global` (without it "can not open xtree output file"), on a binary with
symbols (`CARGO_PROFILE_QUICK_DEBUG=1 CARGO_PROFILE_QUICK_STRIP=none`). Run the same load with 1 and with N of a
thing and subtract: what one costs. Wait long enough after the start (`WARM=20` of never.py), or the peer's first
handshake is over before the symbols are read."""
import sys,re,collections
txt=open(sys.argv[1]).read()
snaps=txt.split('#-----------\nsnapshot=')
best=None
for s in snaps[1:]:
    if 'heap_tree=empty' in s: continue
    h=int(re.search(r'mem_heap_B=(\d+)',s)[1])
    if not best or h>best[0]: best=(h,s)
print('heap',best[0])
lines=best[1].split('heap_tree=')[1].split('\n')[1:]
# tree: depth by leading spaces
stack=[]; out=collections.Counter()
nodes=[]
for l in lines:
    m=re.match(r'( *)n(\d+): (\d+) (.*)',l)
    if not m: continue
    nodes.append((len(m[1]),int(m[2]),int(m[3]),m[4]))
def short(n):
    n=re.sub(r'0x[0-9A-F]+: ','',n); n=re.sub(r' \(.*\)$','',n)
    return re.sub(r'hap_quic::|hap_proxy::|hap_http::|alloc::|core::|collections::|hap_net::','',n)[:110]
# leaves, with the path
path=[]
for i,(d,n,b,name) in enumerate(nodes):
    path=path[:d]+[short(name)]
    if n==0 and d>0:
        frames=[p for p in path[1:] if not re.search(r'UnknownInlinedFun|malloc|realloc|^<?alloc|raw_vec|RawVec|finish_grow|try_allocate|try_reserve|reserve|__r(u)?st|with_capacity|Global|grow|box_new|boxed::|Box<|extend_from|spec_from|to_vec|::from$|::clone$',p)]
        out[' < '.join(frames[:3])]+=b
for k,v in out.most_common(int(sys.argv[2]) if len(sys.argv)>2 else 30): print(f'{v:10d}  {k[:300]}')
