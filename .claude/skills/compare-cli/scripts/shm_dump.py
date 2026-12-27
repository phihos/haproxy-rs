# Prints a shm-stats-file: header, slots and the counters of each object.
#   python3 -B shm_dump.py FILE
import sys,struct
d=open(sys.argv[1],'rb').read()
n=lambda o,f: struct.unpack_from('<'+f,d,o)[0] if o+struct.calcsize(f)<=len(d) else None
print('len',len(d),'ver',d[0],d[1],'objects',n(536,'i'),'slots_total',n(540,'i'))
print('pre',d[16:24].hex(),'slot0',n(24,'i'),n(28,'I')!=0,'slot1',n(32,'i'),n(36,'I')!=0,'slot2',n(40,'i'),n(44,'I')!=0)
for k in range(min(n(536,'i') or 0,60)):
    b=672+k*560
    if b+560>len(d): break
    g=d[b:b+128].split(b'\0')[0].decode(errors='replace')
    tg,ty,users=n(b+128,'H'),d[b+130],n(b+136,'Q')
    nz={}
    for o in range(0,352 if ty==0 else 328,8):
        v=n(b+144+o,'Q')
        if o in (136,184,196): continue
        if o==144: v=v>>32 and 'lsc' if v else 0
        if ty==1 and o==320: v=(v&0xffffffff) and 'last_sess'
        if ty==0 and o==320: pass
        if o==144: v=None
        if v: nz[o]=v
    ra=[o for o in ((136,184,196) if ty==0 else (136,)) if n(b+144+o+4,'I') or n(b+144+o+8,'I')]
    print(k,g,'tg',tg,'type',ty,'users',users,nz,'rates',ra,'lsc',n(b+144+148,'I')!=0)
