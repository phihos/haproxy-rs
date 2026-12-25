"""Random patterns, operators and pattern files of ACLs through -c of both proxies: acl_random.py REFERENCE OURS SEED CASES, in a directory of its own."""
import random,subprocess,sys,re
random.seed(int(sys.argv[3])); n=ok=bad=0; seen=set()
KW=['hdr_cnt(a)','req.len','int(3)','url_len','path_len','status','req_ssl_ver','req.ssl_ver','dst_port','path','path_beg','src','hdr_ip(a)','nbsrv','ssl_fc','method','req.body_size','bool(1)','path_reg','hdr(a) -m len','path -m int','ssl_fc_protocol','http_auth_group(u)','base_sub','always_true','req_ssl_ver -m int','req_ssl_ver -m str']
A=['gt','ge','lt','le','eq','ne','3','3.1','-1',':5','5:','1:2','2:1','1-2','x','1.2.3.4','::1','1.2.3.4/33','GET','true','--','-i','-u 5','-m end','-n','9223372036854775807','9223372036854775808','-9223372036854775808','+4','0x3',' ','"a b"','[a','on','a.b.c']
while n<int(sys.argv[4]):
    n+=1; body=' '.join([random.choice(KW)]+[random.choice(A) for _ in range(random.randint(0,4))])
    file=random.random()<.2
    if file:
        open(f'f{sys.argv[3]}','w').write('\n'.join(random.choice(A) for _ in range(3))+'\n'); body=random.choice(KW)+f' -f f{sys.argv[3]} '+random.choice(['']+A)
    c=f'c{sys.argv[3]}.cfg'; open(c,'w').write(f'userlist u\n user a insecure-password b\nlisten l\n bind :8001\n mode http\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n acl t {body}\n http-request deny if t\n')
    r=[]
    for b in sys.argv[1:3]:
        q=subprocess.run([b,'-c','-f',c],capture_output=True,timeout=10); r.append((q.returncode,re.sub(rb'\(\d+\)|path to exec.*',b'',q.stderr)))
    ok+=r[0][0]==0
    if r[0]!=r[1]:
        bad+=1
        if bad<=5: print(body,*[x[1].decode(errors='replace').splitlines()[-5:-1] or x for x in r],sep='\n   ')
print('cases',n,'accepted',ok,'different',bad)
