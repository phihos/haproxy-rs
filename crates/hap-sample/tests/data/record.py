#!/usr/bin/env python3
"""Records what the reference haproxy says about sample expressions, ACLs and
log-format strings, for tests/reference.rs.

    python3 -I record.py [--ref BINARY] [--out DIR] [--seed N] [--random N] [--fuzz N]

Without options it rewrites the files next to this script. For a larger random
comparison, write elsewhere and replay with HAP_SAMPLE_RECORDS=DIR:

    python3 -I record.py --out /tmp/rec --seed 7 --random 3000 --fuzz 2500
    HAP_SAMPLE_RECORDS=/tmp/rec cargo test -p hap-sample --test reference -- --nocapture

Fields are separated by the byte 0x1e, words of an ACL by 0x1f.
"""
import argparse, concurrent.futures, os, random, re, socket, subprocess, tempfile, time

F = '\x1e'
W = '\x1f'
URI = '/dir/p%20;v?a=12&B=x&b=&c=1;d&a=3'
HEADERS = ['Host: h.example:81', 'X-List: a, b,"c,d" ,e', 'X-List: f', 'X-List:  ',
           'X-Ip: nope, 1.2.3.4:80, [::1], 5.6.7.8x, 2001:db8::1', 'X-Num: -42abc',
           'Authorization: Basic dXNlcjpwYXNz', 'X-Tok: bearer   tk']
FILES = {
    'map.txt': 'foo FOO-value\nbar  bar value  \n# c\nfoob beg\n',
    'mapr.txt': '^(foo)([0-9]+)$ \\2-\\1\n',
    'mapi.txt': '1:3 low\n4:8 mid\n',
    'mapip.txt': '10.0.0.0/8 ten\n10.1.0.0/16 tenone\n',
    'mapv.txt': 'foo 42\n',
    'mapa.txt': 'foo 9.8.7.6\n',
}
DEFAULTS = ['global', ' nbthread 1', ' setenv FOO "set by setenv"', 'defaults', ' mode http', ' timeout client 5s',
            ' timeout server 5s', ' timeout connect 5s', 'frontend fe']


# (request target, Host header or nothing)
TARGETS = [
    ('http://01.2.3.4:81/x', ''), ('http://1.2.3.4:99999/', ''), ('http://1.2.3.4:81x/', ''),
    ('HTTP://u@1.2.3.4/', ''), ('http://1.2.3.4', ''), ('https://1.2.3.4/a?b', ''),
    ('https://10.0.0.1:8443', ''), ('http://[::1]:80/', ''), ('http://localhost/', ''),
    ('ftp://1.2.3.4/', ''), ('http://1.2.3/', ''), ('http://1.2.3.4.5/', ''), ('http://256.1.1.1/', ''),
    ('http://1.2.3.4:/', ''), ('http://1.2.3.4?q', ''), ('http://007.008.009.010:0/', ''),
    ('/plain/path?x', ''), ('/é/ü?é', ''), ('/é', 'é.example'), ('/a', 'hôte'), ('/\x7f\x80', 'h'),
]


def quote(word):
    return "'" + word.replace("'", "'\\''") + "'"


class Reference:
    def __init__(self, binary, work):
        self.binary, self.work = binary, work
        self.env = {'PATH': '/usr/bin:/bin', 'TZ': 'UTC'}
        for name, text in FILES.items():
            with open(os.path.join(work, name), 'w') as f:
                f.write(text)
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        self.port = s.getsockname()[1]
        s.close()

    def refusal(self, index, lines):
        """The first alert of `-c` without its prefix, or OK."""
        path = os.path.join(self.work, f'c{index}.cfg')
        with open(path, 'w') as f:
            f.write('\n'.join(DEFAULTS + [' bind :1'] + lines) + '\n')
        p = subprocess.run([self.binary, '-c', '-f', path], capture_output=True, env=self.env, cwd=self.work)
        os.unlink(path)
        for line in p.stderr.decode('utf8', 'replace').split('\n'):
            if 'ALERT' not in line or 'Error(s) found' in line or 'Fatal' in line:
                continue
            found = re.search(r"(?:rule : |parsing ACL 'x' : )(.*)$", line)
            return (found.group(1) if found else line.split(' : ', 1)[1]).replace('\0', ' ')
        return 'OK'

    def answer(self, lines, value_headers):
        """Starts the proxy, sends one request and returns the r<N> headers."""
        path = os.path.join(self.work, 'run.cfg')
        with open(path, 'w') as f:
            f.write('\n'.join(DEFAULTS + [f' bind 127.0.0.1:{self.port} name lst'] + lines) + '\n')
        p = subprocess.Popen([self.binary, '-db', '-f', path], stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, env=self.env, cwd=self.work)
        try:
            for _ in range(300):
                try:
                    s = socket.create_connection(('127.0.0.1', self.port), timeout=5)
                    break
                except OSError:
                    if p.poll() is not None:
                        raise SystemExit(p.stderr.read().decode('utf8', 'replace')[:3000])
                    time.sleep(0.02)
            uri, headers = value_headers
            s.sendall(('GET %s HTTP/1.1\r\n' % uri + ''.join(h + '\r\n' for h in headers) + '\r\n').encode())
            data = b''
            while b'\r\n\r\n' not in data:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
            s.close()
        finally:
            p.kill()
            p.wait()
        if b' 400 ' in data.split(b'\r\n')[0]:
            return None
        if b' 200 ' not in data.split(b'\r\n')[0]:
            raise SystemExit(f'bad answer {data[:300]!r} to {lines[-1][:300]}')
        got = {}
        for line in data.decode('utf8', 'replace').split('\r\n')[1:]:
            found = re.match(r'r(\d+): ?(.*)$', line)
            if found:
                got[int(found.group(1))] = found.group(2)
        return got


def lf_line(case):
    return [' http-request return status 200 hdr a ' + quote(case)]


def acl_line(words):
    return [' acl x ' + ' '.join(quote(w) for w in words)]

LOG_CASES = r"""
%[str(a)]
%[str]
%[str()]
%[str(a,b)]
%[str(a)x]
%[str(a) ]
%[str(a)
%[
%[]
%[foo]
%[str(a),foo]
%[str(a),]
%[str(a),,upper]
%[str(a)upper]
%[str(a),upper x]
%[int]
%[int()]
%[int(a)]
%[int(1x)]
%[int(1,2)]
%[int(1]
%[int(1),add]
%[int(1),add()]
%[int(1),add(x)]
%[int(1),add(txn.x)]
%[int(1),add(1,2)]
%[bool(yes)]
%[bin(123)]
%[bin(zz)]
%[meth(a b)]
%[meth(GET)]
%[ipv4(1.2.3)]
%[ipv4()]
%[ipv6(::g)]
%[str(a),field]
%[str(a),field(0,/)]
%[str(a),field(1)]
%[str(a),field(1,)]
%[str(a),field(x,/)]
%[str(a),field(1,/,x)]
%[str(a),word(0,/)]
%[str(a),param]
%[str(a),param(a,xx)]
%[str(a),param(a,0x41)]
%[str(a),regsub]
%[str(a),regsub(a)]
%[str(a),regsub(a,b,z)]
%[str(a),regsub((,b)]
%[str(a),regsub(,b)]
%[str(a),bytes]
%[str(a),bytes(-1)]
%[str(a),bytes(1,0)]
%[str(a),bytes(x)]
%[str(a),be2dec(.,9)]
%[str(a),be2dec(.,1,2)]
%[str(a),be2hex(.,0)]
%[str(a),be2hex(,0,1)]
%[str(a),be_sort(3)]
%[str(a),has_ctl(zz)]
%[str(a),has_ctl(0x400000000)]
%[str(a),concat]
%[str(a),concat(a,b.c,d)]
%[str(a),concat(a,txn.c,d,e)]
%[str(a),add_item(a)]
%[str(a),add_item(a,)]
%[str(a),add_item(a,,)]
%[str(a),add_item(a,foo)]
%[str(a),strcmp]
%[str(a),strcmp(foo)]
%[str(a),json]
%[str(a),json()]
%[str(a),json(utf16)]
%[str(a),json_query]
%[str(a),json_query()]
%[str(a),json_query($.a,str)]
%[str(a),tr]
%[str(a),tr(a)]
%[str(a),tr(a,)]
%[str(a),tr(-x,a,b)]
%[str(a),tr(a,b,c)]
%[str(a),tr(-d,a,b)]
%[str(a),tr(z-a,b)]
%[str(a),tr([:foo:],b)]
%[str(a),iif]
%[str(a),iif(a,b)]
%[str(a),bool]
%[bool(1),iif(a,b)]
%[bool(1),iif(a)]
%[str(a),ipmask(24)]
%[str(a),ipmask(24,ff::)]
%[str(a),ipmask(x)]
%[str(a),ipmask(24,x)]
%[ipv4(1.2.3.4),field(1,.)]
%[ipv4(1.2.3.4),ipmask(24)]
%[meth(GET),add(1)]
%[meth(GET),ipmask(1)]
%[int(1),sha1]
%[int(1),utime]
%[int(1),utime(%Y,x)]
%[str(a),utime(%Y)]
%[int(1),http_date(1,m)]
%[str(a),url_enc]
%[str(a),url_enc(form)]
%[str(a),url_dec(x)]
%[str(a),language]
%[str(a),set-var]
%[str(a),set-var(txn.a,foo)]
%[str(a),set-var(txn.a,ifexists,iflt,bar)]
%[str(a),unset-var(x)]
%[var]
%[var()]
%[var(txn.)]
%[var(txn.a b)]
%[var(psess.x,def)]
%[date(x)]
%[date(1,h)]
%[rand(a)]
%[env]
%[env()]
%[hdr(a,-11)]
%[req.hdr(a,-11)]
%[req.hdr(a,b)]
%[query(x)]
%[query(with_qm)]
%[res.hdr(a)]
%[status]
%[srv_name]
%[be_name]
%[so_name]
%[acl]
%[acl(foo)]
%[acl(TRUE)]
%[acl(!FALSE,TRUE)]
%[http_first_req(1)]
%[src,ipmask(24),lower]
%[str(a),lower(x)]
%[str(a),lower()]
%[str(a),map]
%[str(a),map(/nonexistent)]
%(a)[str(a)]
%(a:sint)[str(a)]
%(a:foo)[str(a)]
%(a b)[str(a)]
%{+Q}[str(a)]
%{+Q[str(a)]
%{+Q}
%{+Q}%
%
% x
%5
%%
%zz
%o
%{+json}o %[str(a)]
%(x
%(x)
%{a}(x)
%.
a%[str(a)]b%ci c
"""

ACL_CASES = [
    ['src', '10.0.0.0/8', '::1'],
    ['src', 'foo_nonexistent.invalid'],
    ['src', '-n', 'localhost'],
    ['src', '1.2.3.4/33'],
    ['path', '-i', '/a'],
    ['path', '-x', '/a'],
    ['path', '-m', 'foo', '/a'],
    ['path', '-m', 'int', '1'],
    ['path', '-m', 'beg', '-m', 'end', 'a'],
    ['path_beg', '-m', 'end', 'a'],
    ['path', '-f', '/nonexistent'],
    ['path', '-f', 'x', '-m', 'str'],
    ['path', '-u', 'abc', 'a'],
    ['path', '-u', '1', 'a'],
    ['hdr(host)', 'a'],
    ['hdr(host,-12)', 'a'],
    ['hdr(host,x)', 'a'],
    ['hdr_cnt(host)', '1'],
    ['req.hdr_cnt(host)', 'gt', 'x'],
    ['req.hdr_cnt(host)', 'gt', '1'],
    ['req.hdr_cnt(host)', 'eq', '1'],
    ['req.hdr_cnt(host)', '1:0'],
    ['req.hdr_cnt(host)', 'a'],
    ['req.hdr_cnt(host)', '-5'],
    ['req.hdr_cnt(host)', '1:'],
    ['req.hdr_cnt(host)', ':'],
    ['req.hdr_cnt(host)', 'lt', '5.5'],
    ['req.hdr_cnt(host)', 'ge', '1.x'],
    ['foo'],
    ['str(a)', 'a'],
    ['str(a),foo', 'a'],
    ['str(a),lower', 'a'],
    ['int(1),add(1)', '2'],
    ['bin(00)', '-m', 'bin', '0'],
    ['bin(00)', '-m', 'bin', 'zz'],
    ['bin(00)', 'a'],
    ['bin(00)', '-m', 'str', 'a'],
    ['meth(GET)', 'a'],
    ['meth(GET)', '-m', 'str', 'GET'],
    ['method', 'GET'],
    ['method', '-m', 'str', 'GET'],
    ['method', '-m', 'int', '1'],
    ['ipv4(1.2.3.4)', '-m', 'len', '1'],
    ['str(a)', '-m', 'ip', '1.2.3'],
    ['str(a)', '-m', 'found', 'x'],
    ['bool(1)'],
    ['bool(1)', '-m', 'str', '1'],
    ['path,field(1,/)', 'a'],
    ['path_beg,lower', 'a'],
    ['hdr_beg(a),foo', 'a'],
    ['path(x)', 'a'],
    ['urlp(a,b,c)', 'a'],
    ['var(txn.a)', 'a'],
    ['var(txn.a)', '-m', 'str', 'a'],
    ['var', 'a'],
    ['path', '--', '-x'],
    ['always_true'],
    ['res.hdr(a)', '-m', 'found'],
    ['url_reg', '^a'],
    ['http_first_req'],
    ['status', '200'],
    ['path_len', 'lt', 'a'],
    ['path_len', '-i', '5:3'],
    ['src', '-m', 'str', 'a'],
    ['src', '-M', '-f', '/nonexistent'],
]

def value_cases():
    # expressions whose runtime value the reference is asked for
    strs=['', 'a', 'Hello World', 'a,b,,c', '/p/a/b', 'x=1&y=&z&x=2', 'www.Example.COM:8080', '[::1]:80', '::ffff:1.2.3.4', '1.2.3.4', ' -12abc', '9223372036854775807', '99999999999999999999', '{"a":{"b":[1,2.5,"s\\/t",true,null]},"n":1234567890123,"f":1e300}', 'héllo"\\ \t/', 'aGVsbG8=', 'aGVsbG8', 'Sun, 06 Nov 1994 08:49:37 GMT', 'Sunday, 06-Nov-94 08:49:37 GMT', 'fr;q=0.8, en-GB, de;q=1.0', 'a.b.c.', 'deadBEEF', '%41%zz+?a+b', '  pad  ']
    convs=['lower','upper','length','reverse','reverse_dom','hex','base2','base64','ub64enc','b64dec,hex','ub64dec,hex','sha1,hex','crc32','crc32(1)','crc32c','djb2','djb2(1)','sdbm','wt6','xxh3','xxh3(5)','xxh32','xxh32(7)','xxh64','xxh64(9)',
     'field(1,/)','field(2,",")','field(-1,",")','field(-2,",",2)','field(1,",",2)','field(3,",")','word(1,/)','word(2,",")','word(-1,",")','word(2,",",2)','word(-1,/,2)','param(x)','param(y)','param(z)','param(x,0x26)','regsub(l,L)','regsub(l,L,g)','regsub(x*,-,g)',r'regsub("(l+)(o)","\\2\\1",i)','regsub(^a,z,g)','regsub($,!)',
     'bytes(1),hex','bytes(2,3),hex','bytes(100),hex','be2dec(.,2),hex','le2dec(:,3,1)','be2hex(:,2)','be2hex(.,3,1)','be_sort(2),hex','has_ctl','has_ctl(any)','hex2i','host_only','port_only','url_dec,hex','url_dec(1),hex','url_enc','json,hex','json(utf8),hex','json(utf8s),hex','json(utf8ps),hex',
     'json_query($.a.b[0])','json_query($.a.b[1])','json_query($.a.b[2])','json_query($.a.b[3])','json_query($.a.b),hex','json_query($.n)','json_query($.f)','json_query($.n,int)','json_query($.f,int)','json_query($.a),hex','cut_crlf,hex','ltrim(" ha"),hex','rtrim(" do"),hex','tr(a-z,A-Z),hex','tr(-d,[:space:]),hex','tr(-cd,a-z),hex','tr(-c,a-z,_),hex','tr(abc,x),hex','concat(<,txn.v,>),hex','add_item(;,txn.v,end),hex','add_item(;,txn.u,),hex','strcmp(txn.v)','date','language(en;fr;de),hex','language(es,def),hex','add(1)','set-var(txn.q),concat(,txn.q),hex','ipmask(24,ffff::)','bool','not','neg','odd','cpl','and(12)','or(txn.n)','xor(-1)','sub(-9223372036854775808)','mul(1000000000000)','div(0)','div(-1)','mod(7)','htonl,hex','mul(-1),add(-9223372036854775808)']
    cases=[]
    def q(s):
        return "'"+s.replace("'", "'\\''")+"'"
    def arg(s):
        return '"'+s.replace('\\','\\\\').replace('"','\\"')+'"' if "'" not in s else None
    def mk(s):
        # inside an argument list
        out=''
        for ch in s:
            if ch in '\\"\'': out+='\\'+ch
            elif ch=='\t': out+='\\t'
            else: out+=ch
        return '"'+out+'"'
    pre='str(zz),set-var(txn.v),int(5),set-var(txn.n),'
    for i,c in enumerate(convs):
        for j,s in enumerate(strs):
            cases.append(f'%[str({mk(s)}),{c}]')
    for n in ['0','1','-1','42','2147483648','4294967297','-9223372036854775808','1700000000123456']:
        for c in ['hex','base64','bool','neg','add(txn.zz)','htonl,hex','ipmask(16)','utime(%Y-%m-%dT%H:%M:%S_%a%j)','utime("%e|%k|%l|%p|%y|%C|%G|%V|%u|%U|%W|%D|%R|%h|%s",10)','ms_utime(%T.%3N)','us_utime(%F_%T.%6N_%N)','http_date','http_date(0,ms)','http_date(60,us)','mul(3)','sub(5)','crc32','length','json']:
            cases.append(f'%[int({n}),{c}]')
    for e in ['ipv4(10.1.2.3),ipmask(16)','ipv4(10.1.2.3),hex','ipv6(2001:db8::1),ipmask(24,64)','ipv6(::ffff:10.1.2.3),ipmask(8)','ipv6(2001:db8:0:1::1),ipmask(24)','ipv6(::1),hex','ipv4(1.2.3.4),add(1)','ipv4(1.2.3.4),lower','bool(true),add(1)','bool(1),iif(y,n)','bool(0),iif(y,n)','meth(GET)','meth(FOO),lower','meth(PUT),hex','bin(48656c006c6f)','bin(48656c006c6f),upper','bin(48656c006c6f),length','bin(48656c006c6f),hex','bin(0102030405060708090a),be2dec(.,1)','bin(0102030405060708090a),be2dec(.,4,1)','bin(0102030405060708090a),le2dec(.,4)','bin(0900080001),be_sort(1),hex','bin(0d),has_ctl(http)','str(a),map_str(map.txt)','str(FOO),map_str(map.txt,dflt)','str(xfooy),map_sub(map.txt)','str(foobar),map_beg(map.txt)','str(barfoo),map_end(map.txt)','str(foo12),map_regm(mapr.txt)','str(foo12),map_reg(mapr.txt)','str(nomatch),map_regm(mapr.txt,no)','int(5),map_int(mapi.txt)','int(15),map_int(mapi.txt,x)','ipv4(10.1.2.3),map_ip(mapip.txt)','str(10.2.0.1),map_ip(mapip.txt,no)','str(foo),map_str_int(mapv.txt,7)','str(bar),map_str_int(mapv.txt,7)','str(foo),map_str_ip(mapa.txt,1.1.1.1)','str(zzz),map_str_ip(mapa.txt,::1)','str(foobar),map_beg_key(map.txt)',
     'env(FOO)','env(NOPE),hex','env(""),hex','path','pathq','url','query','query(with_qm)','url_param(b)','urlp(b,"?",i)','urlp(c)','urlp_val(a)','url_param','base','baseq','base32','method','req.ver','req.proto_http','http_first_req',
     'req.hdr(x-list)','req.hdr(x-list,1)','req.hdr(x-list,2)','req.hdr(x-list,-3)','req.hdr(x-list,9)','req.fhdr(x-list)','req.fhdr(x-list,-1)','req.hdr_cnt(x-list)','req.fhdr_cnt(x-list)','req.hdr_cnt(nope)','hdr(x-list)','req.hdr_ip(x-ip)','req.hdr_ip(x-ip,1)','req.hdr_ip(x-ip,3)','req.hdr_val(x-num)','req.hdr(nope,1),hex','req.hdr_names,hex','http_auth_type','http_auth_user','http_auth_pass','http_auth_bearer','http_auth_bearer(x-tok)','var(txn.none,dflt)','var(txn.none),hex','so_name','fe_name','nbproc','proc','always_true','always_false','acl(!FALSE,HTTP)','acl(METH_GET)','acl(HTTP_1.1)','acl(HTTP_URL_ABS)','acl(HTTP_URL_SLASH)']:
        cases.append(f'%[{e}]')

    return cases


def random_cases(count):
    def lit(s):
        out=''
        for ch in s:
            if ch in '\\"': out+='\\'+ch
            else: out+=ch
        return '"'+out+'"'
    def rs(alpha,n): return ''.join(random.choice(alpha) for _ in range(random.randint(0,n)))
    A='abAB01 ,./;:=&?"\\{}[]-_%+é\t~#'
    def inp():
        k=random.random()
        if k<0.5: return f'str({lit(rs(A,14))})'
        if k<0.65:
            j=rs(['{','}','[',']',',',':','"a"','"b"','1','-2.5e3','true','false','null',' ','"x\\n"','"\\u0041"','.','e','-','0'],14)
            if random.random()<0.6: j='{"a":'+random.choice(['1','[1,2,{"b":3}]','"s"','{"b":[0,1]}',j,'true','1e99','123456789'])+',"b":'+random.choice(['2',j,'[]'])+'}'
            return f'str({lit(j)})'
        if k<0.75: return 'bin('+''.join(random.choice('0123456789abcdefABCDEF') for _ in range(2*random.randint(0,8)))+')'
        if k<0.85: return f'int({random.choice([0,1,-1,7,255,2**31,2**63-1,-2**63,random.randint(-10**12,10**12)])})'
        if k<0.9: return random.choice(['ipv4(192.168.1.77)','ipv6(2001:db8::a:1)','ipv6(::10.0.0.1)','ipv6(2002:0a01:0203::5)','bool(1)','bool(0)','meth(GET)','meth(PATCH)'])
        return f'str({lit(random.choice(["1.2.3.4","::1","-5","a.example.com:443","Mon, 01 Jan 2024 00:00:00 GMT","x=1&y=2","fr, en;q=0.5","00ff","MTIz","%41+%","[1:2]:3","localhost.","a..b"]))})'
    def i(): return str(random.choice([0,1,2,3,-1,-2,4,8]))
    def sep(): return lit(rs(' ,./;:ab=&',3) or ',')
    def conv():
        c=random.choice(['lower','upper','length','reverse','reverse_dom','hex','base2','base64','ub64enc','b64dec','ub64dec','sha1','crc32','djb2','xxh32','xxh3','field','word','param','regsub','bytes','be2dec','le2dec','be2hex','be_sort','has_ctl','hex2i','host_only','port_only','url_dec','url_enc','json','json_query','cut_crlf','ltrim','rtrim','tr','concat','add_item','strcmp','date','language','add','sub','mul','div','mod','and','or','xor','neg','not','bool','odd','even','cpl','htonl','ipmask','iif','http_date'])
        if c=='field' or c=='word':
            n=random.choice([1,2,3,-1,-2,-3])
            return f'{c}({n},{sep()}' + (f',{random.choice([0,1,2,3])}' if random.random()<0.4 else '')+')'
        if c=='param': return f'param({lit(rs("abxy=",2) or "a")}'+(f',{lit(random.choice("&;,a="))}' if random.random()<0.4 else '')+')'
        if c=='regsub':
            r=random.choice(['a','a+','b*','^a','a$','.','(a)(b?)','[0-9]+','x|y','\\\\d','(?=b)','A',' ','.*','^','$','\\\\b','a{2}','[[:alpha:]]'])
            w=random.choice(['X','\\\\0\\\\0','<\\\\1>','','\\\\2','\\\\x41'])
            return f'regsub("{r}","{w}",{random.choice(["","i","g","gi"])})'
        if c=='bytes': return f'bytes({random.randint(0,6)}'+(f',{random.randint(1,8)}' if random.random()<0.5 else '')+')'
        if c in('be2dec','le2dec'): return f'{c}({sep()},{random.randint(1,8)},{random.randint(0,1)})'
        if c=='be2hex': return f'be2hex({sep()},{random.randint(1,4)},{random.randint(0,1)})'
        if c=='be_sort': return f'be_sort({random.choice([1,2,4,8])})'
        if c=='has_ctl': return random.choice(['has_ctl()','has_ctl(any)','has_ctl(http)','has_ctl(0x200)'])
        if c=='url_dec': return random.choice(['url_dec','url_dec(1)','url_dec(0)'])
        if c=='json': return random.choice(['json','json(utf8)','json(utf8s)','json(utf8p)','json(utf8ps)','json(ascii)'])
        if c=='json_query': return 'json_query('+random.choice(['$','$.a','$.b','$.a[0]','$.a[2].b','$.a.b[1]','$[0]','$[1]','$.x','a'])+random.choice(['',',int'])+')'
        if c in('ltrim','rtrim'): return f'{c}({sep()})'
        if c=='tr': 
            s1=random.choice(['a-z','A-Za-z','[:digit:]','[:punct:]','abc','\\\\-a','a\\\\-z','0-9a-f','\\\\101','[:space:]','a-','-a','['])
            s2=random.choice(['x','A-Z','123','[:upper:]','\\\\n'])
            return random.choice([f'tr("{s1}","{s2}")',f'tr(-d,"{s1}")',f'tr(-c,"{s1}","{s2}")',f'tr(-cd,"{s1}")'])
        if c in('concat','add_item'): return f'{c}({sep()},{random.choice(["txn.v","txn.n","txn.no",""])},{sep()})'
        if c=='strcmp': return 'strcmp(txn.v)'
        if c=='language': return random.choice(['language(en;fr)','language(fr,en)','language(de;es,xx)'])
        if c in('add','sub','mul','div','mod','and','or','xor'): return f'{c}({random.choice([0,1,-1,3,2**62,-2**63,"txn.n","txn.no"])})'
        if c=='ipmask': return random.choice(['ipmask(24)','ipmask(8,32)','ipmask(255.0.255.0,ffff::ffff)','ipmask(0,0)'])
        if c=='iif': return 'iif(yes,no)'
        if c=='http_date': return random.choice(['http_date','http_date(5)','http_date(0,ms)','http_date(-5,us)'])
        return c

    cases = []
    for _ in range(count):
        chain = [conv() for _ in range(random.randint(1, 4))]
        # C: `iif` leaves the size of its string unset, and `json` and `be2hex` use it
        if any(c.startswith('iif') for c in chain) and any(c.startswith(('be2hex', 'json')) for c in chain):
            continue
        cases.append('%[' + inp() + ',' + ','.join(chain) + ',hex]')
    return cases


def match_cases(count):
    global vals
    words=['a','A','ab','/a','/a/b','a.b','www.example.com','example','.com','/','?','x:80','1','10','-3','5:9','10.0.0.1','10.0.0.0/8','10.0.0.1/255.0.0.255','::1','2001:db8::/32','::ffff:10.0.0.1','0.0.0.0/0','GET','get','PATCH','a+','^a','b$','61','6162','a b','']
    words += ['é','É','[é]x','^.{2}$','^.$','\\w+é','(?=é)..','(?=.)\\w+$','(?=x)x\\s','\\s','.é$','^\\W','[^a]{3}','\\bx','(.)\\1']
    vals=['é','É','éx','xé','aéb','éé','AB','/a/b/c','/x/a?b','www.example.com','www.Example.com:80','x.a.b','7','10','-3','abc10','10.0.0.1','10.9.8.1','11.0.0.1','::1','2001:db8::5','::ffff:10.0.0.1','::10.0.0.1','a,b,ab','GET','PATCH','', 'aaa','1.0.0.1']
    cases=[]
    for i in range(count):
        v=random.choice(vals)
        kind=random.choice(['str','reg','hdr','int','ip','meth','bin'])
        pats=[w for w in random.sample(words,random.randint(1,3)) if w]
        opts=[]
        if random.random()<0.3: opts.append('-i')
        if kind=='reg':
            subj='req.hdr(x-v)'; opts+=['-m','reg']
        elif kind=='str':
            subj='req.hdr(x-v)'
            m=random.choice(['str','beg','end','sub','dir','dom','len','reg','found','bool',None,None])
            if m: opts+=['-m',m]
            if m=='len': pats=[random.choice(['1','3','5:9','0','7'])]
            if m in ('int','bool'): pats=['1']
        elif kind=='hdr':
            subj=random.choice(['hdr(x-v)','hdr_beg(x-v)','hdr_sub(x-v)','hdr_dom(x-v)','hdr_dir(x-v)','hdr_end(x-v)','hdr_len(x-v)','hdr_reg(x-v)','hdr_cnt(x-v)','req.hdr_val(x-v)','req.hdr_ip(x-v)'])
            if 'len' in subj or 'cnt' in subj or 'val' in subj:
                pats=random.choice([['1'],['gt','1'],['le','3'],['1','7'],['eq','3','lt','0'],['5:9'],['-i','1']])
            if 'ip' in subj: pats=random.sample(['10.0.0.0/8','10.0.0.1','::1','2001:db8::/32','0.0.0.0/0','1.0.0.0/255.0.0.0','10.0.0.1/255.0.0.255','::ffff:0:0/96','::/0'],2)
        elif kind=='int':
            subj='req.hdr_val(x-v)'; pats=random.choice([['gt','1'],['ge','-3'],['lt','8'],['le','10'],['1:8'],[':5'],['7:'],['7','10'],['ne','1']])
        elif kind=='ip':
            subj=random.choice(['req.hdr_ip(x-v)','req.hdr(x-v)'])
            if subj=='req.hdr(x-v)': opts+=['-m','ip']
            pats=random.sample(['10.0.0.0/8','10.0.0.1','::1','2001:db8::/32','0.0.0.0/0','1.0.0.0/255.0.0.0','10.0.0.1/255.0.0.255','::ffff:0:0/96','::/0','10.0.0.0/32'],random.randint(1,3))
        elif kind=='meth':
            subj='method'; pats=random.sample(['GET','get','POST','PATCH','HEAD'],2)
        else:
            subj='req.hdr(x-v)'; opts+=['-m','bin']; pats=random.sample(['61','6162','4142','616161','37'],2)
        if subj in ('hdr(x-v)',) and random.random()<0.3: subj+=random.choice([',lower',',upper',',length'])
        if ',length' in subj: pats=['1','7']
        cases.append([subj]+opts+pats)

    return cases


def fuzz_cases(count):
    atoms=['%','%','{','}','[',']','(',')','+Q','-X','+json','+bin','+E',',',':','str','int','o','ci','r','x','1',' ','sint','raw','lower','field','word','regsub','param','tr','bytes','add','txn.a','req.hdr','host','\\','"','a-z','[:alpha:]','-d','.','/','$','=','_','set-var','var','ipmask','24','0x41','utime','%Y','-1','json','utf8','concat','debug']
    out=set()
    while len(out)<count:
        n=random.randint(1,9)
        s=''.join(random.choice(atoms) for _ in range(n))
        if random.random()<0.7:
            fetch=random.choice(['str(a)','int(1)','str','int','bin(00)','ipv4(1.2.3.4)','meth(GET)','var(txn.a)','path','req.hdr','bool(1)'])
            convs=''.join(','+random.choice(['lower','field','word','regsub','param','tr','bytes','add','be2dec','be2hex','concat','add_item','strcmp','iif','ipmask','set-var','json','json_query','has_ctl','url_enc','url_dec','http_date','utime','ltrim','xxh32','crc32','sha1','be_sort','hex','length','language','date','unset-var','and','host_only'])+('('+''.join(random.choice(['1',',','a','txn.b','-1','0',' ','"',"'",'\\','(',')','x','utf8','int','$.a','/','g','i','d','-','ms','.','0x41','query']) for _ in range(random.randint(0,5)))+random.choice([')',')',')',''])  if random.random()<0.6 else '') for _ in range(random.randint(0,3)))
            s='%['+fetch+convs+random.choice([']',']',']','','] x',']%'])
            if random.random()<0.2: s=random.choice(atoms)+s
        if '#' in s or '\n' in s: continue
        out.add(s)

    return sorted(out)


def chunks(items, size):
    return [items[i:i + size] for i in range(0, len(items), size)]


# Whole lines written by `log-format`, one frontend per case.
LINE_URI = '/p/%20;é"{|}\\?a=1&b=#x'
LINE_HEADERS = ['Host: h.example:81', 'X-List: a, b,"c,d" ,e', 'X-Cap: a"b#c{d|e}f\\g]h', 'X-U: é€\t"x',
                'X-Num: -42abc']
LINE_CAPTURES = [' capture request header x-cap len 64', ' capture request header x-u len 6',
                 ' capture request header x-missing len 8', ' capture response header content-length len 8']
LINE_ALIASES = ('rt lc ac fc bc sc rc sq bq B U ts tsc OG ID CC CS hr hrl hs hsl s b Tw Tc Tr '
                'ci fi fp f ft r HM HP HPO HQ HU HV ST H bi bp si sp sslc sslv').split()
# samples of every type, with the bytes the encoders treat specially
LINE_EXPRS = ['str(a)', 'str()', 'str("a b\\\"c]d\\\\e")', 'str(é€)', 'int(0)', 'int(-5)', 'int(1234567890123)',
              'bool(1)', 'bool(0)', 'bin(00ff2261c285e282ac)', 'bin(c3a9010d0a09080c7f)', 'bin(eda080)',
              'bin(efbfbe)', 'bin(f4908080c0af)', 'bin(e282)', 'bin(00)', 'bin(61)', 'ipv4(1.2.3.4)',
              'ipv6(::1)', 'meth(GET)', 'str(12x)', 'req.hdr(x-u)', 'req.hdr(x-cap)', 'req.hdr(missing)', 'path',
              'method', 'str(a),set-var(txn.z)', 'str("#%22")', 'str(x),length']
GLOBALS = ['', '', '', '%{+json}o ', '%{+json}o ', '%{+cbor}o ', '%{+cbor}o ', '%{+cbor,+bin}o ',
           '%{+json,+utf8}o ', '%{+Q}o ', '%{+E}o ', '%{+M}o ', '%{+X}o ', '%{+Q,+M}o ', '%{+E,+Q}o ',
           '%{+bin}o ', '%{+json,+bin}o ', '%{+json,+Q,+X}o ', '%{+M,+X}o ']


def line_atom():
    r = random.random()
    if r < 0.12:
        return random.choice([' ', '  ', 'x', ' - ', '%%', '"', '[', ']', 'é', ' {', '\\'])
    flags = ''
    if random.random() < 0.45:
        flags = '{' + ','.join(random.choice('+-') + random.choice(['Q', 'M', 'X', 'E', 'bin', 'utf8', 'json', 'cbor'])
                               for _ in range(random.randint(1, 3))) + '}'
    name = ''
    if random.random() < 0.55:
        name = '(' + random.choice(['a', 'b_c', 'n-1', 'x' * 30, '']) + random.choice(
            ['', '', '', ':str', ':sint', ':bool', ':raw']) + ')'
    if r < 0.55:
        return '%' + name + flags + random.choice(LINE_ALIASES) + random.choice(['', ' ', ' '])
    return '%' + name + flags + '[' + random.choice(LINE_EXPRS) + random.choice(
        ['', '', '', ',hex', ',upper', ',base64']) + ']' + random.choice(['', ' ', ' '])


def line_cases(count):
    cases = []
    for _ in range(count):
        head = random.choice(GLOBALS)
        body = [line_atom() for _ in range(random.randint(1, 7))]
        if random.random() < 0.05:
            body.insert(random.randrange(len(body) + 1), '%{+Q}o ')
        if random.random() < 0.15:
            # around the 1024 bytes of a line
            long = random.randint(960, 1023)
            body.insert(random.randrange(min(len(body), 2) + 1), random.choice(
                ['y' * long, '%(l)[str(' + 'y' * long + ')] ', '%[str(' + '"' * 1 + '\\"' * (long // 2) + '")]']))
        cases.append(head + ''.join(body))
    return cases


def header_cases(count):
    """Formats as `http-request return hdr` builds them, which escapes values
    for HTTP and so ignores the encodings."""
    cases = []
    while len(cases) < count:
        atoms = [line_atom() for _ in range(random.randint(1, 5))]
        # what a stream knows while its rules run is the runtime's to test
        case = random.choice(GLOBALS) + ''.join(a for a in atoms if '[' in a or len(a) < 3 and '%' not in a)
        if '%[' in case or ')[' in case or '}[' in case:
            cases.append(case)
    return cases


def free_range(count):
    """The first of `count` ports below the ephemeral ones that can be bound."""
    while True:
        base = 10000 + (os.getpid() * 131 + random.getrandbits(14)) % 20000
        held = []
        try:
            for port in range(base, base + count):
                held.append(socket.socket())
                held[-1].setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                held[-1].bind(('127.0.0.1', port))
            return base
        except OSError:
            pass
        finally:
            for s in held:
                s.close()


def record_lines(ref, cases):
    """Rows of the case, what varies with it and the logged bytes in hex."""
    log = os.path.join(ref.work, 'lines.log')
    rows = []
    base = free_range(101)
    for group in chunks(cases, 40):
        lines = ['global', ' nbthread 1', ' log stdout format raw local0', 'defaults', ' mode http',
                 ' timeout client 5s', ' timeout server 5s', ' timeout connect 5s', ' log global',
                 ' option accept-unsafe-violations-in-http-request']
        for i, case in enumerate(['%U %H'] + group):
            lines += [f'frontend f{i}', f' bind 127.0.0.1:{base + i} name lst'] + LINE_CAPTURES
            lines += [' log-format ' + quote(case), ' http-request return status 200']
        lines += ['frontend end', f' bind 127.0.0.1:{base + 100}', ' log-format END',
                  ' http-request return status 200']
        path = os.path.join(ref.work, 'lines.cfg')
        with open(path, 'w') as f:
            f.write('\n'.join(lines) + '\n')
        with open(log, 'wb') as out:
            p = subprocess.Popen([ref.binary, '-db', '-f', path], stdout=out, stderr=subprocess.PIPE,
                                 env=ref.env, cwd=ref.work)
        read = 0

        def ask(port):
            for _ in range(300):
                try:
                    s = socket.create_connection(('127.0.0.1', port), timeout=5)
                    break
                except OSError:
                    if p.poll() is not None:
                        raise SystemExit(p.stderr.read().decode('utf8', 'replace')[:3000])
                    time.sleep(0.02)
            request = 'GET %s HTTP/1.1\r\n' % LINE_URI + ''.join(h + '\r\n' for h in LINE_HEADERS) + '\r\n'
            s.sendall(request.encode())
            while s.recv(65536).find(b'\r\n\r\n') < 0:
                pass
            s.close()

        def logged():
            nonlocal read
            for _ in range(500):
                with open(log, 'rb') as f:
                    f.seek(read)
                    data = f.read()
                at = data.find(b'END\n')
                if at >= 0:
                    read += at + 4
                    return data[:at].removesuffix(b'\n')
                time.sleep(0.01)
            raise SystemExit('no log line')

        try:
            for i, case in enumerate(['%U %H'] + group):
                ask(base + i)
                # the sentinel's line marks the end of the case's
                time.sleep(0.002)
                ask(base + 100)
                line = logged()
                if i == 0:
                    sent, host = line.decode().split()
                else:
                    rows.append((case, f'f{i}', str(base + i), str(2 * i), sent, host, line.hex()))
        finally:
            p.kill()
            p.wait()
    return rows


def record_values(ref, cases, warm=False):
    """`%[...]` expressions evaluated by the proxy, twenty per request. `warm`
    first turns over the four entries of the date caches."""
    rows = []
    setup = [' http-request set-var(txn.v) str(ab)', ' http-request set-var(txn.n) int(3)']
    if warm:
        setup += [f' http-request set-var(txn.warm) int({n}),{conv}(%Y)'
                  for conv in ('utime', 'ltime') for n in range(1, 5)]
    for chunk in chunks(cases, 20):
        headers = ' '.join(f'hdr r{i} {quote(c)}' for i, c in enumerate(chunk))
        got = ref.answer(setup + [' http-request return status 200 ' + headers], (URI, HEADERS))
        rows += [(c, got.get(i, '')) for i, c in enumerate(chunk)]
    return rows


def record_targets(ref):
    """Fetches that depend on the request target, one request per target."""
    exprs = ['%[url_ip]', '%[url_port]', '%[base32,hex]', '%[url_ip,hex]']
    lines = [' option accept-unsafe-violations-in-http-request']
    lines.append(' http-request return status 200 ' + ' '.join(f'hdr r{i} "{e}"' for i, e in enumerate(exprs)))
    rows = []
    for target, host in TARGETS:
        got = ref.answer(lines, (target, ['Host: ' + host] if host else []))
        if got is not None:
            rows += [(target, host, e, got.get(i, '')) for i, e in enumerate(exprs)]
    return rows


def record_matches(ref, cases):
    """ACLs evaluated for a request whose x-v header has some value."""
    by_value = {}
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        refused = list(pool.map(lambda c: ref.refusal(c[0], acl_line(c[1])), enumerate(cases)))
    for case, answer in zip(cases, refused):
        if answer == 'OK':
            by_value.setdefault(random.choice(vals), []).append(case)
    rows = []
    for value, group in by_value.items():
        for chunk in chunks(group, 18):
            lines = [f' acl x{i} ' + ' '.join(quote(w) for w in c) for i, c in enumerate(chunk)]
            headers = ' '.join(f'hdr r{i} "%[acl(x{i})]"' for i in range(len(chunk)))
            got = ref.answer(lines + [' http-request return status 200 ' + headers], ('/p', ['X-V: ' + value]))
            rows += [(value.strip(), W.join(c), got.get(i, '')) for i, c in enumerate(chunk)]
    return rows


def main():
    parser = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    parser.add_argument('--ref', default='/home/user/upstream/ref/haproxy')
    parser.add_argument('--out', default=here)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--random', type=int, default=500)
    parser.add_argument('--fuzz', type=int, default=300)
    parser.add_argument('--lines', type=int, default=300)
    args = parser.parse_args()
    random.seed(args.seed)
    os.makedirs(args.out, exist_ok=True)

    def write(name, rows):
        with open(os.path.join(args.out, name), 'w') as f:
            f.write(''.join(F.join(row) + '\n' for row in rows))
        print(f'{name}: {len(rows)}')

    with tempfile.TemporaryDirectory() as work:
        ref = Reference(args.ref, work)
        logs = [c for c in LOG_CASES.split('\n') if c] + fuzz_cases(args.fuzz)
        errors = [('lf', c, lf_line(c)) for c in logs]
        errors += [('acl', W.join(w), acl_line(w)) for w in ACL_CASES]
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            said = list(pool.map(lambda c: ref.refusal(c[0], c[1][2]), enumerate(errors)))
        write('errors.tsv', [(mode, case, s) for (mode, case, _), s in zip(errors, said)])

        values = value_cases()
        if args.out == here:
            values = values[::4] + [v for v in values if 'req.' in v or 'url' in v or 'map' in v]
        randoms = random_cases(args.random)
        # leaves the sequence of the cases that follow alone
        state = random.getstate()
        randoms += header_cases(args.random)
        random.setstate(state)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            fine = list(pool.map(lambda c: ref.refusal(c[0], lf_line(c[1])) == 'OK', enumerate(randoms)))
        values += [c for c, ok in zip(randoms, fine) if ok]
        values = list(dict.fromkeys(values))
        # C dates 0 as 1900 until a small cache has turned over, and as 1970 from
        # then on. The port gives 1970; answers that depend on it are left out.
        dated = [c for c in values if re.search('time|http_date', c)]
        warm = dict(record_values(ref, dated, warm=True))
        write('values.tsv', [(c, v) for c, v in record_values(ref, values) if warm.get(c, v) == v])
        write('targets.tsv', record_targets(ref))
        write('matches.tsv', record_matches(ref, match_cases(args.random)))
        lines = line_cases(args.lines)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            fine = list(pool.map(lambda c: ref.refusal(c[0], [' log-format ' + quote(c[1])]) == 'OK',
                                 enumerate(lines)))
        write('lines.tsv', record_lines(ref, [c for c, ok in zip(lines, fine) if ok]))


if __name__ == '__main__':
    main()
