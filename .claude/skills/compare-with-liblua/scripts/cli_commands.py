"""Commands of core.register_cli against clients which are silent, slow or send more: cli_commands.py <ref> <ours> <empty dir>

Prints the answer and the seconds it took for each case, and the cases which differ. Binaries by absolute path.
`busy` never ends and is read for 9 s."""
import socket,subprocess,sys,time,os,re
D=sys.argv[3]; os.chdir(D)
open('t.lua','w').write('''core.register_cli({"w","line"},"w line: wait",function(a) local l=a:getline() a:send("got "..tostring(l).."\\n") end)
core.register_cli({"w","sleep"},"w sleep: s",function(a) core.msleep(3500) a:send("slept\\n") end)
core.register_cli({"w","slread"},"w slread: s",function(a) core.msleep(3500) a:send("got "..tostring(a:getline()).."\\n") end)
core.register_cli({"w","drip"},"w drip: s",function(a) for i=1,6 do core.msleep(700) a:send(i.."\\n") end end)
core.register_cli({"w","rx"},"w rx: s",function(a) local d=a:receive(5) a:send("rx "..tostring(d).."\\n") end)
core.register_cli({"w","busy"},"w busy: s",function(a) while true do core.yield() end end)
''')
open('c.cfg','w').write(f'global\n lua-load t.lua\n tune.lua.session-timeout 6s\n stats timeout 2s\n stats socket {D}/s.sock level admin\n')
results=[]
for b in sys.argv[1:3]:
    p=subprocess.Popen([b,'-f','c.cfg'],stderr=open('e','w'),stdout=subprocess.DEVNULL); time.sleep(.5); R=[]
    for name,send,later in [('line',b'w line\n',None),('line2',b'w line\nhello\n',None),('later',b'w line\n',b'late\n'),('sleep',b'w sleep\n',None),('drip',b'w drip\n',None),('rx',b'w rx\nabc',None),('busy',b'w busy\n',None),('prompt',b'prompt\nw line\nx\nw rx\n12345show info pid\n',None),('semi',b'w line; show version\nzz\n',None),('payload',b'w line <<\nabc\n\n',None),('two',b'w line extra;w sleep\nq\n',None),('ps',b'prompt\nw sleep\n',b'show info pid\n'),('pd',b'prompt\nw drip\n',b'w line\nx\n'),('slread',b'w slread\n',None),('pl',b'prompt\nw line\n',None),('nl',b'prompt\nw rx\n',None),('idle',b'prompt\n',None)]:
        s=socket.socket(socket.AF_UNIX); s.settimeout(9); s.connect('s.sock'); t=time.time(); s.sendall(send); o=b''
        if later:
            time.sleep(5 if name in ('ps','pd') else 1)
            try: s.sendall(later)
            except OSError: o+=b'[send failed]'
        try:
            while x:=s.recv(9999): o+=x
        except Exception as e: o+=repr(e).encode()
        R.append((name,re.sub(r'Name: HAProxy.*?FipsMode: \d', 'INFO', o.decode(), flags=re.S),round(time.time()-t)))
    print(p.poll()); p.kill(); p.wait(); print('\n'.join(map(str,R))); results.append(R)
print('differ:', [(a,b) for a,b in zip(*results) if a!=b])
