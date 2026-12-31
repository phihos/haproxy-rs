#!/usr/bin/env python3
"""Random scripts about finalizers, weak tables, coroutines and collectgarbage, on a heap large enough to be collected
in steps, in liblua and in a `lua-run`.

    gc_fuzz.py LUA_RUN FIRST_SEED CASES

The first differing script is written to gcbad.lua in the current directory. A count of the keys of a weak table can
differ by one in both directions: a stale register keeps the last object in either."""
import concurrent.futures as cf, os, random, subprocess, sys, tempfile
S = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'liblua.py')
def gen(seed):
    r = random.Random(seed)
    n = r.choice([100, 2000, 20000, 40000])
    weak = r.choice(['k', 'v', 'kv'])
    out = [f'local N = {n}', 'local fin, sum = 0, 0', 'local keep, store = {}, {}',
           f'local weak = setmetatable({{}}, {{__mode = "{weak}"}})',
           'local eph = setmetatable({}, {__mode = "k"})',
           'local mt = {__gc = function(o) fin = fin + 1 sum = sum + o.id end}',
           'local function make(i) local o = setmetatable({id = i, pad = "p" .. i .. string.rep("x", i % 50)}, mt) return o end']
    out.append(r.choice(['', 'collectgarbage("stop")', 'collectgarbage("incremental")']))
    for step in range(r.randint(3, 8)):
        c = r.randrange(10)
        a, m = r.randint(2, 9), r.randint(1, 3)
        if c == 0:
            out.append(f'for i = 1, N, {m} do local o = make(i + {step}*100000) if i % {a} == 0 then keep[#keep+1] = o end end')
        elif c == 1:
            out.append(f'for i = 1, N, {m} do local k, v = {{id=i}}, {{id=i}} weak[k] = v if i % {a} == 0 then store[#store+1] = k end if i % {a+1} == 0 then store[#store+1] = v end end')
        elif c == 2:
            out.append(f'for i = 1, N, {m} do local k = {{id=i}} eph[k] = {{back = k, i = i}} if i % {a} == 0 then store[#store+1] = k end end')
        elif c == 3:
            out.append(f'for i = #keep, 1, -{a} do table.remove(keep) end')
        elif c == 4:
            out.append('collectgarbage() do local n = 0 for k, v in pairs(weak) do n = n + 1 assert(k.id == v.id) end local e = 0 for k, v in pairs(eph) do e = e + 1 assert(v.back == k) end print("after", fin, sum, n, e, #keep) end')
        elif c == 5:
            out.append(f'for i, o in ipairs(keep) do if i % {a} == 0 then o.child = {{o.id, "c" .. o.id}} o.f = function() return o.child[1] end end end')
        elif c == 6:
            out.append('for i, o in ipairs(keep) do if o.child then assert(o.child[2] == "c" .. o.id and o.f() == o.id) end assert(o.pad:match("%d+") == tostring(o.id)) end print("ok", #keep)')
        elif c == 7:
            out.append(f'do local cos = {{}} for i = 1, N // 50 do local co = coroutine.wrap(function(x) local t = {{x}} while true do t[#t+1] = {{coroutine.yield(#t)}} end end) co({{i}}) cos[#cos+1] = co end for i = 1, N, {m} do local g = {{i, "g" .. i}} end local s = 0 for _, co in ipairs(cos) do s = s + co("z" .. {step}) end print("co", s) end')
        elif c == 8:
            out.append('do local r = collectgarbage(%s) print(type(r), r == true or r == 0 or r == false) print(collectgarbage("isrunning")) end' % r.choice(['"step"', '"collect"', '"step", 10']))
            out.append(r.choice(['collectgarbage("stop")', 'collectgarbage("restart")', '']))
        else:
            out.append(f'for i = 1, N, {m} do local t = {{}} t[#t+1] = i t.x = "x" .. i if i % {a*7} == 0 then store[#store+1] = setmetatable(t, {{__index = function(_, k) return k end}}) end end')
    out.append('for _, t in ipairs(store) do assert(t.id or t.x) end')
    out.append('keep, store = nil, nil collectgarbage() collectgarbage()')
    out.append('do local n = 0 for _ in pairs(weak) do n = n + 1 end for _ in pairs(eph) do n = n + 1 end print("end", fin, sum, n, collectgarbage("count") < 4096) end')
    return '\n'.join(out) + '\n'
ours = sys.argv[1]
def one(seed):
    with tempfile.TemporaryDirectory() as d:
        p = d + '/c.lua'; open(p, 'w').write(gen(seed))
        res = []
        for cmd in (['python3', '-B', S, 'run', p], [ours, p]):
            try:
                q = subprocess.run(cmd, capture_output=True, timeout=60); res.append((q.stdout, q.returncode))
            except subprocess.TimeoutExpired: res.append((b'timeout', 0))
        return seed, res
start, n = int(sys.argv[2]), int(sys.argv[3])
bad = []
with cf.ThreadPoolExecutor(2) as pool:
    for seed, res in pool.map(one, range(start, start + n)):
        if res[0] != res[1]: bad.append((seed, res))
print(n, 'cases,', len(bad), 'differ')
for seed, res in bad[:3]:
    print(seed, res[0][0][-300:], res[1][0][-300:], res[0][1], res[1][1])
if bad: open('gcbad.lua', 'w').write(gen(bad[0][0]))
