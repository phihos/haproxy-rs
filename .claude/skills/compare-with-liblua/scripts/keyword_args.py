#!/usr/bin/env python3
"""Every fetch and converter called from Lua with missing, too many and wrong arguments, in the reference (twice) and
in ours: what each call which the reference answers alike both times gives or raises has to be the same.

  keyword_args.py REFERENCE OURS [SEED]

About a minute. Calls which go by the time or by chance differ from themselves and are left out, mostly: look at a
difference in one run only before calling it one. A call on which a binary ends is counted and not looked into.
"""
import concurrent.futures, os, random, re, shutil, socket, subprocess, sys, tempfile, time

lua = r'''
local words = {"", "x", "1", "-1", "0", "10", "255", "abc", "txn.v", "req.v", "proc.v", "a b", ",", "%", "be", "fe", "be/s",
               "be/nothing", "nothing", "1.2.3.4", "255.255.0.0", "::1", "ffff::", "24", "1.2", "s", "sha256", "base64",
               "a\0b", "999999999999999999999", "9223372036854775807", "5s", "1k", "lf", "{", "[", "(", "a.b", "str", "int"}
local function show(...)
  local ok, e = pcall(...)
  local v = tostring(e)
  if type(e) == "string" then v = (e:gsub("[^ -~]", function(c) return "<" .. c:byte() .. ">" end)) end
  return (ok and "ok " or "err ") .. math.type(e) and "" or ""
end
local function one(obj, name, args, input)
  local f = obj[name]
  local ok, e
  if input ~= nil then ok, e = pcall(f, obj, input, table.unpack(args, 1, args.n))
  else ok, e = pcall(f, obj, table.unpack(args, 1, args.n)) end
  local v = tostring(e)
  if type(e) == "string" then v = e:gsub("[^ -~]", function(c) return "<" .. c:byte() .. ">" end) end
  return (ok and "ok " or "err ") .. (ok and type(e) .. " " or "") .. v:sub(1, 200)
end
local seedv = 1
local function rnd(n) seedv = (seedv * 1103515245 + 12345) % 2147483648; return (seedv // 65536) % n + 1 end
local function value()
  local k = rnd(8)
  if k == 1 then return rnd(100) - 10 elseif k == 2 then return nil elseif k == 3 then return rnd(2) == 1
  else return words[rnd(#words)] end
end
local names = {f = {}, c = {}}
core.register_action("run", {"http-req"}, function(txn)
  local kind = txn.sf:req_hdr("x-kind")
  local name = txn.sf:req_hdr("x-name")
  seedv = tonumber(txn.sf:req_hdr("x-seed"))
  local obj = (kind == "c") and txn.c or txn.f
  if name == "" then
    local list = {}
    for _, k in ipairs({"c", "f"}) do
      for n in pairs(getmetatable(txn[k]).__index) do list[#list+1] = k .. " " .. n end
    end
    table.sort(list)
    core.Alert("NAMES|" .. table.concat(list, "|"))
    return
  end
  for i = 1, 40 do
    local n = ({0, 0, 1, 1, 1, 2, 2, 3, 4, 12, 13, 16})[rnd(12)]
    local args = {n = n}
    for a = 1, n do args[a] = value() end
    local input
    if kind == "c" then
      input = value()
      if input == nil then input = "" end
    end
    local shown = {}
    for a = 1, n do shown[a] = (tostring(args[a]):gsub("[^ -~]", "?")) end
    core.Alert("CALL " .. kind .. " " .. name .. " " .. i .. " [" .. (tostring(input):gsub("[^ -~]", "?")) .. "|" .. table.concat(shown, "|") .. "] "
               .. one(obj, name, args, input))
  end
end)
'''

def run(binary, seed):
    """({(kind, keyword, number): what the call said}, keywords on which the binary ended)"""
    d = tempfile.mkdtemp(prefix="keyword-args-")
    open(f"{d}/a.lua", "w").write(lua)
    def free():
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
    port = free()
    open(f"{d}/h.cfg", "w").write(f"""global
    lua-load {d}/a.lua
    nbthread 1
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
frontend fe
    bind 127.0.0.1:{port}
    http-request lua.run
    http-request return status 200
backend be
    server s 127.0.0.1:1
""")
    def start():
        log = open(f"{d}/log", "ab")
        p = subprocess.Popen([binary, "-db", "-f", f"{d}/h.cfg"], stdout=log, stderr=log)
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close(); return p
            except OSError:
                time.sleep(0.02)
        raise SystemExit("no start: " + open(f"{d}/log").read()[-2000:])
    def ask(headers):
        s = socket.create_connection(("127.0.0.1", port), timeout=4)
        s.sendall(b"GET /a?q=1 HTTP/1.1\r\nhost: x\r\nconnection: close\r\n" + headers + b"\r\n")
        got = b""
        while data := s.recv(4096):
            got += data
        s.close()
        return got
    p = start()
    ask(b"x-kind: \r\nx-name: \r\nx-seed: 1\r\n")
    time.sleep(0.3)
    names = re.search(r"NAMES\|(.*)", open(f"{d}/log", errors="replace").read()).group(1).split("|")
    died = []
    for number, entry in enumerate(names):
        kind, name = entry.split(" ", 1)
        try:
            ask(f"x-kind: {kind}\r\nx-name: {name}\r\nx-seed: {seed * 100000 + number + 1}\r\n".encode())
        except OSError:
            pass
        if p.poll() is not None:
            died.append(entry)
            p = start()

    time.sleep(0.5)
    p.kill()
    p.wait()
    calls = {}
    for line in open(f"{d}/log", errors="replace"):
        found = re.search(r"CALL (\S+) (\S+) (\d+) (.*)", line.rstrip("\n"))
        if found:
            value = re.sub(r"0x[0-9a-f]{6,}", "0xP", found[4])
            calls[found[1], found[2], int(found[3])] = value
    shutil.rmtree(d)
    return calls, died


def main():
    reference, ours = (os.path.abspath(b) for b in sys.argv[1:3])
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        (a, died), (b, _), (c, ended) = pool.map(run, (reference, reference, ours), (seed,) * 3)
    stable = [k for k in a if b.get(k) == a[k]]
    differ = [k for k in stable if c.get(k) != a[k]]
    print(len(a), "calls,", len(stable), "alike in the reference twice,", len(differ), "differ;",
          "ended:", len(died), "in the reference,", len(ended), "in ours")
    seen = set()
    for key in differ:
        if key[1] not in seen:
            seen.add(key[1])
            print(" ", *key, "\n    ref ", a[key][:200], "\n    ours", str(c.get(key))[:200])


if __name__ == "__main__":
    main()
