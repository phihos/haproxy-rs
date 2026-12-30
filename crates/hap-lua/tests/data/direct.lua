--- direct: the error of an order function
local t = {5,3,1,4,2}
print(pcall(table.sort, t, function(a, b) if a == 3 then error("boom") end return a < b end))
print(table.concat(t, " "))
print(select("#", pcall(table.sort, t, function(a, b) error({a}) end)))
print(select(2, pcall(table.sort, t, function(a, b) return a.x < b end)))
print(pcall(table.sort, t, function(a, b) return nil + 1 end))
--- direct: a message handler runs where the order function failed
print(xpcall(table.sort, debug.traceback, {3,2,1}, function(a, b) error("inner") end))
print(xpcall(function() table.sort({3,2,1}, function(a, b) local z; return z.f end) end, debug.traceback))
--- direct: errors caught inside the order function
local t = {5,3,1,4,2,9,8,7,6}
local n = 0
table.sort(t, function(a, b) n = n + 1; local ok = pcall(error, "x"); return a < b end)
print(table.concat(t, " "), n)
--- direct: a yield in an order function
local co = coroutine.create(function() local t = {3,2,1} table.sort(t, function(a, b) coroutine.yield(1) return a < b end) end)
print(coroutine.resume(co))
print(coroutine.status(co))
co = coroutine.create(function() local t = {3,2,1} table.sort(t, function(a, b) return coroutine.isyieldable() end) end)
print(coroutine.resume(co))
--- direct: coroutines inside an order function
local t = {5,3,1,4,2}
table.sort(t, function(a, b)
  local co = coroutine.wrap(function(x) local y = coroutine.yield(x < b) return y end)
  local r = co(a)
  co(r)
  return r
end)
print(table.concat(t, " "))
--- direct: an invalid order function
print(pcall(table.sort, {5,3,1,4,2,6,7,8}, function(a, b) return true end))
--- direct: sorts inside sorts
local depth = 0
local function cmp(a, b)
  depth = depth + 1
  if depth < 6 then
    local u = {3,1,2}
    table.sort(u, cmp)
    assert(u[1] == 1)
  end
  depth = depth - 1
  return a < b
end
local t = {3,1,2}
table.sort(t, cmp)
print(table.concat(t, " "), depth)
--- direct: the depth at which sorts stop
local depth = 0
local function cmp(a, b) depth = depth + 1; table.sort({2,1}, cmp); return a < b end
local ok, e = pcall(table.sort, {3,1,2}, cmp)
print(ok, (tostring(e):gsub("case:%d+: ", "")), depth)
depth = 0
local function rep(s) depth = depth + 1; return ("a"):gsub("a", rep) end
print(select(2, pcall(rep)):match("stack overflow"), depth)
--- direct: recursion inside an order function
local function fib(n) if n < 2 then return n end return fib(n-1) + fib(n-2) end
local t = {5,3,1,4,2}
table.sort(t, function(a, b) return fib(a + 8) < fib(b + 8) end)
print(table.concat(t, " "))
local function deep(n) return n == 0 and 0 or 1 + deep(n - 1) end
table.sort(t, function(a, b) deep(500) return a > b end)
print(table.concat(t, " "))
--- direct: tail calls, extra and missing parameters
local t = {5,3,1,4,2}
local function lt(a, b) return a < b end
table.sort(t, function(a, b) return lt(a, b) end)
print(table.concat(t, " "))
table.sort(t, function(a, b) return math.ult(b, a) end)
print(table.concat(t, " "))
table.sort(t, function(...) local a, b, c = ...; assert(c == nil and select('#', ...) == 2) return a < b end)
print(table.concat(t, " "))
table.sort(t, function(a, b, c, d, e) assert(d == nil and e == nil) return a > b end)
print(table.concat(t, " "))
table.sort(t, function(a) return a < 3 and false end)
table.sort(t, function() end)
print(#t)
table.sort(t, setmetatable({}, {__call = function(self, a, b) return a < b end}) and function(a, b) return a < b end)
print(table.concat(t, " "))
--- direct: upvalues and closures made by an order function
local t = {5,3,1,4,2}
local made = {}
table.sort(t, function(a, b) local x = a; made[#made+1] = function() return x end; return a < b end)
local s = {} for i = 1, #made do s[i] = made[i]() end
print(table.concat(s, " "))
--- direct: to be closed variables in an order function
local t = {3,2,1}
local closed = 0
table.sort(t, function(a, b)
  local x <close> = setmetatable({}, {__close = function() closed = closed + 1 end})
  return a < b
end)
print(table.concat(t, " "), closed)
--- direct: the table gets a metatable while it is sorted
local raw = {5,3,1,4,2}
local log = {}
table.sort(raw, function(a, b)
  if not getmetatable(raw) then
    setmetatable(raw, {__index = function(_, k) log[#log+1] = "i" .. k end, __newindex = function(t, k, v) log[#log+1] = "n" .. k rawset(t, k, v) end})
    rawset(raw, 2, nil)
  end
  return (a or 0) < (b or 0)
end)
print(rawget(raw, 1), rawget(raw, 2), table.concat(log, " "))
--- direct: traceback and names in an order function
table.sort({2,1}, function(a, b) print(debug.traceback()) local i = debug.getinfo(1, "nSl") print(i.name, i.namewhat, i.what, i.currentline) print(debug.getinfo(2, "n").name) return a < b end)
("abc"):gsub("b", function(c) print(debug.traceback()) print(debug.getinfo(1, "n").name) end)
--- direct: a hook set inside an order function
local t = {5,3,1,4,2}
local seen = {}
table.sort(t, function(a, b)
  debug.sethook(function(e, l) seen[#seen+1] = e .. (l or "") end, "crl", 5)
  return a < b
end)
debug.sethook()
print(table.concat(seen, " "))
--- direct: hooks set before
for _, mask in ipairs({"c", "r", "l", ""}) do
  local seen = {}
  local t = {5,3,1,4,2}
  debug.sethook(function(e, l) seen[#seen+1] = e .. (l or "") end, mask, mask == "" and 3 or 0)
  table.sort(t, function(a, b) return a < b end)
  local s = ("abc"):gsub(".", function(c) return c:upper() end)
  local p = setmetatable({}, {__index = function(_, k) return k end})
  local v = p.x .. p[1]
  debug.sethook()
  print(s, v, #seen, table.concat(seen, " "))
end
--- direct: replacement functions
print(("hello world"):gsub("%w+", function(w) return w:rep(2) end))
print(pcall(string.gsub, "abc", ".", function(c) error("no " .. c) end))
print(pcall(string.gsub, "abc", ".", function(c) return {} end))
print(("abc"):gsub(".", function(c) return false end))
print(("abc"):gsub("(.)()", function(c, i) return i end))
local co = coroutine.wrap(function() return ("ab"):gsub(".", function(c) return coroutine.yield(c) end) end)
print(pcall(co))
--- direct: metamethods which are functions
local n = 0
local p = setmetatable({}, {__index = function(_, k) n = n + 1 return k end, __lt = function() return true end, __eq = function() return false end, __len = function() return 3 end, __add = function(a, b) return 10 end, __concat = function(a, b) return "c" end, __call = function(self, x) return x end})
print(p.a, p[2], p < p, p == p, #p, p + 1, p .. 1, p(5), n)
print(table.unpack(p))
print(table.concat(p, ",", 1, 3))
local q = setmetatable({}, {__newindex = function(t, k, v) rawset(t, k, v * 2) end})
q.x = 2; q[1] = 3
print(q.x, q[1])
local bad = setmetatable({}, {__index = function(_, k) error("no key " .. k) end, __newindex = function(t, k) local z = nil; z.x = k end})
print(pcall(function() return bad.zz end))
print(pcall(function() bad.zz = 1 end))
local y = coroutine.wrap(function() return setmetatable({}, {__index = function(_, k) return coroutine.yield(k) end}).field end)
print(y())
print(y("resumed"))
--- direct: sorting with __lt
local mt = {__lt = function(a, b) return a[1] < b[1] end}
local t = {} for i = 1, 20 do t[i] = setmetatable({(i * 7) % 20}, mt) end
table.sort(t)
for i = 1, 20 do t[i] = t[i][1] end
print(table.concat(t, " "))
--- direct: finalizers while sorting
local count = 0
local t = {} for i = 1, 200 do t[i] = (i * 37) % 200 end
table.sort(t, function(a, b) setmetatable({string.rep("x", 100)}, {__gc = function() count = count + 1 end}) if a == b then collectgarbage() end return a < b end)
collectgarbage()
print(t[1], t[200], count > 0)
--- direct: constants which an instruction cannot hold are loaded by their own
local function count(e)
  local f = assert(load("local x = ...\nreturn " .. e))
  local n = 0
  debug.sethook(function() n = n + 1 end, "", 1)
  local ok, r = pcall(f, 7)
  debug.sethook()
  io.write(e, " ", n, " ", tostring(ok and r), "; ")
end
for _, c in ipairs({"1", "-127", "-128", "128", "129", "1000", "1.0", "1.5"}) do
  for _, op in ipairs({"+", "-", "*", "/", "%", "&", "<<", ">>", "<", "<=", ">", "=="}) do
    count("x " .. op .. " " .. c)
    count(c .. " " .. op .. " x")
  end
end
print()
--- direct: arithmetic with a metamethod counts twice inside a hook too
local function run(count, inside)
  local seen = {}
  debug.sethook(function(e) seen[#seen+1] = debug.getinfo(2, "l").currentline; inside() end, "", count)
  local x = 0
  for i = 1, 30 do
    x = x + 1
  end
  debug.sethook()
  return #seen, table.concat(seen, " ")
end
local mt = setmetatable({}, {__add = function(a, b) return 1 end})
for _, count in ipairs({3, 7, 11}) do
  print(run(count, function() end))
  print(run(count, function() local a = "1" + 2 end))
  print(run(count, function() local a = "1" + 2 local b = "3" * 2.5 local c = -"1" end))
  print(run(count, function() local a = mt + 1 end))
end
