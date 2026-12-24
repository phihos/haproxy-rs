--- resume yield
local co = coroutine.create(function(a, b)
  local c = coroutine.yield(a + b, a - b)
  local d, e = coroutine.yield(c * 2)
  return d + e
end)
print(coroutine.resume(co, 10, 4))
print(coroutine.status(co))
print(coroutine.resume(co, 5))
print(coroutine.resume(co, 1, 2))
print(coroutine.status(co))
print(coroutine.resume(co))
--- wrap generator
local function gen(n) return coroutine.wrap(function() for i = 1, n do coroutine.yield(i) end end) end
for x in gen(3) do print(x) end
--- wrap dead
local g = coroutine.wrap(function() return 1 end)
print(g())
print(pcall(g))
g()
--- wrap error
local g = coroutine.wrap(function() local x; x.y = 1 end)
print(pcall(g))
print(pcall(g))
g = coroutine.wrap(function() error({}) end)
print(select('#', pcall(g)))
g = coroutine.wrap(function() error('raw', 0) end)
print(pcall(g))
g = coroutine.wrap(function() error(42) end)
print(pcall(g))
--- wrap error position
local g = coroutine.wrap(function()
  error("inside")
end)
local function call()
  return (g())
end
print(pcall(call))
--- resume error
local co = coroutine.create(function() error("oops") end)
print(coroutine.resume(co))
print(coroutine.status(co))
print(coroutine.resume(co))
local co = coroutine.create(function() error({code=1}) end)
local ok, e = coroutine.resume(co)
print(ok, e.code)
--- status from inside
local co
co = coroutine.create(function()
  print(coroutine.status(co))
  print(coroutine.resume(co))
  local inner = coroutine.create(function() print(coroutine.status(co)); print(coroutine.resume(co)) end)
  coroutine.resume(inner)
  print(coroutine.running() == co, select(2, coroutine.running()))
  print(coroutine.isyieldable(), coroutine.isyieldable(co))
end)
coroutine.resume(co)
print(coroutine.status(co))
print(coroutine.isyieldable(), select(2, coroutine.running()))
--- yield across pcall
local co = coroutine.create(function()
  local ok, e = pcall(function()
    local x = coroutine.yield(1)
    error("after " .. x)
  end)
  coroutine.yield(ok, e)
  return select(2, pcall(coroutine.yield, 3))
end)
print(coroutine.resume(co))
print(coroutine.resume(co, "resume"))
print(coroutine.resume(co))
print(coroutine.resume(co, "back"))
--- yield across metamethods
local mt = {}
mt.__add = function(a, b) return coroutine.yield("add") end
mt.__sub = mt.__add
mt.__index = function(t, k) return coroutine.yield("index " .. k) end
mt.__newindex = function(t, k, v) coroutine.yield("newindex " .. k) rawset(t, k, v) end
mt.__lt = function(a, b) return coroutine.yield("lt") end
mt.__le = function(a, b) return coroutine.yield("le") end
mt.__eq = function(a, b) return coroutine.yield("eq") end
mt.__len = function() return coroutine.yield("len") end
mt.__concat = function(a, b) return coroutine.yield("concat") end
mt.__call = function(self, x) return coroutine.yield("call", x) end
mt.__unm = function() return coroutine.yield("unm") end
local co = coroutine.wrap(function()
  local a, b = setmetatable({}, mt), setmetatable({}, mt)
  print(a + 1, a.foo, a < b, a <= b, a == b, a ~= b)
  a.bar = 1
  print(rawget(a, "bar"), #a, "x" .. "y" .. a, a .. "z" .. "w", a(5), -a)
  if a > b then print("gt") else print("not gt") end
  return "end"
end)
local r = {n = 0}
local v = {co()}
while v[1] ~= "end" do
  print("yielded", v[1], v[2])
  r.n = r.n + 1
  v = {co("R" .. r.n)}
end
--- yield across iterator
local co = coroutine.wrap(function()
  for k in function(_, k) local n = coroutine.yield(k) return n end, nil, 1 do print("got", k) end
end)
print(co())
print(co(10))
print(co(20))
co(nil)
--- yield across close
local co = coroutine.wrap(function()
  do
    local x <close> = setmetatable({}, {__close = function() coroutine.yield("closing") print("closed") end})
  end
  return "done"
end)
print(co())
print(co())
--- yield across tail call and varargs
local co = coroutine.wrap(function(...)
  local function y(...) return coroutine.yield(...) end
  return "r", y(...)
end)
print(co(1, 2, 3))
print(co(4, 5))
--- yield from nested functions
local function deep(n) if n == 0 then coroutine.yield("bottom") return 0 end return deep(n-1) + 1 end
local co = coroutine.wrap(function() return deep(100) end)
print(co())
print(co())
--- yield outside
coroutine.yield(1)
--- yield across c boundary
local co = coroutine.create(function()
  local t = setmetatable({}, {__tostring = function() coroutine.yield() return "x" end})
  return tostring(t)
end)
print(coroutine.resume(co))
--- yield across load
local co = coroutine.create(function()
  return load(function() coroutine.yield() end)
end)
print(coroutine.resume(co))
--- yield across message handler
local co = coroutine.create(function()
  return xpcall(function() error("x") end, function(m) coroutine.yield(m) return "handled" end)
end)
print(coroutine.resume(co))
--- yield across gc
local co = coroutine.create(function()
  setmetatable({}, {__gc = function() print(coroutine.isyieldable()) coroutine.yield() end})
  collectgarbage()
  return "after"
end)
print(coroutine.resume(co))
--- close coroutines
local co = coroutine.create(function()
  local x <close> = setmetatable({}, {__close = function() print("x closed") end})
  coroutine.yield(1)
end)
print(coroutine.resume(co))
print(coroutine.close(co))
print(coroutine.status(co))
print(coroutine.resume(co))
print(coroutine.close(co))
print(coroutine.close(coroutine.create(print)))
--- close errored
local co = coroutine.create(function()
  local x <close> = setmetatable({}, {__close = function(_, e) print("closing with", e) end})
  error("dead")
end)
print(coroutine.resume(co))
print(coroutine.close(co))
print(coroutine.close(co))
--- close with error in close
local co = coroutine.create(function()
  local x <close> = setmetatable({}, {__close = function() error("in close") end})
  local y <close> = setmetatable({}, {__close = function() print("y") end})
  coroutine.yield()
end)
coroutine.resume(co)
print(coroutine.close(co))
print(coroutine.status(co))
--- close running
local co = coroutine.create(function() return coroutine.close(coroutine.running()) end)
print(coroutine.resume(co))
local outer
outer = coroutine.create(function()
  return coroutine.wrap(function() return coroutine.close(outer) end)()
end)
print(coroutine.resume(outer))
--- wrap closes on error
local g = coroutine.wrap(function()
  local x <close> = setmetatable({}, {__close = function() print("closed") end})
  error("e")
end)
print(pcall(g))
--- many coroutines
local cos = {}
for i = 1, 100 do cos[i] = coroutine.create(function(a) while true do a = coroutine.yield(a * i) end end) end
local s = 0
for round = 1, 3 do
  for i = 1, 100 do local _, v = coroutine.resume(cos[i], round); s = s + v end
  collectgarbage()
end
print(s)
--- upvalues across coroutines
local x = 0
local set
local co = coroutine.wrap(function()
  local y = 10
  set = function(v) y = v end
  x = x + 1
  coroutine.yield()
  x = y
  coroutine.yield(function() return y end)
end)
co()
print(x)
set(77)
local get = co()
print(x, get())
co = nil
collectgarbage()
print(get())
set(5)
print(get())
--- resume many values
local co = coroutine.create(function(...) return coroutine.yield(...) end)
print(coroutine.resume(co, 1, nil, nil))
print(coroutine.resume(co, nil, nil))
--- resume through resume
local a = coroutine.create(function()
  local b = coroutine.create(function() coroutine.yield("from b") return "b done" end)
  print(coroutine.resume(b))
  coroutine.yield("from a")
  print(coroutine.resume(b))
  return "a done"
end)
print(coroutine.resume(a))
print(coroutine.resume(a))
--- error in deeply nested coroutine
local function level(n)
  if n == 0 then error("bottom") end
  local co = coroutine.wrap(function() level(n-1) end)
  co()
end
print(pcall(level, 3))
