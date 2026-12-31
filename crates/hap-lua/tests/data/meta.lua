--- arithmetic events
local mt = {}
for _, n in ipairs{"add","sub","mul","mod","pow","div","idiv","band","bor","bxor","shl","shr"} do
  mt["__" .. n] = function(a, b) return n .. ":" .. type(a) .. "," .. type(b) end
end
mt.__unm = function(a, b) return "unm " .. type(a) .. type(b) end
mt.__bnot = function(a) return "bnot" end
local t = setmetatable({}, mt)
print(t + 1, 1 + t, t - 2, 2 - t, t * 3, t % 4, t ^ 5, t / 6, t // 7)
print(t & 1, 1 | t, t ~ 2, t << 3, 4 >> t, -t, ~t)
print(t + t, t - 1.5, "s" + t, t + "s", true + t)
--- argument order
local mt = {__add = function(a, b) return tostring(type(a) == "table") .. tostring(type(b) == "table") end,
            __mul = function(a, b) return type(a) == "number" and a or b end,
            __sub = function(a, b) return type(b) == "number" and b or "?" end,
            __band = function(a, b) return type(a) == "number" and "int first" or "table first" end,
            __shl = function(a, b) return type(a) end}
local t = setmetatable({}, mt)
print(1 + t, t + 1, 100 * t, t * 100, t - 3, t - 3.5, 1 & t, t & 1, t << 1, 1 << t)
--- comparisons
local mt = {__eq = function(a, b) print("eq") return 1 end, __lt = function(a, b) print("lt", a.n, b.n) return a.n < b.n end, __le = function(a, b) print("le") return nil end}
local a, b = setmetatable({n=1}, mt), setmetatable({n=2}, mt)
print(a == b, a ~= b, a == a, a == 1, a == {})
print(a < b, a > b)
print(a <= b, a >= b)
--- le falls back to lt
local mt = {__lt = function(a, b) print("lt", a.n, b.n) return a.n < b.n end}
local a, b = setmetatable({n=1}, mt), setmetatable({n=2}, mt)
print(a <= b, b <= a, a >= b)
--- order with numbers
local t = setmetatable({}, {__lt = function(a, b) print(type(a), type(b)) return true end, __le = function(a, b) print(type(a), type(b)) return false end})
print(t < 1, t > 1, 1 < t, 1 > t)
print(t <= 2.0, t >= 2.0, 2 <= t, 2 >= t)
--- concat events
local t = setmetatable({}, {__concat = function(a, b) return "(" .. (type(a) == "table" and "T" or a) .. "," .. (type(b) == "table" and "T" or b) .. ")" end})
print(t .. "x", "x" .. t, "a" .. "b" .. t, t .. "a" .. "b", "a" .. t .. "b", 1 .. t .. 2)
--- len index
local t = setmetatable({}, {__len = function(a, b) return a == b and 42 end})
print(#t, rawlen(t))
--- index chain
local base = {a = 1}
local mid = setmetatable({b = 2}, {__index = base})
local top = setmetatable({}, {__index = mid})
print(top.a, top.b, top.c, rawget(top, "a"))
local f = setmetatable({}, {__index = function(t, k) return k .. "!" end})
print(f.x, f[1], f[2.5], f[true])
--- newindex
local store = {}
local p = setmetatable({}, {__newindex = store})
p.a = 1
p[1] = 2
print(rawget(p, "a"), store.a, store[1])
local log = setmetatable({x = 0}, {__newindex = function(t, k, v) print("new", k, v) rawset(t, k, v * 2) end})
log.x = 5
log.y = 6
log.y = 7
print(log.x, log.y)
--- call
local c = setmetatable({}, {__call = function(self, a, b) return self == nil, a, b end})
print(c(1, 2))
local function t() return c(3) end
print(t())
local cc = setmetatable({}, {__call = c})
local x, y, z = cc(1)
print(x, type(y), z)
for x in setmetatable({}, {__call = function(_, _, i) i = (i or 0) + 1; if i < 3 then return i end end}) do print(x) end
--- tostring name
print(tostring(setmetatable({}, {__tostring = function() return "custom" end})))
print(setmetatable({}, {__tostring = function() return "from print" end}), 2)
local s = tostring(setmetatable({}, {__name = "NAMED"}))
print(s:sub and nil)
--- metatable protection
local t = setmetatable({}, {__metatable = "locked"})
print(getmetatable(t))
print(pcall(setmetatable, t, {}))
local mt = {}
local u = setmetatable({}, mt)
print(getmetatable(u) == mt, getmetatable(1), getmetatable(nil))
--- pairs and ipairs
local t = setmetatable({}, {__pairs = function(t) return function(_, k) if not k then return 1, "one" end end, t, nil end})
for k, v in pairs(t) do print(k, v) end
local u = setmetatable({}, {__index = function(_, i) if i <= 3 then return i * i end end})
for i, v in ipairs(u) do print(i, v) end
for i, v in ipairs{1, 2, nil, 4} do print(i, v) end
for k, v in pairs{10, 20, 30} do print(k, v) end
--- rawequal
local t = setmetatable({}, {__eq = function() return true end})
print(rawequal(t, {}), t == {}, rawequal(1, 1.0), rawequal("a", "a"))
--- eq result converted
local mt = {__eq = function() return "yes" end, __lt = function() return 5 end}
local a, b = setmetatable({}, mt), setmetatable({}, mt)
print(a == b, a < b, a ~= b)
--- metamethod names
local mt = {__index = function(t, k) local x = nil; return x.field end}
local t = setmetatable({}, mt)
print(pcall(function() return t.y end))
mt.__add = function() error("in add") end
print(pcall(function() return t + 1 end))
mt.__add = function(a, b) return a.z + 1 end
print(pcall(function() return t + 1 end))
--- gc order
local held = {}
for i = 1, 3 do held[i] = setmetatable({}, {__gc = function() print("gc", i) end}) end
held = nil
collectgarbage()
print("after")
--- gc needs field at setmetatable
local mt = {}
setmetatable({}, mt)
mt.__gc = function() print("not called") end
collectgarbage()
local mt2 = {__gc = true}
setmetatable({}, mt2)
mt2.__gc = function() print("called") end
collectgarbage()
--- gc error ignored
setmetatable({}, {__gc = function() error("bad") end})
print(collectgarbage())
print("alive")
--- gc resurrection
local keep
setmetatable({name = "obj"}, {__gc = function(o) keep = o end})
collectgarbage()
print(keep and keep.name)
keep = nil
collectgarbage()
collectgarbage()
print(keep)
--- weak values
local t = setmetatable({}, {__mode = "v"})
local kept = {}
t[1], t[2], t[3], t[4] = {}, kept, "string", function() end
t.x = {}
collectgarbage()
print(t[1], t[2] == kept, t[3], t[4], t.x)
--- weak keys
local t = setmetatable({}, {__mode = "k"})
local k1, k2 = {}, {}
t[k1] = 1
t[k2] = 2
t[{}] = 3
t["s"] = 4
k2 = nil
collectgarbage()
local n = 0
for k, v in pairs(t) do n = n + v end
print(n, t[k1])
--- ephemerons
local t = setmetatable({}, {__mode = "k"})
do
  local k1, k2 = {}, {}
  t[k1] = {k2}
  t[k2] = {k1}
end
local k3 = {}
t[k3] = {{}}
collectgarbage()
local n = 0
for k, v in pairs(t) do n = n + 1 end
print(n)
--- weak and finalizer
local weak = setmetatable({}, {__mode = "k"})
local weakv = setmetatable({}, {__mode = "v"})
local obj = setmetatable({}, {__gc = function(o) print("in gc", weak[o], weakv[1]) end})
weak[obj] = "key kept"
weakv[1] = obj
obj = nil
collectgarbage()
print(next(weak) ~= nil, weakv[1])
collectgarbage()
print(next(weak))
--- collectgarbage options
print(collectgarbage("collect"), collectgarbage("stop"), collectgarbage("isrunning"), collectgarbage("restart"), collectgarbage("isrunning"))
print(type(collectgarbage("count")), collectgarbage("step"))
--- close values
do
  local a <close> = setmetatable({}, {__close = function(o, e) print(type(o), e) end})
end
local function f()
  local a <close> = setmetatable({}, {__close = function() print("close f") end})
  local function g() return "g" end
  return g()
end
print(f())
local function h(...)
  local a <close> = setmetatable({}, {__close = function() print("close h") end})
  return ...
end
print(h(1, 2, 3))

--- name fields found in the __index table, further on, or nowhere
local base = {far = "far", near = "base"}
local class = setmetatable({near = "class", method = function(self) return self.own end}, {__index = base})
local o = setmetatable({own = "own"}, {__index = class})
for i = 1, 3 do print(o.own, o.near, o.far, o.none, o:method()) end
o.near = "own near" print(o.near, class.near)
getmetatable(o).__index = base print(o.method, o.far)
getmetatable(o).__index = function(_, k) return k .. "!" end print(o.method, o.far)
getmetatable(o).__index = nil print(o.method, o.far)

--- name string methods follow the strings' metatable
local s = "Text"
local index = getmetatable(s).__index
print(s:upper(), s.lower(s), s.none, #s)
string.shout = function(x) return x .. "!" end print(s:shout())
getmetatable("").__index = {upper = function() return "other" end}
print(s:upper(), s.lower)
getmetatable("").__index = setmetatable({}, {__index = string})
print(s:upper(), s:shout())
getmetatable("").__index = index
print(pcall(function() return s:none() end))

--- name a __close which yields, and coroutines in loops
local co = coroutine.wrap(function()
  for i = 1, 3 do
    local closing <close> = setmetatable({}, {__close = function() coroutine.yield("closing " .. i) end})
    coroutine.yield("in " .. i)
  end
  return "over"
end)
for i = 1, 7 do print(co()) end

--- name a field with a long name which the object has, and its class too
local class = {a_field_name_which_is_longer_than_forty_bytes_ok = "class"}
local o = setmetatable({}, {__index = class})
print(o.a_field_name_which_is_longer_than_forty_bytes_ok)
o["a_field_name_which_is_longer_than_" .. "forty_bytes_ok"] = "own"
print(o.a_field_name_which_is_longer_than_forty_bytes_ok)
