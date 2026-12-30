--- traceback
local function f(...) return debug.traceback(...) end
print(f()) print(f("msg")) print(f("msg", 2)) print(f(nil)) print(f(42)) print(debug.traceback({}) ~= nil, type(debug.traceback(true)))
local t = {m = function(self) local x = f("in method") return x end} print(t:m())
local function deep(n) if n == 0 then return debug.traceback() end local r = deep(n - 1) return r end print(deep(30))
local co = coroutine.create(function() local function g() coroutine.yield() end g() end) coroutine.resume(co) print(debug.traceback(co)) print(debug.traceback(co, "m", 1))
print(pcall(function() return debug.traceback() end))
print((function() return select(2, xpcall(error, debug.traceback, "oops")) end)())
for k in pairs{a = 1} do print(debug.traceback()) end
--- getinfo
local function show(i, keys) if not i then print(i) return end local r = {} for _, k in ipairs(keys) do r[#r+1] = k .. "=" .. tostring(i[k]) end print(table.concat(r, " ")) end
local all = {"source", "short_src", "linedefined", "lastlinedefined", "what", "currentline", "nups", "nparams", "isvararg", "name", "namewhat", "istailcall", "ftransfer"}
local up = 1
local function f(a, b) show(debug.getinfo(1), all) show(debug.getinfo(2), all) return up end
f()
show(debug.getinfo(f), all) show(debug.getinfo(print), all) show(debug.getinfo(1, "S"), all) show(debug.getinfo(50), all) show(debug.getinfo(0, "n"), all)
print(debug.getinfo(1, "f").func ~= nil, debug.getinfo(print, "f").func == print)
local l = debug.getinfo(function()
  local x = 1
  return x
end, "L").activelines local r = {} for k in pairs(l) do r[#r+1] = k end table.sort(r) print(table.concat(r, ","))
print(pcall(debug.getinfo, 1, ">")) print(pcall(debug.getinfo, 1, "z")) print(pcall(debug.getinfo, {}))
--- locals and upvalues
local function f(p1, p2, ...)
  local a, b = 10, "x"
  for i = 1, 12 do local n, v = debug.getlocal(1, i) if not n then break end if n:sub(1, 1) ~= "(" then io.write(n, "=", tostring(v), " ") end end print()
  print(debug.getlocal(1, -1)) print(debug.getlocal(1, -2)) print(debug.getlocal(1, -3))
  print(debug.setlocal(1, 3, 99), p1, p2, a, b) print(debug.setlocal(1, 40, 1)) print(debug.setlocal(1, -1, "v"), ...)
end
f(1, 2, 3, 4)
print(debug.getlocal(f, 1), debug.getlocal(f, 2), debug.getlocal(f, 3), debug.getlocal(print, 1))
print(pcall(debug.getlocal, 20, 1)) print(pcall(debug.setlocal, 20, 1, 1)) print(pcall(debug.setlocal, 1, 1))
local u1, u2 = 1, 2
local function g() return u1 + u2 end
local function h() return u2 end
print(debug.getupvalue(g, 1)) print(debug.getupvalue(g, 2)) print(select("#", debug.getupvalue(g, 3))) print(debug.setupvalue(g, 1, 10), g()) print(select("#", debug.setupvalue(g, 9, 10)))
print(debug.upvalueid(g, 2) == debug.upvalueid(h, 1), debug.upvalueid(g, 1) == debug.upvalueid(h, 1), type(debug.upvalueid(g, 1)), debug.upvalueid(g, 9))
debug.upvaluejoin(g, 1, h, 1) print(g())
print(pcall(debug.upvaluejoin, g, 3, h, 1)) print(pcall(debug.upvaluejoin, print, 1, h, 1))
local w = coroutine.wrap(print) local n, v = debug.getupvalue(w, 1) print(n, type(v))
--- tables
local t = setmetatable({}, {__metatable = "locked"}) print(getmetatable(t), type(debug.getmetatable(t)), debug.getmetatable(1), type(debug.getmetatable("")))
print(debug.setmetatable(1, {__index = function(n, k) return k .. n end})) print((5).hello) debug.setmetatable(1, nil)
print(pcall(debug.setmetatable, 1, 5)) print(pcall(debug.getmetatable))
local r = debug.getregistry() print(type(r), r._LOADED == package.loaded, r[2] == _G, type(r._PRELOAD), type(r["FILE*"]))
print(debug.getuservalue(1), debug.getuservalue(io.stdout), pcall(debug.setuservalue, 1, 1))
print(debug.setcstacklimit(10))
--- sethook_lines_and_calls
local function h(ev, line)
  local i = debug.getinfo(2, "nSl")
  print(ev, line, i.name, i.namewhat, i.what, i.currentline)
end
local function add(a, b)
  local c = a + b
  return c
end
local function tail(x) return add(x, 1) end
local function va(...) local n = select("#", ...) return n end
local function loop()
  local s = 0
  for i = 1, 3 do s = s + i end
  local j = 0
  while j < 2 do j = j + 1 end
  repeat j = j - 1 until j == 0
  if j == 9 then
    s = 2
  else
    s = s
  end
  return s
end
debug.sethook(h, "crl")
print(tail(5), loop(), va(1, 2))
table.sort({3,1,2}, function(a, b) return a < b end)
print(pcall(function() error("y") end))
do local c <close> = setmetatable({}, {__close = function() end}) end
debug.sethook()
--- sethook_gethook
local function h() end
print(debug.gethook())
debug.sethook(h, "lrc", 5)
local a, b, c = debug.gethook()
debug.sethook()
print(a == h, b, c)
debug.sethook(h, "")
print(debug.gethook())
local co = coroutine.create(function(a) local x = a x = coroutine.yield(x) return x end)
debug.sethook(co, h, "l", -3)
print(debug.gethook())
print((debug.gethook(co)) == h, select(2, debug.gethook(co)))
debug.sethook(h, "x\0c")
print(select(2, debug.gethook()))
debug.sethook(h, "l")
local co2 = coroutine.create(function() end)
debug.sethook()
print(debug.gethook(co2))
--- sethook_coroutine
local function h(ev, line)
  local i = debug.getinfo(2, "nSl")
  print(ev, line, i.name, i.namewhat, i.what, i.currentline)
end
local co = coroutine.create(function(a)
  local x = a
  x = coroutine.yield(x)
  return x
end)
debug.sethook(co, h, "crl")
print(coroutine.resume(co, 1))
print(coroutine.resume(co, 2))
--- sethook_errors
local function h() end
print(pcall(debug.sethook, 1, "l"))
print(pcall(debug.sethook, h))
print(pcall(debug.sethook, h, {}))
print(pcall(debug.sethook, h, "l", "x"))
debug.sethook(function(e) error("in hook " .. e) end, "l")
print(pcall(function() local q = 1 return q end))
print(select(2, debug.gethook()))
debug.sethook(function(e) debug.sethook() print(debug.traceback()) end, "l")
local w = 1
debug.sethook(function(e) error({}) end, "c")
print(select("#", pcall(function() end)))
--- sethook_off_for_the_handler_after_a_hook_overflows
-- The call of the hook is the call which is one too many: hooks stay off for the message handler.
local events = {}
debug.sethook(function(e) events[#events + 1] = e end, "crl")
local ok, message = xpcall(function() error("x") end, function(m) error("again") end)
local caught = #events
local closed = pcall(function() local t <close> = setmetatable({}, {__close = function() error("c") end}) error("o") end)
debug.sethook()
print(ok, message, caught, closed, #events - caught)
