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
