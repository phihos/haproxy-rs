--- pcall
print(pcall(function() return 1, 2 end))
print(pcall(function() error("x") end))
print(pcall(error, "y"))
print(pcall(error))
print(pcall(error, nil))
print(pcall(pcall))
print(pcall(pcall, error, 1))
local ok, e = pcall(error, {msg = "tbl"}) print(ok, e.msg)
print(select('#', pcall(function() end)))
--- xpcall
print(xpcall(function() return "ok", 2 end, print))
print(xpcall(function() error("boom") end, function(m) return "handled: " .. m end))
print(xpcall(function(a, b) return a + b end, print, 3, 4))
print(xpcall(function() error("x") end, function(m) error("again") end))
print(xpcall(function() error("x") end, function(m) if m == "x2" then return "second" end error("x2", 0) end))
print(xpcall(function() error() end, function(m) return type(m) end))
print(xpcall(function() local t = nil; return t.x end, function(m) return m end))
print(xpcall(function() error({}) end, function(m) return type(m) end))
print(xpcall(error, function(m) return m end, "direct"))
--- handler sees frames
local function inner() error("deep") end
print(xpcall(inner, function(m) local t = {} return select(2, pcall(function() return m .. "!" end)) end))
--- error levels
local function f(l) error("lvl", l) end
for l = 0, 4 do
  local function g() f(l) end
  local function h()
    g()
  end
  print(pcall(h))
end
--- tostring
print(tostring(nil), tostring(true), tostring(false), tostring(10), tostring(1.5), tostring("s"), tostring(-0.0), tostring(1e300*1e10))
--- tonumber
print(tonumber("10"), tonumber("0x1F"), tonumber(" 12 "), tonumber("1e2"), tonumber("abc"), tonumber(""), tonumber("10a"), tonumber(nil), tonumber(true), tonumber({}))
print(tonumber("ff", 16), tonumber("FF", 16), tonumber("11", 2), tonumber("z", 36), tonumber("8", 8), tonumber("-10", 16), tonumber(" 7 ", 8), tonumber("", 10), tonumber("1.5", 10))
--- type select
print(type(1), type("a"), type({}), type(print), type(nil), type(false), type(coroutine.create(print)))
print(select('#'), select('#', nil, nil), select(2, 1, 2, 3), select(-2, 1, 2, 3))
--- next pairs
local t = {5, 6, 7}
print(next(t), next(t, 1), next(t, 3), next({}))
local n = 0 for k, v in pairs(t) do t[k] = nil n = n + 1 end print(n, next(t))
--- border
local t = {} for i = 1, 10 do t[i] = i end
t[10] = nil print(#t)
t[5] = nil print(#t)
t[9] = nil print(#t)
local u = {} u[1] = 1 u[2] = 2 u[4] = 4 print(#u)
local v = {nil, 2} print(#v)
local w = {1, nil, 3, nil} print(#w)
local x = {1, 2, 3, nil, 5, nil, nil, 8} print(#x)
local y = {} for i = 1, 20 do y[i] = true end for i = 8, 20 do y[i] = nil end print(#y)
local z = {n = 1} z[1] = 1 z[2] = 1 z[3] = nil print(#z)
local h = {} h[2] = 1 h[1] = 1 h[3] = 1 print(#h)
--- int key order
local t = {}
for _, k in ipairs{100, 3, 50, 7, 1000, 2, 99, 12, 64, 33, 5} do t[k] = k end
local o = {} for k in pairs(t) do o[#o+1] = k end
local s = "" for i = 1, #o do s = s .. o[i] .. " " end print(s)
--- mixed order
local t = {10, 20, 30, [7] = 70, [1.5] = 1, [true] = 2, [false] = 3}
local s = "" for k, v in pairs(t) do s = s .. tostring(k) .. "=" .. v .. " " end print(s)
--- order after deletes
local t = {}
for i = 1, 30 do t[i * 7 % 31] = i end
for i = 1, 30, 3 do t[i] = nil end
for i = 100, 110 do t[i] = i end
local s = "" for k, v in pairs(t) do s = s .. k .. " " end print(s, #t)
--- float keys
local t = {} t[1.0] = "a" t[2^53] = "b" print(t[1], next(t), t[2^53], unset)
--- load
print(load("return 1 + 1")())
print(load("syntax error here"))
print(load("x = ", "=name"))
print(load("x = ", "@file.lua"))
print(load("x = "))
print(load("\n\nx = "))
print(load("this is a very long chunk name that will certainly be truncated by the chunkid function ="))
print(pcall(load("error('in loaded')")))
print(pcall(load("error('in loaded')", "@some/very/long/path/that/goes/on/and/on/forever/and/ever/until/truncated.lua")))
print(pcall(load("error('in loaded')", "=a very long literal chunk name that is definitely longer than sixty characters in total")))
print(load("return ...", "v")(1, 2))
--- load env
local env = {x = 5}
print(load("return x", "c", "t", env)())
print(load("y = 1", "c", "t", env)(), env.y, y)
print(pcall(load("return x", "c", "t", nil)))
print(pcall(load("return print", "c", "t", {})))
--- load reader
local parts = {"return ", "1 ", "+ ", "41"}
local i = 0
print(load(function() i = i + 1 return parts[i] end)())
print(type(load(function() return nil end)))
print(load(function() return {} end))
print(load(function() error("reader failed") end))
local n = 0
print(load(function() n = n + 1 if n == 1 then return "return ]" end return "" end))
--- load modes
print(load("return 1", "x", "b"))
print(load("\27Lua", "x", "t"))
--- assert returns
print(assert(true, "no"))
print(assert(1, 2, 3))
print(pcall(assert, false))
print(pcall(assert, false, "with message"))
print(pcall(assert, nil, nil))
--- globals
x = 5
print(_G.x, _G._G == _G, _VERSION, rawget(_G, "x"))
_G.y = 6 print(y)
_ENV.z = 7 print(z)
--- print nil and embedded
print()
print(nil, "a\0b", "")
--- string coercion in concat
print(1 .. "", -0.0 .. "", 1e100 .. "", 100 // 1 .. "", 2^63 .. "")
--- number keys
local t = {} t[1] = "int" print(t[1.0]) t[2.0] = "float" print(t[2])
for k in pairs(t) do print(k) end
--- integer overflow wraps
print(9223372036854775807 + 1, -9223372036854775808 - 1, 9223372036854775807 * 2, -(-9223372036854775808), -9223372036854775808 // -1, -9223372036854775808 % -1)
--- float int compare
print(2^53 == 9007199254740993, 9007199254740993 == 2^53, 9007199254740993 > 2^53, 1 == 1.0000000001, 3 < 3.5, 4 > 3.5, unset)
--- mod and idiv signs
for _, a in ipairs{7, -7, 7.0, -7.0} do
  for _, b in ipairs{3, -3, 3.0, -3.0} do
    print(a // b, a % b)
  end
end
print(1 % math, pcall)
--- collectgarbage takes numbers behind the options which set something
for _, a in ipairs({{"step", "x"}, {"step", 1.5}, {"setpause", "x"}, {"setstepmul", {}}, {"incremental", {}},
    {"incremental", 1, 2, "x"}, {"generational", 1, "x"}, {"count", "x"}}) do
  print(a[1], (pcall(function() collectgarbage(table.unpack(a)) end)))
  print(select(2, pcall(function() collectgarbage(table.unpack(a)) end)))
end
--- collectgarbage gives back what was set, as C keeps it: a quarter in one byte
print(collectgarbage("setpause"), collectgarbage("setpause"))
print(collectgarbage("setpause", 150), collectgarbage("setpause", 1023), collectgarbage("setpause", 1024))
print(collectgarbage("setpause", -8), collectgarbage("setpause", -3), collectgarbage("setpause", 1 << 40))
print(collectgarbage("setpause", (1 << 32) + 500), collectgarbage("setpause", 200))
print(collectgarbage("setstepmul", 7), collectgarbage("setstepmul", 400), collectgarbage("setstepmul"), collectgarbage("setstepmul"))
print(collectgarbage("generational"), collectgarbage("generational", 10, 200), collectgarbage("incremental"))
print(collectgarbage("incremental"), collectgarbage("incremental", 120, 300, 10), collectgarbage("setpause"), collectgarbage("setstepmul"))
print(collectgarbage("incremental", 0, 0, 0), collectgarbage("setpause", 200), collectgarbage("setstepmul", 100))
print(collectgarbage("generational", 0, 800), collectgarbage("collect"), collectgarbage("generational"), collectgarbage("incremental"))
