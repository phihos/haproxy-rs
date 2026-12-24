--- basics
local t = {1, 2, 3} table.insert(t, 4) table.insert(t, 1, 0) table.insert(t, 3, "x") print(table.concat(t, ","), #t) print(table.remove(t), table.remove(t, 1), table.remove(t, 2), table.concat(t, ",")) print(table.remove({}), table.remove({}, 0), table.remove({1}, 2))
print(table.concat({}, ","), table.concat({1}, ","), table.concat({1, 2.5, "a"}), table.concat({1, 2, 3}, ", ", 2), table.concat({1, 2, 3}, "-", 2, 3), table.concat({1, 2, 3}, "-", 3, 2))
local p = table.pack(1, nil, 3) print(p.n, p[1], p[2], p[3], table.pack().n) print(table.unpack({1, 2, 3})) print(table.unpack({1, 2, 3}, 2)) print(table.unpack({1, 2, 3}, -1, 1)) print(table.unpack({}, 1, 0), table.unpack({1}, 2, 1)) print(select("#", table.unpack({nil, nil}, 1, 5)))
print(table.concat(table.move({1, 2, 3}, 1, 3, 2), ",")) print(table.concat(table.move({1, 2, 3, 4}, 2, 4, 1), ",")) print(table.concat(table.move({1, 2, 3}, 1, 3, 1, {}), ",")) print(table.concat(table.move({1, 2, 3}, 3, 1, 1), ",")) print(table.concat(table.move({1,2}, 1, 2, 3, {9, 9}), ","))
--- errors
local function e(...) print(pcall(...)) end
e(table.insert, {}, 3, 1) e(table.insert, {}, 0, 1) e(table.insert, {}, 1, 2, 3) e(table.insert, {}) e(table.insert, 1, 2) e(table.insert, nil, 2) e(table.remove, {1, 2}, 4) e(table.remove, {}, 2) e(table.concat, {{}}) e(table.concat, {1, true}, ",") e(table.concat, {1, nil, 3}, ",", 1, 3) e(table.concat, 5) e(table.concat, {}, {}) e(table.unpack, {}, 1, 1e8) e(table.unpack, {}, 1, math.maxinteger) e(table.unpack, {}, math.mininteger, math.maxinteger) e(table.unpack, 5) e(table.move, {}, 1, math.maxinteger, 2) e(table.move, {}, -1, math.maxinteger, 2) e(table.move, {}, 1, 2, math.maxinteger) e(table.move, 1, 1, 2, 3) e(table.move, {}, 1, 2, 3, 4) e(table.sort, 1) e(table.sort, {1, 2}, 3) e(table.sort, {3, 1, "a"}) e(table.sort, {{}, {}}) e(table.sort, setmetatable({}, {__len = function() return math.maxinteger end})) e(table.sort, {1}, "not checked")
--- metamethods
local log = {}
local store = {10, 20, 30}
local proxy = setmetatable({}, {__index = function(_, k) log[#log+1] = "g" .. tostring(k) return store[k] end, __newindex = function(_, k, v) log[#log+1] = "s" .. tostring(k) .. "=" .. tostring(v) store[k] = v end, __len = function() return #store end})
table.insert(proxy, 40) table.insert(proxy, 1, 5) print(table.concat(log, " ")) log = {} print(table.concat(proxy, ",")) print(table.concat(log, " ")) log = {} print(table.remove(proxy, 2), table.unpack(proxy)) print(table.concat(log, " ")) log = {} table.sort(proxy, function(a, b) return a > b end) print(table.concat(log, " ")) print(table.concat(store, ","))
log = {} table.move(proxy, 1, 3, 2) print(table.concat(log, " "))
print(pcall(table.concat, setmetatable({}, {__len = function() return "x" end}))) print(table.concat(setmetatable({}, {__len = function() return "2" end, __index = function(_, i) return i end})))
local eq = setmetatable({}, {__eq = function() print("eq") return true end}) local eq2 = setmetatable({1, 2, 3}, getmetatable(eq)) eq[1], eq[2], eq[3] = 1, 2, 3 local r = table.move(eq2, 1, 2, 2, eq) print(r[1], r[2], r[3])
local smt = {__lt = function(a, b) return a.v < b.v end} local objs = {} for i, v in ipairs{5, 2, 8, 1} do objs[i] = setmetatable({v = v}, smt) end table.sort(objs) print(objs[1].v, objs[2].v, objs[3].v, objs[4].v)
--- sort
local function run(n, seed, cmp)
  local t, x = {}, seed
  for i = 1, n do x = (x * 1103515245 + 12345) % 2147483648 t[i] = x % (n + 3) end
  local log = {}
  local calls = 0
  local ok, err = pcall(table.sort, t, function(a, b) calls = calls + 1 if calls <= 40 then log[#log+1] = a .. "<" .. b end if cmp then return cmp(a, b, calls) end return a < b end)
  print(n, ok, err, calls, table.concat(log, " "), table.concat(t, " ", 1, math.min(n, 30)))
end
for _, n in ipairs{0, 1, 2, 3, 4, 5, 7, 10, 33, 101, 257, 1000} do run(n, 7) end
run(10, 3, function() return true end)
run(10, 3, function() return false end)
run(100, 3, function() return true end)
run(10, 5, function(a, b) return a <= b end)
run(50, 5, function(a, b) return a ~= b end)
run(8, 5, function(a, b, n) return n % 3 == 0 end)
local t = {} for i = 1, 2000 do t[i] = (i * 7919) % 2000 end table.sort(t) print(t[1], t[1000], t[2000])
local s = {"b", "a", "C", "aa", ""} table.sort(s) print(table.concat(s, "|"))
print(pcall(table.sort, {3, 2, 1}, function() error("boom") end)) print(pcall(table.sort, {3, 2, 1}, function() coroutine.yield() end))
local u = {5, 4, 3, 2, 1} table.sort(u, function(a, b) collectgarbage() return a < b end) print(table.concat(u))
local strs = {} for i = 1, 100 do strs[i] = tostring((i * 37) % 101) .. "x" end table.sort(strs, function(a, b) collectgarbage() return a < b end) print(table.concat(strs, ",", 1, 10))
