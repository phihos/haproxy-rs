--- math-functions-over-every-kind-of-argument
local t = {}
local args = {0, 1, -1, 7, -7, math.maxinteger, math.mininteger, 0.0, -0.0, 1.5, -1.5, 3.0, 1e300, -1e300,
  1/0, -1/0, 0/0, 2^63, "3", "3.5", "x", "", true, false, {}, print, nil}
local names = {"abs", "ceil", "cos", "exp", "floor", "sin", "sqrt", "tan", "type"}
local function show(...)
  local out = {}
  for i = 1, select('#', ...) do
    local v = select(i, ...)
    v = tostring(v)
    if v:match("^-?nan") then v = "nan" end
    if v:match("^%a+: ") then v = v:match("^%a+") end
    out[#out + 1] = v
  end
  return table.concat(out, " ")
end
for _, n in ipairs(names) do
  local f = math[n]
  for i = 1, #args + 1 do
    local a = args[i]
    print(n, i, show(pcall(function() local x = f(a) return x, math.type(x) end)))
  end
  print(n, show(pcall(function() return f() end)))
end
for _, n in ipairs({"fmod", "max", "min"}) do
  local f = math[n]
  for i = 1, #args do
    for j = 1, #args do
      local a, b = args[i], args[j]
      print(n, i, j, show(pcall(function() local x = f(a, b) return x, math.type(x) end)))
    end
  end
  print(n, show(pcall(function() return f() end)), show(pcall(function() return f(4) end)))
  print(n, show(pcall(function() return f(3, 9, 1.5, -2, 9.0, -2.0) end)))
end

--- what-a-call-leaves-in-the-registers
local function count(...) return select('#', ...), ... end
local a, b, c = math.floor(1.5)
print(a, b, c)
local d, e = math.abs(-1), math.abs(-2)
print(d, e, count(math.ceil(1.5)))
print(count(math.floor(2.5), math.floor(3.5)))
local x, y, z = string.len("abc"), rawlen({1, 2}), type(nil)
print(x, y, z, count(type(1), type("s"), type({}), type(print), type(true), type(nil)))
local t = {math.max(1, 2), math.min(1, 2)}
print(#t, t[1], t[2])
print(rawequal(t, t), rawequal(1, 1.0), rawequal("a", "a"), rawget(t, 1), rawget(t, "no"), rawget(t, nil))
print(pcall(rawequal, 1), pcall(rawget, 1, 2), pcall(rawget, t), pcall(rawlen, 1))
print(select('#'), select('#', nil, nil), select('#x', 1), select(2, 'a', 'b', 'c'))
print(pcall(type))

--- strings-by-byte-and-length
local s = "h\0llo"
for i = -8, 8 do print(i, s:byte(i)) end
print(s:byte(), s:byte(nil), s:byte(2, 4), s:byte(2, nil), ("x"):len(), string.len(""), string.len(12.5))
print(("").byte(""), pcall(string.byte), pcall(string.byte, s, "2"), pcall(string.byte, s, 1.5))
print(pcall(string.len), pcall(string.len, {}))

--- errors-of-short-functions-name-them
print(pcall(function() local x = math.floor("x") end))
print(pcall(function() local x = math.fmod(1, 0) end))
print(pcall(function() local m = math local x = m.max(1, "a") end))
print(pcall(function() local s = "abc" local x = s:len() local y = s:byte({}) end))

--- hooks-see-short-functions
local seen = {}
debug.sethook(function(e) seen[#seen + 1] = e .. " " .. tostring(debug.getinfo(2, "n").name) end, "cr")
local x = math.floor(1.5)
x = type(x)
debug.sethook()
print(table.concat(seen, ", "))

--- strings-cut-without-a-frame
local s = "h\0llo world"
for i = -14, 14 do
  io.write(i, ":", s:sub(i), "|")
  for j = -14, 14 do io.write(s:sub(i, j), ",") end
  print(s:sub(i, nil))
end
print(pcall(string.sub, s), pcall(string.sub, s, "2", "3"), pcall(string.sub, s, 1.0, 2), pcall(string.sub, s, 1.5))
print(pcall(string.sub, 12345, 2, 3), (""):sub(1), math.maxinteger, s:sub(math.mininteger, math.maxinteger))
local a, b, c = s:sub(1, 2)
print(a, b, c)
local t = {}
for i = 1, 20000 do t[#t + 1] = tostring(i):rep(20):sub(2, 30) end
print(#t, t[1], t[20000])

--- strings-made-without-a-frame
local long = string.rep("aB", 200)
local args = {"", "a", "Hello World", "\0Z\255", long, 1, -7, 1.5, 0.0, 1e100, true, false, nil, {}}
local function show(...)
  local out = {}
  for i = 1, select('#', ...) do
    local v = tostring((select(i, ...)))
    if v:match("^%a+: ") then v = v:match("^%a+") end
    if #v > 40 then v = #v .. ":" .. v:sub(1, 20) .. ".." .. v:sub(-20) end
    out[#out + 1] = v
  end
  return table.concat(out, " ")
end
for i = 1, #args + 1 do
  local a = args[i]
  print(i, show(pcall(function() local x = string.upper(a) return x end)))
  print(i, show(pcall(function() local x = string.lower(a) return x end)))
  print(i, show(pcall(function() local x = tostring(a) return x end)))
  for _, n in ipairs({-1, 0, 1, 2, 3, 127, 128, 129, 300, 2.0, "2", 1.5}) do
    print(n, show(pcall(function() local x = string.rep(a, n) return x end)))
    print(show(pcall(function() local x = string.rep(a, n, ", ") return x end)),
      show(pcall(function() local x = string.rep(a, n, 7, "more") return x end)))
  end
end
print(pcall(string.upper), pcall(string.rep, "a"), pcall(string.rep, "a", math.maxinteger))
print(string.rep("", 5), string.rep("", 5, ""), string.rep("x", 3, nil), string.upper("x", "y"), tostring("x", 2))
print(select('#', string.upper("a")), select('#', tostring(1)), select('#', string.rep("a", 2)))

--- tostring-of-a-string-or-number-with-a-metamethod
getmetatable("").__tostring = function(s) return "string " .. s end
local x = tostring("s")
print(x, tostring(1), string.upper("s"))
getmetatable("").__tostring = nil
debug.setmetatable(1, {__tostring = function() return "a number" end, __name = "N"})
x = tostring(1)
print(x, tostring("s"), tostring(2.5))
debug.setmetatable(1, nil)
x = tostring(1)
print(x)

--- strings-made-near-the-memory-limit
local made = {}
for i = 1, 2000 do made[#made + 1] = string.upper("some text " .. i) end
for i = 1, 2000 do made[#made + 1] = string.rep("ab", 40, i % 7 == 0 and "," or "") .. tostring(i * 1.5) end
print(#made, made[1], made[2000], #made[4000])
--- rep of every shape around the short result
for _, s in ipairs{"", "a", "ab", "abc", string.rep("x", 100)} do
  for _, sep in ipairs{"", ",", "--+"} do
    for _, n in ipairs{1, 2, 3, 5, 64, 85, 128, 256, 257} do
      local r = string.rep(s, n, sep)
      io.write(#r, " ", r:sub(1, 12), " ", r:sub(-12), ";")
    end
    print()
  end
end
