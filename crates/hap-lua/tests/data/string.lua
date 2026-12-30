--- basic functions
print(("hello"):len(), #"abc", string.sub("hello", 2, 4), ("hello"):sub(-3), ("hello"):sub(0), ("hello"):sub(10), ("hello"):sub(3, -10))
print(("abc"):reverse(), ("AbC"):lower(), ("AbC"):upper(), ("ab"):rep(3), ("ab"):rep(3, ","), ("x"):rep(0), ("x"):rep(-1), ("x"):rep(1, "sep"))
print(("abc"):byte(), ("abc"):byte(-1), ("abc"):byte(1, -1)) print(("abc"):byte(5)) print(string.char(), string.char(72, 105), string.len(123), string.upper(1.5))
--- argument errors
print(pcall(string.rep)) print(pcall(string.rep, "x")) print(pcall(string.rep, "x", 1.5)) print(pcall(string.rep, "x", "a")) print(pcall(string.char, 256)) print(pcall(string.char, -1)) print(pcall(string.sub, "a")) print(pcall(string.len)) print(pcall(string.len, {}))
print(pcall(string.rep, "x", 1<<40)) print(pcall(string.rep, "xy", 1<<30)) print(pcall(string.rep, "", 1000))
local s = "abc" print(pcall(s.rep, s)) print(pcall(function() return s:rep() end)) print(pcall(function() return s:rep("x") end)) print(pcall(function() local t = {rep = string.rep} return t:rep(1) end)) print(pcall(function() return ("x").len(5) end))
print(pcall(function() return string.dump(print) end))
--- metamethods
print("10" + 1, "3.0" * 2, "7" // 2, "7" % "3", -"2", "2" ^ 2, "1" / "2", "0x10" + 0, " 5 " - 1)
print(pcall(function() return "a" + 1 end))
print(pcall(function() return 1 + "a" end))
print(pcall(function() local x = "x" return x * {} end))
print(pcall(function() return "1" // 0 end))
print(pcall(function() return "1" % 0 end))
print(pcall(function() return -"a" end))
print(pcall(function() return "a" .. {} end))
print(pcall(function() return "1" & 1 end))
print(pcall(function() return "a" < 1 end))
local v = setmetatable({}, {__add = function(a, b) return "custom" end}) print("1" + v, v + "1", "a" + v)
print(getmetatable("x").__index == string, getmetatable("").__name)
print(pcall(function() local s = "x" return s.nothing end)) print(pcall(function() local s = "x" s.a = 1 end)) print(("x")[1])
--- find
print(string.find("hello world", "o w")) print(string.find("hello world", "o", 6)) print(string.find("hello", "l+")) print(string.find("hello", "")) print(string.find("hello", "", 10)) print(string.find("hello", "", 6)) print(string.find("hello", "(h)(e)")) print(string.find("a.b", ".", 1, true)) print(string.find("abc", "b", -1)) print(string.find("abc", "[b-c]+"))
print(string.find("a\0b\0c", "\0c")) print(string.find("a\0b", "%z")) print(string.find("abc", "^b")) print(string.find("abc", "^a")) print(string.find("abc", "c$")) print(string.find("a$c", "a$c")) print(string.find("a^c", "a^c"))
--- match and classes
for _, p in ipairs{"%a+", "%c", "%d+", "%g+", "%l+", "%p+", "%s+", "%u+", "%w+", "%x+", "%A+", "%D+", "%S+", "%W+", "[^%a%d]+", "[%]]", "[]]", "[^]]+", "[a-]+", "[-a]+", "[%-]", "[z-a]", ".-b", "a-b", "a?b", "(a)(b)(c)", "((%w+)@(%w+))", "()a()", "%b()", "%b<>", "%f[%w]%w+", "%f[%z]", "(.)%1", "(%d)(%d)%2%1", "x*", "%.", "[%w_]+"} do print(p, string.match("Hello, World_42! ()<a<b>c> aabbab 1221 ]-^ \t\n abc user@host \0", p)) end
--- pattern errors
for _, p in ipairs{"%", "[", "[a", "[^", "(", ")", "(()", "%b", "%ba", "%f", "%fa", "%1", "%0", "(%1)", "a%", "[%", "((((((((((((((((((((((((((((((((( "} do print(p, pcall(string.find, "abc(", p)) end
print(pcall(string.match, "a", ("("):rep(32) .. ("a"):rep(1)))
print(pcall(string.match, "a", ("()"):rep(33)))
print(pcall(string.match, "a", ("()"):rep(32)))
print(pcall(string.find, ("a"):rep(300), ("a?"):rep(199) .. "a"))
print(pcall(string.find, ("a"):rep(300), ("a?"):rep(200) .. "a"))
print(pcall(string.find, ("a"):rep(300), (".-"):rep(250) .. "b"))
--- gmatch
for k, v in string.gmatch("a=1, b=2", "(%w+)=(%w+)") do io.write(k, ":", v, ";") end print()
for w in string.gmatch("one two three", "%a+") do io.write("[", w, "]") end print()
for w in string.gmatch("abc", "") do io.write("<", w, ">") end print()
for w in string.gmatch("abc", "x*") do io.write("<", w, ">") end print()
for w in string.gmatch("abcabc", "b", 3) do io.write(w) end print()
for w in string.gmatch("abc", "b", -10) do io.write(w) end print()
for w in string.gmatch("abc", "", 10) do io.write("!") end print()
for w in string.gmatch("^a^a", "^a") do io.write(w) end print()
local f = string.gmatch("ab", ".") print(f(), f(), f(), f())
for a, b in string.gmatch("hello", "()l()") do io.write(a, "-", b, " ") end print()
--- gsub
print(string.gsub("hello world", "o", "0")) print(string.gsub("hello", "", "-")) print(string.gsub("hello world", "%w+", "<%0>")) print(string.gsub("hello world", "(%w+) (%w+)", "%2 %1")) print(string.gsub("abc", "b", "%%")) print(string.gsub("abc", ".", {a = "1", b = false, c = 3})) print(string.gsub("abc", ".", function(c) if c == "b" then return nil end return c:upper() end)) print(string.gsub("abc", "(.)", "%1%1", 2)) print(string.gsub("abc", ".", "x", 0)) print(string.gsub("abc", ".", "x", -1)) print(string.gsub("abc", "^.", "x")) print(string.gsub("abc", "()", "%1")) print(string.gsub("abc", "x", "y")) print(string.gsub("abc", "b*", "-")) print(string.gsub(123, 2, 5)) print(string.gsub("abc", "b", 1.5))
print(pcall(string.gsub, "abc", "b", "%2")) print(pcall(string.gsub, "abc", "b", "%x")) print(pcall(string.gsub, "abc", "b", "a%")) print(pcall(string.gsub, "abc", "b", "%1"))
print(pcall(string.gsub, "abc", "b", true)) print(pcall(string.gsub, "abc", "b")) print(pcall(string.gsub, "abc", "b", nil)) print(pcall(string.gsub, "abc", ".", {a = true})) print(pcall(string.gsub, "abc", ".", function() return {} end)) print(pcall(string.gsub, "abc", ".", "x", "y"))
print(pcall(string.gsub, "abc", ".", function(c) error("in " .. c) end))
print(string.gsub("abc", ".", setmetatable({}, {__index = function(t, k) return k .. k end})))
print(pcall(string.gsub, "abc", ".", function() coroutine.yield() end))
local co = coroutine.wrap(function() return (string.gsub("ab", ".", function(c) return coroutine.isyieldable() and "y" or "n" end)) end) print(co())
--- gsub with garbage
local t = {} for i = 1, 3 do t[i] = string.gsub(("abcdefgh"):rep(200), ".", function(c) collectgarbage() return c .. "." end) end print(#t[1], t[1] == t[3], t[2]:sub(1, 10))
local n = 0 print((string.gsub(("k"):rep(5000), "k", setmetatable({}, {__index = function(_, k) n = n + 1 local x = {} return tostring(n % 10) end})):sub(1, 30)), n)
--- long strings made apart are one value and one key
local a = string.rep("ab", 30)
local b = string.rep("a", 1) .. string.rep("ba", 29) .. "b"
local c = ("x" .. a):sub(2)
print(a == b, b == c, rawequal(a, c), a ~= b, a < b, a <= b, a == a .. "x", a == string.rep("ba", 30))
local t = {[a] = 1}
print(t[b], t[c], rawget(t, b), next(t, b), next(t, c))
t[b] = 2
rawset(t, c, t[c] + 1)
local n = 0
for k, v in pairs(t) do n = n + 1 print(k == a, v) end
print(n)
t[b] = nil
print(t[a], t[c], next(t, c), next(t))
collectgarbage()
t[c] = 4
print(t[a], t[b])
local e = ""
print(a .. e == a, e .. a .. e == a, (e .. e) .. a == b, a .. e .. b == a .. b)
--- long keys held by a table only, through collections
local t, long = {}, string.rep("k", 50)
for i = 1, 200 do t[long .. i] = i end
collectgarbage()
local sum = 0
for i = 1, 200 do sum = sum + t[long .. i] end
for i = 1, 200, 2 do t[long .. i] = nil end
collectgarbage()
for i = 1, 200 do sum = sum + (t[long .. i] or 0) end
local n = 0
for k, v in pairs(t) do n = n + 1; assert(t[k:sub(1)] == v) end
print(sum, n)
--- long literals and metamethods
local mt = {__index = function(_, k) return #k end, __newindex = function(t, k, v) rawset(t, k, v .. "!") end}
local t = setmetatable({}, mt)
print(t.a_name_which_is_longer_than_forty_bytes_for_sure_and_more)
t.a_name_which_is_longer_than_forty_bytes_for_sure_and_more = "v"
print(t.a_name_which_is_longer_than_forty_bytes_for_sure_and_more)
print(t["a_name_which_is_longer_than_forty_bytes_" .. "for_sure_and_more"])
local x = "a_long_literal_which_is_written_twice_in_this_chunk_of_code"
local y = "a_long_literal_which_is_written_twice_in_this_chunk_of_code"
print(x == y, string.format("%p", x) == string.format("%p", y))
local z = string.rep("z", 41)
print(string.format("%p", z) == string.format("%p", string.rep("z", 41)))
print(string.format("%p", z) == string.format("%p", z .. ""), string.format("%p", z) == string.format("%p", "" .. z))
