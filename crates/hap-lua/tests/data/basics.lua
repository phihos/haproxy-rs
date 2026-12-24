--- arithmetic
print(1+2, 3-5, 4*2.5, 7/2, 7//2, 7%3, -7//2, -7%3, 7%-3, 2^10, -(3), 7.5//2, -7.5%2)
--- integer float
print(1, 1.0, -0.0, 100//1.0, 3/1, 2^63, -2^63, 9223372036854775807, -9223372036854775808, 0x7fffffffffffffff+1)
--- float format
print(0.1, 1/3, 1e100, 1e14, 1e13, 1e-5, 123456.789, 1/0, -1/0, 0/0, -(0/0), unset)
--- numerals
print(0xff, 0XA.8p1, 3e2, .5, 3., 0x10000000000000000, 18446744073709551615, 9223372036854775808)
--- bitwise
print(5&3, 5|3, 5~3, ~5, 1<<4, 256>>4, -1>>1, 1<<64, 1<<-1, 3.0&1)
--- comparisons
print(1<2, 2<=2, 3>4, 4>=4, 1==1.0, 1~=2, "a"<"b", "abc"<"abd", "a\0b"<"a\0c", 1<1.5, 9007199254740993 < 9007199254740992.0, 2^63 > 9223372036854775807)
--- concat
print("a".."b"..1 .. 2.5 .. "c", 1 .. 2)
--- long strings
print([[
hello
world]])
print([==[a]]b]=]c]==], #[[

x]])
--- escapes
print("a\tb\\n\65\x41\u{48}\u{20AC}|\z
      after", '\'', "\"", "x\
y")
--- logic
print(nil or 1, false or nil, 1 and 2, nil and 1, false and nil, not nil, not 0, 1 or error("x"))
--- short circuit values
local a, b, c = nil, 5, false
print(a and b or c, b and a or 7, (a or b) and (c or "d"), not a == not c, a == nil and b ~= 3)
--- conditions
local t = {}
for i = 1, 10 do
  if i % 2 == 0 and i > 4 or i == 1 then t[#t+1] = i end
end
print(#t, t[1], t[2], t[3], t[4])
--- while repeat
local i, s = 0, 0
while i < 10 do i = i + 1; s = s + i end
repeat s = s - 1; i = i - 1 until i == 0
print(i, s)
--- for loops
for i = 3, 1, -1 do io = i; print(i) end
for i = 1.0, 2 do print(i) end
for i = 1, 0 do print("no") end
for i = 9223372036854775806, 9223372036854775807 do print(i) end
for i = 1, 2.9 do print(i) end
for i = "1", 2 do print(i) end
--- break goto
for i = 1, 10 do
  if i == 3 then goto continue end
  if i == 5 then break end
  print(i)
  ::continue::
end
do
  local k = 0
  ::top::
  k = k + 1
  if k < 3 then goto top end
  print(k)
end
--- closures
local fs = {}
for i = 1, 3 do local j = i * 10; fs[i] = function() j = j + 1; return j, i end end
print(fs[1]()) print(fs[1]()) print(fs[2]()) print(fs[3]())
--- shared upvalue
local function counter()
  local n = 0
  return function() n = n + 1; return n end, function() return n end
end
local inc, get = counter()
inc(); inc()
print(get())
--- closures in while
local fs, i = {}, 1
while i <= 3 do local x = i; fs[#fs+1] = function() return x end; i = i + 1 end
print(fs[1](), fs[2](), fs[3]())
--- closures in repeat
local fs, i = {}, 0
repeat i = i + 1; local x = i; fs[#fs+1] = function() return x end until x >= 3
print(fs[1](), fs[2](), fs[3]())
--- goto closes upvalues
local fs = {}
local i = 1
::a::
local x = i
fs[i] = function() return x end
i = i + 1
if i <= 3 then goto a end
print(fs[1](), fs[2](), fs[3]())
--- recursion
local function fib(n) if n < 2 then return n end return fib(n-1) + fib(n-2) end
print(fib(20))
function even(n) if n == 0 then return true end return odd(n-1) end
function odd(n) if n == 0 then return false end return even(n-1) end
print(even(100000), odd(7))
--- tail calls deep
local function loop(n) if n == 0 then return "done" end return loop(n-1) end
print(loop(1000000))
--- varargs
local function f(...) local a, b = ... return a, b, select('#', ...), ... end
print(f())
print(f(1, nil, 3, nil))
local function g(a, ...) local t = {...} return a, #t, ... end
print(g(1, 2, 3))
print((g(1, 2, 3)))
print({f(1,2)} ~= nil, select(-1, 1, 2, 3), select(2, "a", "b", "c"))
--- multiple assignment
local a, b, c = 1, 2
print(a, b, c)
a, b = b, a
print(a, b)
local t = {1, 2}
local i = 1
i, t[i] = i+1, 20
print(i, t[1], t[2])
local x, y = (function() return 7, 8, 9 end)()
print(x, y)
x, y = 1
print(x, y)
--- assignment conflict
local t = {}
local u = t
t[1], t = "one", {}
print(u[1], next(t))
local a = {10, 20}
local k = 1
a[k], k, a = 1, 2, nil
print(k, a)
--- constructors
local function three() return 1, 2, 3 end
local t = {three(), three(), x = 1, [10] = 2; three()}
print(#t, t[1], t[2], t[3], t[4], t[5], t.x, t[10])
local u = {nil, nil, 3}
print(#u, #{}, #{nil}, #{1, nil}, #{(three())})
--- big constructor
local t = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55}
print(#t, t[50], t[51], t[55])
--- methods
local obj = {n = 1}
function obj.f(x) return x end
function obj:g(y) self.n = self.n + y; return self end
print(obj.f(2), obj:g(3):g(4).n)
local a = {b = {c = {}}}
function a.b.c:d() return self == a.b.c end
print(a.b.c:d())
--- const
local x <const> = 10
local s <const> = "str"
local y <const> = x
print(x + 1, s, y, -x, x == 10)
local function f() return x, s end
print(f())
--- close
do
  local a <close> = setmetatable({}, {__close = function(_, e) print("a closed", e) end})
  local b <close> = setmetatable({}, {__close = function() print("b closed") end})
  local n <close> = nil
  local f <close> = false
  print("in block")
end
local function g()
  local c <close> = setmetatable({}, {__close = function() print("c closed") end})
  return "from g", 2
end
print(g())
for i = 1, 2 do
  local d <close> = setmetatable({}, {__close = function() print("d", i) end})
  if i == 2 then break end
end
--- close on error
print(pcall(function()
  local a <close> = setmetatable({}, {__close = function(_, e) print("closing", e) end})
  error("boom")
end))
print(pcall(function()
  local a <close> = setmetatable({}, {__close = function(_, e) print("first", e); error("in close", 0) end})
  local b <close> = setmetatable({}, {__close = function(_, e) print("second", e) end})
  error("boom", 0)
end))
--- generic for close
local function iter()
  local closer = setmetatable({}, {__close = function() print("loop closed") end})
  return function(_, i) i = i + 1; if i < 4 then return i end end, nil, 0, closer
end
for i in iter() do print(i) end
for i in iter() do print(i); break end
--- operators precedence
print(1+2*3, (1+2)*3, 2^-1, -2^2, 2^3^2, "1"..2+3, 1 < 2 == true, not 1 == 2, 5 > 3 and 2 or 1, 1 .. 2 .. 3 == "123", 7 & 3 | 8 ~ 1, 1 << 2 + 1)
--- constant folding
print(2*3+4, 10/4, 1//0.0, -(-3), ~0, 2^31, "x" .. 1+1)
--- integer division by constant zero
print(pcall(function() return 1//0 end))
print(pcall(function() return 1%0 end))
print(1/0, 1.0//0, 1 % 0.0, unset)
--- upvalue of upvalue
local a = 1
local function f() local function g() local function h() a = a + 1; return a end return h end return g end
print(f()()(), a)
--- swap in closures
local x, y = 1, 2
local function swap() x, y = y, x end
swap()
print(x, y)
--- many locals and calls
local function add(a,b,c,d,e) return (a or 0)+(b or 0)+(c or 0)+(d or 0)+(e or 0) end
print(add(1), add(1,2,3,4,5), add(add(1,2), add(3,4)), add(1, (add(2,3))))
--- string methods need the string library
local s = "abc"
print(#s)
--- semicolons and empty
;;; local a = 1; ;
do end
while false do end
repeat until true
print(a)
--- comments
--[[ block
comment ]] print(1) --[==[ another ]==] print(2) -- line
--- shebang not special
print("#!x")
