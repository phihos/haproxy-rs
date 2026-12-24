--- error 0
local x; x()
--- error 1
local x; x.y = 1
--- error 2
local x; print(x.y)
--- error 3
x.y.z = 1
--- error 4
print(x.y)
--- error 5
local t = {}; print(t.a.b)
--- error 6
local t = {}; t.a.b = 1
--- error 7
local t = {}; t[1][2] = 1
--- error 8
local t = {a={}}; t.a.b.c()
--- error 9
local t = {}; t.foo()
--- error 10
local t = {}; t:bar()
--- error 11
foo()
--- error 12
string.len('x')
--- error 13
local a = {}; local k = 'key'; a[k].x = 1
--- error 14
local a = {}; a[10].x = 1
--- error 15
local a = {}; a[1000].x = 1
--- error 16
local a = {}; local i = 2; a[i].x = 1
--- error 17
local a = {}; a[1.5].x = 1
--- error 18
local a = {}; a[true].x = 1
--- error 19
local up; (function() up.x = 1 end)()
--- error 20
local up; (function() up() end)()
--- error 21
local up; (function() return up.field end)()
--- error 22
local up = {}; (function() up.a.b = 1 end)()
--- error 23
local x = 1; x()
--- error 24
local x = 'str'; x()
--- error 25
local x = true; x.y = 2
--- error 26
local x = 5; print(x.field)
--- error 27
nothing.x = 1
--- error 28
_ENV.undefined()
--- error 29
local _ENV = {}; foo()
--- error 30
local _ENV = nil; x = 1
--- error 31
local t = {}; t.x.y.z = 1
--- error 32
({}).x()
--- error 33
(nil)()
--- error 34
local s = 'x'; s:upper()
--- error 35
return {} + 1
--- error 36
local a = {}; return a + 1
--- error 37
local a = {}; return 1 + a
--- error 38
local a; return a + 1
--- error 39
local a, b = 1, nil; return a + b
--- error 40
return nil + 1
--- error 41
return true * 2
--- error 42
local t = {}; return t.x + 1
--- error 43
return x + 1
--- error 44
local x = 'a'; return x + 1
--- error 45
return 'a' + 1
--- error 46
return '10' + 1
--- error 47
return - {}
--- error 48
local a; return -a
--- error 49
local a; return ~a
--- error 50
return 1.5 & 1
--- error 51
local a = 1.5; return a | 0
--- error 52
local a = 1.5; local b = 2; return b << a
--- error 53
return 2^63 & 1
--- error 54
local a = 'x'; return a & 1
--- error 55
local a = {}; return 1 >> a
--- error 56
local t = {a = 2.5}; return t.a ~ 1
--- error 57
return 1 // 0
--- error 58
local z = 0; return 1 % z
--- error 59
return 1 < 'a'
--- error 60
return 'a' < 1
--- error 61
return 1 > 'a'
--- error 62
return 'a' >= 1
--- error 63
return {} < {}
--- error 64
return {} <= 1
--- error 65
return nil < nil
--- error 66
local a, b = true, false; return a > b
--- error 67
local a; return a < 2
--- error 68
local a; return 2 < a
--- error 69
local a; return a >= 2.5
--- error 70
return print < print
--- error 71
return 'a' .. nil
--- error 72
local a; return 'x' .. a
--- error 73
local a; return a .. 'x'
--- error 74
return {} .. 'a'
--- error 75
local t = {}; return 'a' .. t.x .. 'b'
--- error 76
return 'a' .. 'b' .. {} .. 'c'
--- error 77
local a, b; return a .. b
--- error 78
return x .. y
--- error 79
local t = {}; return 1 .. t
--- error 80
return true .. 1
--- error 81
return #nil
--- error 82
local a = 5; return #a
--- error 83
local t = {}; return #t.x
--- error 84
return #x
--- error 85
return #print
--- error 86
local t = {}; t[nil] = 1
--- error 87
local t = {}; t[0/0] = 1
--- error 88
return {[nil]=1}
--- error 89
rawset({}, nil, 1)
--- error 90
rawset({}, 0/0, 1)
--- error 91
local t = setmetatable({}, {}); t[nil] = 1
--- error 92
next({}, 'x')
--- error 93
for i = 1, 10, 0 do end
--- error 94
for i = 'a', 2 do end
--- error 95
for i = 1, 'b' do end
--- error 96
for i = 1, 2, {} do end
--- error 97
for i = nil, 2 do end
--- error 98
for i = 1.0, 2, 0.0 do end
--- error 99
for i = 1, nil do end
--- error 100
for i in 1 do end
--- error 101
for i in nil do end
--- error 102
local t = {}; for i in t.x() do end
--- error 103
for k, v in ipairs() do end
--- error 104
for k, v in pairs() do end
--- error 105
for k, v in pairs(1) do end; print('?')
--- error 106
error('msg')
--- error 107
error('msg', 0)
--- error 108
error('msg', 1)
--- error 109
local function f() error('msg', 2) end
f()
--- error 110
local function f() error('m', 1) end
local function g() f() end
g()
--- error 111
error()
--- error 112
error(nil)
--- error 113
error({})
--- error 114
error(42)
--- error 115
error(1.5)
--- error 116
error(true)
--- error 117
local function f() error('deep', 3) end local function g() f() end local function h()
 g() end
h()
--- error 118
assert(false)
--- error 119
assert(nil, 'custom')
--- error 120
assert(false, {})
--- error 121
assert(1 == 2, 'm')
--- error 122
assert()
--- error 123
print(assert(1, 2, 3))
--- error 124
local function f() assert(false, 'x') end f()
--- error 125
select(0)
--- error 126
select(-5, 1)
--- error 127
select('x')
--- error 128
select()
--- error 129
type()
--- error 130
tostring()
--- error 131
tonumber()
--- error 132
tonumber({}, 10)
--- error 133
tonumber('1', 99)
--- error 134
tonumber(1, 10)
--- error 135
tonumber('1', 'x')
--- error 136
tonumber('1', 1.5)
--- error 137
setmetatable(1, {})
--- error 138
setmetatable({}, 1)
--- error 139
setmetatable({})
--- error 140
setmetatable(setmetatable({}, {__metatable=1}), {})
--- error 141
ipairs()
--- error 142
pairs()
--- error 143
rawlen(1)
--- error 144
rawget(1, 2)
--- error 145
rawget({})
--- error 146
rawset({}, 1)
--- error 147
rawequal(1)
--- error 148
next()
--- error 149
next(1)
--- error 150
pcall()
--- error 151
xpcall(print)
--- error 152
load(1.5)
--- error 153
load({})
--- error 154
load()
--- error 155
load('x', {})
--- error 156
load('x', 'y', 1)
--- error 157
collectgarbage('nope')
--- error 158
collectgarbage({})
--- error 159
getmetatable()
--- error 160
warn()
--- error 161
warn('a', {})
--- error 162
local p = print; local s = setmetatable; s(1, 2)
--- error 163
local t = {f = setmetatable}; t.f(1)
--- error 164
local t = {f = setmetatable}; t:f(1)
--- error 165
local t = {tonumber = tonumber}; t:tonumber()
--- error 166
local t = {s = select}; t:s()
--- error 167
coroutine.resume(1)
--- error 168
coroutine.create(1)
--- error 169
coroutine.wrap()
--- error 170
coroutine.status()
--- error 171
coroutine.close(1)
--- error 172
coroutine.close(coroutine.running())
--- error 173
coroutine.isyieldable(1)
--- error 174
local r = coroutine.resume; r()
--- error 175
setmetatable({}, {__tostring=function() return {} end}); print(setmetatable({}, {__tostring=function() return {} end}))
--- error 176
print(setmetatable({}, {__tostring=function() return 12 end}), setmetatable({}, {__tostring=function() return 1.5 end}))
--- error 177
local t = setmetatable({}, {__name='MYTYPE'}); return t + 1
--- error 178
local t = setmetatable({}, {__name='MYTYPE'}); t()
--- error 179
local t = setmetatable({}, {__name='MYTYPE'}); return #t .. t
--- error 180
setmetatable(setmetatable({}, {__name='MYTYPE'}), 1)
--- error 181
rawlen(setmetatable({}, {__name=5}) .. 1)
--- error 182
select(setmetatable({}, {__name='MYTYPE'}))
--- error 183
local a <close> = 42
--- error 184
local a <close> = {}
--- error 185
do local b <close> = setmetatable({}, {__close=1}) end
--- error 186
do local b <close> = setmetatable({}, {__close=true}) end; print('x')
--- error 187
local t = setmetatable({}, {__index = 1}); return t.x
--- error 188
local t = setmetatable({}, {__newindex = 1}); t.x = 1
--- error 189
local t = {}; setmetatable(t, {__index = t}); return t.x
--- error 190
local t = {}; setmetatable(t, {__newindex = t}); t.x = 1; print(t.x)
--- error 191
local a = setmetatable({}, {__add = 1}); return a + 1
--- error 192
local a = setmetatable({}, {__call = 1}); a()
--- error 193
local a = setmetatable({}, {__eq = 1}); return a == setmetatable({}, getmetatable(a))
--- error 194
local a = setmetatable({}, {__lt = 1}); return a < a
--- error 195
local a = setmetatable({}, {__concat = 1}); return a .. 1
--- error 196
local a = setmetatable({}, {__len = {}}); return #a
--- error 197
local a = setmetatable({}, {__unm = 'x'}); return -a
--- error 198
local t = setmetatable({}, {__index = function(t, k) error('no field ' .. k) end}); return t.abc
--- error 199
local t = setmetatable({}, {__index = function(t, k) return nil + 1 end}); return t.abc
--- error 200
local t = setmetatable({}, {__add = function(a, b) local x; x() end}); return t + 1
--- error 201
local t = setmetatable({}, {__index = function(t, k) return t[k] end}); return t.x
--- error 202
local t = setmetatable({}, {__add = function(a, b) return a + b end}); return t + 1
--- error 203
local function f() return pcall(f) end print(f())
--- error 204
local function f() f() end f()
--- error 205
local function f() local a, b, c, d, e, g, h, i; f() end f()
--- error 206
local function f(n) return 1 + f(n) end f(1)
--- error 207
local function f() coroutine.wrap(f)() end f()
--- error 208
local function f() local ok, e = coroutine.resume(coroutine.create(f)) error(e, 0) end f()
--- error 209
local t = setmetatable({}, {__tostring=function(t) return tostring(t) end}); print(t)
--- error 210
string = nil; local x = y.z
--- error 211
local a = {}; a.b = {}; a.b.c.d = 1
--- error 212
local a = {b={}}; print(a.b['c d'].e)
--- error 213
local a = {}; print(a['kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk'].x)
--- error 214
local t = {}; t[1]()
--- error 215
local t = {}; local i = 1; t[i]()
--- error 216
local t = {{}}; t[1].f()
--- error 217
local t = {}; t.x.y()
--- error 218
local m = {}; m.n:o()
--- error 219
local a; a.b.c()
--- error 220
local function f(x) return x.y end f()
--- error 221
local function f(...) local a = ...; a() end f()
--- error 222
local f = function() end; f().x = 1
--- error 223
local f = function() return nil end; f()()
--- error 224
local x = {} ; x = x.y.z
--- error 225
local x <const> = 'abc'; x.y.z = 1
--- error 226
local x = math.pi
--- error 227
local x = (nil).x
--- error 228
local x = ('abc').x.y
--- error 229
local a, b, c, d = 1, {}, 3; return a + d
--- error 230
local i = 0; while true do i = i + 1; if i > 3 then local n = nil; n.x = i end end
--- error 231
local t = {}
t.a =
  1 +
  nil
--- error 232
local x
local y = {
  a = 1,
  b = x.c,
}
--- error 233
local s = 'a' ..
 'b' ..
 {} ..
 'd'
--- error 234
local x
x
(1)
--- error 235
local x = {}
x.y
.z
.w = 1
--- error 236
foo(1,
2,
3)
--- error 237
local a = 1
local b = a <
'x'
--- error 238
local a
if a.b then end
--- error 239
local t = nil
for k in next,
 t do end
--- error 240
local t = {}
for i = 1,
 t.x,
 1 do end
--- error 241
function f() end
function f.a.b() end
--- error 242
local t = {}; function t.a:b() end
