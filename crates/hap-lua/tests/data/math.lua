--- functions
print(math.abs(-3), math.abs(3.5), math.abs(math.mininteger), math.abs("-3"), math.floor(3.7), math.floor(-3.7), math.ceil(3.2), math.floor(5), math.floor(1e100), math.ceil(-0.5), math.floor("3.5"), math.ceil(2^63))
print(math.fmod(7, 3), math.fmod(-7, 3), math.fmod(7, -3), math.fmod(math.mininteger, -1), math.fmod(7.5, 2), math.fmod(-7.5, 2), math.fmod(1, 0.0), pcall(math.fmod, 1, 0))
print(math.modf(3.5)) print(math.modf(-3.5)) print(math.modf(5)) print(math.modf(1/0)) print(math.modf(-1/0))
print(math.sqrt(2), math.sin(1), math.cos(1), math.tan(1), math.asin(0.5), math.acos(0.5), math.atan(1), math.atan(1, -1), math.exp(2), math.log(10), math.log(8, 2), math.log(1000, 10), math.log(27, 3), math.deg(math.pi), math.rad(90))
print(math.pi, math.huge, math.maxinteger, math.mininteger, -math.huge, math.type(1), math.type(1.0), math.type("1"), pcall(math.type))
print(math.tointeger(3.0), math.tointeger(3.5), math.tointeger("8"), math.tointeger("x"), math.tointeger({}), math.ult(1, -1), math.ult(-1, 1))
print(math.max(1, 5, 3), math.min(1, 5, 3), math.max(1.5, 1), math.min("a", "b"), math.max(2, 2.0), math.min(2.0, 2), pcall(math.max)) print(pcall(math.max, 1, "x")) print(pcall(math.min, {}, {}))
print(math.cosh(1), math.sinh(1), math.tanh(1), math.pow(2, 10), math.frexp(48), math.frexp(2^-1074), math.ldexp(0.75, 6), math.ldexp(1, -1074), math.ldexp(1, 2000), math.ldexp(0.5, 1025), math.log10(1000), math.atan2(1, 1))
--- errors
print(pcall(math.floor, "x")) print(pcall(math.sin)) print(pcall(math.ult, 1.5, 2)) print(pcall(math.random, 2, 1)) print(pcall(math.random, 1, 2, 3)) print(pcall(math.random, -5)) print(pcall(math.randomseed, 1.5)) print(pcall(math.abs, nil))
--- random
print(math.randomseed(42))
for i = 1, 8 do io.write(math.random(), " ") end print()
for i = 1, 20 do io.write(math.random(1, 100), " ") end print()
for i = 1, 8 do io.write(math.random(6), " ") end print()
print(math.random(0), math.random(math.mininteger, math.maxinteger), math.random(-10, 10), math.random(5, 5), math.random(1, 1000000000000))
print(math.randomseed(7, 9)) print(math.random(), math.random(0))
