--- functions
print(utf8.char(72, 228, 8364, 128512, 0x7fffffff, 0xd800):gsub(".", function(c) return ("%02x"):format(c:byte()) end)) print(utf8.char(), utf8.char(65), utf8.charpattern:gsub(".", function(c) return ("%02x"):format(c:byte()) end))
local s = "a\195\164\226\130\172z" print(utf8.len(s), utf8.len(s, 2), utf8.len(s, -1), utf8.len(s, 3), utf8.len(""), utf8.len(s, 1, 2), utf8.len("\255"), utf8.len("ab\128"), utf8.len("\237\160\128"), utf8.len("\237\160\128", 1, -1, true))
print(utf8.codepoint(s)) print(utf8.codepoint(s, 1, -1)) print(utf8.codepoint(s, 2)) print(utf8.codepoint(s, 5, 4)) print(pcall(utf8.codepoint, s, 3))
for p, c in utf8.codes(s) do io.write(p, ":", c, " ") end print()
for p, c in utf8.codes("\237\160\128", true) do io.write(p, ":", c, " ") end print()
print(pcall(function() for p, c in utf8.codes("\237\160\128") do end end)) print(pcall(function() for p, c in utf8.codes("a\255") do io.write(c) end end)) print(pcall(function() for p, c in utf8.codes("a\128") do io.write(c) end end))
for i = -5, 6 do io.write(tostring(utf8.offset(s, i)), " ") end print()
print(utf8.offset(s, 0, 3), utf8.offset(s, 1, 4), utf8.offset("abc", 5), utf8.offset("abc", 4), utf8.offset("", 1))
string.gsub(s, utf8.charpattern, function(c) io.write("[", c, "]") end) print()
--- errors
local function e(...) print(pcall(...)) end
e(utf8.char, -1) e(utf8.char, 0x80000000) e(utf8.char, "x") e(utf8.len, "a", 3) e(utf8.len, "a", 1, 2) e(utf8.len) e(utf8.codepoint, "a", 0) e(utf8.codepoint, "a", 1, 2) e(utf8.codepoint, "\255") e(utf8.offset, "a", 1, 3) e(utf8.offset, "\195\164", 1, 2) e(utf8.offset, "a") e(utf8.codes, "\128") e(utf8.codes) e(utf8.len, "a", 0)
