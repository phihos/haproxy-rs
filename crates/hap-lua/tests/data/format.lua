--- integers
local f = string.format
print(f("%d %i %u", 1, -2, 3), f("%5d|%-5d|%05d|%+d|% d", 42, 42, 42, 42, 42), f("%.5d|%8.3d|%-8.3d|%+05d", -42, 7, 7, -3), f("%x %X %#x %#X %#o %o", 255, 255, 255, 255, 8, 8), f("%x %u %d", -1, -1, math.mininteger), f("%#x %#o %.0d|%.d|%+.0d", 0, 0, 0, 0, 0), f("%099d", 1))
print(f("%d", 3.0), f("%d", "10"), f("%d", "0x10"), pcall(f, "%d", 3.5)) print(pcall(f, "%d", "x")) print(pcall(f, "%d")) print(pcall(f, "%d %d", 1))
--- floats
local f = string.format
for _, x in ipairs{0.0, -0.0, 1.0, -1.5, 0.1, 100.0, 1234567.0, 1e14, 1e15, 1e100, 1e-4, 1e-5, 123456.789e-10, 2.5, 3.5, 1.005, 1/0, -1/0, 2^-1074, 1.7976931348623157e308, 9.9999999, 99999.95, math.pi} do print(f("%f|%.0f|%.3f|%#.0f|%e|%.0e|%.3E|%#.0e|%g|%.0g|%.1g|%.3g|%.14g|%G|%#g|%a|%A|%.0a|%.1a|%.5a|%20a|%-12.4f|%+.2e|% g|%012.3f", x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x, x)) end
print(f("%.99f", -1.7976931348623157e308)) print(f("%10.3s|%-10s|%.0s|", "abcdef", "ab", "xyz"), f("%5.1f", "3.25"), f("%010.4f|%-010d|", 3, 5))
--- strings and chars
local f = string.format
print(f("%s %s %s %s", nil, true, 12, 1.5), f("%s", {}):match("^table: ") ~= nil, f("[%c%c%c]", 72, 105, 256+33), f("[%3c|%-3c]", 65, 66), f("%5s|%-5s|%.2s|%5.1s", "ab", "cd", "efg", "hij"), f("%%"), f("100%% %s", "sure"), #f("%c", 0), #f("%s", "a\0b"), #f("%5c", 0))
print(f("%s", setmetatable({}, {__tostring = function() return "custom" end}))) print(f("[%10s]", setmetatable({}, {__tostring = function() return "cu" end}))) print(f("%s", setmetatable({}, {__name = "MYTYPE"})):match("^MYTYPE: ") ~= nil)
print(pcall(f, "%s", setmetatable({}, {__tostring = function() return 1 end}))) print(pcall(f, "%s", setmetatable({}, {__tostring = function() return {} end})))
print(pcall(f, "%10s", "a\0b")) print(#f("%s", ("x"):rep(200)), #f("%5s", ("x"):rep(200)), #f("%.5s", ("x"):rep(200)), #f("%-99s|", "a"))
print(pcall(f, "%p", nil), f("%p %p %p", 1, true, nil), f("[%10p]", nil), f("%p", print):match("^0x") ~= nil, pcall(f, "%p"))
--- q
local f = string.format
local s = f("%q", "a\"b\\c\nd\re\0f\1001\200\t\127g") print(s) print(load("return " .. s)() == "a\"b\\c\nd\re\0f\1001\200\t\127g")
print(f("%q %q %q %q %q", 1, -1, math.mininteger, math.maxinteger, 0))
print(f("%q %q %q %q %q %q %q", 1.5, -0.0, 1/0, -1/0, 0/0, 100.0, 2^-1074))
print(f("%q %q %q", nil, true, false))
print(pcall(f, "%q", {})) print(pcall(f, "%q", print)) print(pcall(f, "%10q", "x")) print(pcall(f, "%q"))
--- invalid
local f = string.format
for _, s in ipairs{"%", "%y", "%-", "%10", "%100d", "%10.100f", "%#d", "%#i", "%+x", "% u", "%+u", "%.3c", "%0c", "%+s", "%#s", "%05s", "%F", "%n", "%h", "%l", "%L", "%123456789012345678901d", "%1234567890123456789012d", "%--------------------d", "%..3f", "%1.2.3f", "% -+#0d", "abc%", "%hd", "%lld", "%5%", "%.10s", "%10.10q", "%q5"} do print(s, pcall(f, s, 1)) end
--- format after conversions
local f = string.format
local t = setmetatable({}, {__tostring = function() collectgarbage() return "T" end}) local r = {} for i = 1, 50 do r[#r+1] = f("%d:%s:%s|", i, t, ("y"):rep(i)) end print(#table.concat(r), r[50])
