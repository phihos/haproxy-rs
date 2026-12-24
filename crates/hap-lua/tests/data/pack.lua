--- roundtrips
local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end
local function p(fmt, ...) local r = string.pack(fmt, ...) print(fmt, hex(r), string.unpack(fmt, r)) end
p("b", -128) p("B", 255) p("h", -2) p("H", 65535) p("i", -3) p("I", 4) p("i1", -1) p("i16", -5) p("I16", 5) p("i9", -9) p("I3", 0xabcdef) p("i3", -2) p("l", math.mininteger) p("L", -1) p("j", 5) p("J", 5) p("T", 7) p(">i4", 0x01020304) p("<i4", 0x01020304) p("=i4", 1) p(">d", 1.5) p("d", -0.0) p("f", 3.14) p(">f", -2.5) p("n", 1e300) p("c5", "ab") p("c0", "") p("z", "hello") p("s", "x") p("s1", "abc") p("s2", "") p(">s4", "be") p("!i4 b i4", 1, 2) p("! b i8", 1, 2) p("!4 b d", 1, 2.0) p("b Xi4 i4", 1, 2) p("!8 b Xd d", 1, 2) p("xbx", 9) p(" < b > h = h ", 1, 2, 3) p("!16 b i16", 1, 2) p("z z", "", "a")
--- sizes
for _, f in ipairs{"b", "h", "i", "l", "j", "T", "f", "d", "n", "i16", "c100", "!b i8", "! b Xj", "!2 i3 h", "xxx", "", "  <>=!", "!4 i1 i2 i4 i8"} do print(f, pcall(string.packsize, f)) end
--- errors
local function e(...) print(pcall(...)) end
e(string.pack, "i17", 1) e(string.pack, "i0", 1) e(string.pack, "!17 i", 1) e(string.pack, "!0 i", 1) e(string.pack, "c", "x") e(string.pack, "y", 1) e(string.pack, "Xz", 1) e(string.pack, "X", 1) e(string.pack, "Xc4", 1) e(string.pack, "XX", 1) e(string.pack, "!3 i3", 1) e(string.pack, "!8 i3", 1)
e(string.pack, "b", 128) e(string.pack, "b", -129) e(string.pack, "B", 256) e(string.pack, "B", -1) e(string.pack, "h", 40000) e(string.pack, "c2", "abc") e(string.pack, "z", "a\0b") e(string.pack, "s1", ("x"):rep(256)) e(string.pack, "i") e(string.pack, "b b", 1) e(string.pack, "d", "x") e(string.pack, "s", nil) e(string.pack, "z")
e(string.packsize, "s") e(string.packsize, "z") e(string.packsize, "c2147483640 c100") e(string.packsize, "c21474836470")
e(string.unpack, "i4", "abc") e(string.unpack, "z", "abc") e(string.unpack, "s1", "\5ab") e(string.unpack, "b", "a", 3) e(string.unpack, "b", "a", 0) e(string.unpack, "b", "a", -5) e(string.unpack, "b", "ab", -1) e(string.unpack, "i9", ("\255"):rep(9)) e(string.unpack, "i9", ("\255"):rep(8) .. "\0") e(string.unpack, "I9", ("\0"):rep(8) .. "\1") e(string.unpack, "i16", ("\1"):rep(16)) e(string.unpack, "", "abc", 4) e(string.unpack, "", "abc", 5) e(string.unpack, "Xi4 i4", "abcd") e(string.unpack, "b !4 Xi4", "a")
print(string.pack("i4\0i4", 1, 2):len(), string.unpack("s1 z b", "\2abcd\0\7"))
