--- time and date
local t = 1234567890
for _, f in ipairs{"%a", "%A", "%b", "%B", "%c", "%C", "%d", "%D", "%e", "%F", "%g", "%G", "%h", "%H", "%I", "%j", "%m", "%M", "%n", "%p", "%r", "%R", "%S", "%t", "%T", "%u", "%U", "%V", "%w", "%W", "%x", "%X", "%y", "%Y", "%z", "%Z", "%%", "%Ec", "%Od", "%EY"} do print(f, (os.date("!" .. f, t):gsub("%s", "_")), (os.date(f, 0):gsub("%s", "_"))) end
for _, t in ipairs{0, -1, 86399, 951782400, 1577664000, 1609632000, 2^31, 4102444800, -62135596800, -62000000000, 253402300800} do print(os.date("!%Y-%m-%d %H:%M:%S %j %a %G-W%V %U %W %y %C", math.tointeger(t))) end
local d = os.date("!*t", t) print(d.year, d.month, d.day, d.hour, d.min, d.sec, d.wday, d.yday, d.isdst)
print(os.date("", t), os.date("abc", t), os.date("!", t), os.date("!%Y\0%m", t):len(), os.date("*t", t).year, os.date("!*t\0x", t).year)
print(os.time{year=2009, month=2, day=13, hour=23, min=31, sec=30}, os.time{year=2000, month=1, day=1}, os.time{year="2000", month="1", day=1.0, min=90}, os.time{year=2000, month=13, day=32, hour=25, min=61, sec=61})
local n = {year=2000, month=14, day=0, hour=-1} print(os.time(n), n.year, n.month, n.day, n.hour, n.min, n.sec, n.wday, n.yday, n.isdst)
print(os.time(setmetatable({}, {__index = function(_, k) if k == "isdst" then return false end return ({year=2001, month=2, day=3})[k] end})))
print(os.difftime(10, 3), os.difftime(3, 10), math.type(os.time()), math.type(os.clock()))
--- errors
local function e(...) print(pcall(...)) end
e(os.date, "%Q") e(os.date, "%") e(os.date, "abc %E more") e(os.date, "%Ez") e(os.date, "%Y", "x") e(os.date, "%Y", 1.5) e(os.date, "%Y", math.maxinteger) e(os.date, "!%Y", 1<<60)
e(os.time, {}) e(os.time, {year=2000}) e(os.time, {year=2000, month=1}) e(os.time, {year=2000, month=1, day="x"}) e(os.time, {year=2000, month=1, day=1.5}) e(os.time, {year=1<<40, month=1, day=1}) e(os.time, {year=2000, month=1<<40, day=1}) e(os.time, 5) e(os.time, {year=math.mininteger, month=1, day=1})
e(os.difftime, 1) e(os.difftime) e(os.getenv) e(os.remove) e(os.rename, "a") e(os.setlocale, "x", "bad") e(os.setlocale, 1, {})
--- environment and processes
print(os.getenv("HOME") ~= nil, os.getenv("NOT_SET_ANYWHERE"), os.setlocale(nil, "numeric"), os.setlocale("C"), os.setlocale("POSIX"), os.setlocale("xx_XX.nothing"))
print(os.execute()) print(os.execute("true")) print(os.execute("exit 3")) print(os.execute("kill -9 $$"))
print(os.remove("/nonexistent/x")) print(os.rename("/nonexistent/x", "/nonexistent/y"))
local name = os.tmpname() print(name:match("^/tmp/lua_") ~= nil, os.remove(name), select("#", pcall(os.remove, name)))
local dir = os.tmpname() os.remove(dir) os.execute("mkdir " .. dir) io.open(dir .. "/f", "w"):close()
local ok, message, errno = os.remove(dir) print(ok, (message:gsub(dir:gsub("%p", "%%%0"), "DIR")), errno)
print(os.remove(dir .. "/f"), os.remove(dir))
