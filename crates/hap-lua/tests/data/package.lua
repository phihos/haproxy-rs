--- fields
print(package.config == "/\n;\n?\n!\n-\n", type(package.loaded), package.loaded._G == _G, package.loaded.string == string, package.loaded.package == package, type(package.preload), #package.searchers)
print(package.path) print(package.cpath)
print(require("string") == string, require("_G") == _G, require("io") == io)
--- require
local dir = os.tmpname() os.remove(dir) os.execute("mkdir " .. dir .. " " .. dir .. "/sub")
local function write(n, s) local f = io.open(dir .. "/" .. n, "w") f:write(s) f:close() end
write("m.lua", "count = (count or 0) + 1 return {name = ..., file = select(2, ...)}")
write("sub/n.lua", "return false") write("nothing.lua", "") write("bad.lua", "x x") write("err.lua", "error('boom')") write("self.lua", "package.loaded.self = 'set by module'")
write("y.lua", "coroutine.yield()")
package.path = dir .. "/?.lua;" .. dir .. "/?/init.lua" package.cpath = dir .. "/?.so"
local m, extra = require("m") print(m.name, m.file == dir .. "/m.lua", extra == m.file, require("m") == m, count)
local function short(...) print(((select("#", ...) > 1 and tostring((...)) .. " " .. (select(2, ...):gsub(dir:gsub("%p", "%%%0"), "DIR"))) or tostring((...)))) end
short(require("sub.n")) short(require("sub.n")) short(require("nothing")) short(require("self"))
local function e(n) local ok, err = pcall(require, n) print(ok, (tostring(err):gsub(dir:gsub("%p", "%%%0"), "DIR"))) end
e("missing") e("missing.sub") e("bad") e("err") e("y") e(nil) e(1.5)
package.preload.pre = function(...) return ... end print(require("pre"))
print(package.searchpath("m", dir .. "/?.lua") == dir .. "/m.lua", package.searchpath("sub.n", dir .. "/?.lua") == dir .. "/sub/n.lua", package.searchpath("sub_n", dir .. "/?.lua", "_") == dir .. "/sub/n.lua")
print(select(2, package.searchpath("q.r", "/x/?;/y/?.z;;?", ".", "-"))) print(package.searchpath("q", ""))
package.searchers = {function(n) return "\n\tfirst said no" end, function(n) end, function(n) return 5 end, function(n) return "\n\tlast" end}
e("zz")
package.searchers = {function(n) return function(a, b) return a .. ":" .. b end, "data" end} print(require("zz2"))
package.searchers = 5 e("zz3")
package.searchers = {} e("zz4")
package.path = 5 package.searchers = nil e("zz5")
for _, n in ipairs{"m.lua", "sub/n.lua", "nothing.lua", "bad.lua", "err.lua", "self.lua", "y.lua", "sub"} do os.remove(dir .. "/" .. n) end
print(os.remove(dir))
