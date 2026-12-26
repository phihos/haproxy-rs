core.log(core.info, "body")
local Flt = {}
Flt.id = "f"; Flt.flags = 0; Flt.__index = Flt
function Flt:new() core.log(core.info, "new") return setmetatable({}, Flt) end
core.register_init(function() core.log(core.info, "init") end)
core.register_filter("myflt", Flt, function(flt, args)
  local ok, e = pcall(function() return tostring((core.tcp())) end)
  core.log(core.info, "flt-parse " .. tostring(ok) .. " " .. tostring(e))
  core.log(core.info, "n=" .. select('#', core.tcp()))
  return flt end)
