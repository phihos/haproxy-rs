local servers = core.backends.b.servers
local function check(what, got, want)
  if got ~= want then
    core.Alert(what .. ": " .. tostring(got))
  end
end
local s = servers.s1
for _, v in ipairs({"", "x", "-1", "300", "5x", "-5%", "200%", "11", "256", "0x"}) do
  core.Alert("weight '" .. v .. "': " .. tostring(s:set_weight(v)))
end
for _, v in ipairs({"", "x", "7x", "-1", "99999999999999999999", "7"}) do
  core.Alert("maxconn '" .. v .. "': " .. tostring(s:set_maxconn(v)))
end
check("s1", s:get_maxconn(), 7)
check("s2 set", servers.s2:set_maxconn("9"), nil)
check("s2", servers.s2:get_maxconn(), 9)
check("s3 set", servers.s3:set_maxconn("2"), nil)
check("s3", servers.s3:get_maxconn(), 2)
