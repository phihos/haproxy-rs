-- What a script finds of the proxies of the sections above its lua-load line.
local function names(t)
  local k = {}
  for n in pairs(t) do k[#k + 1] = n end
  table.sort(k)
  return table.concat(k, ",")
end
local function is(got, want)
  if got ~= want then error("got '" .. got .. "', not '" .. want .. "'", 2) end
end

is(names(core.proxies), "be,f")
is(names(core.frontends), "f")
is(names(core.backends), "be")
local f, be = core.frontends.f, core.backends.be
is(names(f.listeners), "r,sock-1,sock-2,sock-3")
is(f:get_uuid(), "-1")
is(tostring(f.stktable), "nil")
is(be:get_uuid(), "77")
is(be:get_srv_act() .. " " .. be:get_srv_bck(), "4 1")
is(names(be.listeners), "")
local seen = {}
for _, name in ipairs{"s1", "s2", "s3", "s4", "s5"} do
  local s = be.servers[name]
  local tracked = s:tracking()
  seen[#seen + 1] = table.concat({s:get_puid(), s:get_rid(), tostring(s:is_backup()), s:get_weight(),
    s:get_maxconn(), s:get_addr(), tostring(s:is_draining()), tostring(tracked and tracked:get_name())}, " ")
end
is(table.concat(seen, "|"), "0 0 false 3 9 127.0.0.1:1 false nil|0 0 true 1 0 127.0.0.1:2 false nil|" ..
  "44 0 false 0 0 ::1:2 true nil|0 0 false 1 0 /tmp/x.sock false nil|0 0 false 1 0 <unknown> false nil")
local t = be.stktable
is(t:info().used .. " " .. t:info().size, "0 10")
is(tostring(next(t:dump())), "nil")
is(tostring(t:lookup("1.2.3.4")), "nil")
core.Alert("seen")
