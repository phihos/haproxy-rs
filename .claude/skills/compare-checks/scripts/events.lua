local function dump(v, depth)
  if type(v) ~= "table" then return tostring(v) end
  if depth > 3 then return "..." end
  if v[0] ~= nil then return tostring(v) end
  local keys = {}
  for k in pairs(v) do keys[#keys+1] = tostring(k) end
  table.sort(keys)
  local out = {}
  for _, k in ipairs(keys) do
    local x = v[k]
    if k == "duration" then x = "D" end
    out[#out+1] = k .. "=" .. dump(x, depth+1)
  end
  return "{" .. table.concat(out, ",") .. "}"
end
core.register_init(function()
  core.event_sub({"SERVER"}, function(event, data, sub, when)
    print("G", event, dump(data, 0), type(sub), math.type(when))
  end)
  local s1 = core.backends.be.servers.s1
  s1:event_sub({"SERVER_DOWN", "SERVER_UP"}, function(event, data) print("S1", event, data.reference and data.reference:get_name()) end)
  core.backends.be.servers.s2:event_sub({"SERVER_ADMIN"}, function(event, data, sub) print("S2 once", event); sub:unsub() end)
  core.backends.be:event_sub({"SERVER"}, function() print("never") end)
  for name, p in pairs(core.proxies) do
    print("proxy", name, p:get_name(), p:get_uuid(), p:get_cap(), p:get_mode(), p:get_srv_act(), p:get_srv_bck(), p:get_mailers())
    for n, s in pairs(p.servers) do
      print(" server", n, s:get_puid(), s:get_rid(), s:is_draining(), s:is_backup(), s:is_dynamic(), s:get_cur_sess(), s:get_pend_conn(), s:get_weight(), s:get_maxconn(), s:get_proxy():get_name(), s:tracking() and s:tracking():get_name(), #s:get_trackers())
    end
  end
  print(core.proxies.be, core.backends.be.servers.s1, core.proxies, core.backends.be.servers, core.proxies.nothing, core.backends.be.servers.nothing)
  local function e(...) print("err", select(2, pcall(...))) end
  local s = core.backends.be.servers.s1
  e(core.event_sub) e(core.event_sub, 1, 2) e(core.event_sub, {"SERVER"}, 2) e(core.event_sub, {1}, print) e(core.event_sub, {"X"}, print)
  e(core.event_sub, {}, print) e(core.event_sub, {"SERVER"}, print, 1)
  e(function() s:event_sub(1, print) end) e(function() s:event_sub({"SERVER"}, 2) end) e(s.event_sub, s) e(s.event_sub, 1, 2, 3)
  e(function() core.backends.be:event_sub(1, print) end)
  e(s.get_name) e(s.get_name, 1) e(core.backends.be.get_name) e(function() s.get_weight({}) end) e(core.backends.be.get_mailers, s)
  print(s.name, s.puid, core.backends.be.name, core.backends.be.uuid, s.foo)
end)
core.register_task(function()
  core.msleep(3000)
  for n, s in pairs(core.backends.be.servers) do print("task", n, s:is_draining(), s:get_weight(), s:get_rid(), s:is_dynamic()) end
end)
