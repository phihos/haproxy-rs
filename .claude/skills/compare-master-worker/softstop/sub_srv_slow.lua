core.register_task(function()
  core.proxies.be.servers.s1:event_sub({"SERVER_ADMIN"}, function(ev) core.log(core.info, "ev "..ev) core.sleep(4) core.log(core.info, "slept") end)
end)
