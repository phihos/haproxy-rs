core.event_sub({"SERVER_ADMIN"}, function(ev, data, sub) sub:unsub() core.log(core.info, "unsub") core.sleep(3) core.log(core.info,"slept") end)
