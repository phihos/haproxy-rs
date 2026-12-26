core.register_cli({"slow"}, "slow", function(a) core.sleep(4) a:send("done\n") core.log(core.info,"done") end)
