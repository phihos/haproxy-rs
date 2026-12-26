core.register_cli({"rd"}, "rd", function(a) core.log(core.info, "got "..tostring(a:getline())) end)
