core.register_cli({"hi"}, "hi", function(a) a:send("hi\n") end)
