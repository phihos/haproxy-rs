keep = {}
core.register_task(function()
  keep[1] = core.tcp()
  core.sleep(100)
end)
