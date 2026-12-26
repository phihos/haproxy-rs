core.register_task(function()
  local q = core.queue()
  q:pop_wait()
end)
