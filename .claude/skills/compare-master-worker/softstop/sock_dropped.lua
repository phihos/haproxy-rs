core.register_task(function()
  local s = core.tcp()
  s:connect("127.0.0.1", os.getenv("SILENT"))
  s = nil
  collectgarbage() collectgarbage()
end)
