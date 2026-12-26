core.register_task(function()
  local r = core.httpclient():get{url="http://127.0.0.1:"..os.getenv("SILENT").."/"}
  core.log(core.info, "got "..tostring(r and r.status))
end)
