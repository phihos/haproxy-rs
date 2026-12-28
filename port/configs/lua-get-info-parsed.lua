-- What `core.get_info` counts while the configuration is read.
local info = core.get_info()
for _, name in ipairs({ "Jobs", "Listeners", "Maxsock", "Tasks", "Run_queue", "Memmax_MB" }) do
  core.Warning(name .. "=" .. tostring(info[name]))
end
