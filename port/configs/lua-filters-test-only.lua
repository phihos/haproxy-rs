local function register(name, flags)
  local F = { flags = flags }
  function F:new() return {} end
  core.register_filter(name, F, function(conf, args) end)
end
register("zed", filter.FLT_CFG_FL_HTX)
register("aaa", 0)
register("aaa", 0)
