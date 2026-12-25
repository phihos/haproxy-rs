local function log(s) core.Info(s) end
local function reg(name, opts)
  local F = {id="f"..name, flags = filter.FLT_CFG_FL_HTX}
  local n = 0
  function F:new() n = n + 1; log(name.." new "..n); return setmetatable({n=n}, {__index=self}) end
  function F:start_analyze(txn, chn) log(name.."#"..self.n.." start "..(chn:is_resp() and "res" or "req").." in="..chn:input().." out="..chn:output()); filter.register_data_filter(self, chn); return filter.CONTINUE end
  function F:end_analyze(txn, chn) log(name.."#"..self.n.." end "..(chn:is_resp() and "res" or "req").." in="..chn:input().." out="..chn:output()); return filter.CONTINUE end
  local function info(m) return "in="..m:input().." out="..m:output().." eom="..tostring(m:eom()).." may="..tostring(m:may_recv()).." closed="..tostring(m:closed()).." full="..tostring(m:is_full()) end
  function F:http_headers(txn, msg) log(name.."#"..self.n.." headers "..(msg:is_resp() and "res" or "req").." "..info(msg)); return filter.CONTINUE end
  function F:http_payload(txn, msg)
    log(name.."#"..self.n.." payload "..(msg:is_resp() and "res" or "req").." "..info(msg).." body="..tostring(msg:body()))
  end
  function F:http_end(txn, msg) log(name.."#"..self.n.." end_http "..(msg:is_resp() and "res" or "req").." "..info(msg)); return filter.CONTINUE end
  function F:tcp_payload(txn, chn) local c=chn:input(); log(name.."#"..self.n.." tcp "..(chn:is_resp() and "res" or "req").." in="..c.." out="..chn:output().." may="..tostring(chn:may_recv()).." full="..tostring(chn:is_full()).." data="..(c>0 and chn:data() or "")) end
  core.register_filter(name, F, function(conf, args) return conf end)
end
reg("A"); reg("B")
core.register_action("note", {"http-req","http-res","tcp-req"}, function(txn) log("rule") end)
