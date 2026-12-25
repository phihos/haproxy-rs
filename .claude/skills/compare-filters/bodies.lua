-- A filter for drive.py: the first argument is the operation, the second its number, the third a direction.
local function register(name)
local F = {flags = filter.FLT_CFG_FL_HTX}
function F:new() return setmetatable({seen={0,0}, calls={0,0}}, {__index=self}) end
function F:start_analyze(txn, chn) filter.register_data_filter(self, chn); return filter.CONTINUE end
function F:http_headers(txn, msg)
  local d = msg:is_resp() and "res" or "req"
  if self.dir ~= "both" and self.dir ~= d then return filter.CONTINUE end
  if self.op == "chunked" or self.op == "append" or self.op == "prepend" or self.op == "insert" or self.op=="set" or self.op=="remove" or self.op=="send" or self.op=="upper_hold" or self.op=="mark" then
    msg:set_body_len("chunked")
  end
  if self.op == "len" then msg:set_body_len(tonumber(self.arg)) end
  if self.op == "hdr" then
    local s = msg:get_stline()
    local keys = {}
    for k,v in pairs(s) do keys[#keys+1]=k.."="..v end
    table.sort(keys)
    msg:add_header("x-st", table.concat(keys,","))
    msg:set_header("x-set", "1"); msg:add_header("x-set","2"); msg:rep_header("x-set","^1$","one"); msg:del_header("x-nothing")
    if msg:is_resp() then msg:set_status(201, "Made") else msg:set_path("/other"); msg:set_query("q=1"); msg:set_method("PUT") end
  end
  return filter.CONTINUE
end
function F:http_payload(txn, msg)
  local d = msg:is_resp() and "res" or "req"
  local side = msg:is_resp() and 2 or 1
  if self.dir ~= "both" and self.dir ~= d then return end
  local n = msg:input()
  if self.op == "upper" then local b = msg:body(0, n); if b then msg:set(b:upper(), 0, #b) end
  elseif self.op == "append" then if msg:eom() then msg:append("<END>") end
  elseif self.op == "prepend" then if self.calls[side]==0 then msg:prepend("<BEG>") end
  elseif self.op == "insert" then if n > 2 and self.calls[side]==0 then msg:insert("|", 2) end
  elseif self.op == "set" then local b = msg:body(1,3); if b then msg:set("XYZW", 1, 3) end
  elseif self.op == "remove" then msg:remove(0, 2 <= n and 2 or n)
  elseif self.op == "send" then if n>0 and self.calls[side]==0 then core.Info("send="..msg:send("[sent]").." in="..msg:input().." out="..msg:output()) end
  elseif self.op == "forward" then local c = msg:forward(3); core.Info("forward="..c.." in="..msg:input().." out="..msg:output()); return 0
  elseif self.op == "limit" then self.calls[side]=self.calls[side]+1; return math.min(n, tonumber(self.arg))
  elseif self.op == "upper_hold" then
    if not msg:eom() then return 0 end
    local b = msg:body(0); if b then msg:set(b:upper()) end
    msg:append("!")
  elseif self.op == "wait" then
    self.calls[side]=self.calls[side]+1
    if self.calls[side] < 3 then filter.wake_time(100); return 0 end
  elseif self.op == "mark" then if n>0 then msg:prepend("("); msg:append(")") end
  end
  self.calls[side]=self.calls[side]+1
end
function F:http_end(txn, msg) 
  if self.op == "endwait" then self.e = (self.e or 0)+1; if self.e < 3 then filter.wake_time(50); return filter.WAIT end end
  return filter.CONTINUE end
core.register_filter(name, F, function(c, a) c.op=a[1]; c.arg=a[2]; c.dir=a[3] or "both"; return c end)
end
register("m"); register("n")
