-- A __close which overflows the stack again while the first overflow is
-- handled: "error in error handling".
local function r() local x = r() return x end
local t <close> = setmetatable({}, {__close=function() r() end})
r()
