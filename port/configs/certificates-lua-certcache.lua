-- What `CertCache.set` says in the body of a script.
local args = {...}
local function read(name)
  if name == "junk" then return name end
  local file = io.open(name)
  local data = file:read("*a")
  file:close()
  return data
end
local function try(filename, field, value)
  local t = { filename = filename }
  if field then t[field] = read(value) end
  local ok, why = pcall(CertCache.set, t)
  core.Warning(tostring(filename) .. " " .. tostring(field) .. ": " .. tostring(ok) .. " " .. tostring(why))
end
local pem = args[1]
try(nil)
try("nowhere.pem", "", pem)
try(pem, "crt", pem)
try(pem, "key", "junk")
try(pem, "sctl", "junk")
try(pem, "issuer", "junk")
try(pem, "ocsp", "junk")
try(pem, "", args[2])
try(pem, "", pem)
try(pem, "key", pem)
