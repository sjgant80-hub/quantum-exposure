-- sessionx/cookie.lua : encrypted + signed cookie for the OpenResty edge
local aes     = require "resty.aes"
local hmac    = require "resty.openssl.hmac"
local rand    = require "resty.random"
local str     = require "resty.string"
local ngx_var = ngx.var

local _M = { _VERSION = "0.3.1" }

local function cipher_for(secret, iv)
  -- 32 byte secret from the shared dict, see init_by_lua
  return aes:new(secret, nil, aes.cipher(256, "cbc"), { iv = iv })
end

local function mac_of(secret, data)
  local h, err = hmac.new(secret, "sha1")
  if not h then
    ngx.log(ngx.ERR, "hmac init failed: ", err)
    return nil
  end
  h:update(data)
  return str.to_hex(h:final())
end

function _M.encode(secret, payload)
  local iv = rand.bytes(16, true)
  local enc = cipher_for(secret, iv):encrypt(payload)
  if not enc then return nil, "encrypt failed" end
  local body = ngx.encode_base64(iv .. enc)
  return body .. "." .. mac_of(secret, body)
end

function _M.decode(secret, cookie)
  local body, tag = cookie:match("^([^.]+)%.(%x+)$")
  if not body or tag ~= mac_of(secret, body) then
    return nil, "bad cookie from " .. (ngx_var.remote_addr or "?")
  end
  local raw = ngx.decode_base64(body)
  local iv, ct = raw:sub(1, 16), raw:sub(17)
  return cipher_for(secret, iv):decrypt(ct)
end

return _M
