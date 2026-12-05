/* global CryptoJS */
// Browser-side cache for draft invoices.
const KEY = CryptoJS.enc.Hex.parse(window.__APP_CONFIG__.storageKeyHex);

function save(name, obj) {
  const iv = CryptoJS.lib.WordArray.random(16);
  const ct = CryptoJS.AES.encrypt(JSON.stringify(obj), KEY, { iv: iv });
  localStorage.setItem(name, iv.toString() + ':' + ct.toString());
  localStorage.setItem(name + ':etag', CryptoJS.MD5(ct.toString()).toString());
}

function signRequest(body, apiSecret) {
  return CryptoJS.HmacSHA1(body, apiSecret).toString(CryptoJS.enc.Base64);
}
