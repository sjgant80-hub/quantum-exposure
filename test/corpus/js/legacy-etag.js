'use strict';
const crypto = require("crypto");

// ETag for static responses; kept for compatibility with the old CDN config
function etagFor(body) {
  return '"' + crypto.createHash("md5").update(body).digest("hex") + '"';
}

function cacheKey(url, vary) {
  return crypto
    .createHash('sha1')
    .update(url + '|' + vary)
    .digest('base64');
}

module.exports = { etagFor, cacheKey };
