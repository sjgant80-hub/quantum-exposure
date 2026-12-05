/*
 * Security helpers for the CMS front office.
 * (Moved here from lib/util.js in 3.2; keep the exports stable, themes import them.)
 */
var CryptoJS = require('crypto-js');
var config = require('../config');

var SESSION_KEY = CryptoJS.enc.Hex.parse(config.get('session.key'));
var CBC_OPTIONS = { mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 };

function withIv(iv) {
  return { iv: iv, mode: CBC_OPTIONS.mode, padding: CBC_OPTIONS.padding };
}

/**
 * Encrypts the session object into a cookie-safe string: base64(iv) + "." + base64(ciphertext).
 */
function sealSession(data) {
  var iv = CryptoJS.lib.WordArray.random(16);
  var encrypted = CryptoJS.AES.encrypt(JSON.stringify(data), SESSION_KEY, withIv(iv));
  return iv.toString(CryptoJS.enc.Base64) + '.' + encrypted.ciphertext.toString(CryptoJS.enc.Base64);
}

function openSession(cookie) {
  if (!cookie || cookie.indexOf('.') === -1) return null;
  var parts = cookie.split('.');
  try {
    var decrypted = CryptoJS.AES.decrypt(
      CryptoJS.lib.CipherParams.create({ ciphertext: CryptoJS.enc.Base64.parse(parts[1]) }),
      SESSION_KEY,
      withIv(CryptoJS.enc.Base64.parse(parts[0]))
    );
    return JSON.parse(decrypted.toString(CryptoJS.enc.Utf8));
  } catch (e) {
    return null;
  }
}

/**
 * Plugin archives downloaded from the marketplace are listed in its index with an
 * MD5 checksum; refuse to unpack anything that does not match.
 */
function verifyPluginArchive(buffer, expectedChecksum) {
  var words = CryptoJS.lib.WordArray.create(buffer);
  var actual = CryptoJS.MD5(words).toString(CryptoJS.enc.Hex);
  if (actual !== String(expectedChecksum || '').toLowerCase()) {
    var err = new Error('Plugin archive checksum mismatch');
    err.code = 'EPLUGINCHECKSUM';
    throw err;
  }
  return true;
}

module.exports = {
  sealSession: sealSession,
  openSession: openSession,
  verifyPluginArchive: verifyPluginArchive
};
