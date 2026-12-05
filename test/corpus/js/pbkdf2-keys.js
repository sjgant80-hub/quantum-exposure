const crypto = require('crypto');
const { cipherBits } = require('./config.json');

function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 310000, cipherBits / 8, 'sha256');
}

function encryptFile(buf, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(16);
  const key = deriveKey(password, salt);
  const c = crypto.createCipheriv(`aes-${cipherBits}-cbc`, key, iv);
  return Buffer.concat([salt, iv, c.update(buf), c.final()]);
}

module.exports = { encryptFile };
