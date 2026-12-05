const crypto = require('crypto');

const CIPHERS = Object.freeze({
  1: 'aes192',        // records written before 2022
  2: 'aes-256-gcm',
});

function openRecord(rec, keys) {
  const name = CIPHERS[rec.v];
  const decipher = crypto.createDecipheriv(name, keys[rec.v], Buffer.from(rec.iv, 'hex'));
  if (rec.v === 2) decipher.setAuthTag(Buffer.from(rec.tag, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(rec.ct, 'hex')), decipher.final()]);
}

module.exports = { openRecord };
