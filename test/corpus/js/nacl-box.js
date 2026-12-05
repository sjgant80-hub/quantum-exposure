const nacl = require('tweetnacl');
const util = require('tweetnacl-util');
const { box, secretbox, randomBytes } = nacl;

function sealTo(theirPublicKey, mySecretKey, text) {
  const nonce = randomBytes(box.nonceLength);
  return { nonce, ct: box(util.decodeUTF8(text), nonce, theirPublicKey, mySecretKey) };
}

function sealLocal(key, bytes) {
  const nonce = randomBytes(secretbox.nonceLength);
  return { nonce, ct: secretbox(bytes, nonce, key) };
}

function signPresence(secretKey, msg) {
  return nacl.sign.detached(util.decodeUTF8(msg), secretKey);
}

module.exports = { sealTo, sealLocal, signPresence };
