const EC = require('elliptic').ec;

const ec = new EC('secp256k1');

function signTx(privHex, txHashHex) {
  const key = ec.keyFromPrivate(privHex, 'hex');
  const sig = key.sign(txHashHex, { canonical: true });
  return { r: sig.r.toString(16), s: sig.s.toString(16), v: sig.recoveryParam };
}

function checkTx(pubHex, txHashHex, sig) {
  return ec.keyFromPublic(pubHex, 'hex').verify(txHashHex, sig);
}

module.exports = { signTx, checkTx };
