const bitcoin = require('bitcoinjs-lib');
const { ECPairFactory } = require('ecpair');
const ecc = require('tiny-secp256k1');

const ECPair = ECPairFactory(ecc);

function signFirstInput(psbtBase64, wif) {
  const network = bitcoin.networks.testnet;
  const keyPair = ECPair.fromWIF(wif, network);
  const psbt = bitcoin.Psbt.fromBase64(psbtBase64, { network });
  psbt.signInput(0, keyPair);
  psbt.finalizeAllInputs();
  return psbt.extractTransaction().toHex();
}

const memoId = (memo) => bitcoin.crypto.sha256(Buffer.from(memo, 'utf8')).toString('hex');

module.exports = { signFirstInput, memoId };
