const { generateKeyPairSync, sign, verify } = require('node:crypto');

const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

function issueLicense(customerId, seats) {
  const payload = Buffer.from(JSON.stringify({ customerId, seats, issued: Date.now() }));
  const signature = sign('sha256', payload, privateKey);
  return { payload: payload.toString('base64'), signature: signature.toString('base64') };
}

function checkLicense(lic) {
  return verify(
    'sha256',
    Buffer.from(lic.payload, 'base64'),
    publicKey,
    Buffer.from(lic.signature, 'base64'),
  );
}

module.exports = { issueLicense, checkLicense };
