const forge = require('node-forge');
const { pki } = forge;

function makeCsr(commonName) {
  const keys = pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
  const csr = pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: 'commonName', value: commonName }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return {
    csrPem: pki.certificationRequestToPem(csr),
    keyPem: pki.privateKeyToPem(keys.privateKey),
  };
}

module.exports = { makeCsr };
