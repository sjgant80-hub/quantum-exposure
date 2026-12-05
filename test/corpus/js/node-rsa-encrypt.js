const NodeRSA = require('node-rsa');

const key = new NodeRSA({ b: 3072 });
key.setOptions({ encryptionScheme: 'pkcs1_oaep' });

// v1 mobile clients cannot do OAEP, so they get the old padding
const legacy = new NodeRSA(process.env.LEGACY_PEM, 'pkcs8-private');
legacy.setOptions({ encryptionScheme: 'pkcs1' });

module.exports = {
  sealForServer: (data) => key.encrypt(data, 'base64'),
  sealForLegacyClient: (data) => legacy.encrypt(data, 'base64'),
  publicPem: () => key.exportKey('pkcs8-public-pem'),
};
