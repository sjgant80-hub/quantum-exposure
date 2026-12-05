'use strict';

const crypto = require('node:crypto');

// Acquirer API v3 requires RSASSA-PSS on requests. Their callbacks to us are still
// signed with PKCS#1 v1.5 (they have promised PSS "next quarter", see ACQ-2291).
const REQUEST_SIGNATURE = Object.freeze({
  digest: 'sha256',
  padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
  saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
});

const CALLBACK_SIGNATURE = Object.freeze({
  digest: 'sha256',
  padding: crypto.constants.RSA_PKCS1_PADDING,
});

class AcquirerSigner {
  /**
   * @param {{ merchantKeyPem: string, acquirerPublicKeyPem: string, keyId: string }} opts
   *   PEM strings come from the secrets manager at boot, never from disk.
   */
  constructor({ merchantKeyPem, acquirerPublicKeyPem, keyId }) {
    if (!merchantKeyPem || !acquirerPublicKeyPem || !keyId) {
      throw new TypeError('AcquirerSigner needs merchantKeyPem, acquirerPublicKeyPem and keyId');
    }
    this.merchantKey = crypto.createPrivateKey(merchantKeyPem);
    this.acquirerKey = crypto.createPublicKey(acquirerPublicKeyPem);
    this.keyId = keyId;
  }

  signRequest(method, path, body = '', date = new Date().toUTCString()) {
    const signingString = [method.toUpperCase(), path, date, body].join('\n');
    const signature = crypto.sign(REQUEST_SIGNATURE.digest, Buffer.from(signingString, 'utf8'), {
      key: this.merchantKey,
      padding: REQUEST_SIGNATURE.padding,
      saltLength: REQUEST_SIGNATURE.saltLength,
    });

    return {
      Date: date,
      Authorization: `Signature keyId="${this.keyId}",signature="${signature.toString('base64')}"`,
    };
  }

  verifyCallback(rawBody, signatureB64) {
    if (typeof signatureB64 !== 'string' || signatureB64.length === 0) return false;
    const verifier = crypto.createVerify(CALLBACK_SIGNATURE.digest);
    verifier.update(rawBody);
    verifier.end();
    try {
      return verifier.verify({ key: this.acquirerKey, padding: CALLBACK_SIGNATURE.padding }, signatureB64, 'base64');
    } catch {
      return false;
    }
  }
}

module.exports = { AcquirerSigner };
