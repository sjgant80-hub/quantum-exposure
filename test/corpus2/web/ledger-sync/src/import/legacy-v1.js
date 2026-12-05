'use strict';

/**
 * Imports ".lsx" export files written by the v1 desktop client (2011-2016).
 *
 * Layout:  "LSX1" | salt (8 bytes) | iv (8 bytes) | ciphertext (deflated JSON)
 *
 * Node 17+ ships OpenSSL 3, where this cipher lives in the legacy provider:
 * the importer worker is started with --openssl-legacy-provider.
 */

const { pbkdf2Sync, createDecipheriv } = require('node:crypto');
const zlib = require('node:zlib');

const V1_FORMAT = Object.freeze({
  magic: Buffer.from('LSX1', 'ascii'),
  saltLength: 8,
  ivLength: 8,
  kdf: Object.freeze({ iterations: 1000, keyLength: 8, digest: 'sha1' }),
  cipher: 'des-cbc',
});

class LegacyImportError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = 'LegacyImportError';
  }
}

function deriveV1Key(passphrase, salt) {
  const { iterations, keyLength, digest } = V1_FORMAT.kdf;
  return pbkdf2Sync(Buffer.from(passphrase, 'latin1'), salt, iterations, keyLength, digest);
}

function readLegacyExport(fileBuffer, passphrase) {
  const header = V1_FORMAT.magic.length + V1_FORMAT.saltLength + V1_FORMAT.ivLength;
  if (fileBuffer.length <= header || !fileBuffer.subarray(0, 4).equals(V1_FORMAT.magic)) {
    throw new LegacyImportError('not a v1 export file');
  }

  let offset = V1_FORMAT.magic.length;
  const salt = fileBuffer.subarray(offset, (offset += V1_FORMAT.saltLength));
  const iv = fileBuffer.subarray(offset, (offset += V1_FORMAT.ivLength));
  const body = fileBuffer.subarray(offset);

  let deflated;
  try {
    const decipher = createDecipheriv(V1_FORMAT.cipher, deriveV1Key(passphrase, salt), iv);
    deflated = Buffer.concat([decipher.update(body), decipher.final()]);
  } catch (err) {
    throw new LegacyImportError('wrong passphrase or damaged export', { cause: err });
  }

  const doc = JSON.parse(zlib.inflateSync(deflated).toString('utf8'));
  if (!Array.isArray(doc.entries)) throw new LegacyImportError('export has no entries');
  return doc;
}

module.exports = { readLegacyExport, LegacyImportError, V1_FORMAT };
