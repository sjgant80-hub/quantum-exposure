const SIGNING = {
  v1: { name: 'HMAC', hash: { name: 'SHA-384' } },
  v2: { name: 'HMAC', hash: { name: 'SHA-512' } },
};

export async function importSigningKey(raw, version = 'v2') {
  return crypto.subtle.importKey('raw', raw, SIGNING[version], false, ['sign', 'verify']);
}

export async function verifyBody(key, signature, body) {
  return crypto.subtle.verify('HMAC', key, signature, body);
}
