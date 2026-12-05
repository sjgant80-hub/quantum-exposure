const PSS = { name: 'RSA-PSS', saltLength: 32 } as const;

export async function loadSigningKey(pkcs8: ArrayBuffer): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'pkcs8',
    pkcs8,
    { name: 'RSA-PSS', hash: 'SHA-256' },
    false,
    ['sign'],
  );
}

export async function signReceipt(key: CryptoKey, body: Uint8Array): Promise<ArrayBuffer> {
  return crypto.subtle.sign(PSS, key, body);
}
