/**
 * "Drop" share links. The sender encrypts the file in the browser to the
 * recipient's published key, so the server only ever stores ciphertext plus the
 * sender's one-time public key.
 */

const CURVE = 'P-521' as const;
const AGREEMENT: EcKeyGenParams = { name: 'ECDH', namedCurve: CURVE };
const CONTENT_KEY: AesKeyGenParams = { name: 'AES-GCM', length: 128 };
const IV_LENGTH = 12;
const MAX_FILE_BYTES = 250 * 1024 * 1024;

export interface Drop {
  ephemeralPublic: ArrayBuffer;
  iv: Uint8Array;
  ciphertext: ArrayBuffer;
  name: string;
  type: string;
}

export async function createRecipientKeys(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(AGREEMENT, false, ['deriveKey']);
}

export async function exportRecipientPublic(pair: CryptoKeyPair): Promise<ArrayBuffer> {
  return crypto.subtle.exportKey('raw', pair.publicKey);
}

async function importPublic(raw: ArrayBuffer): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw, AGREEMENT, false, []);
}

function contentKeyFrom(privateKey: CryptoKey, peerPublic: CryptoKey, usage: KeyUsage): Promise<CryptoKey> {
  return crypto.subtle.deriveKey({ name: 'ECDH', public: peerPublic }, privateKey, CONTENT_KEY, false, [usage]);
}

export async function encryptForRecipient(file: File, recipientPublicRaw: ArrayBuffer): Promise<Drop> {
  if (file.size > MAX_FILE_BYTES) throw new RangeError('file is larger than 250 MB');

  const recipient = await importPublic(recipientPublicRaw);
  const ephemeral = await crypto.subtle.generateKey(AGREEMENT, true, ['deriveKey']);
  const key = await contentKeyFrom(ephemeral.privateKey, recipient, 'encrypt');

  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const ciphertext = await crypto.subtle.encrypt({ name: CONTENT_KEY.name, iv }, key, await file.arrayBuffer());

  return {
    ephemeralPublic: await crypto.subtle.exportKey('raw', ephemeral.publicKey),
    iv,
    ciphertext,
    name: file.name,
    type: file.type || 'application/octet-stream',
  };
}

export async function decryptDrop(drop: Drop, recipient: CryptoKeyPair): Promise<Blob> {
  const ephemeral = await importPublic(drop.ephemeralPublic);
  const key = await contentKeyFrom(recipient.privateKey, ephemeral, 'decrypt');
  const plain = await crypto.subtle.decrypt({ name: CONTENT_KEY.name, iv: drop.iv }, key, drop.ciphertext);
  return new Blob([plain], { type: drop.type });
}
