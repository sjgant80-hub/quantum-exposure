/**
 * Client-side envelope encryption for vault items.
 *
 *   passphrase --(KDF)--> vault key --wraps--> item key --encrypts--> item body
 *                         recovery public key --wraps--> item key   (optional)
 *
 * Nothing in here touches the network; the sync layer only ever sees SealedItem.
 */

const te = new TextEncoder();
const td = new TextDecoder();

const KDF_PARAMS = {
  name: 'PBKDF2',
  hash: 'SHA-256',
  iterations: 600_000,
} as const;

const ITEM_CIPHER: AesKeyGenParams = { name: 'AES-GCM', length: 256 };
const IV_BYTES = 12;

const RECOVERY_ALGORITHM: RsaHashedImportParams = { name: 'RSA-OAEP', hash: 'SHA-256' };

export interface SealedItem {
  v: 2;
  iv: string;
  wrapIv: string;
  wrappedKey: string;
  recoveryKey?: string;
  ciphertext: string;
}

export class VaultLockedError extends Error {
  constructor() {
    super('vault is locked or the passphrase is wrong');
    this.name = 'VaultLockedError';
  }
}

const b64 = (buf: ArrayBuffer | Uint8Array): string =>
  btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function deriveVaultKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey('raw', te.encode(passphrase), KDF_PARAMS.name, false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey({ ...KDF_PARAMS, salt }, material, ITEM_CIPHER, false, [
    'wrapKey',
    'unwrapKey',
  ]);
}

async function importRecoveryKey(spkiB64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('spki', unb64(spkiB64), RECOVERY_ALGORITHM, false, ['wrapKey']);
}

export async function sealItem(
  vaultKey: CryptoKey,
  plaintext: string,
  recoverySpki?: string,
): Promise<SealedItem> {
  const itemKey = await crypto.subtle.generateKey(ITEM_CIPHER, true, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const wrapIv = crypto.getRandomValues(new Uint8Array(IV_BYTES));

  const ciphertext = await crypto.subtle.encrypt({ name: ITEM_CIPHER.name, iv }, itemKey, te.encode(plaintext));
  const wrappedKey = await crypto.subtle.wrapKey('raw', itemKey, vaultKey, { name: ITEM_CIPHER.name, iv: wrapIv });

  let recoveryKey: string | undefined;
  if (recoverySpki) {
    const recoveryPub = await importRecoveryKey(recoverySpki);
    const wrapped = await crypto.subtle.wrapKey('raw', itemKey, recoveryPub, { name: RECOVERY_ALGORITHM.name });
    recoveryKey = b64(wrapped);
  }

  return {
    v: 2,
    iv: b64(iv),
    wrapIv: b64(wrapIv),
    wrappedKey: b64(wrappedKey),
    recoveryKey,
    ciphertext: b64(ciphertext),
  };
}

export async function openItem(vaultKey: CryptoKey, item: SealedItem): Promise<string> {
  if (item.v !== 2) throw new Error(`unsupported item version ${String(item.v)}`);

  let itemKey: CryptoKey;
  try {
    itemKey = await crypto.subtle.unwrapKey(
      'raw',
      unb64(item.wrappedKey),
      vaultKey,
      { name: ITEM_CIPHER.name, iv: unb64(item.wrapIv) },
      ITEM_CIPHER,
      false,
      ['decrypt'],
    );
  } catch {
    throw new VaultLockedError();
  }

  const plain = await crypto.subtle.decrypt(
    { name: ITEM_CIPHER.name, iv: unb64(item.iv) },
    itemKey,
    unb64(item.ciphertext),
  );
  return td.decode(plain);
}
