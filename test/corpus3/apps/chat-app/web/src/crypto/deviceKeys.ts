import { idbGet, idbPut } from '../storage/idb';
import { startSession } from './ratchet';

/**
 * Device agreement keys for the web client. The private half is created
 * non-extractable and stays in IndexedDB; only the public half is ever exported.
 */
const AGREEMENT: EcKeyGenParams = { name: 'ECDH', namedCurve: 'P-384' };
const SHARED_BITS = 384;
const STORE_KEY = 'device-agreement-key/v1';

export async function deviceKeyPair(): Promise<CryptoKeyPair> {
  const existing = await idbGet<CryptoKeyPair>(STORE_KEY);
  if (existing) return existing;

  const pair = await crypto.subtle.generateKey(AGREEMENT, false, ['deriveBits']);
  await idbPut(STORE_KEY, pair);
  return pair;
}

export async function exportPublicKey(pair: CryptoKeyPair): Promise<string> {
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  let s = '';
  for (const b of raw) s += String.fromCharCode(b);
  return btoa(s);
}

async function importPeerKey(b64: string): Promise<CryptoKey> {
  const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey('raw', raw, AGREEMENT, false, []);
}

/** Agree a shared secret with a peer device and hand it to the ratchet. */
export async function openSessionWith(peerDeviceId: string, peerPublicB64: string) {
  const { privateKey } = await deviceKeyPair();
  const peer = await importPeerKey(peerPublicB64);
  const shared = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peer },
    privateKey,
    SHARED_BITS,
  );
  return startSession(peerDeviceId, new Uint8Array(shared));
}
