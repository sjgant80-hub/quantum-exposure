import { x25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { concatBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils';

/**
 * Per-call end-to-end session for the realtime data channel.
 * Both peers exchange ephemeral public keys over signalling, derive two
 * directional keys, and seal every frame before it reaches the SFU.
 */

const INFO = utf8ToBytes('realtime-e2e/v3 session keys');
const NONCE_LEN = 12;
const TAG_LEN = 16;

export interface Ephemeral {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

export interface SessionKeys {
  send: Uint8Array;
  recv: Uint8Array;
}

export function createEphemeral(): Ephemeral {
  const secretKey = x25519.utils.randomPrivateKey();
  return { secretKey, publicKey: x25519.getPublicKey(secretKey) };
}

export function deriveSessionKeys(me: Ephemeral, peerPublic: Uint8Array, initiator: boolean): SessionKeys {
  if (peerPublic.length !== 32) throw new Error('peer key must be 32 bytes');

  const shared = x25519.getSharedSecret(me.secretKey, peerPublic);
  const salt = initiator ? concatBytes(me.publicKey, peerPublic) : concatBytes(peerPublic, me.publicKey);
  const okm = hkdf(sha256, shared, salt, INFO, 64);
  shared.fill(0);

  const first = okm.slice(0, 32);
  const second = okm.slice(32, 64);
  okm.fill(0);
  return initiator ? { send: first, recv: second } : { send: second, recv: first };
}

export class FrameCipher {
  constructor(private readonly keys: SessionKeys) {}

  seal(plaintext: Uint8Array, aad?: Uint8Array): Uint8Array {
    const nonce = randomBytes(NONCE_LEN);
    const sealed = chacha20poly1305(this.keys.send, nonce, aad).encrypt(plaintext);
    return concatBytes(nonce, sealed);
  }

  open(frame: Uint8Array, aad?: Uint8Array): Uint8Array {
    if (frame.length < NONCE_LEN + TAG_LEN) throw new Error('frame too short');
    const nonce = frame.subarray(0, NONCE_LEN);
    return chacha20poly1305(this.keys.recv, nonce, aad).decrypt(frame.subarray(NONCE_LEN));
  }

  destroy(): void {
    this.keys.send.fill(0);
    this.keys.recv.fill(0);
  }
}
