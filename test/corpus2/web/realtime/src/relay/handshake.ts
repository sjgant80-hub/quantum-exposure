import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { concatBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils';

/**
 * Relay-to-relay control channel handshake.
 *
 * Each relay holds a long-term signing identity that is pinned by its peers.
 * Every connection runs a fresh key encapsulation; the initiator signs its
 * encapsulation key so a man in the middle cannot substitute its own.
 */

const CONTEXT = utf8ToBytes('relay-hs/1');

export interface RelayIdentity {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface Offer {
  kemPublicKey: Uint8Array;
  signature: Uint8Array;
}

export interface Reply {
  cipherText: Uint8Array;
}

export class HandshakeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HandshakeError';
  }
}

export function newRelayIdentity(seed: Uint8Array = randomBytes(32)): RelayIdentity {
  return ml_dsa65.keygen(seed);
}

function transcript(kemPublicKey: Uint8Array): Uint8Array {
  return concatBytes(CONTEXT, kemPublicKey);
}

/** Initiator, step 1. Keep kemSecretKey in memory until finish(). */
export function createOffer(identity: RelayIdentity): { kemSecretKey: Uint8Array; offer: Offer } {
  const kem = ml_kem768.keygen();
  const signature = ml_dsa65.sign(identity.secretKey, transcript(kem.publicKey));
  return { kemSecretKey: kem.secretKey, offer: { kemPublicKey: kem.publicKey, signature } };
}

/** Responder. Returns the reply to send back and the shared secret for the channel. */
export function acceptOffer(offer: Offer, pinnedInitiatorKey: Uint8Array): { reply: Reply; sharedSecret: Uint8Array } {
  if (!ml_dsa65.verify(pinnedInitiatorKey, transcript(offer.kemPublicKey), offer.signature)) {
    throw new HandshakeError('offer signature does not match the pinned relay identity');
  }
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(offer.kemPublicKey);
  return { reply: { cipherText }, sharedSecret };
}

/** Initiator, step 2. */
export function finish(kemSecretKey: Uint8Array, reply: Reply): Uint8Array {
  try {
    return ml_kem768.decapsulate(reply.cipherText, kemSecretKey);
  } finally {
    kemSecretKey.fill(0);
  }
}
