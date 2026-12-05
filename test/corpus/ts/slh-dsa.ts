import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';

export const newRootKey = (seed: Uint8Array) => slh.keygen(seed);

export function signFirmware(secretKey: Uint8Array, image: Uint8Array): Uint8Array {
  return slh.sign(secretKey, image);
}

export function checkFirmware(publicKey: Uint8Array, image: Uint8Array, sig: Uint8Array): boolean {
  return slh.verify(publicKey, image, sig);
}
