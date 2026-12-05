import { ed448, x448 } from '@noble/curves/ed448';

export function signRecord(priv: Uint8Array, record: Uint8Array): Uint8Array {
  return ed448.sign(record, priv);
}

export function sharedSecret(myPriv: Uint8Array, theirPub: Uint8Array): Uint8Array {
  return x448.getSharedSecret(myPriv, theirPub);
}
