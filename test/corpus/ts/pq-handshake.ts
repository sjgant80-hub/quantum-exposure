import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { x25519 } from '@noble/curves/ed25519.js';

// Hybrid: the session secret is ML-KEM-768 || X25519, the transcript is signed with ML-DSA-65.
export function respond(clientKemPub: Uint8Array, clientEcPub: Uint8Array, signerSecret: Uint8Array) {
  const { cipherText, sharedSecret: kemSecret } = ml_kem768.encapsulate(clientKemPub);
  const ecPriv = x25519.utils.randomPrivateKey();
  const ecSecret = x25519.getSharedSecret(ecPriv, clientEcPub);
  const transcript = new Uint8Array([...cipherText, ...x25519.getPublicKey(ecPriv)]);
  const sig = ml_dsa65.sign(signerSecret, transcript);
  return { cipherText, ecPub: x25519.getPublicKey(ecPriv), sig, secret: [kemSecret, ecSecret] };
}
