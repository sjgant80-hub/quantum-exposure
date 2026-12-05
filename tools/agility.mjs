#!/usr/bin/env node
// tools/agility.mjs — the hands of the agility organ: each gene done with node:crypto's own standard primitives
// (OpenSSL underneath). No primitive is invented here: a hand only calls one that is already there by name.
//   node tools/agility.mjs        prove the post-quantum suite works on this machine, and that a flip is one gene
// What it proves (Q7): ML-KEM-768 agrees one secret on both sides; an ML-DSA-65 signature verifies and a changed
// message is refused; the suite flips its kem gene from ML-KEM to X25519 only as dated legacy, and refuses it without.
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import A from '../src/agility.mjs';

// one hand per gene and primitive: the suite names the primitive, the hand does the work
export const HANDS = {
  kem: {
    'ml-kem': () => {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');
      const { sharedKey, ciphertext } = crypto.encapsulate(publicKey);
      const back = crypto.decapsulate(privateKey, ciphertext);
      return { alg: 'ML-KEM-768', agreed: Buffer.compare(sharedKey, back) === 0, secretBytes: sharedKey.length, ciphertextBytes: ciphertext.length };
    },
    x25519: () => {
      const a = crypto.generateKeyPairSync('x25519'), b = crypto.generateKeyPairSync('x25519');
      const s1 = crypto.diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey }), s2 = crypto.diffieHellman({ privateKey: b.privateKey, publicKey: a.publicKey });
      return { alg: 'X25519', agreed: Buffer.compare(s1, s2) === 0, secretBytes: s1.length };
    },
  },
  sig: {
    'ml-dsa': () => {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
      const msg = Buffer.from('the map, as sealed'), sig = crypto.sign(null, msg, privateKey);
      return { alg: 'ML-DSA-65', verified: crypto.verify(null, msg, publicKey, sig), tamperRefused: crypto.verify(null, Buffer.from('the map, changed'), publicKey, sig) === false, signatureBytes: sig.length };
    },
    'slh-dsa': () => {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('slh-dsa-sha2-128s');
      const msg = Buffer.from('the root of trust'), sig = crypto.sign(null, msg, privateKey);
      return { alg: 'SLH-DSA-SHA2-128s', verified: crypto.verify(null, msg, publicKey, sig), tamperRefused: crypto.verify(null, Buffer.from('the root, changed'), publicKey, sig) === false, signatureBytes: sig.length };
    },
  },
  aead: {
    'aes-256': () => {
      const key = crypto.randomBytes(32), iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', key, iv);
      const ct = Buffer.concat([c.update('a secret meant to last'), c.final()]), tag = c.getAuthTag();
      const d = crypto.createDecipheriv('aes-256-gcm', key, iv); d.setAuthTag(tag);
      return { alg: 'AES-256-GCM', roundTrip: Buffer.concat([d.update(ct), d.final()]).toString() === 'a secret meant to last' };
    },
  },
  hash: { 'sha-256': () => ({ alg: 'SHA-256', hex: crypto.createHash('sha256').update('abc').digest('hex') }) },
};

/** prove() → the agility record the run keeps (Q7). */
export function prove() {
  const suite = A.SAFE_SUITE, kem = HANDS.kem[suite.kem](), sig = HANDS.sig[suite.sig](), aead = HANDS.aead[suite.aead](), root = HANDS.sig['slh-dsa']();
  const refused = A.flip(suite, 'kem', 'x25519'), legacy = A.flip(suite, 'kem', 'x25519', { legacyUntil: '2027-06-30' });
  const legacyRun = legacy.ok ? HANDS.kem[legacy.suite.kem]() : null;
  return { suite, kem, sig, root, aead, refusesRed: refused.ok === false, refusedWhy: refused.why, legacyFlip: { ok: legacy.ok, kem: legacy.ok ? legacy.suite.kem : null, ran: legacyRun }, audit: A.audit(suite, new Date().toISOString().slice(0, 10)) };
}

// run as a command it prints the record, and fails unless all of it held: CI runs it on GitHub's own machine
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const p = prove(), held = p.kem.agreed === true && p.sig.verified === true && p.sig.tamperRefused === true && p.root.verified === true && p.root.tamperRefused === true && p.aead.roundTrip === true && p.refusesRed === true;
  console.log(JSON.stringify(p, null, 1));
  console.log(held ? 'HELD · ML-KEM-768 agreed, ML-DSA-65 and SLH-DSA verified and refused a change, AES-256-GCM round-tripped, a RED gene was refused' : 'DID NOT HOLD');
  process.exit(held ? 0 : 1);
}
