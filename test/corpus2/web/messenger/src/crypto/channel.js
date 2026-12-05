import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';

const { decodeUTF8, encodeUTF8, encodeBase64, decodeBase64 } = naclUtil;

/**
 * Message crypto for 1:1 chats.
 *
 * - identity key: long-term, signs the device's current prekey
 * - prekey: rotated weekly, used to seal messages between two devices
 * - device key: random, stays in IndexedDB, protects unsent drafts
 */

export function newIdentity() {
  return nacl.sign.keyPair();
}

export function newPrekey() {
  return nacl.box.keyPair();
}

export function newDeviceKey() {
  return nacl.randomBytes(nacl.secretbox.keyLength);
}

export function signPrekey(prekeyPublic, identitySecretKey) {
  return encodeBase64(nacl.sign.detached(prekeyPublic, identitySecretKey));
}

export function verifyPrekey(prekeyPublic, signatureB64, identityPublicKey) {
  try {
    return nacl.sign.detached.verify(prekeyPublic, decodeBase64(signatureB64), identityPublicKey);
  } catch {
    return false;
  }
}

export function sealTo(text, recipientPrekeyPublic, senderPrekeySecret) {
  const nonce = nacl.randomBytes(nacl.box.nonceLength);
  const ciphertext = nacl.box(decodeUTF8(text), nonce, recipientPrekeyPublic, senderPrekeySecret);
  return { nonce: encodeBase64(nonce), ciphertext: encodeBase64(ciphertext) };
}

export function openFrom(envelope, senderPrekeyPublic, recipientPrekeySecret) {
  const plain = nacl.box.open(
    decodeBase64(envelope.ciphertext),
    decodeBase64(envelope.nonce),
    senderPrekeyPublic,
    recipientPrekeySecret,
  );
  if (!plain) throw new Error('message failed authentication');
  return encodeUTF8(plain);
}

export function lockDraft(text, deviceKey) {
  const nonce = nacl.randomBytes(nacl.secretbox.nonceLength);
  const box = nacl.secretbox(decodeUTF8(text), nonce, deviceKey);
  return { nonce: encodeBase64(nonce), box: encodeBase64(box) };
}

export function unlockDraft(draft, deviceKey) {
  const plain = nacl.secretbox.open(decodeBase64(draft.box), decodeBase64(draft.nonce), deviceKey);
  return plain ? encodeUTF8(plain) : null;
}
