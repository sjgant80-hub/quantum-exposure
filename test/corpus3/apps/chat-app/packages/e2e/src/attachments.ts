/**
 * Attachment envelopes.
 *
 * The file is sealed once under a random key, and that key is boxed to every
 * recipient device. The server stores the sealed blob and the per-device key boxes;
 * it never holds the file key in the clear.
 */
import nacl from 'tweetnacl';
import { decodeBase64, encodeBase64 } from 'tweetnacl-util';

import type { DeviceRecord } from './types';

export interface AttachmentEnvelope {
  /** nonce || sealed file */
  blob: Uint8Array;
  /** deviceId -> base64(nonce || boxed file key) */
  keys: Record<string, string>;
  senderDevice: string;
  senderPublicKey: string;
}

export interface LocalDevice {
  deviceId: string;
  keyPair: nacl.BoxKeyPair;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export function sealAttachment(
  file: Uint8Array,
  sender: LocalDevice,
  recipients: DeviceRecord[],
): AttachmentEnvelope {
  const fileKey = nacl.randomBytes(nacl.secretbox.keyLength);
  const fileNonce = nacl.randomBytes(nacl.secretbox.nonceLength);
  const blob = concat(fileNonce, nacl.secretbox(file, fileNonce, fileKey));

  const keys: Record<string, string> = {};
  for (const device of recipients) {
    const theirKey = decodeBase64(device.boxPublicKey);
    if (theirKey.length !== nacl.box.publicKeyLength) {
      throw new Error(`device ${device.id} has a malformed public key`);
    }
    const nonce = nacl.randomBytes(nacl.box.nonceLength);
    const boxed = nacl.box(fileKey, nonce, theirKey, sender.keyPair.secretKey);
    keys[device.id] = encodeBase64(concat(nonce, boxed));
  }
  fileKey.fill(0);

  return {
    blob,
    keys,
    senderDevice: sender.deviceId,
    senderPublicKey: encodeBase64(sender.keyPair.publicKey),
  };
}

export function openAttachment(env: AttachmentEnvelope, me: LocalDevice): Uint8Array {
  const entry = env.keys[me.deviceId];
  if (!entry) throw new Error('attachment was not shared with this device');

  const raw = decodeBase64(entry);
  const fileKey = nacl.box.open(
    raw.subarray(nacl.box.nonceLength),
    raw.subarray(0, nacl.box.nonceLength),
    decodeBase64(env.senderPublicKey),
    me.keyPair.secretKey,
  );
  if (!fileKey) throw new Error('could not open the attachment key');

  const file = nacl.secretbox.open(
    env.blob.subarray(nacl.secretbox.nonceLength),
    env.blob.subarray(0, nacl.secretbox.nonceLength),
    fileKey,
  );
  fileKey.fill(0);
  if (!file) throw new Error('attachment is corrupt or was tampered with');
  return file;
}
