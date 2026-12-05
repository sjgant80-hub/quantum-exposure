import { createCipheriv, randomBytes } from 'crypto';
import { loadSettings } from './settings';

const settings = loadSettings();

export function seal(plain: Buffer, key: Buffer): Buffer {
  const iv = randomBytes(settings.ivLength);
  const cipher = createCipheriv(settings.cipherName, key, iv);
  return Buffer.concat([iv, cipher.update(plain), cipher.final()]);
}
