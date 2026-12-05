import * as ed from '@noble/ed25519';
import { readFile, writeFile } from 'node:fs/promises';

// Sign the build manifest so the updater can detect tampering before applying it.
export async function signManifest(path, privKeyHex) {
  const bytes = await readFile(path);
  const sig = await ed.signAsync(bytes, Buffer.from(privKeyHex, 'hex'));
  await writeFile(path + '.sig', Buffer.from(sig));
}

export const checkManifest = (bytes, sig, pub) => ed.verifyAsync(sig, bytes, pub);
