import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';

import { log } from '../log';

/**
 * Sticker packs ship as a folder of images plus a signed manifest.
 * Clients pin every image by the digest in the manifest, and check the manifest
 * signature against the public key that is compiled into the app.
 */
export interface StickerFile {
  name: string;
  digest: string;
  bytes: number;
}

export interface StickerManifest {
  pack: string;
  version: number;
  files: StickerFile[];
}

const IMAGE = /\.(webp|png)$/i;

function manifestSigningKey(): Uint8Array {
  const b64 = process.env.STICKER_MANIFEST_SECRET_KEY;
  if (!b64) throw new Error('STICKER_MANIFEST_SECRET_KEY is not set');
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

export async function buildManifest(dir: string, pack: string, version: number): Promise<StickerManifest> {
  const names = (await readdir(dir)).filter((n) => IMAGE.test(n)).sort();
  const files: StickerFile[] = [];
  for (const name of names) {
    const data = await readFile(path.join(dir, name));
    files.push({ name, digest: bytesToHex(blake3(data)), bytes: data.length });
  }
  return { pack, version, files };
}

export function signManifest(manifest: StickerManifest): { manifest: string; signature: string } {
  const body = JSON.stringify(manifest);
  const signature = ml_dsa65.sign(manifestSigningKey(), utf8ToBytes(body));
  log.info({ pack: manifest.pack, files: manifest.files.length }, 'sticker manifest signed');
  return { manifest: body, signature: Buffer.from(signature).toString('base64') };
}

export function readSignedManifest(
  body: string,
  signatureB64: string,
  publicKey: Uint8Array,
): StickerManifest {
  const signature = new Uint8Array(Buffer.from(signatureB64, 'base64'));
  if (!ml_dsa65.verify(publicKey, utf8ToBytes(body), signature)) {
    throw new Error('sticker manifest signature is not valid');
  }
  return JSON.parse(body) as StickerManifest;
}

export function checkStickerFile(entry: StickerFile, data: Uint8Array): void {
  if (data.length !== entry.bytes || bytesToHex(blake3(data)) !== entry.digest) {
    throw new Error(`sticker ${entry.name} does not match its manifest entry`);
  }
}
