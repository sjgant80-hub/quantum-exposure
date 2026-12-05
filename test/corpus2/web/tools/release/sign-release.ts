#!/usr/bin/env -S deno run --allow-read --allow-write --allow-env
/**
 * Writes <dist>/RELEASE.json (every artifact with its size and digest) and
 * <dist>/RELEASE.json.sig, a detached signature over the exact manifest bytes.
 *
 *   deno run --allow-read --allow-write --allow-env tools/release/sign-release.ts dist/
 *
 * The signing key comes from the RELEASE_SIGNING_JWK secret in CI only.
 */
import { walk } from 'jsr:@std/fs@1/walk';
import { relative } from 'jsr:@std/path@1';
import { encodeHex } from 'jsr:@std/encoding@1/hex';
import { encodeBase64 } from 'jsr:@std/encoding@1/base64';

const DIGEST_ALGORITHM = 'SHA-512';
const SIGNING_KEY_PARAMS: EcKeyImportParams = { name: 'ECDSA', namedCurve: 'P-384' };
const SIGNATURE_PARAMS: EcdsaParams = { name: 'ECDSA', hash: 'SHA-384' };

const SKIP = [/RELEASE\.json(\.sig)?$/, /\.DS_Store$/];

interface Artifact {
  path: string;
  size: number;
  sha512: string;
}

async function loadSigningKey(): Promise<CryptoKey> {
  const raw = Deno.env.get('RELEASE_SIGNING_JWK');
  if (!raw) {
    throw new Error('RELEASE_SIGNING_JWK is not set (it only exists in the release workflow)');
  }
  return await crypto.subtle.importKey('jwk', JSON.parse(raw), SIGNING_KEY_PARAMS, false, ['sign']);
}

async function describe(root: string, path: string): Promise<Artifact> {
  const bytes = await Deno.readFile(path);
  const digest = await crypto.subtle.digest(DIGEST_ALGORITHM, bytes);
  return { path: relative(root, path).replaceAll('\\', '/'), size: bytes.byteLength, sha512: encodeHex(digest) };
}

async function main(dir: string): Promise<void> {
  const artifacts: Artifact[] = [];
  for await (const entry of walk(dir, { includeDirs: false, skip: SKIP })) {
    artifacts.push(await describe(dir, entry.path));
  }
  if (artifacts.length === 0) throw new Error(`nothing to sign in ${dir}`);
  artifacts.sort((a, b) => a.path.localeCompare(b.path));

  const manifest = JSON.stringify(
    {
      version: Deno.env.get('RELEASE_VERSION') ?? 'dev',
      createdAt: new Date().toISOString(),
      artifacts,
    },
    null,
    2,
  );

  const key = await loadSigningKey();
  const signature = await crypto.subtle.sign(SIGNATURE_PARAMS, key, new TextEncoder().encode(manifest));

  await Deno.writeTextFile(`${dir}/RELEASE.json`, manifest);
  await Deno.writeTextFile(`${dir}/RELEASE.json.sig`, encodeBase64(signature));
  console.log(`signed ${artifacts.length} artifacts in ${dir}`);
}

if (import.meta.main) {
  try {
    await main(Deno.args[0] ?? 'dist');
  } catch (err) {
    console.error(err instanceof Error ? err.message : err);
    Deno.exit(1);
  }
}
