#!/usr/bin/env node
// fetch.mjs — a corpus of real code is named, not copied: its manifest.json gives each file's repository, pinned
// commit, path and the SHA-256 of its bytes. This fetches every file from GitHub at its commit into test/.fetched/ (never
// committed, never read as this repository's own code) and refuses any file whose bytes do not match the manifest.
//   node tools/fetch.mjs <corpus dir>          e.g. node tools/fetch.mjs test/corpus4
// A run or a test reads a real corpus only through fetchCorpus, so a changed or missing file stops it, never scores it.
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';

const sha = (b) => createHash('sha256').update(b).digest('hex');
/** isReal(dir) → the corpus is named by a manifest (real code), not held as files */
export const isReal = (dir) => existsSync(join(dir, 'manifest.json'));
/** cacheOf(dir) → where a real corpus's files are fetched to: test/.fetched/<corpus folder name> */
export const cacheOf = (dir) => join('test', '.fetched', dir.replace(/\\/g, '/').split('/').filter(Boolean).pop());
/** rawUrl(entry) → the file at its pinned commit */
export const rawUrl = (e) => `https://raw.githubusercontent.com/${e.repo}/${e.commit}/${e.path.split('/').map(encodeURIComponent).join('/')}`;

/** fetchCorpus(dir) → { root, files, fetched, kept, refused }: every manifest file in root, each matching its hash */
export async function fetchCorpus(dir) {
  const root = cacheOf(dir), manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8'));
  let fetched = 0, kept = 0;
  const refused = [];
  for (const e of manifest) {
    const to = join(root, e.file);
    if (existsSync(to) && sha(readFileSync(to)) === e.sha256) { kept++; continue; }
    let bytes = null;
    for (let tries = 0; tries < 3 && bytes === null; tries++) {
      try { const r = await fetch(rawUrl(e)); if (r.ok) bytes = Buffer.from(await r.arrayBuffer()); } catch { bytes = null; }
    }
    if (bytes === null || sha(bytes) !== e.sha256) { refused.push(e.file); continue; }
    mkdirSync(dirname(to), { recursive: true });
    writeFileSync(to, bytes);
    fetched++;
  }
  return { root, files: manifest.length, fetched, kept, refused };
}

if (process.argv[1] && process.argv[1].endsWith('fetch.mjs')) {
  const dir = process.argv[2];
  if (!dir || !isReal(dir)) { console.error('usage: node tools/fetch.mjs <corpus dir with a manifest.json>'); process.exit(2); }
  const r = await fetchCorpus(dir);
  console.log(`${r.files} files: ${r.fetched} fetched, ${r.kept} already here, ${r.refused.length} refused${r.refused.length ? ' (' + r.refused.join(', ') + ')' : ''} → ${r.root}`);
  process.exit(r.refused.length ? 1 : 0);
}
