#!/usr/bin/env node
// scripts/slices.mjs — the score of the recorded run on each slice of its corpus (each top folder), worked out again
// from the sealed files: the run's corpus and answer key, scanned by the sealed scanner. Only the total is judged; the
// slices are reported. Round 3's run tool recorded the total only, so this writes data/slices.json after the run, and
// refuses unless every sealed file still has the bytes the run's seal froze.
//   node scripts/slices.mjs            write data/slices.json
//   node scripts/slices.mjs --check    exit 1 unless data/slices.json is what the sealed files give
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import D from '../src/detect.mjs';
import P from '../src/primitives.mjs';
import C from '../src/claims.mjs';
import { isReal, fetchCorpus } from '../tools/fetch.mjs';

const sha = (b) => createHash('sha256').update(b).digest('hex');
/** slices() → the run's corpus scored per top folder, or null when there is no run, the seal no longer holds, or a
 *  file of a real corpus cannot be fetched with the bytes its manifest pins */
export async function slices() {
  if (!existsSync('data/run.json') || !existsSync('SEAL.json')) return null;
  const run = JSON.parse(readFileSync('data/run.json', 'utf8')), seal = JSON.parse(readFileSync('SEAL.json', 'utf8'));
  if (sha(readFileSync('SEAL.json')) !== run.seal || Object.entries(seal.files).some(([f, h]) => !existsSync(f) || sha(readFileSync(f)) !== h)) return null;
  const dir = run.corpus.dir || 'test/corpus', expected = JSON.parse(readFileSync(dir + '/expected.json', 'utf8'));
  const real = isReal(dir) ? await fetchCorpus(dir) : null;
  if (real && real.refused.length) return null;
  const root = real ? real.root : dir;
  const names = [...new Set(expected.map((e) => e.file.split('/')[0]))].sort();
  const out = names.map((name) => {
    const part = expected.filter((e) => e.file.split('/')[0] === name), byFile = {};
    for (const e of part) byFile[e.file] = D.scan(e.file, readFileSync(root + '/' + e.file, 'utf8'));
    const s = C.corpusScore(part, { byFile, bucketOf: (id) => P.classify(id).bucket });
    return { slice: name, files: part.length, planted: s.planted, found: s.found, falseGreen: s.falseGreen.length, decoys: s.decoys, decoysClean: s.decoysClean };
  });
  return { v: 'quantum-exposure-slices/1', round: run.round, seal: run.seal, corpus: dir, note: 'each slice of the judged corpus, scored again from the sealed files; reported, not judged', slices: out };
}

if (process.argv[1] && process.argv[1].endsWith('slices.mjs')) {
  const s = await slices();
  if (!s) { console.error('no run on file, or a sealed file has changed since its seal'); process.exit(1); }
  const text = JSON.stringify(s, null, 1) + '\n';
  if (process.argv.includes('--check')) {
    const same = existsSync('data/slices.json') && readFileSync('data/slices.json', 'utf8') === text;
    console.log(same ? 'data/slices.json is what the sealed files give' : 'data/slices.json differs from what the sealed files give');
    process.exit(same ? 0 : 1);
  }
  writeFileSync('data/slices.json', text);
  for (const x of s.slices) console.log(`${x.slice}: found ${x.found}/${x.planted}, false GREEN ${x.falseGreen}, decoys clean ${x.decoysClean}/${x.decoys}`);
}
