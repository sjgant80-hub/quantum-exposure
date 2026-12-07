#!/usr/bin/env node
// scripts/seen-score.mjs — the full scanner on the seen corpora (rounds 1 and 2: training material, never evidence).
// It never reads test/corpus3, the blind corpus for round 3's sealed run.
//   node scripts/seen-score.mjs [--missed]
import { readFileSync } from 'node:fs';
import D from '../src/detect.mjs';
import P from '../src/primitives.mjs';
import C from '../src/claims.mjs';

for (const dir of ['test/corpus', 'test/corpus2']) {
  const expected = JSON.parse(readFileSync(dir + '/expected.json', 'utf8')), byFile = {};
  for (const e of expected) byFile[e.file] = D.scan(e.file, readFileSync(dir + '/' + e.file, 'utf8'));
  const s = C.corpusScore(expected, { byFile, bucketOf: (id) => P.classify(id).bucket });
  console.log(`${dir}: found ${s.found}/${s.planted}, right axis ${s.axisFound}, false GREEN ${s.falseGreen.length}, decoys clean ${s.decoysClean}/${s.decoys}`);
  if (process.argv.includes('--missed')) for (const m of [...s.missed, ...s.falseGreen.map((f) => 'FALSE GREEN ' + f), ...expected.filter((e) => e.decoy && byFile[e.file].length).map((e) => 'DECOY HIT ' + e.file)]) console.log('   ' + m);
}
