// The sealed run, re-derived wherever this runs (on GitHub's runner in CI): the blind corpus scored again from the sealed
// files, the record rebuilt from its rows, the headline worked out again, every claim judged again, and each must be
// what was published. Before the run is made there is nothing to re-derive, and this says so.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import P from '../src/primitives.mjs';
import D from '../src/detect.mjs';
import M from '../src/map.mjs';
import K from '../src/claims.mjs';

const read = (p) => readFileSync(new URL('../' + p, import.meta.url), 'utf8');
const published = JSON.parse(read('data/published.json'));
const made = published.run === true && existsSync(new URL('../data/run.json', import.meta.url));
const run = made ? JSON.parse(read('data/run.json')) : null;

test('the run is on file, or it is plainly not made yet', () => {
  if (!made) { assert.deepEqual(K.verdicts(null).map((v) => v.pass), K.CLAIMS.map(() => null)); return; }
  assert.equal(run.v, 'quantum-exposure-run/1');
  assert.equal(run.seal, createHash('sha256').update(readFileSync(new URL('../SEAL.json', import.meta.url))).digest('hex'), 'the run was made under the seal on file');
  assert.equal(published.seal, run.seal); assert.equal(published.at, run.at);
});

test('every claim, judged again here, is what was published', { skip: !made }, () => {
  assert.deepEqual(K.verdicts(run).map(({ id, pass }) => ({ id, pass })), published.verdicts);
});

test('the classifier table and the blind corpus score, worked out again from the sealed files', { skip: !made }, () => {
  assert.deepEqual(run.table, Object.entries(K.BRIEF_TABLE).map(([id, expected]) => ({ id, expected, got: P.classify(id).bucket })));
  const expected = JSON.parse(read('test/corpus/expected.json')), byFile = {};
  for (const e of expected) byFile[e.file] = D.scan(e.file, readFileSync(new URL('../' + join('test/corpus', e.file).split('\\').join('/'), import.meta.url), 'utf8'));
  assert.deepEqual({ ...K.corpusScore(expected, { byFile, bucketOf: (id) => P.classify(id).bucket }), files: expected.length }, run.corpus);
});

test('the map: its record rebuilds to the head, and its headline is the rows\' own', { skip: !made }, async () => {
  const entries = await M.ledger(run.map.rows);
  assert.equal(entries.length ? entries[entries.length - 1].hash : null, run.map.head);
  assert.deepEqual(await M.verify(entries, run.map.head), { ok: true, at: -1 });
  assert.deepEqual(M.summary(run.map.rows), run.map.summary);
  assert.equal(M.headline(run.map.summary), run.map.headline);
  assert.deepEqual(M.finish(run.map.rows.map(({ bucket, why, hndl, tier, action, ...r }) => r)), run.map.rows, 'each row\'s ruling and order are the kernels\' own');
});
