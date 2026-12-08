// The sealed run, re-derived wherever this runs (on GitHub's runner in CI): the blind corpus scored again from the sealed
// files, the record rebuilt from its rows, the headline worked out again, every claim judged again, and each must be
// what was published. Before the run is made there is nothing to re-derive, and this says so.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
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

test('the classifier table and the blind corpus score, worked out again from the sealed files', { skip: !made }, async () => {
  assert.deepEqual(run.table, Object.entries(K.BRIEF_TABLE).map(([id, expected]) => ({ id, expected, got: P.classify(id).bucket })));
  // a corpus of real code is fetched at its pinned commits first; every file must come back with the bytes it pins
  const { isReal, fetchCorpus } = await import('../tools/fetch.mjs'), roots = {};
  for (const d of [run.corpus.dir || 'test/corpus', ...[].concat(run.seen || []).map((s) => s.dir)]) if (isReal(d)) { const r = await fetchCorpus(d); assert.deepEqual(r.refused, [], 'every file of ' + d + ' fetched with the bytes its manifest pins'); roots[d] = r.root; }
  const scoreOn = (dir) => {
    const expected = JSON.parse(read(dir + '/expected.json')), byFile = {};
    for (const e of expected) byFile[e.file] = D.scan(e.file, readFileSync(new URL('../' + join(roots[dir] || dir, e.file).split('\\').join('/'), import.meta.url), 'utf8'));
    return { ...K.corpusScore(expected, { byFile, bucketOf: (id) => P.classify(id).bucket }), files: expected.length };
  };
  const { dir = 'test/corpus', ...corpus } = run.corpus;
  assert.deepEqual(scoreOn(dir), corpus);
  for (const s of [].concat(run.seen || [])) { const { dir: seenDir, note, ...seen } = s; assert.deepEqual(scoreOn(seenDir), seen, 'the score on a seen corpus, worked out again: ' + seenDir); }
});

test('every earlier round is kept as it came out, and the history is what those records say', { skip: !made }, () => {
  const files = existsSync(new URL('../data/rounds', import.meta.url)) ? readdirSync(new URL('../data/rounds', import.meta.url)).filter((f) => /^round-\d+\.json$/.test(f)) : [];
  assert.equal((run.history || []).length, files.length);
  for (const h of run.history || []) {
    const r = JSON.parse(read(`data/rounds/round-${h.round}.json`));
    assert.equal(h.seal, r.seal); assert.equal(h.found, r.corpus.found); assert.equal(h.planted, r.corpus.planted); assert.equal(h.falseGreen, r.corpus.falseGreen.length);
    assert.deepEqual(h.verdicts, K.verdicts(r).map(({ id, pass }) => ({ id, pass })));
    assert.notEqual(r.seal, run.seal, 'a kept round was made under another seal');
  }
});

test('the map: its record rebuilds to the head, and its headline is the rows\' own', { skip: !made }, async () => {
  const entries = await M.ledger(run.map.rows);
  assert.equal(entries.length ? entries[entries.length - 1].hash : null, run.map.head);
  assert.deepEqual(await M.verify(entries, run.map.head), { ok: true, at: -1 });
  assert.deepEqual(M.summary(run.map.rows), run.map.summary);
  assert.equal(M.headline(run.map.summary), run.map.headline);
  assert.deepEqual(M.finish(run.map.rows.map(({ bucket, why, hndl, tier, action, ...r }) => r)), run.map.rows, 'each row\'s ruling and order are the kernels\' own');
});

test('each slice of the judged corpus, scored again from the sealed files, is what data/slices.json says', { skip: !made }, async () => {
  const { slices } = await import('../scripts/slices.mjs');
  const again = await slices();
  assert.ok(again, 'the run and its seal are on file and every sealed file still has its bytes');
  assert.deepEqual(JSON.parse(read('data/slices.json')), again);
  if (run.slices) assert.deepEqual(run.slices, again.slices, 'the slices the run recorded are the ones the sealed files give');
  const sum = (k) => again.slices.reduce((a, s) => a + s[k], 0);
  assert.equal(sum('found'), run.corpus.found); assert.equal(sum('planted'), run.corpus.planted);
  assert.equal(sum('decoys'), run.corpus.decoys); assert.equal(sum('decoysClean'), run.corpus.decoysClean); assert.equal(sum('falseGreen'), run.corpus.falseGreen.length);
});
