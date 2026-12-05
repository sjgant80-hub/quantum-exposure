// The claims: each bar at its edge, pass and fail, and every claim PENDING until a whole run exists.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import K from '../src/claims.mjs';
import P from '../src/primitives.mjs';

const HOSTILE = [null, undefined, 7, 'x', {}, [], () => 1];
const bucketOf = (id) => P.classify(id).bucket;
const table = () => Object.entries(K.BRIEF_TABLE).map(([id, expected]) => ({ id, expected, got: P.classify(id).bucket }));
const RUN = () => ({
  v: 'quantum-exposure-run/1', seal: 'a'.repeat(64), table: table(),
  corpus: { planted: 100, found: 90, axisFound: 70, decoys: 10, decoysClean: 9, falseGreen: [], missed: [] },
  smallest: { hosts: 26, probed: 26, reached: 25, pqHosts: 20, unreachedGreen: 0 },
  map: { rows: [{}, {}], head: 'b'.repeat(64), verified: true, headlineMatches: true, summary: { total: 50, safePct: 40, red: 12, harvestable: 3 } },
  seam: { bucket: 'AMBER', sealedRunPassed: false, reason: 'its own sealed run has not been made' },
  agility: { kem: { agreed: true, secretBytes: 32 }, sig: { verified: true, tamperRefused: true }, refusesRed: true },
  selfgate: { own: true, planted: false },
});
const pass = (run) => K.verdicts(run).map((v) => v.id + ':' + v.pass).join(' ');

test('with no whole run, every claim is pending', () => {
  for (const bad of [...HOSTILE, { v: 'quantum-exposure-run/1' }, { seal: 'x' }, { v: 'other/1', seal: 'x' }]) {
    assert.deepEqual(K.verdicts(bad).map((v) => v.pass), [null, null, null, null, null, null, null, null]);
    for (const v of K.verdicts(bad)) assert.equal(v.result, 'the run has not been made');
    assert.deepEqual(K.receipts(bad), []);
  }
  assert.deepEqual(K.verdicts(null).map((v) => [v.id, v.name, v.bar]), K.CLAIMS.map((c) => [c.id, c.name, c.bar]));
  assert.deepEqual(K.CLAIMS.map((c) => c.id), ['Q1', 'Q2', 'Q3', 'Q4', 'Q5', 'Q6', 'Q7', 'Q8']);
});

test('a run that meets every bar passes every claim, and says so in words', () => {
  assert.equal(pass(RUN()), 'Q1:true Q2:true Q3:true Q4:true Q5:true Q6:true Q7:true Q8:true');
  const r = K.verdicts(RUN()).map((v) => v.result);
  assert.deepEqual(r, [
    '23 of 23 ruled as the brief rules them', 'found 90 of 100 planted uses (90%), right axis on 70; 0 reported as GREEN that were not; 9 of 10 decoy files clean (90%)',
    '26 of 26 hosts probed, 25 reached; 0 unreached host counted GREEN', '2 rows, head bbbbbbbbbbbb', 'the counts and the sentence come from the rows',
    'the seam is AMBER: its own sealed run has not been made', 'ML-KEM-768 agreed a 32-byte secret; ML-DSA-65 verified, and refused a changed message; a RED gene was refused', 'own code: passes; with a planted RED use: fails, as it must',
  ]);
  assert.deepEqual(K.receipts(RUN()), [
    { was: '50', now: '40%', label: 'trust-points mapped, and the share that already survives a quantum computer' },
    { was: '12', now: '3', label: 'RED trust-points, and how many carry data that can be recorded today' },
    { was: '26', now: '20', label: 'outside hosts probed, and how many agree a post-quantum key exchange' },
    { was: '100', now: '90', label: 'uses planted blind, and how many the scanner found' },
  ]);
});

test('Q1: one primitive ruled otherwise, or one missing, fails it', () => {
  const r = RUN(); r.table[0].got = 'GREEN';
  assert.equal(K.verdicts(r)[0].pass, false); assert.equal(K.verdicts(r)[0].result, '22 of 23 ruled as the brief rules them; not: rsa');
  const s = RUN(); s.table.pop(); assert.equal(K.verdicts(s)[0].pass, false);
  const t = RUN(); t.table = 'x'; assert.equal(K.verdicts(t)[0].pass, false);
  assert.equal(Object.keys(K.BRIEF_TABLE).length, 23);
  for (const [id, b] of Object.entries(K.BRIEF_TABLE)) assert.equal(P.classify(id).bucket, b, id + ': the kernel agrees with the brief');
});

test('Q2: 90% found, no false GREEN, 90% of decoys clean: each edge', () => {
  const at = (o) => { const r = RUN(); Object.assign(r.corpus, o); return K.verdicts(r)[1].pass; };
  assert.equal(at({ found: 89 }), false); assert.equal(at({ found: 90 }), true);
  assert.equal(at({ planted: 0, found: 0 }), false, 'nothing planted proves nothing');
  { const r = RUN(); Object.assign(r.corpus, { planted: 0, found: 0, decoys: 0, decoysClean: 0 }); assert.equal(K.verdicts(r)[1].result, 'found 0 of 0 planted uses (0%), right axis on 70; 0 reported as GREEN that were not; 0 of 0 decoy files clean (0%)'); }
  assert.equal(at({ falseGreen: ['a.js: rsa'] }), false);
  assert.equal(at({ decoysClean: 8 }), false); assert.equal(at({ decoys: 0, decoysClean: 0 }), false);
  assert.equal(at({ planted: 'x' }), false); assert.equal(at({ found: 99.9 }), true);
  const r = RUN(); r.corpus = null; assert.equal(K.verdicts(r)[1].pass, false);
});

test('Q3: every host probed and no unreached host GREEN', () => {
  const at = (o) => { const r = RUN(); Object.assign(r.smallest, o); return K.verdicts(r)[2].pass; };
  assert.equal(at({ probed: 25 }), false); assert.equal(at({ unreachedGreen: 1 }), false); assert.equal(at({ hosts: 0, probed: 0 }), false);
  assert.equal(at({ reached: 0 }), true, 'a host not reached is fine, as long as it is not GREEN');
});

test('Q4 and Q5: the ledger re-derives and the headline is the kernel\'s', () => {
  const r = RUN(); r.map.verified = 'true'; assert.equal(K.verdicts(r)[3].pass, false); assert.equal(K.verdicts(r)[3].result, 'the chain did not re-derive');
  const s = RUN(); s.map.headlineMatches = false; assert.equal(K.verdicts(s)[4].pass, false); assert.equal(K.verdicts(s)[4].result, 'the headline does not match the rows');
  const t = RUN(); delete t.map; assert.equal(pass(t).includes('Q4:false Q5:false'), true);
});

test('Q6: the seam is AMBER until its own sealed run passes; GREEN without that is a fail', () => {
  const at = (seam) => { const r = RUN(); r.seam = seam; return K.verdicts(r)[5]; };
  assert.equal(at({ bucket: 'GREEN', sealedRunPassed: false, reason: 'faith' }).pass, false);
  assert.equal(at({ bucket: 'GREEN', sealedRunPassed: true, reason: 'its sealed run passed' }).pass, true);
  assert.equal(at({ bucket: 'AMBER', sealedRunPassed: true, reason: 'x' }).pass, false, 'once it has passed, it is GREEN');
  assert.equal(at(null).pass, false); assert.equal(at({ bucket: 'AMBER', sealedRunPassed: 'yes', reason: 'x' }).pass, true);
});

test('Q7 and Q8: post-quantum on this machine, and the gate that catches a planted RED', () => {
  for (const edit of [(a) => { a.kem.agreed = false; }, (a) => { a.sig.verified = false; }, (a) => { a.sig.tamperRefused = false; }, (a) => { a.refusesRed = 'yes'; }, (a) => { delete a.kem; }]) {
    const r = RUN(); edit(r.agility); assert.equal(K.verdicts(r)[6].pass, false); assert.equal(K.verdicts(r)[6].result, 'one of the four did not hold');
  }
  const own = RUN(); own.selfgate.own = false; assert.equal(K.verdicts(own)[7].pass, false); assert.equal(K.verdicts(own)[7].result, 'own code: fails; with a planted RED use: fails, as it must');
  const planted = RUN(); planted.selfgate.planted = true; assert.equal(K.verdicts(planted)[7].pass, false); assert.equal(K.verdicts(planted)[7].result, 'own code: passes; with a planted RED use: passes (wrong)');
  const none = RUN(); none.selfgate.planted = undefined; assert.equal(K.verdicts(none)[7].pass, false);
});

test('a claim that cannot read its part of the run fails, and says so', () => {
  const r = RUN(); Object.defineProperty(r, 'corpus', { get() { throw new Error('x'); } });
  assert.equal(K.verdicts(r)[1].pass, false);
  const s = RUN(); s.table = [null]; assert.equal(K.verdicts(s)[0].pass, false);
  const t = RUN(); t.map.summary = null; assert.equal(K.receipts(t).length, 2);
  const u = RUN(); delete u.smallest; delete u.corpus; assert.equal(K.receipts(u).length, 2);
});

test('the corpus score: found by primitive with its equivalents, the axis apart, false GREEN and decoys counted', () => {
  const expected = [
    { file: 'a.js', decoy: false, expect: [{ primitive: 'rsa', axis: 'identity' }, { primitive: 'md5', axis: 'integrity' }] },
    { file: 'b.js', decoy: false, expect: [{ primitive: 'x25519', axis: 'confidentiality' }] },
    { file: 'c.js', decoy: false, expect: [{ primitive: 'aes-128', axis: 'confidentiality' }] },
    { file: 'd.js', decoy: false, expect: [{ primitive: 'git-sha1', axis: 'integrity' }, { primitive: 'ed25519', axis: 'integrity' }] },
    { file: 'e.md', decoy: true, expect: [] }, { file: 'f.js', decoy: true, expect: [] }, { file: 'h.css', decoy: true, expect: [] }, 7, null,
  ];
  const byFile = {
    'a.js': [{ primitive: 'rsa-pkcs1', axis: 'identity' }, { primitive: 'md5', axis: 'confidentiality' }],
    'b.js': [{ primitive: 'nacl-box', axis: 'confidentiality' }], 'c.js': [{ primitive: 'aes-256', axis: 'confidentiality' }],
    'd.js': [{ primitive: 'sha1', axis: 'integrity' }, { primitive: 'ed25519', axis: 'identity' }], 'f.js': [{ primitive: 'md5', axis: 'integrity' }],
  };
  assert.deepEqual(K.corpusScore(expected, { byFile, bucketOf }), { planted: 6, found: 5, axisFound: 3, decoys: 3, decoysClean: 2, falseGreen: ['c.js: aes-128'], missed: ['c.js: aes-128'] });
  assert.deepEqual(K.corpusScore(expected, { byFile }), { planted: 6, found: 5, axisFound: 3, decoys: 3, decoysClean: 2, falseGreen: [], missed: ['c.js: aes-128'] }, 'with no way to rule a bucket, nothing is called false GREEN');
  assert.deepEqual(K.corpusScore([{ file: 'g.js', expect: [{ primitive: 'rsa', axis: 'identity' }] }], { byFile: {}, bucketOf }), { planted: 1, found: 0, axisFound: 0, decoys: 0, decoysClean: 0, falseGreen: [], missed: ['g.js: rsa'] }, 'a missed file is a miss, not a false GREEN');
  for (const bad of HOSTILE) assert.deepEqual(K.corpusScore(bad, bad), { planted: 0, found: 0, axisFound: 0, decoys: 0, decoysClean: 0, falseGreen: [], missed: [] });
  assert.ok(K.EQUIV.some((g) => g.includes('sha1') && g.includes('git-sha1')));
});
