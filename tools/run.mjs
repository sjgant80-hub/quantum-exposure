#!/usr/bin/env node
// tools/run.mjs — the sealed run. It refuses to start unless the seal holds, then measures everything once and writes
// data/run.json: the classifier against the brief's table, the scanner against the blind corpus, the smallest seal (one
// repository and every outside host it calls, each probed on the day), the map and its ledger, the seam, the
// post-quantum suite on this machine, and the gate on this repository's own code.
//   node tools/run.mjs --repo <folder> --name <label> --class <data class> [--seam <one-way-seam folder>]
import { readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import P from '../src/primitives.mjs';
import D from '../src/detect.mjs';
import M from '../src/map.mjs';
import C from '../src/claims.mjs';
import { scanFolder } from './scan.mjs';
import { probe, opensslVersion } from './probe.mjs';
import { prove } from './agility.mjs';

const args = process.argv.slice(2), opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const repo = opt('--repo'), name = opt('--name'), cls = opt('--class'), seamDir = opt('--seam');
if (!repo || !name || !cls) { console.error('usage: node tools/run.mjs --repo <folder> --name <label> --class <data class> [--seam <folder>]'); process.exit(2); }
const sha = (b) => createHash('sha256').update(b).digest('hex');

// 1 the seal must hold, or nothing is measured
const sealCheck = spawnSync(process.execPath, ['scripts/seal.mjs', '--check'], { encoding: 'utf8' });
if (sealCheck.status !== 0 || !existsSync('SEAL.json')) { console.error('the seal does not hold: ' + (sealCheck.stdout || sealCheck.stderr)); process.exit(1); }
const seal = sha(readFileSync('SEAL.json'));

// 2 the classifier against the brief
const table = Object.entries(C.BRIEF_TABLE).map(([id, expected]) => ({ id, expected, got: P.classify(id).bucket }));

// 3 the scanner against the blind corpus
const expected = JSON.parse(readFileSync('test/corpus/expected.json', 'utf8')), byFile = {};
for (const e of expected) { let t = ''; try { t = readFileSync(join('test/corpus', e.file), 'utf8'); } catch { t = ''; } byFile[e.file] = D.scan(e.file, t); }
const corpus = C.corpusScore(expected, { byFile, bucketOf: (id) => P.classify(id).bucket });

// 4 the smallest seal: one repository, and every outside host it calls, probed now
const commit = spawnSync('git', ['-C', repo, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
const scan = scanFolder(repo, name), probes = {}, probeRecord = [];
for (const h of scan.hosts) { const p = probe(h.host); probeRecord.push({ host: h.host, at: p.at, ok: p.ok, protocol: p.protocol, group: p.group, cipher: p.cipher, certSig: p.certSig, verified: p.verified }); if (p.ok) probes[h.host] = p; }
const ctx = { repo: name, class: cls };
const rows = M.finish([...M.rowsOf(scan, ctx), ...M.hostRowsOf(scan.hosts, probes, ctx)]);
const summary = M.summary(rows), headline = M.headline(summary), entries = await M.ledger(rows), head = entries.length ? entries[entries.length - 1].hash : null;
const verified = head !== null && (await M.verify(entries, head)).ok === true;
const unreachedGreen = rows.filter((r) => r.location.startsWith('host ') && !probes[r.location.slice(5)] && r.bucket === 'GREEN').length;
const pqHosts = probeRecord.filter((p) => p.ok && /MLKEM|KYBER/i.test(p.group || '')).length;
const smallest = { repo: name, commit, class: cls, files: scan.files, read: scan.read, hits: scan.hits.length, hosts: scan.hosts.length, probed: probeRecord.length, reached: probeRecord.filter((p) => p.ok).length, pqHosts, unreachedGreen };

// 5 the seam: AMBER unless its own sealed run is recorded as passed
let seamRun = null;
try { seamRun = JSON.parse(readFileSync(join(seamDir || '../one-way-seam', 'data/published.json'), 'utf8')); } catch { seamRun = null; }
const seamPassed = !!seamRun && seamRun.run === true && Array.isArray(seamRun.verdicts) && seamRun.verdicts.length > 0 && seamRun.verdicts.every((v) => v.pass === true);
const seam = { bucket: seamPassed ? 'GREEN' : P.classify('seam').bucket, sealedRunPassed: seamPassed, reason: seamPassed ? 'its sealed run passed: zero bits leave, shown end to end' : 'it is not a cipher: what leaves is fixed before any private data is opened, so it rests on no hardness assumption (information-theoretic in kind). Its own sealed run has not been made' + (seamRun && seamRun.run === false ? ' (one-way-seam: run false)' : '') + ', so that it holds end to end is not proven' };

// 6 the post-quantum suite on this machine
const agility = prove();

// 7 the gate on this repository's own shipped code (tests and their planted files are not shipped)
const own = scanFolder('.', 'quantum-exposure').hits.filter((h) => !h.path.startsWith('test/') && !h.path.startsWith('.witness/'));
let accepted = [];
try { accepted = JSON.parse(readFileSync('data/accepted.json', 'utf8')); } catch { accepted = []; }
const planted = D.scan('src/planted.mjs', "import crypto from 'node:crypto';\nconst k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n");
const selfgate = { own: M.gate(own, accepted).ok, ownRed: M.gate(own, accepted).red, planted: M.gate([...own, ...planted], accepted).ok, accepted: accepted.length };

const run = {
  v: 'quantum-exposure-run/1', seal, at: new Date().toISOString(), node: process.versions.node, openssl: opensslVersion(),
  table, corpus: { ...corpus, files: expected.length }, smallest, probes: probeRecord,
  map: { rows, head, verified, summary, headline, headlineMatches: JSON.stringify(M.summary(rows)) === JSON.stringify(summary) && M.headline(summary) === headline },
  seam, agility, selfgate,
};
writeFileSync('data/run.json', JSON.stringify(run, null, 1) + '\n');
writeFileSync('data/published.json', JSON.stringify({ v: 'quantum-exposure-published/1', run: true, at: run.at, seal, verdicts: C.verdicts(run).map(({ id, pass }) => ({ id, pass })) }, null, 1) + '\n');
for (const v of C.verdicts(run)) console.log(`${v.id} ${v.pass === true ? 'PASS' : v.pass === false ? 'FAIL' : 'PENDING'} · ${v.name} · ${v.result}`);
console.log(headline);
