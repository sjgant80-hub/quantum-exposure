#!/usr/bin/env node
// scripts/try-rules.mjs — try one rule module against the seen corpora (round 1's test/corpus and round 2's
// test/corpus2: training material, not evidence), with the first rules beside it, without loading the other modules
// (another may be half-written). It never reads test/corpus3, the blind corpus for round 3's sealed run.
//   node scripts/try-rules.mjs <module name: web | python | native | ops | config | more | sql> [filter]
// Prints, for each seen file whose path contains the filter (default: every file the module applies to): what was
// planted, what the base rules alone find, what base + this module find, and what is still missed. Then every seen
// decoy scanned with base + this module (each must stay clean), and the module's own source scanned the same way (it
// must show nothing: the scanner reads this repository too, and its own rules must not read as uses).
import { readFileSync } from 'node:fs';
import { scanWith, kindOf, readAs } from '../src/reader.mjs';
import BASE from '../src/rules-base.mjs';
import P from '../src/primitives.mjs';
import C from '../src/claims.mjs';

const [name, filter] = process.argv.slice(2);
if (!name) { console.error('usage: node scripts/try-rules.mjs <web|python|native|ops|config|more|sql> [filter]'); process.exit(2); }
const file = `src/rules-${name}.mjs`, MOD = (await import(`../${file}`)).default;
const SEEN = ['test/corpus', 'test/corpus2'];
const expected = SEEN.flatMap((d) => JSON.parse(readFileSync(d + '/expected.json', 'utf8')).map((e) => ({ ...e, file: d.slice(5) + '/' + e.file })));
const read = (f) => readFileSync('test/' + f, 'utf8');
const show = (hits) => hits.map((h) => `${h.line}:${h.primitive}/${h.axis}`).join(' ') || '-';
const pick = expected.filter((e) => !e.decoy && (filter ? e.file.includes(filter) : MOD.applies(kindOf(e.file), readAs(e.file))));
const byBase = {}, byBoth = {};
for (const e of expected) { const t = read(e.file); byBase[e.file] = scanWith([BASE], e.file, t); byBoth[e.file] = scanWith([BASE, MOD], e.file, t); }
for (const e of pick) {
  const both = byBoth[e.file], missed = e.expect.filter((x) => !both.some((h) => C.EQUIV.some((g) => g.includes(h.primitive) && g.includes(x.primitive)) || h.primitive === x.primitive));
  console.log(`== ${e.file}  [${kindOf(e.file)}]\n   planted : ${e.expect.map((x) => x.primitive + '/' + x.axis).join(' ')}\n   base    : ${show(byBase[e.file])}\n   +${name.padEnd(7)}: ${show(both)}\n   missed  : ${missed.map((x) => x.primitive).join(' ') || 'none'}`);
}
const score = (byFile, part) => C.corpusScore(expected.filter((e) => e.file.startsWith(part + '/')), { byFile, bucketOf: (id) => P.classify(id).bucket });
for (const part of ['corpus', 'corpus2']) {
  const a = score(byBase, part), b = score(byBoth, part);
  console.log(`\n${part} (seen), all files: base ${a.found}/${a.planted}, false GREEN ${a.falseGreen.length}, decoys clean ${a.decoysClean}/${a.decoys}`);
  console.log(`${' '.repeat(part.length)}              base + ${name}: ${b.found}/${b.planted}, false GREEN ${b.falseGreen.length}, decoys clean ${b.decoysClean}/${b.decoys}`);
}
const dirty = expected.filter((e) => e.decoy && byBoth[e.file].length);
console.log(dirty.length ? 'DECOYS NOT CLEAN: ' + dirty.map((e) => e.file + ' ' + show(byBoth[e.file])).join(' | ') : 'every seen decoy stays clean');
const own = scanWith([BASE, MOD], file, readFileSync(file, 'utf8'));
console.log(own.length ? `ITS OWN SOURCE READS AS USES: ${show(own)}` : 'its own source shows nothing');
