#!/usr/bin/env node
// tools/gate.mjs — the standing check: run it in any repository's CI, and a new RED lock fails the build.
//   node tools/gate.mjs [<folder>] [--accepted <file.json>] [--skip <prefix>,<prefix>]
// It scans the folder (default: here) with the same scanner the map uses, and fails when a RED use is found that is
// not listed in the accepted file (default <folder>/data/accepted.json) with its file, its primitive and a reason of
// at least ten characters. AMBER is printed, not failed: it is for a person to verify. Exit 0 passes, 1 fails.
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import P from '../src/primitives.mjs';
import M from '../src/map.mjs';
import { scanFolder } from './scan.mjs';

export function runGate(folder, acceptedFile, skip) {
  const root = folder || '.', file = acceptedFile || join(root, 'data/accepted.json');
  let accepted = [];
  try { accepted = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : []; } catch { accepted = null; }
  if (!Array.isArray(accepted)) return { ok: false, why: 'the accepted list could not be read: ' + file, red: [], amber: [] };
  const prefixes = Array.isArray(skip) ? skip : [];
  const hits = scanFolder(root, 'repo').hits.filter((h) => !prefixes.some((p) => h.path.startsWith(p)));
  const g = M.gate(hits, accepted);
  return { ok: g.ok, why: g.ok ? 'no RED lock that is not accepted' : g.red.length + ' RED lock(s) not accepted', red: g.red, amber: hits.filter((h) => P.classify(h.primitive).bucket === 'AMBER').map((h) => ({ path: h.path, line: h.line, primitive: h.primitive })) };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2), opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
  const folder = args[0] && !args[0].startsWith('--') ? args[0] : '.';
  const r = runGate(folder, opt('--accepted'), (opt('--skip') || '').split(',').filter(Boolean));
  for (const x of r.red) console.log(`RED   ${x.path}:${x.line}  ${x.primitive} (${x.axis}): ${P.classify(x.primitive).why}. Move to ${P.classify(x.primitive).migrate}.`);
  for (const x of r.amber) console.log(`AMBER ${x.path}:${x.line}  ${x.primitive}: ${P.classify(x.primitive).why}`);
  console.log((r.ok ? 'PASS · ' : 'FAIL · ') + r.why);
  process.exit(r.ok ? 0 : 1);
}
