#!/usr/bin/env node
// tools/scan.mjs — walk one repository folder and record every crypto use and every outside host its code calls.
//   node tools/scan.mjs <folder> [--name <label>] [--out <file.json>]
// The walk skips .git and node_modules, never reads a .env file, and follows no link (a link is listed, not opened).
// What it writes is { repo, files, hits: [{ path, line, primitive, axis, via }], hosts: [{ host, via, sri, files }] }:
// paths are relative to the folder, so nothing of the machine it ran on is recorded.
import { readdirSync, readFileSync, lstatSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import D from '../src/detect.mjs';

export function walk(root) {
  const out = [], links = [];
  const go = (dir) => {
    let entries = [];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = join(dir, e.name);
      let st; try { st = lstatSync(p); } catch { continue; }
      if (st.isSymbolicLink()) { links.push(relative(root, p).split(sep).join('/')); continue; }
      if (st.isDirectory()) { if (e.name !== '.git' && e.name !== 'node_modules') go(p); continue; }
      if (st.isFile()) out.push(p);
    }
  };
  go(root);
  return { files: out, links };
}

export function scanFolder(root, name) {
  const { files, links } = walk(root), hits = [], hosts = new Map();
  let read = 0;
  for (const f of files) {
    const rel = relative(root, f).split(sep).join('/');
    if (D.kindOf(rel) === 'skip') continue;
    let text;
    try { text = readFileSync(f, 'utf8'); } catch { continue; }
    read++;
    hits.push(...D.scan(rel, text));
    for (const e of D.endpoints(rel, text)) {
      const h = hosts.get(e.host) || { host: e.host, via: e.via, sri: e.sri, files: [] };
      if (h.sri === true && e.sri === false) h.sri = false;
      if (!h.files.includes(rel)) h.files.push(rel);
      hosts.set(e.host, h);
    }
  }
  return { repo: name, files: files.length, read, links, hits, hosts: [...hosts.values()].sort((a, b) => (a.host < b.host ? -1 : 1)) };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2), opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
  const root = args[0];
  if (!root) { console.error('usage: node tools/scan.mjs <folder> [--name <label>] [--out <file.json>]'); process.exit(2); }
  const r = scanFolder(root, opt('--name') || root.split(/[\\/]/).filter(Boolean).pop());
  const out = opt('--out');
  if (out) writeFileSync(out, JSON.stringify(r, null, 1) + '\n');
  const by = {};
  for (const h of r.hits) by[h.primitive + ' · ' + h.axis] = (by[h.primitive + ' · ' + h.axis] || 0) + 1;
  console.log(`${r.repo}: ${r.files} files, ${r.read} read, ${r.hits.length} hits, ${r.hosts.length} hosts called${r.links.length ? ', ' + r.links.length + ' links not followed' : ''}`);
  for (const [k, n] of Object.entries(by).sort()) console.log('  ' + k + ' × ' + n);
  console.log('  hosts: ' + r.hosts.map((h) => h.host).join(' '));
}
