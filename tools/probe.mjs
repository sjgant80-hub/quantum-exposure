#!/usr/bin/env node
// tools/probe.mjs — one real TLS handshake per host, offering the post-quantum hybrid first, and what it agreed.
//   node tools/probe.mjs <host> [<host> ...]           print what each handshake agreed
// It runs `openssl s_client -brief` (OpenSSL 3.5 or later: it knows X25519MLKEM768) with the hybrid offered first,
// then X25519, then P-256, so a host that can do the hybrid will. Only the summary lines are kept: the protocol, the
// group, the cipher, the certificate's signature type and whether it verified. Nothing is sent but a handshake.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import B from '../src/boundary.mjs';

const KEEP = /^(?:Protocol version|Ciphersuite|Signature type|Verification|Negotiated TLS1\.3 group|(?:Peer|Server) Temp Key):/;
const HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;

export function opensslVersion() {
  const r = spawnSync('openssl', ['version'], { encoding: 'utf8', timeout: 10000 });
  return (r.stdout || '').trim();
}

/** probe(host) → { host, at, ok, lines, ...parsed } — at is the time of the handshake (ISO). */
export function probe(host) {
  const at = new Date().toISOString();
  if (typeof host !== 'string' || !HOST.test(host)) return { host: String(host).slice(0, 80), at, ok: false, why: 'not a host name' };
  const r = spawnSync('openssl', ['s_client', '-connect', host + ':443', '-servername', host, '-groups', 'X25519MLKEM768:X25519:P-256', '-brief'], { input: '', encoding: 'utf8', timeout: 20000 });
  const text = (r.stdout || '') + '\n' + (r.stderr || ''), lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => KEEP.test(l));
  const p = B.parseProbe(lines.join('\n'));
  return { host, at, ok: typeof p.protocol === 'string', lines, ...p };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  console.log(opensslVersion());
  for (const h of process.argv.slice(2)) { const p = probe(h); console.log(`${h}: ${p.ok ? `${p.protocol} · ${p.group} (${B.groupPrimitive(p.group)}) · ${p.cipher} · ${p.certSig}` : 'not reached'}`); }
}
