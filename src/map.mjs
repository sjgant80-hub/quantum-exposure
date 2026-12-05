// map.mjs — the surface map: one row per trust-point, a headline worked out from the rows, and a hash-chained ledger
// that any browser can re-derive.
//
//   rowsOf(scan, ctx)            → trust-points from one repository's scan: one per (file, primitive, axis)
//   hostRowsOf(hosts, probes, ctx) → trust-points from its outside hosts, each from its measured probe
//   finish(rows)                 → each row with its bucket, why, harvest score, tier and action, in migration order
//   summary(rows)                → counts by bucket and axis, the share already safe, and the first three to move
//   headline(sum)                → the one sentence the page leads with, from the counts alone
//   ledger(rows) / verify(ledger, head) → each row hashed with the one before; the head names the whole map
//   gate(hits, accepted)         → { ok, red }: the standing check for a build: a RED use that is not accepted fails
// Pure and total (the ledger is async: it hashes with SHA-256 through WebCrypto, so it runs in a browser too).
import { classify } from './primitives.mjs';
import { hostRows } from './boundary.mjs';
import { score, tier, order, action } from './triage.mjs';

const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const isText = (x) => typeof x === 'string' && x.length > 0;
const AXES = ['integrity', 'identity', 'confidentiality'];

/** rowsOf(scan, ctx) → one trust-point per file, primitive and axis (lines are kept as a count, not as rows). */
export function rowsOf(scan, ctx) {
  if (!isObj(scan) || !Array.isArray(scan.hits)) return [];
  const repo = isObj(ctx) && isText(ctx.repo) ? ctx.repo : isText(scan.repo) ? scan.repo : 'repo', cls = isObj(ctx) && isText(ctx.class) ? ctx.class : null;
  const m = new Map();
  for (const h of scan.hits) {
    if (!isObj(h) || !isText(h.path) || !isText(h.primitive) || !AXES.includes(h.axis)) continue;
    const k = h.path + '|' + h.primitive + '|' + h.axis, r = m.get(k);
    if (r) { r.lines += 1; continue; }
    // a secret this code encrypts with a RED exchange is assumed to leave the device: that is what encryption is for
    m.set(k, { repo, location: repo + '/' + h.path, primitive: h.primitive, axis: h.axis, harvestable: h.axis === 'confidentiality', class: cls, lines: 1, via: isText(h.via) ? h.via : '' });
  }
  return [...m.values()];
}

/** hostRowsOf(hosts, probes, ctx) → the trust-points of each outside host, from its probe (or AMBER when none). */
export function hostRowsOf(hosts, probes, ctx) {
  if (!Array.isArray(hosts)) return [];
  const repo = isObj(ctx) && isText(ctx.repo) ? ctx.repo : 'repo', cls = isObj(ctx) && isText(ctx.class) ? ctx.class : null, p = isObj(probes) ? probes : {};
  return hosts.filter((h) => isObj(h) && isText(h.host)).flatMap((h) => hostRows(h, Object.hasOwn(p, h.host) ? p[h.host] : null).map((r) => ({ repo, ...r, class: cls, lines: 0, via: h.via || '' })));
}

/** finish(rows) → every row with its ruling and its place in the order. */
export function finish(rows) {
  if (!Array.isArray(rows)) return [];
  return order(rows.filter(isObj).map((r) => { const c = classify(r.primitive); return { ...r, bucket: c.bucket, why: c.why, hndl: score(r), tier: tier(r), action: action(r) }; }));
}

/** summary(rows) → the counts, the share already safe (whole percent, rounded down so it never flatters), and the
 *  first three to migrate. */
export function summary(rows) {
  const list = Array.isArray(rows) ? rows.filter(isObj) : [];
  const count = (b, a) => list.filter((r) => r.bucket === b && (a === undefined || r.axis === a)).length;
  const total = list.length, green = count('GREEN'), amber = count('AMBER'), red = count('RED');
  const byAxis = Object.fromEntries(AXES.map((a) => [a, { GREEN: count('GREEN', a), AMBER: count('AMBER', a), RED: count('RED', a) }]));
  const first = list.filter((r) => r.bucket === 'RED').slice(0, 3).map((r) => ({ location: r.location, primitive: r.primitive, axis: r.axis, hndl: r.hndl, action: r.action }));
  return { total, green, amber, red, safePct: total ? Math.floor((100 * green) / total) : 0, harvestable: list.filter((r) => r.hndl > 0).length, byAxis, first };
}

/** headline(sum) → the sentence the page leads with: worked out from the counts, never typed. */
export function headline(sum) {
  if (!isObj(sum) || !Number.isInteger(sum.total) || sum.total === 0) return 'Nothing has been scanned yet.';
  return `${sum.safePct}% of ${sum.total} trust-points already survive a quantum computer. ${sum.red} rest on what it breaks, ${sum.harvestable} of them on data that can be recorded today. ${sum.amber} are waiting to be verified.`;
}

const canon = (x) => JSON.stringify(x, (k, v) => (isObj(v) ? Object.fromEntries(Object.keys(v).sort().map((key) => [key, v[key]])) : v));
async function sha256(text) {
  const bytes = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
const ROOT = '0'.repeat(64);

/** ledger(rows) → [{ n, prev, row, hash }], each entry hashing its row with the hash before it. */
export async function ledger(rows) {
  const out = [];
  let prev = ROOT;
  for (const row of Array.isArray(rows) ? rows.filter(isObj) : []) {
    const hash = await sha256(prev + '\n' + canon(row));
    out.push({ n: out.length, prev, row, hash });
    prev = hash;
  }
  return out;
}

/** verify(ledger, head) → { ok, at }: every entry re-derives, in order, and the last hash is the head given. */
export async function verify(entries, head) {
  if (!Array.isArray(entries) || typeof head !== 'string') return { ok: false, at: 0 };
  let prev = ROOT;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (!isObj(e) || e.n !== i || e.prev !== prev || e.hash !== (await sha256(prev + '\n' + canon(e.row)))) return { ok: false, at: i };
    prev = e.hash;
  }
  return prev === head ? { ok: true, at: -1 } : { ok: false, at: entries.length };
}

/** gate(hits, accepted) → { ok, red }: a build passes when every RED use it has is accepted, by file and primitive,
 *  each with a reason. accepted: [{ path, primitive, why }]. A new RED use fails the build: that is the standing check. */
export function gate(hits, accepted) {
  const ok = (a) => isObj(a) && isText(a.path) && isText(a.primitive) && isText(a.why) && a.why.trim().length >= 10;
  const list = Array.isArray(accepted) ? accepted.filter(ok) : [];
  const red = (Array.isArray(hits) ? hits : []).filter((h) => isObj(h) && classify(h.primitive).bucket === 'RED' && !list.some((a) => a.path === h.path && a.primitive === h.primitive));
  return { ok: red.length === 0, red: red.map((h) => ({ path: h.path, line: h.line, primitive: h.primitive, axis: h.axis })) };
}

export default Object.freeze({ rowsOf, hostRowsOf, finish, summary, headline, ledger, verify, gate });
