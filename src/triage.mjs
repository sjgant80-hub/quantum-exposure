// triage.mjs — not all RED is equal. Harvest now, decrypt later decides the order.
//
// A secret sent today over a channel a quantum computer will later open is already lost if it must stay secret long
// enough: an adversary records it now and reads it then. So a RED trust-point on the confidentiality axis that is
// harvestable now is scored by how long its data must stay secret. RED identity and integrity cannot be harvested (a
// signature is checked live; a forged one later does not reopen the past), so they are ordered by the deadline for
// leaving RSA and elliptic curves, not by harvest. AMBER comes after: verify it.
//   CLASSES                    what kind of data, how many years it must stay secret, and why (stated before any scan)
//   score(row)                 → the harvest score: years × harvestable-now (0 when it cannot be harvested)
//   tier(row)                  → 1 harvestable RED secret · 2 RED identity or integrity · 3 AMBER · 4 GREEN
//   order(rows)                → the rows in migration order: tier, then score, then location
//   action(row)                → what to do, in plain words
// Pure and total.
import { classify } from './primitives.mjs';

const f = Object.freeze;
// years a kind of data must stay secret. Chosen before the scan; each with its reason.
export const CLASSES = f({
  'legal-medical': f({ years: 25, why: 'client legal and medical records stay sensitive for decades' }),
  financial: f({ years: 10, why: 'UK accounts and tax records are kept six years and stay sensitive after' }),
  'private-code': f({ years: 10, why: 'private source code and the estate\'s own seeds are worth years of work' }),
  'estate-keys': f({ years: 10, why: 'a long-lived key opens everything it ever protected' }),
  personal: f({ years: 10, why: 'personal data must be protected for as long as it is held' }),
  prompts: f({ years: 5, why: 'what a user asks an AI service carries their private business' }),
  'credential-long': f({ years: 2, why: 'an API key or token that does not expire works until someone rotates it' }),
  'credential-short': f({ years: 0, why: 'a token that expires within the hour is useless by the time it is read' }),
  public: f({ years: 0, why: 'already public: nothing to keep secret' }),
});
export const DEADLINE = f({ deprecate: '2030', disallow: '2035', source: 'NIST IR 8547 (final, 2026): quantum-vulnerable public-key cryptography deprecated after 2030, disallowed after 2035' });

const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const years = (cls) => (typeof cls === 'string' && Object.hasOwn(CLASSES, cls) ? CLASSES[cls].years : null);

/** score(row) → the harvest score: years the data must stay secret, when the row is RED, on the confidentiality axis,
 *  and harvestable now; otherwise 0. An unknown class counts as 10 years: unknown is not safe. */
export function score(row) {
  if (!isObj(row) || row.axis !== 'confidentiality' || row.harvestable !== true || classify(row.primitive).bucket !== 'RED') return 0;
  const y = years(row.class);
  return y === null ? 10 : y;
}

/** tier(row) → 1 harvestable RED secret · 2 RED identity or integrity (or RED not harvestable) · 3 AMBER · 4 GREEN. */
export function tier(row) {
  if (!isObj(row)) return 3;
  const b = classify(row.primitive).bucket;
  if (b === 'GREEN') return 4;
  if (b === 'AMBER') return 3;
  return score(row) > 0 ? 1 : 2;
}

/** order(rows) → a new list in migration order. */
export function order(rows) {
  if (!Array.isArray(rows)) return [];
  // one text key per row, sorted in code-unit order (the same on every machine): tier, then the higher score first,
  // then place, primitive and axis, then the row's own position so equal rows keep their order
  const list = rows.filter(isObj);
  const key = (r, i) => tier(r) + '|' + String(999999 - Math.min(score(r), 999999)).padStart(6, '0') + '|' + String(r.location) + '\u0000' + String(r.primitive) + '\u0000' + String(r.axis) + '\u0000' + String(i).padStart(9, '0');
  return list.map((r, i) => [key(r, i), r]).sort().map((p) => p[1]);
}

/** action(row) → what to do about it, in plain words. */
export function action(row) {
  const c = classify(isObj(row) ? row.primitive : null);
  if (c.bucket === 'GREEN') return 'nothing: it survives';
  const lead = tier(row) === 1 ? 'first: what crosses here can be recorded today and read later. ' : '';
  return lead + (c.migrate ? 'move to ' + c.migrate : 'verify what it is');
}

export default f({ CLASSES, DEADLINE, score, tier, order, action });
