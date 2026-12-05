// claims.mjs — this build's claims, each a verdict worked out from the recorded run and nothing else. A claim with
// no run behind it is PENDING (pass: null). The bars are written here BEFORE the run; the seal freezes this file.
//
//   BRIEF_TABLE           the brief's own rulings, primitive by primitive: Q1 checks the classifier against them
//   EQUIV                 ids that name the same broken thing (an RSA signature found as "rsa" is the RSA planted)
//   CLAIMS                the claims, each with its bar in words and the test that rules on a run
//   verdicts(run)         → [{ id, name, bar, pass, result }]
//   receipts(run)         → the page's receipts: [{ was, now, label }], or [] while nothing is measured
// Pure and total.
const get = (o, k) => { try { return o == null ? undefined : o[k]; } catch { return undefined; } };
const arr = (x) => (Array.isArray(x) ? x : []);
const num = (x) => (Number.isFinite(x) ? x : NaN);

// the brief's §1, as written: what must be RED, GREEN and AMBER
export const BRIEF_TABLE = Object.freeze({
  rsa: 'RED', dsa: 'RED', dh: 'RED', ecdsa: 'RED', ecdh: 'RED', 'p-256': 'RED', secp256k1: 'RED', ed25519: 'RED', x25519: 'RED',
  'sha-256': 'GREEN', 'sha-384': 'GREEN', 'sha-512': 'GREEN', sha3: 'GREEN', 'aes-256': 'GREEN', 'hmac-sha256': 'GREEN',
  'aes-128': 'AMBER', sha1: 'RED', md5: 'RED', seam: 'AMBER', unknown: 'AMBER',
  'ml-kem': 'GREEN', 'ml-dsa': 'GREEN', 'slh-dsa': 'GREEN',
});
export const EQUIV = Object.freeze([
  ['rsa', 'rsa-oaep', 'rsa-pss', 'rsa-pkcs1'], ['ecdsa', 'p-256', 'p-384', 'p-521'], ['ed25519', 'ssh-ed25519', 'nacl-sign', 'jwt-eddsa'],
  ['x25519', 'nacl-box'], ['ecdh', 'p-256', 'p-384', 'p-521'], ['ssh-rsa', 'rsa'], ['ssh-ecdsa', 'ecdsa'], ['pgp', 'rsa', 'ecdsa', 'ed25519'],
  ['sha1', 'git-sha1'],
]);
const same = (a, b) => a === b || EQUIV.some((g) => g.includes(a) && g.includes(b));

// Q2's measure: of the planted uses, how many the scanner found (by primitive, any axis, allowing EQUIV), how many
// with the right axis too, and every planted RED or AMBER the scanner reported only as GREEN in that file
export function corpusScore(expected, results) {
  const exp = arr(expected), res = get(results, 'byFile') || {};
  let planted = 0, found = 0, axisFound = 0, decoys = 0, decoysClean = 0;
  const falseGreen = [], missed = [];
  for (const e of exp) {
    const hits = arr(get(res, get(e, 'file')));
    if (get(e, 'decoy') === true) { decoys++; if (hits.length === 0) decoysClean++; continue; }
    for (const x of arr(get(e, 'expect'))) {
      planted++;
      const p = get(x, 'primitive'), a = get(x, 'axis');
      const any = hits.filter((h) => same(get(h, 'primitive'), p));
      if (any.length) found++; else missed.push(get(e, 'file') + ': ' + p);
      if (any.some((h) => get(h, 'axis') === a)) axisFound++;
      const bucketOf = get(results, 'bucketOf');
      const want = typeof bucketOf === 'function' ? bucketOf(p) : null;
      if (want && want !== 'GREEN' && hits.length && hits.every((h) => (typeof bucketOf === 'function' ? bucketOf(get(h, 'primitive')) : null) === 'GREEN')) falseGreen.push(get(e, 'file') + ': ' + p);
    }
  }
  return { planted, found, axisFound, decoys, decoysClean, falseGreen, missed };
}

const pct = (a, b) => (b > 0 ? Math.floor((100 * a) / b) : 0);

export const CLAIMS = [
  { id: 'Q1', name: 'The classifier says what the brief says', bar: 'every primitive the brief names (RSA, DSA, DH, ECDSA, ECDH, P-256, secp256k1, Ed25519, X25519, SHA-1, MD5 RED; SHA-256/384/512, SHA-3, AES-256, HMAC-SHA256, ML-KEM, ML-DSA, SLH-DSA GREEN; AES-128, the seam, anything unknown AMBER) is ruled as the brief rules it',
    test: (run) => { const t = arr(get(run, 'table')), bad = t.filter((r) => get(r, 'expected') !== get(r, 'got')); return { pass: t.length === Object.keys(BRIEF_TABLE).length && bad.length === 0, result: `${t.length - bad.length} of ${t.length} ruled as the brief rules them${bad.length ? '; not: ' + bad.map((r) => get(r, 'id')).join(', ') : ''}` }; } },
  { id: 'Q2', name: 'It finds what was planted by someone who never saw it', bar: 'on the blind corpus: at least 90% of planted uses found, no planted RED or AMBER use reported as GREEN, and at least 90% of decoy files left clean',
    test: (run) => { const c = get(run, 'corpus'), pl = num(get(c, 'planted')), fo = num(get(c, 'found')), d = num(get(c, 'decoys')), dc = num(get(c, 'decoysClean')), fg = arr(get(c, 'falseGreen')); return { pass: pct(fo, pl) >= 90 && fg.length === 0 && pct(dc, d) >= 90, result: `found ${fo} of ${pl} planted uses (${pct(fo, pl)}%), right axis on ${num(get(c, 'axisFound'))}; ${fg.length} reported as GREEN that were not; ${dc} of ${d} decoy files clean (${pct(dc, d)}%)` }; } },
  { id: 'Q3', name: 'The boundary is measured, not assumed', bar: 'every outside host the scanned repository calls was probed on the day, and every host not reached is AMBER, never GREEN',
    test: (run) => { const s = get(run, 'smallest'), h = num(get(s, 'hosts')), p = num(get(s, 'probed')), r = num(get(s, 'reached')), g = num(get(s, 'unreachedGreen')); return { pass: h > 0 && p === h && g === 0, result: `${p} of ${h} hosts probed, ${r} reached; ${g} unreached host counted GREEN` }; } },
  { id: 'Q4', name: 'The map is one ledger a browser re-derives', bar: 'every row of the map is hashed with the one before, and re-deriving the chain gives the recorded head',
    test: (run) => ({ pass: get(get(run, 'map'), 'verified') === true, result: get(get(run, 'map'), 'verified') === true ? `${arr(get(get(run, 'map'), 'rows')).length} rows, head ${String(get(get(run, 'map'), 'head')).slice(0, 12)}` : 'the chain did not re-derive' }) },
  { id: 'Q5', name: 'The headline is worked out, not typed', bar: 'the counts and the sentence on the page are what the kernel gives from the rows',
    test: (run) => ({ pass: get(get(run, 'map'), 'headlineMatches') === true, result: get(get(run, 'map'), 'headlineMatches') === true ? 'the counts and the sentence come from the rows' : 'the headline does not match the rows' }) },
  { id: 'Q6', name: 'The seam is settled, not assumed', bar: 'the one-way seam is AMBER unless its own sealed run is recorded as passed; it is never GREEN on faith',
    test: (run) => { const s = get(run, 'seam'), want = get(s, 'sealedRunPassed') === true ? 'GREEN' : 'AMBER'; return { pass: get(s, 'bucket') === want, result: `the seam is ${get(s, 'bucket')}: ${get(s, 'reason')}` }; } },
  { id: 'Q7', name: 'Post-quantum works here, today', bar: 'on this machine ML-KEM-768 agrees one secret on both sides, an ML-DSA-65 signature verifies and a changed message does not, and the agility organ refuses a RED gene that has no end date',
    test: (run) => { const a = get(run, 'agility'), ok = get(get(a, 'kem'), 'agreed') === true && get(get(a, 'sig'), 'verified') === true && get(get(a, 'sig'), 'tamperRefused') === true && get(a, 'refusesRed') === true; return { pass: ok, result: ok ? `ML-KEM-768 agreed a ${num(get(get(a, 'kem'), 'secretBytes'))}-byte secret; ML-DSA-65 verified, and refused a changed message; a RED gene was refused` : 'one of the four did not hold' }; } },
  { id: 'Q8', name: 'It stands at the gate', bar: 'the gate passes this repository\'s own code and fails when a RED use is planted in it',
    test: (run) => { const g = get(run, 'selfgate'); return { pass: get(g, 'own') === true && get(g, 'planted') === false, result: `own code: ${get(g, 'own') ? 'passes' : 'fails'}; with a planted RED use: ${get(g, 'planted') ? 'passes (wrong)' : 'fails, as it must'}` }; } },
];

const whole = (run) => get(run, 'v') === 'quantum-exposure-run/1' && typeof get(run, 'seal') === 'string';

export function verdicts(run) {
  return CLAIMS.map((c) => {
    let r;
    try { r = whole(run) ? c.test(run) : { pass: null, result: 'the run has not been made' }; } catch { r = { pass: false, result: 'the run could not be read for this claim' }; }
    return { id: c.id, name: c.name, bar: c.bar, pass: r.pass, result: r.result };
  });
}

export function receipts(run) {
  if (!whole(run)) return [];
  const s = get(get(run, 'map'), 'summary'), c = get(run, 'corpus'), sm = get(run, 'smallest');
  const out = [];
  if (s) out.push({ was: String(num(get(s, 'total'))), now: num(get(s, 'safePct')) + '%', label: 'trust-points mapped, and the share that already survives a quantum computer' });
  if (s) out.push({ was: String(num(get(s, 'red'))), now: String(num(get(s, 'harvestable'))), label: 'RED trust-points, and how many carry data that can be recorded today' });
  if (sm) out.push({ was: String(num(get(sm, 'hosts'))), now: String(num(get(sm, 'pqHosts'))), label: 'outside hosts probed, and how many agree a post-quantum key exchange' });
  if (c) out.push({ was: String(num(get(c, 'planted'))), now: String(num(get(c, 'found'))), label: 'uses planted blind, and how many the scanner found' });
  return out;
}

export default { BRIEF_TABLE, EQUIV, corpusScore, CLAIMS, verdicts, receipts };
