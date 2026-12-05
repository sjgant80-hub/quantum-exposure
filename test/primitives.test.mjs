// The classifier: what a quantum computer breaks, primitive by primitive. Each ruling here is the brief's own, and an
// id the table does not know is AMBER, never GREEN.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import P from '../src/primitives.mjs';
import T from '../src/triage.mjs';
import A from '../src/agility.mjs';

const HOSTILE = [null, undefined, 7, NaN, {}, [], () => 1, Symbol('x'), true];

test('every elliptic curve and every factoring or discrete-log scheme is RED, Ed25519 and X25519 included', () => {
  for (const id of ['rsa', 'rsa-oaep', 'rsa-pss', 'rsa-pkcs1', 'dsa', 'dh', 'ecdh', 'ecdsa', 'p-256', 'p-384', 'p-521', 'secp256k1', 'ed25519', 'ed448', 'x25519', 'x448', 'bls12-381', 'pgp', 'x509-classic', 'jwt-rs', 'jwt-es', 'jwt-ps', 'jwt-eddsa', 'ssh-rsa', 'ssh-ed25519', 'ssh-ecdsa', 'tls-classic', 'dtls-webrtc', 'nacl-box', 'nacl-sign']) {
    const c = P.classify(id);
    assert.deepEqual([c.id, c.bucket, c.family], [id, 'RED', 'shor'], id); assert.ok(c.migrate && c.migrate.length > 10, id);
  }
  assert.match(P.classify('ed25519').why, /modern, and Shor still breaks it/);
  assert.match(P.classify('x25519').why, /modern, and Shor still breaks it/);
});

test('what is already broken without a quantum computer is RED too, for a different reason', () => {
  for (const id of ['sha1', 'md5', 'des', '3des', 'rc4', 'git-sha1']) { const c = P.classify(id); assert.deepEqual([c.bucket, c.family], ['RED', 'classical'], id); assert.ok(c.migrate, id); }
  assert.match(P.classify('sha1').why, /no quantum computer needed/);
});

test('hashes, AES-256, strong MACs, password hashing and the post-quantum schemes survive: GREEN, with nothing to migrate', () => {
  for (const id of ['sha-256', 'sha-384', 'sha-512', 'sha3', 'blake2', 'blake3', 'aes-256', 'aes-192', 'chacha20-poly1305', 'xsalsa20-poly1305', 'hmac-sha256', 'hmac-sha384', 'hmac-sha512', 'hkdf-sha256', 'pbkdf2-sha256', 'scrypt', 'argon2', 'bcrypt', 'sri-sha256', 'sri-sha384', 'sri-sha512', 'jwt-hs', 'ml-kem', 'ml-dsa', 'slh-dsa', 'tls-pq-hybrid']) {
    const c = P.classify(id); assert.equal(c.bucket, 'GREEN', id); assert.equal(c.migrate, null, id);
  }
  for (const id of ['ml-kem', 'ml-dsa', 'slh-dsa', 'tls-pq-hybrid']) assert.equal(P.classify(id).family, 'post-quantum', id);
  assert.equal(P.classify('sha-256').family, 'symmetric-or-hash');
});

test('AMBER is for what must be verified: AES-128, a size not shown, SHA-1 inside a MAC or a KDF, a committed key, the seam, the unknown', () => {
  for (const id of ['aes-128', 'hmac-md5', 'aes-unknown', 'hmac-sha1', 'pbkdf2-sha1', 'private-key-file', 'seam', 'unknown']) { const c = P.classify(id); assert.deepEqual([c.bucket, c.family], ['AMBER', 'verify'], id); assert.ok(c.migrate, id); }
  assert.match(P.classify('aes-128').why, /NIST says it stays secure for decades/); assert.match(P.classify('aes-128').why, /AMBER by policy/);
  assert.match(P.classify('hmac-md5').why, /RFC 6151/);
  assert.match(P.classify('seam').why, /information-theoretic in kind/); assert.match(P.classify('seam').why, /not proven until its sealed run passes/);
});

test('an id the table does not know is AMBER, never GREEN, and nothing throws', () => {
  for (const id of ['kyber-9000', 'RSA', 'Ed25519', '', 'x'.repeat(200)]) { const c = P.classify(id); assert.equal(c.bucket, 'AMBER', id); assert.equal(c.id, id.slice(0, 80)); }
  for (const bad of HOSTILE) { const c = P.classify(bad); assert.equal(c.bucket, 'AMBER'); assert.equal(c.id, 'unknown'); }
  assert.equal(P.classify('constructor').bucket, 'AMBER', 'a name every object inherits is not in the table');
  assert.equal(P.classify('toString').id, 'toString');
});

test('the table, the buckets and the axes are frozen', () => {
  assert.deepEqual(P.BUCKETS, ['GREEN', 'AMBER', 'RED']); assert.deepEqual(P.AXES, ['integrity', 'identity', 'confidentiality']);
  for (const x of [P.BUCKETS, P.AXES, P.PRIMITIVES, P.PRIMITIVES.rsa, P.classify('nope'), P]) assert.equal(Object.isFrozen(x), true);
  assert.equal(Object.keys(P.PRIMITIVES).length, 70);
  for (const [id, c] of Object.entries(P.PRIMITIVES)) { assert.equal(c.id, id); assert.ok(P.BUCKETS.includes(c.bucket), id); assert.ok(c.why.length > 10, id); assert.equal(c.migrate === null, c.bucket === 'GREEN', id); }
});

test('triage: a RED secret that can be recorded today comes first, scored by how long it must stay secret', () => {
  const row = (o) => ({ primitive: 'tls-classic', axis: 'confidentiality', harvestable: true, class: 'financial', location: 'host x', ...o });
  assert.equal(T.score(row()), 10); assert.equal(T.score(row({ class: 'legal-medical' })), 25); assert.equal(T.score(row({ class: 'public' })), 0);
  assert.equal(T.score(row({ class: 'credential-long' })), 2); assert.equal(T.score(row({ class: 'nope' })), 10, 'an unknown class counts as ten years');
  assert.equal(T.score(row({ class: undefined })), 10);
  assert.equal(T.score(row({ harvestable: false })), 0); assert.equal(T.score(row({ harvestable: 'yes' })), 0);
  assert.equal(T.score(row({ axis: 'identity' })), 0, 'a signature cannot be harvested');
  assert.equal(T.score(row({ primitive: 'tls-pq-hybrid' })), 0); assert.equal(T.score(row({ primitive: 'aes-128' })), 0, 'AMBER is verified, not harvested');
  for (const bad of HOSTILE) assert.equal(T.score(bad), 0);
  assert.equal(T.tier(row()), 1); assert.equal(T.tier(row({ axis: 'identity' })), 2); assert.equal(T.tier(row({ class: 'public' })), 2, 'RED with nothing secret to harvest');
  assert.equal(T.tier(row({ primitive: 'aes-128' })), 3); assert.equal(T.tier(row({ primitive: 'sha-256' })), 4);
  for (const bad of HOSTILE) assert.equal(T.tier(bad), 3);
  for (const [k, c] of Object.entries(T.CLASSES)) { assert.ok(Number.isInteger(c.years) && c.years >= 0, k); assert.ok(c.why.length > 10, k); }
  assert.match(T.DEADLINE.source, /NIST IR 8547 \(final, 2026\)/);
  assert.equal(Object.isFrozen(T.CLASSES), true); assert.equal(Object.isFrozen(T), true);
});

test('triage: the order is tier, then harvest score, then place; and each row says what to do', () => {
  const rows = [
    { location: 'b', primitive: 'sha-256', axis: 'integrity' }, { location: 'a', primitive: 'aes-128', axis: 'confidentiality' },
    { location: 'z', primitive: 'ecdsa', axis: 'identity' }, { location: 'y', primitive: 'tls-classic', axis: 'confidentiality', harvestable: true, class: 'credential-long' },
    { location: 'x', primitive: 'tls-classic', axis: 'confidentiality', harvestable: true, class: 'legal-medical' }, { location: 'c', primitive: 'ecdsa', axis: 'identity' }, 7, null,
    { location: 'c', primitive: 'dsa', axis: 'identity' },
  ];
  assert.deepEqual(T.order(rows).map((r) => r.location + ':' + r.primitive), ['x:tls-classic', 'y:tls-classic', 'c:dsa', 'c:ecdsa', 'z:ecdsa', 'a:aes-128', 'b:sha-256']);
  assert.notEqual(T.order(rows), rows); assert.deepEqual(T.order('x'), []); assert.deepEqual(T.order([]), []);
  assert.equal(T.action({ primitive: 'sha-256' }), 'nothing: it survives');
  assert.equal(T.action({ primitive: 'tls-classic', axis: 'confidentiality', harvestable: true, class: 'financial' }), 'first: what crosses here can be recorded today and read later. move to a TLS stack and server that agree on X25519MLKEM768');
  assert.equal(T.action({ primitive: 'ecdsa', axis: 'identity' }), 'move to ' + P.classify('ecdsa').migrate);
  assert.equal(T.action(null), 'move to name the primitive');
});

test('agility: a gene flips only to what fits it, and a RED primitive only as dated legacy before 2030', () => {
  assert.deepEqual(A.GENES, ['hash', 'aead', 'kem', 'sig', 'kdf', 'tls']);
  assert.deepEqual(A.SAFE_SUITE, { hash: 'sha-256', aead: 'aes-256', kem: 'ml-kem', sig: 'ml-dsa', kdf: 'hkdf-sha256', tls: 'tls-pq-hybrid' });
  assert.equal(A.LEGACY_LIMIT, '2030-01-01');
  for (const g of A.GENES) for (const id of A.FIT[g]) assert.notEqual(P.classify(id).id, 'unknown', id);
  const ok = A.flip(A.SAFE_SUITE, 'sig', 'slh-dsa');
  assert.deepEqual(ok, { ok: true, suite: { ...A.SAFE_SUITE, sig: 'slh-dsa' }, why: 'slh-dsa is GREEN' });
  assert.deepEqual(A.flip(A.SAFE_SUITE, 'aead', 'aes-128'), { ok: true, suite: { ...A.SAFE_SUITE, aead: 'aes-128' }, why: 'aes-128 is AMBER' });
  const red = A.flip(A.SAFE_SUITE, 'kem', 'x25519');
  assert.equal(red.ok, false); assert.equal(red.suite, A.SAFE_SUITE); assert.match(red.why, /^x25519 is RED .*held only as legacy, with an end date before 2030-01-01$/);
  const leg = A.flip(A.SAFE_SUITE, 'kem', 'x25519', { legacyUntil: '2029-12-31' });
  assert.deepEqual(leg, { ok: true, suite: { ...A.SAFE_SUITE, kem: 'x25519', 'legacy.kem': '2029-12-31' }, why: 'x25519 held as legacy until 2029-12-31' });
  for (const until of ['2030-01-01', '2031-05-05', '2029-1-1', 'soon', 7, null]) assert.equal(A.flip(A.SAFE_SUITE, 'kem', 'x25519', { legacyUntil: until }).ok, false, String(until));
  assert.deepEqual(A.flip(leg.suite, 'kem', 'ml-kem'), { ok: true, suite: { ...A.SAFE_SUITE }, why: 'ml-kem is GREEN' }, 'flipping back clears the legacy date');
  assert.deepEqual(A.flip(A.SAFE_SUITE, 'sig', 'aes-256'), { ok: false, suite: A.SAFE_SUITE, why: 'aes-256 does not fit the sig gene' });
  assert.deepEqual(A.flip(A.SAFE_SUITE, 'colour', 'sha-256'), { ok: false, suite: A.SAFE_SUITE, why: 'no gene called colour' });
  for (const bad of HOSTILE) { if (bad !== null && typeof bad === 'object' && !Array.isArray(bad)) continue; assert.deepEqual(A.flip(bad, 'kem', 'ml-kem'), { ok: false, suite: null, why: 'a suite is an object of genes' }); }
  assert.equal(A.flip(A.SAFE_SUITE, 'kem', 7).ok, false);
  assert.equal(Object.isFrozen(A.FIT), true); assert.equal(Object.isFrozen(A.SAFE_SUITE), true);
});

test('agility: the audit says what each gene stands on, and a legacy date that has passed no longer stands', () => {
  assert.ok(A.audit(A.SAFE_SUITE, '2026-12-05').every((g) => g.ok && g.bucket === 'GREEN'));
  assert.deepEqual(A.audit(A.SAFE_SUITE, '2026-12-05').map((g) => g.gene), A.GENES);
  const leg = A.flip(A.SAFE_SUITE, 'kem', 'x25519', { legacyUntil: '2027-06-30' }).suite;
  assert.deepEqual(A.audit(leg, '2026-12-05')[2], { gene: 'kem', id: 'x25519', bucket: 'RED', ok: true, why: 'legacy until 2027-06-30: ' + P.classify('x25519').why });
  assert.equal(A.audit(leg, '2027-06-30')[2].ok, false, 'on the end date it no longer stands');
  assert.equal(A.audit(leg, 'today')[2].ok, false); assert.equal(A.audit({ ...A.SAFE_SUITE, kem: 'x25519' }, '2026-12-05')[2].why, 'RED with no live legacy date: ' + P.classify('x25519').why);
  assert.equal(A.audit({ ...A.SAFE_SUITE, kem: 'x25519', 'legacy.kem': '2031-01-01' }, '2026-12-05')[2].ok, false, 'a legacy date past the limit never stands');
  assert.equal(A.audit({ ...A.SAFE_SUITE, kem: 'x25519', 'legacy.kem': '2030-01-01' }, '2026-12-05')[2].ok, false, 'nor one on the limit');
  assert.equal(A.audit({ ...A.SAFE_SUITE, kem: 'x25519', 'legacy.kem': '2029-12-31' }, '2026-12-05')[2].ok, true);
  assert.equal(A.audit(leg, '1999')[2].ok, false, 'a day that is not a date is no day at all');
  assert.deepEqual(A.audit({ ...A.SAFE_SUITE, aead: 'aes-128' }, '2026-12-05')[1], { gene: 'aead', id: 'aes-128', bucket: 'AMBER', ok: false, why: P.classify('aes-128').why });
  assert.deepEqual(A.audit({ hash: 'ml-kem' }, '2026-12-05')[0], { gene: 'hash', id: 'ml-kem', bucket: 'AMBER', ok: false, why: 'no primitive that fits this gene' });
  for (const bad of HOSTILE) assert.equal(A.audit(bad, '2026-12-05').every((g) => g.ok === false), true);
  assert.deepEqual(A.plan({ ...A.SAFE_SUITE, kem: 'x25519', sig: 'ed25519' }, A.SAFE_SUITE), [{ gene: 'kem', from: 'x25519', to: 'ml-kem' }, { gene: 'sig', from: 'ed25519', to: 'ml-dsa' }]);
  assert.deepEqual(A.plan(null, { hash: 'sha-256', aead: 7 }), [{ gene: 'hash', from: null, to: 'sha-256' }]);
  assert.deepEqual(A.plan(A.SAFE_SUITE, A.SAFE_SUITE), []); assert.deepEqual(A.plan(A.SAFE_SUITE, 'x'), []);
});
