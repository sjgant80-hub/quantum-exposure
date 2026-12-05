// The boundary, measured, and the map built from it: a handshake read from openssl, rows per trust-point, a headline
// from the counts alone, a ledger any edit breaks, and the gate a new RED use cannot pass.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import B from '../src/boundary.mjs';
import M from '../src/map.mjs';

const HOSTILE = [null, undefined, 7, NaN, {}, [], () => 1, Symbol('x'), true, 'text'];
const PQ = 'Protocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nPeer certificate: CN=api.example\nSignature type: ecdsa_secp256r1_sha256\nVerification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\n';
const CLASSIC = 'Protocol version: TLSv1.3\nCiphersuite: TLS_AES_128_GCM_SHA256\nSignature type: rsa_pss_rsae_sha256\nVerification: OK\nPeer Temp Key: X25519, 253 bits\n';
const TLS12 = 'Protocol version: TLSv1.2\nCiphersuite: ECDHE-RSA-AES128-GCM-SHA256\nSignature type: rsa_pkcs1_sha256\nVerification: unable to get local issuer certificate\nServer Temp Key: ECDH, prime256v1, 256 bits\n';

test('parseProbe reads what the handshake agreed, in TLS 1.3 and 1.2 alike', () => {
  assert.deepEqual(B.parseProbe(PQ), { protocol: 'TLSv1.3', group: 'X25519MLKEM768', cipher: 'TLS_AES_256_GCM_SHA384', certSig: 'ecdsa_secp256r1_sha256', verified: true });
  assert.deepEqual(B.parseProbe(CLASSIC), { protocol: 'TLSv1.3', group: 'X25519', cipher: 'TLS_AES_128_GCM_SHA256', certSig: 'rsa_pss_rsae_sha256', verified: true });
  assert.deepEqual(B.parseProbe(TLS12), { protocol: 'TLSv1.2', group: 'prime256v1', cipher: 'ECDHE-RSA-AES128-GCM-SHA256', certSig: 'rsa_pkcs1_sha256', verified: false });
  assert.equal(B.parseProbe('Server Temp Key: DH, 2048 bits').group, 'ffdhe-2048 bits');
  assert.equal(B.parseProbe('Negotiated TLS1.3 group: X25519MLKEM768\nPeer Temp Key: X25519, 253 bits').group, 'X25519MLKEM768', 'the negotiated group wins over the temp key');
  assert.equal(B.parseProbe('Verification: OKAY').verified, false); assert.equal(B.parseProbe('Verification: OK, with errors').verified, true);
  for (const bad of HOSTILE) assert.deepEqual(B.parseProbe(bad), isString(bad) ? { protocol: null, group: null, cipher: null, certSig: null, verified: false } : { protocol: null, group: null, cipher: null, certSig: null, verified: false });
});
function isString(x) { return typeof x === 'string'; }

test('groups, certificates and ciphers each map to one primitive, and what is not recognised is unknown', () => {
  for (const g of ['X25519MLKEM768', 'SecP256r1MLKEM768', 'X25519Kyber768Draft00', 'sntrup761x25519']) assert.equal(B.groupPrimitive(g), 'tls-pq-hybrid', g);
  for (const g of ['X25519', 'X448', 'P-256', 'P256', 'prime256v1', 'secp384r1', 'secp256k1', 'brainpoolP256r1', 'ffdhe2048', 'DH 2048']) assert.equal(B.groupPrimitive(g), 'tls-classic', g);
  for (const g of ['', '  ', 'mystery', 'X25519 or so', null, 7]) assert.equal(B.groupPrimitive(g), 'unknown', String(g));
  assert.equal(B.certPrimitive('ecdsa_secp256r1_sha256'), 'x509-classic'); assert.equal(B.certPrimitive('rsa_pss_rsae_sha256'), 'x509-classic'); assert.equal(B.certPrimitive('ed25519'), 'x509-classic');
  assert.equal(B.certPrimitive('mldsa65'), 'ml-dsa'); assert.equal(B.certPrimitive('ML-DSA-87'), 'ml-dsa'); assert.equal(B.certPrimitive('slhdsa_sha2_128s'), 'slh-dsa'); assert.equal(B.certPrimitive('sphincs'), 'slh-dsa');
  for (const c of ['', 'mystery', null, 7]) assert.equal(B.certPrimitive(c), 'unknown');
  assert.equal(B.cipherPrimitive('TLS_AES_256_GCM_SHA384'), 'aes-256'); assert.equal(B.cipherPrimitive('ECDHE-RSA-AES256-GCM-SHA384'), 'aes-256');
  assert.equal(B.cipherPrimitive('TLS_AES_128_GCM_SHA256'), 'aes-128'); assert.equal(B.cipherPrimitive('ECDHE-RSA-AES128-GCM-SHA256'), 'aes-128');
  assert.equal(B.cipherPrimitive('TLS_CHACHA20_POLY1305_SHA256'), 'chacha20-poly1305');
  for (const c of ['', 'RC4-MD5', null, 7]) assert.equal(B.cipherPrimitive(c), 'unknown');
});

test('a host\'s trust-points: key exchange, cipher, certificate, and the certificate again when a script runs with no integrity hash', () => {
  const rows = B.hostRows({ host: 'api.example.com', via: 'call', sri: null }, B.parseProbe(PQ));
  assert.deepEqual(rows, [
    { location: 'host api.example.com', primitive: 'tls-pq-hybrid', axis: 'confidentiality', harvestable: false, note: 'key exchange X25519MLKEM768 (TLSv1.3)' },
    { location: 'host api.example.com', primitive: 'aes-256', axis: 'confidentiality', harvestable: false, note: 'session cipher TLS_AES_256_GCM_SHA384' },
    { location: 'host api.example.com', primitive: 'x509-classic', axis: 'identity', harvestable: false, note: 'certificate signature ecdsa_secp256r1_sha256' },
  ]);
  const c = B.hostRows({ host: 'cdn.example.net', via: 'script', sri: false }, B.parseProbe(CLASSIC));
  assert.deepEqual(c.map((r) => [r.primitive, r.axis, r.harvestable]), [['tls-classic', 'confidentiality', true], ['aes-128', 'confidentiality', false], ['x509-classic', 'identity', false], ['x509-classic', 'integrity', false]]);
  assert.equal(c[3].note, 'a script loaded with no integrity hash: what runs rests on the certificate alone');
  assert.equal(B.hostRows({ host: 'x.example.org', sri: true }, B.parseProbe(PQ)).length, 3, 'a script with a hash is counted where the hash is written');
  assert.equal(B.hostRows({ host: 'x.example.org' }, { ...B.parseProbe(PQ), verified: false })[2].note, 'certificate signature ecdsa_secp256r1_sha256, not verified');
  assert.equal(B.hostRows({ host: 'x.example.org' }, { protocol: 'TLSv1.3' })[0].note, 'key exchange not shown (TLSv1.3)');
  assert.equal(B.hostRows({ host: 'x.example.org' }, { protocol: 'TLSv1.3' })[1].note, 'session cipher not shown');
  assert.equal(B.hostRows({ host: 'x.example.org' }, { protocol: 'TLSv1.3' })[2].note, 'certificate signature not shown, not verified', 'no verification line: not verified');
  assert.equal(B.hostRows({ host: 'h'.repeat(300) }, null)[0].location, 'host ' + 'h'.repeat(253));
});

test('a host that was not reached is AMBER, never GREEN', () => {
  for (const p of [null, undefined, {}, { protocol: null }, { group: 'X25519MLKEM768' }, 'x', 7]) assert.deepEqual(B.hostRows({ host: 'down.example.com' }, p), [{ location: 'host down.example.com', primitive: 'unknown', axis: 'confidentiality', harvestable: false, note: 'not reached: what its handshake agrees is not known' }]);
  for (const bad of [...HOSTILE, { host: '' }, { host: 7 }]) assert.deepEqual(B.hostRows(bad, B.parseProbe(PQ)), []);
});

const SCAN = { repo: 'vault', hits: [
  { path: 'a.js', line: 3, primitive: 'md5', axis: 'integrity', via: 'createHash md5' }, { path: 'a.js', line: 9, primitive: 'md5', axis: 'integrity', via: 'createHash md5' },
  { path: 'a.js', line: 4, primitive: 'ecdh', axis: 'confidentiality', via: 'createECDH' }, { path: 'b.js', line: 1, primitive: 'aes-256', axis: 'confidentiality', via: 'cipher' },
  { path: 'b.js', line: 2, primitive: 'ed25519', axis: 'identity' }, null, { path: '', primitive: 'md5', axis: 'integrity' }, { path: 'c.js', primitive: 'md5', axis: 'colour' }, { path: 'c.js', primitive: 7, axis: 'integrity' },
] };

test('rowsOf: one trust-point per file, primitive and axis; the lines are a count', () => {
  const rows = M.rowsOf(SCAN, { repo: 'vault', class: 'financial' });
  assert.deepEqual(rows, [
    { repo: 'vault', location: 'vault/a.js', primitive: 'md5', axis: 'integrity', harvestable: false, class: 'financial', lines: 2, via: 'createHash md5' },
    { repo: 'vault', location: 'vault/a.js', primitive: 'ecdh', axis: 'confidentiality', harvestable: true, class: 'financial', lines: 1, via: 'createECDH' },
    { repo: 'vault', location: 'vault/b.js', primitive: 'aes-256', axis: 'confidentiality', harvestable: true, class: 'financial', lines: 1, via: 'cipher' },
    { repo: 'vault', location: 'vault/b.js', primitive: 'ed25519', axis: 'identity', harvestable: false, class: 'financial', lines: 1, via: '' },
  ]);
  assert.equal(M.rowsOf(SCAN)[0].repo, 'vault', 'the scan names its repository'); assert.equal(M.rowsOf(SCAN)[0].class, null);
  assert.equal(M.rowsOf({ hits: SCAN.hits })[0].repo, 'repo');
  for (const bad of HOSTILE) assert.deepEqual(M.rowsOf(bad, {}), []);
});

test('hostRowsOf: each host from its own probe, and a host with no probe is AMBER', () => {
  const rows = M.hostRowsOf([{ host: 'a.example.com', via: 'call' }, { host: 'b.example.com', via: 'script', sri: false }, null, { host: 7 }], { 'a.example.com': B.parseProbe(PQ) }, { repo: 'vault', class: 'prompts' });
  assert.deepEqual(rows.map((r) => [r.location, r.primitive, r.repo, r.class, r.via, r.lines]), [
    ['host a.example.com', 'tls-pq-hybrid', 'vault', 'prompts', 'call', 0], ['host a.example.com', 'aes-256', 'vault', 'prompts', 'call', 0], ['host a.example.com', 'x509-classic', 'vault', 'prompts', 'call', 0],
    ['host b.example.com', 'unknown', 'vault', 'prompts', 'script', 0],
  ]);
  assert.equal(M.hostRowsOf([{ host: 'a.example.com' }], null, null)[0].primitive, 'unknown');
  assert.equal(M.hostRowsOf([{ host: 'a.example.com' }], { 'a.example.com': B.parseProbe(PQ) })[0].repo, 'repo');
  assert.equal(M.hostRowsOf([{ host: 'constructor' }], {}, {})[0].primitive, 'unknown', 'a host named like an inherited key is not a probe');
  for (const bad of HOSTILE) assert.deepEqual(M.hostRowsOf(bad, {}, {}), []);
});

test('finish, summary and headline: the counts and the sentence come from the rows alone', () => {
  const rows = M.finish([...M.rowsOf(SCAN, { repo: 'vault', class: 'financial' }), ...M.hostRowsOf([{ host: 'git.example.com' }, { host: 'ai.example.com' }], { 'git.example.com': B.parseProbe(CLASSIC), 'ai.example.com': B.parseProbe(PQ) }, { repo: 'vault', class: 'financial' })]);
  assert.deepEqual(rows.map((r) => [r.tier, r.hndl, r.bucket, r.primitive, r.location]), [
    [1, 10, 'RED', 'tls-classic', 'host git.example.com'], [1, 10, 'RED', 'ecdh', 'vault/a.js'],
    [2, 0, 'RED', 'x509-classic', 'host ai.example.com'], [2, 0, 'RED', 'x509-classic', 'host git.example.com'], [2, 0, 'RED', 'md5', 'vault/a.js'], [2, 0, 'RED', 'ed25519', 'vault/b.js'],
    [3, 0, 'AMBER', 'aes-128', 'host git.example.com'],
    [4, 0, 'GREEN', 'aes-256', 'host ai.example.com'], [4, 0, 'GREEN', 'tls-pq-hybrid', 'host ai.example.com'], [4, 0, 'GREEN', 'aes-256', 'vault/b.js'],
  ]);
  assert.ok(rows.every((r) => typeof r.why === 'string' && typeof r.action === 'string'));
  const s = M.summary(rows);
  assert.deepEqual({ ...s, byAxis: undefined, first: undefined }, { total: 10, green: 3, amber: 1, red: 6, safePct: 30, harvestable: 2, byAxis: undefined, first: undefined });
  assert.deepEqual(s.byAxis, { integrity: { GREEN: 0, AMBER: 0, RED: 1 }, identity: { GREEN: 0, AMBER: 0, RED: 3 }, confidentiality: { GREEN: 3, AMBER: 1, RED: 2 } });
  assert.deepEqual(s.first.map((r) => r.location + ' ' + r.primitive + ' ' + r.hndl), ['host git.example.com tls-classic 10', 'vault/a.js ecdh 10', 'host ai.example.com x509-classic 0']);
  assert.equal(M.headline(s), '30% of 10 trust-points already survive a quantum computer. 6 rest on what it breaks, 2 of them on data that can be recorded today. 1 are waiting to be verified.');
  assert.equal(M.summary([{ bucket: 'GREEN', axis: 'integrity' }, { bucket: 'GREEN', axis: 'integrity' }, { bucket: 'RED', axis: 'integrity' }]).safePct, 66, 'rounded down, never up');
  assert.deepEqual(M.summary(null), { total: 0, green: 0, amber: 0, red: 0, safePct: 0, harvestable: 0, byAxis: { integrity: { GREEN: 0, AMBER: 0, RED: 0 }, identity: { GREEN: 0, AMBER: 0, RED: 0 }, confidentiality: { GREEN: 0, AMBER: 0, RED: 0 } }, first: [] });
  for (const bad of [...HOSTILE, { total: 0 }, { total: 1.5 }]) assert.equal(M.headline(bad), 'Nothing has been scanned yet.');
  for (const bad of HOSTILE) assert.deepEqual(M.finish(bad), []);
  assert.equal(M.summary(Array.from({ length: 5 }, () => ({ bucket: 'RED', axis: 'identity', hndl: 0, location: 'x', primitive: 'rsa', action: 'a' }))).first.length, 3, 'the first three, not more');
});

test('the ledger: every row hashed with the one before; any change, drop or swap breaks it', async () => {
  const rows = M.finish(M.rowsOf(SCAN, { repo: 'vault', class: 'financial' }));
  const l = await M.ledger(rows), head = l[l.length - 1].hash;
  assert.equal(l.length, rows.length); assert.deepEqual(l.map((e) => e.n), [0, 1, 2, 3]); assert.equal(l[0].prev, '0'.repeat(64));
  for (let i = 1; i < l.length; i++) assert.equal(l[i].prev, l[i - 1].hash);
  const canon = (x) => JSON.stringify(x, (k, v) => (v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.keys(v).sort().map((key) => [key, v[key]])) : v));
  assert.equal(l[0].hash, createHash('sha256').update('0'.repeat(64) + '\n' + canon(rows[0])).digest('hex'), 'SHA-256 of the previous hash, a newline, and the row with its keys in order');
  assert.deepEqual(await M.verify(l, head), { ok: true, at: -1 });
  assert.deepEqual((await M.ledger([...rows].reverse().reverse())).map((e) => e.hash), l.map((e) => e.hash), 'the same rows give the same ledger');
  const copy = () => JSON.parse(JSON.stringify(l));
  const t1 = copy(); t1[2].row.bucket = 'GREEN'; assert.deepEqual(await M.verify(t1, head), { ok: false, at: 2 });
  const t2 = copy(); t2.splice(1, 1); assert.deepEqual(await M.verify(t2, head), { ok: false, at: 1 });
  const t3 = copy(); [t3[0], t3[1]] = [t3[1], t3[0]]; assert.deepEqual(await M.verify(t3, head), { ok: false, at: 0 });
  const t4 = copy(); t4[3].n = 7; assert.deepEqual(await M.verify(t4, head), { ok: false, at: 3 });
  const t5 = copy(); t5.pop(); assert.deepEqual(await M.verify(t5, head), { ok: false, at: 3 }, 'a ledger cut short does not reach the head');
  const t6 = copy(); t6[1] = null; assert.deepEqual(await M.verify(t6, head), { ok: false, at: 1 });
  assert.deepEqual(await M.verify(l, '0'.repeat(64)), { ok: false, at: 4 });
  assert.deepEqual(await M.verify([], '0'.repeat(64)), { ok: true, at: -1 }, 'an empty map has the root as its head');
  assert.deepEqual(await M.ledger(null), []); assert.deepEqual(await M.ledger([7, null, rows[0]]).then((x) => x.length), 1);
  for (const bad of HOSTILE) { assert.deepEqual(await M.verify(bad, head), Array.isArray(bad) ? { ok: false, at: 0 } : { ok: false, at: 0 }); assert.deepEqual(await M.verify(l, bad), typeof bad === 'string' ? { ok: false, at: 4 } : { ok: false, at: 0 }); }
});

test('the gate: a RED use fails the build unless it is accepted for that file, with a reason', () => {
  const hits = [{ path: 'src/a.js', line: 2, primitive: 'rsa', axis: 'identity' }, { path: 'src/b.js', line: 5, primitive: 'sha-256', axis: 'integrity' }, { path: 'src/c.js', line: 1, primitive: 'aes-128', axis: 'confidentiality' }, null];
  assert.deepEqual(M.gate(hits, []), { ok: false, red: [{ path: 'src/a.js', line: 2, primitive: 'rsa', axis: 'identity' }] });
  assert.deepEqual(M.gate(hits, [{ path: 'src/a.js', primitive: 'rsa', why: 'a legacy check, leaving by 2027' }]), { ok: true, red: [] });
  for (const weak of [{ path: 'src/a.js', primitive: 'rsa', why: 'ok' }, { path: 'src/a.js', primitive: 'rsa', why: '          x' }, { path: 'src/a.js', primitive: 'rsa' }, { path: 'src/other.js', primitive: 'rsa', why: 'a legacy check, leaving by 2027' }, { path: 'src/a.js', primitive: 'ecdsa', why: 'a legacy check, leaving by 2027' }, null, 'x'])
    assert.equal(M.gate(hits, [weak]).ok, false, JSON.stringify(weak));
  assert.equal(M.gate(hits, [{ path: 'src/a.js', primitive: 'rsa', why: '  ten chars.  '.trim() === 'ten chars.' ? '  ten chars.  ' : '' }]).ok, true, 'a reason of exactly ten characters is enough');
  assert.equal(M.gate(hits, [{ path: 'src/a.js', primitive: 'rsa', why: ' nine char ' }]).ok, false);
  assert.deepEqual(M.gate([], 'x'), { ok: true, red: [] }); assert.deepEqual(M.gate('x', []), { ok: true, red: [] });
  assert.equal(M.gate([{ path: 'a', primitive: 'md5', axis: 'integrity' }], []).ok, false, 'classically broken is RED at the gate too');
  assert.equal(M.gate([{ path: 'a', primitive: 'aes-unknown', axis: 'confidentiality' }], []).ok, true, 'AMBER is verified, not blocked');
});
