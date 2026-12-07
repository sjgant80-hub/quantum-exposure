// The JavaScript and TypeScript rules (src/rules-web.mjs): every rule with the code that should fire it, the same names
// where they are not a use (comments, strings, labels, declarations, files without the library), the helpers the rules
// read with, and hostile input. Expectations are "line primitive axis" for each hit, in the order the reader gives.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scanWith, strip, kindOf } from '../src/reader.mjs';
import P from '../src/primitives.mjs';
import BASE from '../src/rules-base.mjs';
import MOD, * as W from '../src/rules-web.mjs';

const HOSTILE = [null, undefined, 7, NaN, {}, [], () => 1, Symbol('x'), true];
const hits = (path, text) => scanWith([MOD], path, text).map((h) => `${h.line} ${h.primitive} ${h.axis}`);
const vias = (path, text) => scanWith([MOD], path, text).map((h) => h.via);
const L = (...lines) => lines.join('\n');
const FIXTURES = [];
const check = (path, lines, want) => { const text = L(...lines); FIXTURES.push([path, text]); assert.deepEqual(hits(path, text), want); };

test('module shape: its name, applies, and rules whose regexes are global and never match nothing', () => {
  assert.equal(MOD.NAME, 'web');
  assert.equal(W.NAME, 'web');
  assert.ok(Object.isFrozen(MOD));
  assert.ok(MOD.RULES.length > 90);
  for (const [re, fn] of MOD.RULES) {
    assert.ok(re.global, re.source);
    assert.equal(typeof fn, 'function');
    re.lastIndex = 0;
    assert.equal(re.test(''), false, re.source);
    re.lastIndex = 0;
  }
});

test('applies: JS and TS sources, Vue and Svelte components, HTML pages and package.json, never a declaration file', () => {
  for (const p of ['a.js', 'a.mjs', 'a.cjs', 'a.ts', 'a.tsx', 'a.jsx', 'a.mts', 'a.cts', 'c.vue', 'c.svelte', 'src/A.TSX', 'add.ts', 'a.dts.js']) assert.equal(MOD.applies('js', p), true, p);
  for (const p of ['a.go', 'a.rs', 'a.java', 'a.php', 'a.c', 'types/a.d.ts', 'a.d.mts', 'a.d.cts', 'A.D.TS', 'a.json']) assert.equal(MOD.applies('js', p), false, p);
  for (const p of ['i.html', 'i.htm']) assert.equal(MOD.applies('html', p), true, p);
  for (const p of ['package.json', 'sub/dir/package.json', 'sub\\package.json']) assert.equal(MOD.applies('json', p), true, p);
  for (const [k, p] of [['json', 'tsconfig.json'], ['json', 'mypackage.json'], ['json', 'package.json.bak'], ['hash', 'a.py'], ['key', 'a.pem'], ['xml', 'pom.xml'], ['hcl', 'a.tf'], ['js', 'package.json'], ['skip', 'a.js'], ['', 'a.js']]) assert.equal(MOD.applies(k, p), false, k + ' ' + p);
  for (const bad of HOSTILE) assert.equal(MOD.applies(bad, bad), false);
});

test('its own source, read by the first rules and these, shows nothing', () => {
  const src = readFileSync(new URL('../src/rules-web.mjs', import.meta.url), 'utf8');
  assert.deepEqual(scanWith([BASE, MOD], 'src/rules-web.mjs', src), []);
  assert.deepEqual(scanWith([MOD], 'src/rules-web.mjs', src), []);
});

// ── imports ───────────────────────────────────────────────────────────────────────────────────────────────────────
test('imports: single-purpose packages in every spelling of an import', () => {
  check('src/a.ts', [
    'import bcrypt from \'npm:bcryptjs@2.4.3\';',
    'import { hash } from \'https://deno.land/x/bcrypt@v0.4.1/mod.ts\';',
    'const m = require(\'md5\'); import sha from \'crypto-js/sha256.js\';',
    'import x from \'https://esm.sh/@noble/hashes@1.4.0/blake3\';',
    'const p = await import(\'scrypt-js\');',
    'import { privateKeyToAccount } from \'viem/accounts\'; import { mainnet } from \'viem/chains\';',
    'import k from \'keccak\'; import j from \'jsencrypt\'; import P from \'peerjs\'; import { MlKem768 } from \'mlkem\';',
    'import st from \'@solana/web3.js\'; import lk from \'livekit-client\'; import jw from \'jwks-rsa\';',
    'import u from \'./md5\'; import v from \'../ed25519\'; import w from \'lodash\';',
  ], [
    '1 bcrypt identity', '2 bcrypt identity', '3 md5 integrity', '3 sha-256 integrity', '4 blake3 integrity',
    '5 scrypt confidentiality', '6 secp256k1 identity', '7 dtls-webrtc confidentiality', '7 ml-kem confidentiality',
    '7 rsa-pkcs1 confidentiality', '7 sha3 integrity', '8 dtls-webrtc confidentiality', '8 ed25519 identity',
    '8 jwt-rs identity',
  ]);
});
test('imports: script tags in a page load packages too', () => {
  check('p.html', [
    '<script src="https://cdn.jsdelivr.net/npm/js-sha256@0.9.0/src/sha256.min.js"></script>',
    '<script src="https://cdnjs.cloudflare.com/ajax/libs/blueimp-md5/2.19.0/js/md5.min.js"></script>',
    '<script src="https://unpkg.com/tweetnacl@1.0.3/nacl-fast.min.js"></script>',
    '<p>import md5 from "md5" is how you would load it</p>',
  ], [
    '1 sha-256 integrity', '2 md5 integrity',
  ]);
});
test('imports: one-time passwords: the configured hash, else SHA-1', () => {
  check('a.js', [
    'import { authenticator, HashAlgorithms } from \'@otplib/preset-default\';',
    'authenticator.options = { algorithm: HashAlgorithms.SHA256 };',
  ], [
    '1 hmac-sha256 identity',
  ]);
});
test('imports: otpauth with SHA512, speakeasy by default', () => {
  check('b.js', [
    'import * as OTPAuth from \'otpauth\';',
    'const t = new OTPAuth.TOTP({ issuer: \'x\', algorithm: \'SHA512\', digits: 6 });',
  ], [
    '1 hmac-sha512 identity',
  ]);
});
test('imports: speakeasy by default', () => {
  check('c.js', [
    'const speakeasy = require(\'speakeasy\');',
    'speakeasy.totp({ secret, encoding: "base32" });',
  ], [
    '1 hmac-sha1 identity',
  ]);
});
test('imports: object-hash: SHA-1 by default, or what it is told', () => {
  check('d.js', [
    'import hash from \'object-hash\';',
    'const k = hash(o);',
  ], [
    '1 sha1 integrity',
  ]);
});
test('imports: object-hash told md5 and an unknown name', () => {
  check('e.js', [
    'import hash from \'object-hash\';',
    'const k = hash(o, { algorithm: \'md5\' });',
  ], [
    '1 md5 integrity',
  ]);
});
test('imports: object-hash told a name it does not know', () => {
  check('f.js', [
    'import hash from \'object-hash\';',
    'const k = hash(o, { algorithm: \'passthrough\' });',
  ], [
    '1 unknown integrity',
  ]);
});
test('imports: SimpleWebAuthn accepts EdDSA, ES256 and RS256 unless told', () => {
  check('g.ts', [
    'import { generateRegistrationOptions } from \'@simplewebauthn/server\';',
  ], [
    '1 ed25519 identity', '1 p-256 identity', '1 rsa-pkcs1 identity',
  ]);
});
test('imports: SimpleWebAuthn told which algorithms', () => {
  check('h.ts', [
    'import { generateRegistrationOptions } from \'@simplewebauthn/server\';',
    'const o = { supportedAlgorithmIDs: [-8] };',
  ], [
    '2 ed25519 identity',
  ]);
});

// ── node ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test('node: constants, maps, config objects and as-const tables', () => {
  check('a.ts', [
    'import { createHmac, createHash, createCipheriv } from \'node:crypto\';',
    'const HMAC_ALG = process.env.HMAC_ALG ?? \'sha1\';',
    'const mac = createHmac(HMAC_ALG, key);',
    'const ALGORITHMS = { content: \'sha512\', legacyId: \'md5\' } as const;',
    'createHash(ALGORITHMS.content);',
    'const hashes = new Map([[\'v1\', \'sha384\']]);',
    'const d = createHash(hashes.get(v)!).digest();',
    'const e = createHash(pick as string); const pick = \'sha256\';',
  ], [
    '3 hmac-sha1 integrity', '5 sha-512 integrity', '7 sha-384 integrity', '8 sha-256 integrity',
  ]);
});
test('node: computed keys, templates, class fields, defaults', () => {
  check('a.js', [
    'const CIPHERS = Object.freeze({ 1: \'aes192\', 2: \'aes-256-gcm\' });',
    'const d = crypto.createDecipheriv(CIPHERS[rec.v], k, iv);',
    'const bits = 128;',
    'const c = crypto.createCipheriv(`aes-${bits}-cbc`, k, iv);',
    'const c2 = crypto.createCipheriv(`aes-${cfg.size}-gcm`, k, iv);',
    'class V { algorithm = \'id-aes256-GCM\'; enc() { return crypto.createCipheriv(this.algorithm, k, iv); } }',
    'function digest(buf, algo = DEFAULT_ALGO) { return crypto.createHash(algo).update(buf).digest(); }',
    'const DEFAULT_ALGO = \'sha1\';',
    'const y = crypto.createCipher(\'des-ede-cbc\', pw); const z = crypto.createCipher(\'bf-cbc\', pw);',
  ], [
    '2 aes-192 confidentiality', '2 aes-256 confidentiality', '4 aes-128 confidentiality',
    '5 aes-unknown confidentiality', '6 aes-256 confidentiality',
    '7 sha1 integrity', '9 3des confidentiality',
  ]);
});
test('node: a name the file never binds: the names it writes for that call, else unknown', () => {
  check('a.js', [
    'function seal(text, algorithm) { return crypto.createCipheriv(algorithm, key, iv); }',
    'const s = crypto.createHash(pickAlg()); const t = \'shake256\'; const u = \'hex\';',
  ], [
    '1 unknown confidentiality', '2 sha3 integrity',
  ]);
});
test('node: nothing written at all is unknown', () => {
  check('a.js', [
    'const c = crypto.createCipheriv(settings.cipherName, key, iv);',
    'const h = crypto.createHash(getAlg());',
    'const m = crypto.createHmac(opts.mac, k);',
    'const g = crypto.generateKeyPairSync(kind, {});',
    'const v = crypto.createVerify(scheme);',
  ], [
    '1 unknown confidentiality', '2 unknown integrity', '3 unknown integrity', '4 unknown identity',
    '5 unknown identity',
  ]);
});
test('node: a chain of names is followed two deep, no further', () => {
  check('a.js', [
    'const C = \'md5\'; const B = C; const A = B;',
    'crypto.createHash(B);',
    'crypto.createHmac(A, k);',
  ], [
    '2 md5 integrity', '3 hmac-md5 integrity',
  ]);
});
test('node: key types, curves and signatures held in constants', () => {
  check('a.js', [
    'const KEY_TYPE = \'rsa-pss\'; crypto.generateKeyPairSync(KEY_TYPE, {});',
    'const T = \'ml-kem-768\'; crypto.generateKeyPair(T, cb);',
    'const S = \'slh-dsa-sha2-128s\'; crypto.generateKeyPairSync(S); const D = \'ml-dsa-44\'; crypto.generateKeyPairSync(D);',
    'const C1 = \'prime256v1\'; const C2 = \'secp256k1\'; crypto.createECDH(C1); crypto.createECDH(C2);',
    'const A = \'RSA-SHA256\'; const B = \'ecdsa-with-SHA256\'; const C = \'DSA-SHA1\';',
    'crypto.createSign(A); crypto.createVerify(B); crypto.createSign(C);',
  ], [
    '1 rsa-pss identity', '2 ml-kem confidentiality', '3 ml-dsa identity', '3 slh-dsa identity',
    '4 p-256 confidentiality', '6 dsa identity', '6 ecdsa identity', '6 rsa identity',
  ]);
});
test('node: a digest-only signature takes the kind of the keys the file makes', () => {
  check('a.js', [
    'crypto.generateKeyPairSync(\'ec\', { namedCurve: \'P-256\' });',
    'const s = crypto.createSign(\'SHA256\');',
  ], [
    '1 ecdsa identity', '2 ecdsa identity',
  ]);
});
test('node: a digest-only signature with no key in the file is unknown', () => {
  check('a.js', [
    'const s = crypto.createSign(\'sha512\');',
  ], [
    '1 unknown identity',
  ]);
});
test('node: a cipher held in a forge file is not Node', () => {
  check('a.js', [
    'const c = cipher.createCipher(MODE, key);',
  ], []);
});
test('node: wrappers: the values callers pass for the parameter', () => {
  check('lib/etag.js', [
    'function hashOf(buf, algorithm) { return crypto.createHash(algorithm).update(buf).digest(); }',
    'const etag = (b) => hashOf(b, \'md5\');',
    'const strong = (b) => this.hashOf(b, \'sha512\');',
    'const seal = async (data, alg = "aes-256-gcm") => crypto.createCipheriv(alg, k, iv);',
    'function other(x, y) { return 1; } other(1, \'sha1\');',
  ], [
    '1 md5 integrity', '1 sha-512 integrity', '4 aes-256 confidentiality',
  ]);
});
test('node: a wrapper whose callers pass nothing it can read', () => {
  check('a.js', [
    'function mac(key, which) { return crypto.createHmac(which, key); }',
    'mac(k, pick());',
  ], [
    '1 unknown integrity',
  ]);
});
test('node: the enclosing function is the nearest one naming the parameter', () => {
  check('a.js', [
    'function a(alg) { return alg; }',
    'a(\'md5\');',
    'function b(data, alg) { return crypto.createHash(alg).update(data); }',
    'b(x, \'sha384\');',
  ], [
    '3 sha-384 integrity',
  ]);
});

// ── oneshot ───────────────────────────────────────────────────────────────────────────────────────────────────────
test('oneshot: crypto.sign, verify, hash, argon2 and diffieHellman', () => {
  check('a.js', [
    'import crypto from \'node:crypto\';',
    'const { privateKey } = crypto.generateKeyPairSync(\'ed448\');',
    'crypto.sign(null, data, privateKey);',
    'const d = crypto.hash(\'sha1\', \'abc\');',
    'const h2 = crypto.hash(HALG, \'abc\'); const HALG = \'sha512\';',
    'crypto.argon2(\'argon2id\', params, cb); crypto.argon2Sync(\'argon2i\', params);',
    'crypto.diffieHellman({ privateKey: a, publicKey: b });',
  ], [
    '2 ed448 identity', '3 ed448 identity', '4 sha1 integrity', '5 sha-512 integrity', '6 argon2 identity',
    '7 unknown confidentiality',
  ]);
});
test('oneshot: a null digest takes the scheme of the post-quantum keys the file makes, not Ed25519', () => {
  check('a.js', [
    'import crypto from \'node:crypto\';',
    'const { privateKey } = crypto.generateKeyPairSync(\'ml-dsa-65\');',
    'const sig = crypto.sign(null, msg, privateKey);',
  ], ['2 ml-dsa identity', '3 ml-dsa identity']);
  check('a.js', [
    'import crypto from \'node:crypto\';',
    'const { privateKey } = crypto.generateKeyPairSync(\'slh-dsa-sha2-128s\');',
    'crypto.verify(undefined, msg, publicKey, sig);',
  ], ['2 slh-dsa identity', '3 slh-dsa identity']);
  check('a.js', [
    'import crypto from \'node:crypto\';',
    'crypto.sign(null, msg, keyFromElsewhere);',
  ], ['2 ed25519 identity']);
});
test('oneshot: destructured: x25519 keys decide diffieHellman, padding decides PSS', () => {
  check('a.js', [
    'const { sign, verify, generateKeyPairSync, diffieHellman } = require(\'crypto\');',
    'generateKeyPairSync(\'x25519\');',
    'diffieHellman({ privateKey, publicKey });',
    'const s = sign(\'sha256\', d, k);',
    'const v = verify(undefined, d, k, sig);',
    'const p = sign(\'sha256\', d, { key: k, padding: constants.RSA_PKCS1_PSS_PADDING });',
  ], [
    '2 x25519 confidentiality', '3 x25519 confidentiality', '4 rsa-pss identity', '5 ed25519 identity',
    '6 rsa-pss identity',
  ]);
});
test('oneshot: with no key kind in the file: Ed25519 for a null digest, else unknown', () => {
  check('a.js', [
    'crypto.sign(\'sha256\', d, k);',
    'crypto.verify(null, d, k, s);',
    'crypto.sign(\'RSA-SHA256\', d, k);',
    'crypto.diffieHellman({ privateKey, publicKey });',
  ], [
    '1 unknown identity', '2 ed25519 identity', '3 rsa identity', '4 unknown confidentiality',
  ]);
});
test('oneshot: a sign that is not Node crypto is nothing', () => {
  check('a.js', [
    'const s = sign(\'sha256\', d, k);',
    'const jwt = require(\'jsonwebtoken\'); jwt.verify(t, k, { algorithms: [\'HS256\'] });',
    'import webcrypto from \'crypto-js\'; webcrypto.hash(\'x\');',
    'hash(\'x\'); other.sign(\'sha256\', d, k);',
  ], [
    '2 jwt-hs identity',
  ]);
});
test('oneshot: EC keys make a diffieHellman ECDH; DH keys DH', () => {
  check('a.js', [
    'crypto.generateKeyPairSync(\'ec\', { namedCurve: \'P-384\' }); crypto.generateKeyPairSync(\'dh\', { group: \'modp14\' });',
    'crypto.diffieHellman({ privateKey, publicKey });',
  ], [
    '1 dh confidentiality', '1 ecdsa identity', '2 dh confidentiality', '2 ecdh confidentiality',
  ]);
});

// ── kdf ───────────────────────────────────────────────────────────────────────────────────────────────────────────
test('kdf: PBKDF2 digests, held names and library defaults', () => {
  check('a.js', [
    'crypto.pbkdf2Sync(Buffer.from(pw), salt, 1e5, 32, \'sha512\');',
    'const DIGEST = \'sha1\'; crypto.pbkdf2Sync(pw, salt, 1e5, 32, DIGEST);',
    'const pbkdf2Async = promisify(crypto.pbkdf2); await pbkdf2Async(pw, salt, 1e5, 64, \'SHA-256\');',
    'crypto.pbkdf2Sync(pw, sha1Salt, 1e5, 32, digest);',
    'const k = forge.pkcs5.pbkdf2(\'pw\', \'salt\', 1000, 16);',
    'const j = sjcl.misc.pbkdf2(pw, salt, 1000, 256);',
    'const c = CryptoJS.PBKDF2(pw, salt, { keySize: 8, hasher: CryptoJS.algo.SHA256 });',
  ], [
    '1 pbkdf2-sha256 confidentiality', '2 pbkdf2-sha1 confidentiality', '3 pbkdf2-sha256 confidentiality',
    '4 unknown confidentiality', '5 pbkdf2-sha1 confidentiality', '6 pbkdf2-sha256 confidentiality',
    '7 pbkdf2-sha256 confidentiality',
  ]);
});
test('kdf: the pbkdf2 package defaults to SHA-1; hash-wasm reads its hash function', () => {
  check('a.js', [
    'const pbkdf2 = require(\'pbkdf2\');',
    'pbkdf2.pbkdf2Sync(pw, salt, 1, 32);',
    'import { pbkdf2 } from \'hash-wasm\';',
    'const k = await pbkdf2({ password, salt, iterations: 1000, hashLength: 32, hashFunction: createSHA1() });',
    'const n = await pbkdf2({ password, salt, iterations: 1000, hashLength: 32, hashFunction: createSHA384() });',
  ], [
    '2 pbkdf2-sha1 confidentiality', '4 pbkdf2-sha1 confidentiality', '5 pbkdf2-sha256 confidentiality',
  ]);
});
test('kdf: HKDF in Node and @noble/hashes', () => {
  check('a.js', [
    'crypto.hkdfSync(\'sha512\', ikm, salt, info, 32);',
    'crypto.hkdfSync(\'sha1\', ikm, salt, info, 32);',
    'const MD = \'md5\'; crypto.hkdf(MD, ikm, salt, info, 32, cb);',
    'crypto.hkdfSync(alg, ikm, salt, info, 32);',
    'import { extract, expand } from \'@noble/hashes/hkdf\';',
    'const prk = extract(sha256, ikm, salt);',
    'const okm = expand(sha1, prk, info, 32);',
  ], [
    '1 hkdf-sha256 confidentiality', '2 hmac-sha1 confidentiality', '3 hmac-md5 confidentiality',
    '4 unknown confidentiality', '6 hkdf-sha256 confidentiality', '7 hmac-sha1 confidentiality',
  ]);
});
test('kdf: extract and expand not from an HKDF library are nothing', () => {
  check('a.js', [
    'const prk = extract(sha256, ikm, salt);',
    'const t = expand(rows);',
  ], []);
});

// ── keys ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test('keys: X.509, RSA paddings and private-key operations', () => {
  check('a.js', [
    'const c = new crypto.X509Certificate(pem); const d = new X509Certificate(raw);',
    'publicEncrypt({ key, padding: constants.RSA_PKCS1_PADDING }, b);',
    'signer.sign({ key, padding: crypto.constants.RSA_PKCS1_PADDING });',
    'const o = { padding: RSA_NO_PADDING };',
    'const x = { padding: RSA_PKCS1_PSS_PADDING };',
    'const r = crypto.privateEncrypt(k, b); const u = crypto.publicDecrypt(k, b);',
  ], [
    '1 x509-classic identity', '2 rsa-pkcs1 confidentiality', '3 rsa-pkcs1 confidentiality', '4 rsa confidentiality',
    '5 rsa-pss identity', '6 rsa-pkcs1 identity',
  ]);
});
test('keys: key and certificate files read from the repository, home or elsewhere', () => {
  check('a.js', [
    'const k1 = fs.readFileSync(path.join(__dirname, \'keys\', \'private.pem\'));',
    'const k2 = fs.readFileSync(\'/etc/ssl/private/server.key\');',
    'const k3 = fs.readFileSync(`${os.homedir()}/.ssh/id_ecdsa`);',
    'const k4 = await fs.promises.readFile(process.env.KEY_PATH);',
    'const k5 = fs.readFileSync(\'./keys/public.pem\');',
    'const k6 = fs.readFileSync(\'certs/server.p12\');',
    'const k7 = Deno.readTextFileSync(\'./certs/chain.pem\');',
    'const k8 = Bun.file(\'ssh_host_ed25519_key\');',
    'const KEYP = \'./tls/server.key\'; const k9 = fs.readFileSync(KEYP);',
    'const k10 = fs.readFileSync(\'./data/report.csv\'); const k11 = readFile(\'~/.ssh/id_dsa\');',
  ], [
    '1 private-key-file confidentiality', '3 ssh-ecdsa identity', '6 private-key-file confidentiality',
    '6 x509-classic identity', '7 x509-classic identity', '8 ssh-ed25519 identity',
    '9 private-key-file confidentiality', '10 dsa identity',
  ]);
});
test('keys: options that name key and certificate files', () => {
  check('a.js', [
    'https.createServer({ cert: fs.readFileSync(process.env.CERT), ca: [await fs.promises.readFile(caPath)], key: k });',
    'Deno.listenTls({ certFile: \'./c.pem\', keyFile: \'./k.pem\', port: 443 });',
    'new Client().connect({ privateKey: fs.readFileSync(\'/home/me/.ssh/id_rsa\') });',
    'const cfg = { identityFile: \'~/.ssh/id_dsa\', privateKeyPath: \'./deploy/id_ed25519\', keyPath: secret, caFile: \'ca.txt\' };',
    'const ui = { identity: \'id_rsa (default)\', privateKey: process.env.KEY };',
  ], [
    '1 x509-classic identity', '2 private-key-file confidentiality', '2 x509-classic identity', '3 ssh-rsa identity',
    '4 dsa identity', '4 ssh-ed25519 identity',
  ]);
});
test('keys: PKCS#1 and SEC1 key encodings', () => {
  check('a.js', [
    'const k = crypto.createPrivateKey({ key: der, format: \'der\', type: \'pkcs1\' });',
    'const p = pub.export({ type: \'sec1\', format: \'pem\' });',
    'const q = pub.export({ type: \'spki\', format: \'pem\' }); const r = createPublicKey({ key: pem });',
  ], [
    '1 rsa identity', '2 ecdsa identity',
  ]);
});

// ── tls ───────────────────────────────────────────────────────────────────────────────────────────────────────────
test('tls: groups, protocol, ciphers, signature algorithms and options', () => {
  check('a.js', [
    'const tls = require(\'tls\');',
    'tls.connect({ host, ecdhCurve: [\'X25519MLKEM768\', \'X25519\'].join(\':\') });',
    'tls.createServer({ ecdhCurve: \'X25519MLKEM768\' });',
    'const s = tls.createSecureContext({ ecdhCurve: \'auto\', minVersion: \'TLSv1.3\' });',
    'const a = new https.Agent({ minVersion: \'TLSv1.2\', ciphers: \'ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA:DES-CBC3-SHA\' });',
    'const b = { sigalgs: \'ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256\', secureProtocol: \'TLSv1_2_method\' };',
    'tls.DEFAULT_MIN_VERSION = \'TLSv1.2\';',
    'const c = { minVersion: opts.v, maxVersion: \'1.2.0\', ciphers: \'none\' };',
    'const g = { ecdhCurve: \'P-384:ffdhe2048\' }; const h = { ecdhCurve: \'brainpoolP256r1\' };',
    'const o = { secureOptions: crypto.constants.SSL_OP_NO_TLSv1 | crypto.constants.SSL_OP_NO_TLSv1_1 }; const p = { secureOptions: opts };',
  ], [
    '2 tls-classic confidentiality', '2 tls-pq-hybrid confidentiality', '3 tls-pq-hybrid confidentiality',
    '5 3des confidentiality', '5 rc4 confidentiality', '5 tls-classic confidentiality',
    '6 tls-classic confidentiality', '7 tls-classic confidentiality', '9 tls-classic confidentiality',
    '10 tls-classic confidentiality',
  ]);
});
test('tls: without a TLS context the same keys are nothing', () => {
  check('a.js', [
    'export const UI = { minVersion: \'TLSv1.2\', ciphers: \'AES-256-GCM, ChaCha20\', ecdhCurve: \'X25519\' };',
  ], []);
});
test('tls: an HTTPS client library is a TLS context', () => {
  check('a.mjs', [
    'import { Agent } from \'undici\';',
    'export const agent = new Agent({ connect: { minVersion: \'TLSv1.3\' } });',
  ], [
    '2 tls-classic confidentiality',
  ]);
});
test('tls: importing tls is a TLS context', () => {
  check('b.mjs', [
    'import tls from \'node:tls\';',
    'export const OPTIONS = { minVersion: \'TLSv1.2\', \'ciphers\': \'HIGH:!aNULL\' };',
  ], [
    '2 tls-classic confidentiality',
  ]);
});
test('tls: a TLS server made in the file is a TLS context', () => {
  check('c.js', [
    'const s = https.createServer({ maxVersion: \'TLSv1.2\' }, app);',
  ], [
    '1 tls-classic confidentiality',
  ]);
});

// ── subtle ────────────────────────────────────────────────────────────────────────────────────────────────────────
test('subtle: methods take algorithms by name, in objects, or held in constants', () => {
  check('a.js', [
    'const subtle = window.crypto.subtle;',
    'const raw = crypto.getRandomValues(new Uint8Array(16));',
    'await subtle.importKey(\'raw\', raw, \'AES-CBC\', false, [\'encrypt\']);',
    'await subtle.sign(\'RSASSA-PKCS1-v1_5\', priv, data);',
    'const ED = \'Ed25519\'; await subtle.generateKey({ name: ED }, true, [\'sign\']);',
    'await subtle.deriveKey({ name: \'X25519\', public: pk }, priv, { name: \'AES-GCM\', length: 256 }, false, [\'encrypt\']);',
    'await subtle.unwrapKey(\'raw\', w, uk, \'AES-KW\', \'ChaCha20-Poly1305\', true, [\'decrypt\']);',
    'await subtle.encapsulateBits(\'ML-KEM-768\', pub);',
    'await subtle.sign(\'ML-DSA-65\', k, d); await subtle.sign(\'SLH-DSA-SHA2-128s\', k, d);',
    'await subtle.sign(\'HMAC\', k, d); await subtle.encrypt(params, k, d);',
    'const KB = 192; await subtle.generateKey({ name: \'AES-CTR\', length: KB }, true, [\'encrypt\']);',
  ], [
    '3 aes-128 confidentiality', '4 rsa-pkcs1 identity', '5 ed25519 identity', '6 aes-256 confidentiality',
    '6 x25519 confidentiality', '7 aes-unknown confidentiality', '7 chacha20-poly1305 confidentiality',
    '8 ml-kem confidentiality', '9 ml-dsa identity', '9 slh-dsa identity', '11 aes-192 confidentiality',
  ]);
});
test('subtle: an AES import with a key of unknown size, and a size from the bytes', () => {
  check('a.js', [
    'await crypto.subtle.importKey(\'raw\', keyBytes, \'AES-GCM\', false, [\'encrypt\']);',
  ], [
    '1 aes-unknown confidentiality',
  ]);
});
test('subtle: digests by name, held, as objects, and Deno names', () => {
  check('a.ts', [
    'import { crypto } from \'jsr:@std/crypto\';',
    'await crypto.subtle.digest(\'BLAKE3\', d); await crypto.subtle.digest(\'MD5\', d);',
    'const A = \'SHA3-256\'; await crypto.subtle.digest(A, d);',
    'await crypto.subtle.digestSync({ name: \'KECCAK-256\' }, d);',
    'await crypto.subtle.digest(algo, d);',
  ], [
    '2 blake3 integrity', '2 md5 integrity', '3 sha3 integrity', '4 sha3 integrity', '5 unknown integrity',
  ]);
});
test('subtle: algorithm objects with their length, hash or name held in constants', () => {
  check('a.js', [
    'const subtle = crypto.subtle;',
    'const KEY_BITS = 256; const HASH = \'SHA-1\'; const H2 = \'SHA-384\';',
    'const k = { name: \'AES-GCM\', length: KEY_BITS };',
    'const m = { hash: HASH, name: \'HMAC\' };',
    'const p = { name: \'PBKDF2\', salt, iterations: 1e5, hash: H2 };',
    'const q = { name: \'PBKDF2\', hash: HASH };',
    'const AL = \'HMAC\'; const n = { name: AL, hash: \'SHA-512\' };',
    'const P2 = \'PBKDF2\'; const o = { name: P2, hash: \'SHA-1\' }; const o2 = { name: P2, hash: \'SHA-256\' };',
    'const HK = \'HKDF\'; const r = { name: HK, salt, info, hash: \'SHA-256\' };',
    'const AG = \'AES-CTR\'; const s = { name: AG, counter, length: 128 };',
    'const AG2 = \'AES-CBC\'; const u = { iv, name: AG2 };',
    'const RS = \'RSA-OAEP\'; const v = { name: RS, label };',
    'const W = \'whatever\'; const w = { name: W, iv };',
    'const NH = \'HMAC\'; const x = { name: NH, length: 256 }; const NP = \'PBKDF2\'; const y = { name: NP, iterations: 9 };',
    'const bad = { name: \'HMAC\', hash: OTHER }; const OTHER = \'MD5\'; const k2 = { length: KB2, name: \'AES-KW\' }; const KB2 = 64;',
  ], [
    '3 aes-256 confidentiality', '4 hmac-sha1 integrity', '5 pbkdf2-sha256 confidentiality',
    '6 pbkdf2-sha1 confidentiality', '7 hmac-sha512 integrity', '8 pbkdf2-sha1 confidentiality',
    '8 pbkdf2-sha256 confidentiality', '9 hkdf-sha256 confidentiality', '10 aes-128 confidentiality',
    '11 aes-unknown confidentiality', '12 rsa-oaep confidentiality', '15 aes-unknown confidentiality',
    '15 hmac-md5 integrity',
  ]);
});
test('subtle: without SubtleCrypto in reach the same objects are nothing', () => {
  check('a.js', [
    'export const tip = \'The difference is subtle. Read the docs\';',
    'const KEY_BITS = 256; const k = { name: \'AES-GCM\', length: KEY_BITS };',
    'const AL = \'HMAC\'; const n = { name: AL, hash: \'SHA-512\' };',
  ], []);
});
test('subtle: subtle destructured is SubtleCrypto in reach', () => {
  check('a.js', [
    'const { subtle } = globalThis.crypto;',
    'const AL = \'HMAC\'; const n = { name: AL, hash: \'SHA-512\' };',
  ], [
    '2 hmac-sha512 integrity',
  ]);
});
test('subtle: subtle assigned is SubtleCrypto in reach', () => {
  check('b.js', [
    'let subtle = getSubtle();',
    'const AL = \'PBKDF2\'; const n = { name: AL, hash: \'SHA-1\' };',
  ], [
    '2 pbkdf2-sha1 confidentiality',
  ]);
});
test('subtle: curves held in constants', () => {
  check('a.js', [
    'const CURVE = \'P-521\';',
    'const a = { name: \'ECDSA\', namedCurve: CURVE };',
    'const b = { name: \'ECDH\', namedCurve: CURVE };',
    'crypto.generateKeyPairSync(\'ec\', { namedCurve: CURVE2 }); const CURVE2 = \'secp256k1\';',
    'const c = { namedCurve: label };',
  ], [
    '2 p-521 identity', '3 p-521 confidentiality', '4 secp256k1 identity',
  ]);
});
test('subtle: HKDF over SHA-1', () => {
  check('a.js', [
    'const bits = await crypto.subtle.deriveBits({ name: \'HKDF\', hash: \'SHA-1\', salt, info }, key, 256);',
    'const H = \'SHA-1\'; const p = { name: \'HKDF\', salt, info, hash: H };',
    'const q = { name: \'HKDF\', hash: \'SHA-256\', salt, info }; const z = { name: \'HKDF\', salt };',
  ], [
    '1 hmac-sha1 confidentiality', '2 hmac-sha1 confidentiality',
  ]);
});

// ── webrtc ────────────────────────────────────────────────────────────────────────────────────────────────────────
test('webrtc: peer connections under any name and the certificate they make', () => {
  check('a.js', [
    'const a = new window.RTCPeerConnection(cfg);',
    'const b = new webkitRTCPeerConnection(cfg); const b2 = new mozRTCPeerConnection(cfg);',
    'const c = await RTCPeerConnection.generateCertificate({ name: \'ECDSA\', namedCurve: \'P-256\' });',
    'const d = new wrtc.RTCPeerConnection();',
  ], [
    '1 dtls-webrtc confidentiality', '2 dtls-webrtc confidentiality', '3 dtls-webrtc confidentiality',
    '4 dtls-webrtc confidentiality',
  ]);
});

// ── webauthn ──────────────────────────────────────────────────────────────────────────────────────────────────────
test('webauthn: COSE algorithms a credential is made with or a server accepts', () => {
  check('a.js', [
    'const cred = await navigator.credentials.create({ publicKey: { challenge,',
    '  pubKeyCredParams: [{ type: \'public-key\', alg: -7 }, { type: \'public-key\', alg: -8 }, { type: \'public-key\', alg: -999 }] } });',
    'const o = { supportedAlgorithmIDs: [-35, -36, -47, -37, -258, -48] }; const q = { cryptoParams: [-257] };',
  ], [
    '2 ed25519 identity', '2 p-256 identity', '3 ml-dsa identity', '3 p-384 identity', '3 p-521 identity',
    '3 rsa-pkcs1 identity', '3 rsa-pss identity', '3 secp256k1 identity',
  ]);
});
test('webauthn: an alg number far from any credential parameters is nothing', () => {
  check('b.js', [
    'const far = { alg: -257 };',
  ], []);
});

// ── jose ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test('jose: every algorithm of a list, held names, headers, imports and generators', () => {
  check('a.mjs', [
    'import { SignJWT, jwtVerify, importPKCS8, importJWK, importX509, generateKeyPair, generateSecret, CompactEncrypt } from \'jose\';',
    'const ALG = \'ES384\';',
    'const key = await importPKCS8(pem, ALG);',
    'const k2 = await importJWK(jwk, \'EdDSA\'); const k3 = await importX509(x509, \'PS256\');',
    'const jwt = await new SignJWT({}).setProtectedHeader({ alg: \'PS384\' }).sign(key);',
    'await jwtVerify(t, k, { algorithms: [\'RS256\', \'ES256K\', \'HS512\', \'none\'] });',
    'const e1 = await new CompactEncrypt(d).setProtectedHeader({ alg: \'RSA-OAEP-256\', enc: \'A256GCM\' }).encrypt(pub);',
    'const e2 = { alg: \'dir\', enc: \'A128CBC-HS256\' }; const e3 = { alg: \'ECDH-ES+A192KW\', enc: \'A256CBC-HS512\' };',
    'const e4 = { alg: \'PBES2-HS256+A128KW\' }; const e5 = { alg: \'RSA1_5\' }; const e6 = { alg: \'Ed448\' }; const e7 = { alg: \'ML-DSA-65\' };',
    'await generateKeyPair(\'ES256\'); await generateSecret(\'HS256\'); await generateSecret(\'A256GCMKW\');',
  ], [
    '3 jwt-es identity', '4 jwt-eddsa identity', '4 jwt-ps identity', '4 x509-classic identity', '5 jwt-ps identity',
    '6 jwt-es identity', '6 jwt-hs identity', '6 jwt-rs identity', '6 secp256k1 identity',
    '7 aes-256 confidentiality', '7 rsa-oaep confidentiality', '8 aes-128 confidentiality',
    '8 aes-192 confidentiality', '8 aes-256 confidentiality', '8 ecdh confidentiality', '8 hmac-sha256 integrity',
    '8 hmac-sha512 integrity', '9 aes-128 confidentiality', '9 ed448 identity', '9 jwt-eddsa identity',
    '9 ml-dsa identity', '9 pbkdf2-sha256 confidentiality', '9 rsa-pkcs1 confidentiality',
    '10 aes-256 confidentiality', '10 jwt-es identity', '10 jwt-hs identity',
  ]);
});
test('jose: a header that names alg by shorthand takes its binding', () => {
  check('b.mjs', [
    'import * as jose from \'jose\';',
    'const alg = \'RS384\'; const enc = \'A192GCM\';',
    'const j2 = await new jose.SignJWT({}).setProtectedHeader({ alg, kid }).sign(key);',
    'const j3 = new jose.CompactEncrypt(x).setProtectedHeader({ alg: "dir", enc });',
    'const kid = \'HS256\'; const j4 = new jose.CompactSign(x).setProtectedHeader({ kid, typ });',
  ], [
    '2 aes-192 confidentiality', '2 jwt-rs identity', '3 jwt-rs identity', '4 aes-192 confidentiality',
  ]);
});
test('jose: without JWT or JOSE in the file, alg and enc are only words', () => {
  check('c.js', [
    'export const LABELS = { algorithm: ALG_LABEL, alg: \'RS256\', enc: \'A256GCM\' }; const ALG_LABEL = \'RS256\';',
    'export const SUPPORTED = { algorithms: [\'none\', \'HS256\'] };',
  ], []);
});
test('jose: an algorithms list counts where a JWT library is in use, and is read whole there', () => {
  check('d.js', [
    'export const AUTH = { algorithms: [\'RS256\', \'ES512\', \'EdDSA\'] };',
  ], []);
  check('d.js', [
    'import { jwtVerify } from \'jose\';',
    'export const AUTH = { algorithms: [\'RS256\', \'ES512\', \'EdDSA\'] };',
  ], [
    '2 jwt-eddsa identity', '2 jwt-es identity', '2 jwt-rs identity',
  ]);
  check('t.test.js', [
    'expect(isAllowedAlgorithm({ algorithm: \'ES256\' })).toBe(true);',
  ], []);
});
test('jose: jsonwebtoken: options, defaults and held options', () => {
  check('e.js', [
    'const jwt = require(\'jsonwebtoken\');',
    'const a = jwt.sign({ sub: 1 }, process.env.JWT_SECRET, { expiresIn: \'1h\' });',
    'const b = jwt.sign({ sub: 1 }, secret);',
    'const OPTS = { algorithm: \'ES256\' }; const c = jwt.sign({}, key, OPTS);',
    'const NOALG = { expiresIn: 60 }; const d = jwt.sign({}, key, NOALG);',
    'const e = jwt.sign({}, key, { algorithm: ALGO }); const ALGO = \'PS512\';',
  ], [
    '2 jwt-hs identity', '3 jwt-hs identity', '4 jwt-es identity', '5 jwt-hs identity', '6 jwt-ps identity',
  ]);
});
test('jose: jwt-simple, hono and a sign that is not a JWT library', () => {
  check('f.ts', [
    'import jwt from \'jwt-simple\';',
    'const t = jwt.encode(payload, secret, \'HS512\');',
    'const u = jwt.encode(payload, secret);',
    'import { sign } from \'hono/jwt\';',
    'const v = await sign(payload, secret, \'ES256\');',
    'const w = other.sign(payload, secret); const x = encode(y);',
  ], [
    '2 jwt-hs identity', '3 jwt-hs identity', '5 jwt-es identity',
  ]);
});
test('jose: verify without an algorithms list', () => {
  check('g.js', [
    'const jwt = require(\'jsonwebtoken\');',
    'const a = jwt.verify(token, process.env.JWT_SECRET);',
    'const b = jwt.verify(token, publicKey);',
    'const c = jwt.verify(token, key);',
    'const e = jwt.verify(token, \'shh\');',
    'const OPTS = { algorithms: [\'PS256\'] }; const f = jwt.verify(token, k, OPTS);',
    'const g = jwt.decode(token); const h = other.verify(token, secret);',
    'const VOPTS = { algorithms: ALGS, issuer }; jwt.verify(token, key, VOPTS);',
  ], [
    '2 jwt-hs identity', '3 jwt-rs identity', '4 unknown identity', '5 jwt-hs identity', '6 jwt-ps identity',
  ]);
});
test('jose: jose jwtVerify with a secret, a key set and a key', () => {
  check('h.mjs', [
    'import { jwtVerify, createRemoteJWKSet } from \'jose\';',
    'const secret = new TextEncoder().encode(process.env.SECRET);',
    'await jwtVerify(token, secret);',
    'const JWKS = createRemoteJWKSet(new URL(u)); await jwtVerify(token, JWKS, { issuer });',
    'await jwtVerify(token, k2);',
  ], [
    '3 jwt-hs identity', '4 unknown identity', '5 unknown identity',
  ]);
});
test('jose: destructured verify from jsonwebtoken; a jose verify that is not jwtVerify', () => {
  check('i.mjs', [
    'import { verify } from \'jsonwebtoken\';',
    'verify(token, getKey);',
    'import * as jose from \'jose\'; jose.compactVerify(t, secret);',
    'import { jwtVerify as check } from \'./auth\'; import { jwtVerify } from \'./auth2\'; jwtVerify(t, secret);',
  ], [
    '2 jwt-rs identity',
  ]);
});
test('jose: NestJS and Fastify JWT modules', () => {
  check('j.ts', [
    'import { JwtModule } from \'@nestjs/jwt\';',
    'JwtModule.register({ secret: jwtConstants.secret, signOptions: { expiresIn: \'60s\' } });',
    'JwtModule.registerAsync({ useFactory: (c) => ({ secret: c.get(\'JWT_SECRET\') }) });',
    'JwtModule.register({ privateKey, publicKey, signOptions: { algorithm: \'RS256\' } });',
    'import fastifyJwt from \'@fastify/jwt\';',
    'app.register(fastifyJwt, { secret: \'supersecret\' });',
    'app.register(require("@fastify/jwt"), { secret: process.env.S });',
    'app.register(other, { secret: \'x\' }); app.register(fastifyJwt, { secret: { private: a, public: b } });',
  ], [
    '2 jwt-hs identity', '3 jwt-hs identity', '4 jwt-rs identity', '6 jwt-hs identity', '7 jwt-hs identity',
  ]);
});
test('jose: OpenID Connect and Auth0 settings', () => {
  check('k.js', [
    'const client = new issuer.Client({ client_id, id_token_signed_response_alg: \'ES256\', \'token_endpoint_auth_signing_alg\': \'PS256\' });',
    'app.use(auth({ audience, issuerBaseURL, tokenSigningAlg: \'RS256\' }));',
    'const cfg = { signingAlgorithm: \'EdDSA\', userinfo_encrypted_response_enc: \'A128GCM\' }; const n = { jwsAlg: \'none\' };',
  ], [
    '1 jwt-es identity', '1 jwt-ps identity', '2 jwt-rs identity', '3 aes-128 confidentiality',
    '3 jwt-eddsa identity',
  ]);
});
test('jose: methods that take a JOSE algorithm first (Azure Key Vault, JWS)', () => {
  check('l.ts', [
    'const s = await client.sign(\'ES256\', digest); const e = await client.encrypt(\'RSA-OAEP-256\', data);',
    'const w = await client.wrapKey(\'A256KW\', key); const v = await client.verify(\'PS384\', d, s); const j = KJUR.jws.JWS.sign(\'RS256\', h, p, k);',
    'const x = await client.sign(\'none\', digest); const y = obj.sign(alg, d);',
  ], [
    '1 jwt-es identity', '1 rsa-oaep confidentiality', '2 aes-256 confidentiality', '2 jwt-ps identity',
    '2 jwt-rs identity',
  ]);
});
test('jose: node-jose keys', () => {
  check('m.js', [
    'const jose = require(\'node-jose\');',
    'const a = await jose.JWK.createKey(\'RSA\', 2048, { alg: \'RS256\' });',
    'const b = await jose.JWK.createKey(\'EC\', \'P-384\'); const c = await jose.JWK.createKey(\'OKP\', \'X25519\');',
    'const d = await jose.JWK.createKey(\'oct\', 256); const e = await jose.JWK.createKey(\'EC\', \'weird\');',
  ], [
    '2 jwt-rs identity', '2 rsa identity', '3 p-384 identity', '3 x25519 confidentiality',
  ]);
});
test('jose: JWKs written in code', () => {
  check('n.js', [
    'const a = { kty: \'EC\', crv: \'P-256\', x, y };',
    'const b = { "kty": "OKP", "crv": "X25519", "x": x };',
    'const c = { kty: \'RSA\', n, e: \'AQAB\' };',
    'const d = { kty: \'RSA\', label: \'x\' };',
    'const e = { kty: \'OKP\', crv: \'Ed448\', x }; const f = { kty: \'EC\' };',
  ], [
    '1 p-256 identity', '2 x25519 confidentiality', '3 rsa identity', '5 ed448 identity',
  ]);
});
test('jose: jsrsasign', () => {
  check('o.js', [
    'const { KJUR, KEYUTIL } = require(\'jsrsasign\');',
    'const s = new KJUR.crypto.Signature({ alg: \'SHA256withRSA\' });',
    'const s2 = { alg: \'SHA1withECDSA\' }; const s3 = { alg: \'SHA256withRSAandMGF1\' }; const s4 = { alg: \'SHA1withDSA\' };',
    'const kp = KEYUTIL.generateKeypair(\'RSA\', 2048); const kp2 = KEYUTIL.generateKeypair(\'EC\', \'secp384r1\'); const kp3 = KEYUTIL.generateKeypair(\'EC\', \'weird\');',
    'const md = new KJUR.crypto.MessageDigest({ alg: \'sha1\', prov: \'cryptojs\' });',
    'const mac = new KJUR.crypto.Mac({ alg: \'HmacSHA256\', pass: \'k\' });',
    'const u = KJUR.crypto.Util.md5(\'x\');',
    'const c = new X509(); c.readCertPEM(pem); const q = KJUR.asn1.x509.Certificate;',
  ], [
    '2 rsa-pkcs1 identity', '3 dsa identity', '3 ecdsa identity', '3 rsa-pss identity', '4 p-384 identity',
    '4 rsa identity', '5 sha1 integrity', '6 hmac-sha256 integrity', '7 md5 integrity', '8 x509-classic identity',
  ]);
});
test('jose: jsrsasign names without jsrsasign are nothing', () => {
  check('p.js', [
    'export const OPTIONS = [\'SHA256withRSA\', \'SHA1withECDSA\'];',
  ], []);
});

// ── forge ─────────────────────────────────────────────────────────────────────────────────────────────────────────
test('forge: keys, certificates, ciphers with their size, digests, HMAC, PSS, PKCS#12 and #7, SSH', () => {
  check('a.js', [
    'const forge = require(\'node-forge\');',
    'const { pki, md, cipher, pkcs5, random, hmac, pss, pkcs12, pkcs7, ssh } = forge;',
    'const keys = pki.rsa.generateKeyPair(2048);',
    'const csr = pki.createCertificationRequest();',
    'const ca = pki.certificateFromPem(pem); const pk = pki.privateKeyFromPem(pem);',
    'const key = random.getBytesSync(24); const c = cipher.createCipher(\'AES-CBC\', key);',
    'const c2 = forge.cipher.createDecipher(\'AES-GCM\', other);',
    'const c3 = cipher.createCipher(\'3DES-CBC\', k);',
    'const c4 = cipher.createCipher(\'DES-ECB\', k);',
    'const d = md.sha512.sha384.create(); const d2 = md.sha512.sha256.create(); const d3 = forge.sha1.create();',
    'const h = hmac.create(); h.start(md.sha1.create(), \'k\'); h.start(\'md5\', \'k\');',
    'const s = pss.create({ md: md.sha256.create() });',
    'const p12 = pkcs12.toPkcs12Asn1(k, cert, \'pw\', { algorithm: \'3des\' });',
    'const p12b = pkcs12.toPkcs12Asn1(k, cert, \'pw\');',
    'const env = pkcs7.createEnvelopedData(); const sd = pkcs7.createSignedData();',
    'const o = ssh.privateKeyToOpenSSH(pk);',
    'const e = keys.publicKey.encrypt(bytes, \'RSAES-PKCS1-V1_5\');',
    'const f = keys.publicKey.encrypt(bytes, \'RSA-OAEP\');',
  ], [
    '3 rsa identity', '4 rsa identity', '4 x509-classic identity', '5 rsa identity', '5 x509-classic identity',
    '6 aes-192 confidentiality', '7 aes-unknown confidentiality', '8 3des confidentiality', '9 des confidentiality',
    '10 sha-384 integrity', '10 sha-512 integrity', '10 sha1 integrity', '11 hmac-md5 integrity',
    '11 hmac-sha1 integrity', '11 sha1 integrity', '12 rsa-pss identity', '12 sha-256 integrity',
    '13 3des confidentiality', '13 x509-classic identity', '14 x509-classic identity', '15 rsa confidentiality',
    '15 x509-classic identity', '16 ssh-rsa identity', '17 rsa-pkcs1 confidentiality', '18 rsa-oaep confidentiality',
  ]);
});
test('forge: forge names without forge are nothing', () => {
  check('b.js', [
    'const d = md.sha1.create();',
    'h.start(\'sha256\', k);',
    'const o = ssh.privateKeyToOpenSSH(pk);',
  ], []);
});

// ── cryptojs ──────────────────────────────────────────────────────────────────────────────────────────────────────
test('cryptojs: members under any name, algo objects, AES key sizes', () => {
  check('a.js', [
    'import CryptoJS from \'crypto-js\';',
    'import CE from \'crypto-es\';',
    'const x = CE.SHA384(m); const y = CE.HmacSHA384(m, k); const z = CE.RC4Drop.encrypt(m, k); const w = CE.Rabbit.encrypt(m, k);',
    'const a = CryptoJS.algo.SHA256.create(); const b = CryptoJS.algo.HMAC.create(CryptoJS.algo.SHA1, key);',
    'const key = CryptoJS.enc.Hex.parse(\'000102030405060708090a0b0c0d0e0f1011121314151617\');',
    'const e1 = CryptoJS.AES.encrypt(msg, key);',
    'const e2 = CryptoJS.AES.encrypt(msg, \'passphrase\');',
    'const PASS = \'pw\'; const e3 = CryptoJS.AES.decrypt(ct, PASS);',
    'const k4 = CryptoJS.enc.Utf8.parse(\'0123456789abcdef\'); const e4 = CryptoJS.AES.encrypt(msg, k4);',
    'const k5 = CryptoJS.lib.WordArray.random(32); const e5 = CryptoJS.AES.encrypt(msg, k5);',
    'const k6 = CryptoJS.PBKDF2(pw, salt, { keySize: 128 / 32 }); const e6 = CryptoJS.AES.encrypt(msg, k6);',
    'const e7 = CryptoJS.AES.encrypt(msg, window.cfg.key);',
  ], [
    '3 hmac-sha384 integrity', '3 rc4 confidentiality', '3 sha-384 integrity', '4 hmac-sha1 integrity',
    '4 sha-256 integrity', '6 aes-192 confidentiality', '7 aes-256 confidentiality',
    '8 aes-256 confidentiality',     '9 aes-128 confidentiality', '10 aes-256 confidentiality',
    '11 aes-128 confidentiality',     '11 pbkdf2-sha1 confidentiality', '12 aes-192 confidentiality',   ]);
});
test('cryptojs: destructured members', () => {
  check('b.js', [
    'import { AES, SHA256, HmacSHA512 } from \'crypto-js\';',
    'const c = AES.encrypt(m, k); const h = SHA256(m); const mac = HmacSHA512(m, k);',
  ], [
    '2 aes-unknown confidentiality', '2 hmac-sha512 integrity', '2 sha-256 integrity',
  ]);
});
test('cryptojs: the same names unbound are nothing', () => {
  check('c.js', [
    'const x = Lib.SHA384(m); const a = Lib.algo.SHA256.create(); AES.encrypt(m, k);',
  ], []);
});

// ── nacl ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test('nacl: tweetnacl under any name, destructured or global', () => {
  check('a.ts', [
    'import { box, secretbox, sign } from \'tweetnacl\';',
    'const kp = box.keyPair();',
    'const s = sign.detached(msg, sk);',
    'const e = secretbox(msg, nonce, key);',
    'import nacl2 from \'tweetnacl\';',
    'const shared = nacl2.scalarMult(a, b); const hh = nacl2.hash(m);',
    'const tn = require(\'tweetnacl/nacl-fast\'); const b2 = tn.box(m, n, pk, sk);',
    'const { verify: bx } = nacl; bx(x);',
  ], [
    '2 nacl-box confidentiality', '3 nacl-sign identity', '4 xsalsa20-poly1305 confidentiality',
    '6 sha-512 integrity', '6 x25519 confidentiality', '7 nacl-box confidentiality',
  ]);
});
test('nacl: destructured from the global nacl, two steps deep', () => {
  check('g.js', [
    'const { scalarMult } = nacl; scalarMult(a, b);',
    'const { lowlevel } = nacl; const { crypto_hash } = lowlevel;',
    'const { box: { keyPair } } = nacl;',
  ], [
    '1 x25519 confidentiality', '2 sha-512 integrity',
  ]);
});
test('nacl: other packages and local functions with NaCl names are nothing', () => {
  check('b.js', [
    'const { sign } = require(\'./sign\'); sign(x);',
    'const lib = require(\'tweetnacl-util\'); lib.hash(x);',
    'function secretbox() {} secretbox();',
  ], []);
});
test('nacl: libsodium calls the first rules do not read', () => {
  check('c.js', [
    'const c = sodium.crypto_aead_aes256gcm_encrypt(m, null, null, n, k);',
    'const t = sodium.crypto_auth(m, k); const t2 = sodium.crypto_auth_hmacsha256(m, k); const t3 = sodium.crypto_auth_hmacsha512256(m, k);',
    'const h = sodium.crypto_hash_sha256(m); const h2 = sodium.crypto_hash(m);',
    'const s = sodium.crypto_secretstream_xchacha20poly1305_init_push(k);',
    'const kd = sodium.crypto_kdf_derive_from_key(32, 1, \'ctx\', mk);',
    'const pw = sodium.crypto_pwhash_scryptsalsa208sha256(32, p, s, o, m);',
    'const b = sodium.crypto_box(m, n, pk, sk); const ed = sodium.crypto_core_ed25519_add(p, q);',
    'const sh = sodium.crypto_shorthash(m, k); const au = sodium.crypto_authx(m);',
  ], [
    '1 aes-256 confidentiality', '2 hmac-sha256 integrity', '2 hmac-sha512 integrity', '3 sha-256 integrity',
    '3 sha-512 integrity', '4 chacha20-poly1305 confidentiality', '5 blake2 integrity', '6 scrypt confidentiality',
    '7 ed25519 identity', '7 nacl-box confidentiality',
  ]);
});

// ── pgp ───────────────────────────────────────────────────────────────────────────────────────────────────────────
test('pgp: OpenPGP.js with the keys generateKey asks for', () => {
  check('a.js', [
    'import * as openpgp from \'openpgp\';',
    'const { privateKey } = await openpgp.generateKey({ type: \'ecc\', curve: \'curve25519\', userIDs });',
    'const k2 = await openpgp.generateKey({ type: \'rsa\', rsaBits: 4096, userIDs });',
    'const k3 = await openpgp.generateKey({ type: \'ecc\', curve: \'p256\' }); const k4 = await openpgp.generateKey({ type: \'ecc\', curve: \'nistP384\' });',
    'const k5 = await openpgp.generateKey({ type: \'ecc\', curve: \'p521\' });',
    'const k6 = await openpgp.generateKey({ type: \'ecc\', curve: \'secp256k1\' }); const k7 = await openpgp.generateKey({ type: \'curve448\' });',
    'const pk = await openpgp.readKey({ armoredKey }); const sk = await openpgp.decryptKey({ privateKey, passphrase });',
    'const m = await openpgp.encrypt({ message, encryptionKeys, signingKeys });',
  ], [
    '1 pgp identity', '2 ed25519 identity', '2 pgp identity', '2 x25519 confidentiality', '3 pgp identity',
    '3 rsa identity', '4 ed25519 identity', '4 p-256 identity', '4 p-384 identity', '4 pgp identity',
    '4 x25519 confidentiality', '5 ed25519 identity', '5 p-521 identity', '5 pgp identity',
    '5 x25519 confidentiality', '6 ed25519 identity', '6 ed448 identity', '6 pgp identity', '6 secp256k1 identity',
    '6 x25519 confidentiality', '6 x448 confidentiality', '7 pgp confidentiality', '7 pgp identity',
    '8 pgp confidentiality', '8 pgp identity',
  ]);
});
test('pgp: destructured OpenPGP calls', () => {
  check('b.mjs', [
    'import { encrypt, sign, readPrivateKey } from \'openpgp\';',
    'await encrypt({ message, encryptionKeys: pub });',
    'await sign({ message, signingKeys: [sk] });',
  ], [
    '1 pgp identity', '2 pgp confidentiality', '3 pgp identity',
  ]);
});
test('pgp: key options without OpenPGP are nothing', () => {
  check('c.js', [
    'const opts = { message, encryptionKeys, signingKeys };',
    'await encrypt({ message });',
  ], []);
});

// ── curves ────────────────────────────────────────────────────────────────────────────────────────────────────────
test('curves: @noble/curves member calls', () => {
  check('a.ts', [
    'import { secp256k1, schnorr } from \'@noble/curves/secp256k1.js\';',
    'import { p256, p384, p521 } from \'@noble/curves/nist.js\';',
    'import { ed25519, x25519, ed25519ph } from \'@noble/curves/ed25519.js\';',
    'import { ed448, x448 } from \'@noble/curves/ed448.js\';',
    'import { bls12_381 as bls } from \'@noble/curves/bls12-381.js\';',
    'secp256k1.sign(m, k); secp256k1.getSharedSecret(a, b);',
    'secp256k1.getPublicKey(k); schnorr.sign(m, k);',
    'p256.sign(m, k); p256.getSharedSecret(a, b); p384.verify(s, m, p); p521.sign(m, k);',
    'ed25519.sign(m, k); x25519.getSharedSecret(a, b); x25519.utils.randomPrivateKey(); ed25519ph.sign(m, k);',
    'ed448.sign(m, k); x448.getSharedSecret(a, b);',
    'bls.aggregateSignatures(s);',
  ], [
    '6 ecdh confidentiality', '6 ecdsa identity', '7 secp256k1 identity', '8 p-256 confidentiality',
    '8 p-256 identity', '8 p-384 identity', '8 p-521 identity', '9 ed25519 identity', '9 x25519 confidentiality',
    '10 ed448 identity', '10 x448 confidentiality', '11 bls12-381 identity',
  ]);
});
test('curves: post-quantum schemes and other curve libraries', () => {
  check('b.ts', [
    'import { ml_kem768 } from \'@noble/post-quantum/ml-kem.js\';',
    'import { ml_dsa65 } from \'@noble/post-quantum/ml-dsa.js\';',
    'import { slh_dsa_sha2_128f as slh } from \'@noble/post-quantum/slh-dsa.js\';',
    'import { ml_kem768_x25519, ml_kem768_p256, XWing } from \'@noble/post-quantum/hybrid.js\';',
    'ml_kem768.keygen(); ml_dsa65.sign(sk, m); slh.verify(pk, m, s);',
    'ml_kem768_x25519.encapsulate(pk); ml_kem768_p256.decapsulate(c, sk); XWing.keygen();',
    'import * as secp from \'@noble/secp256k1\'; secp.verify(s, m, p);',
    'const ecc = require(\'tiny-secp256k1\');',
    'ecc.sign(h, k);',
    'ecc.verifySchnorr(h, k, s); ecc.signSchnorr(h, k);',
    'const s256 = require(\'secp256k1\'); s256.ecdsaSign(m, k); s256.ecdh(p, k);',
    'const jwt = require(\'jsonwebtoken\'); jwt.verify(t, k, { algorithms: [\'HS256\'] }); local.sign(x);',
  ], [
    '5 ml-dsa identity', '5 ml-kem confidentiality', '5 slh-dsa identity', '6 ml-kem confidentiality',
    '6 p-256 confidentiality', '6 x25519 confidentiality', '7 secp256k1 identity', '8 secp256k1 identity',
    '9 ecdsa identity', '10 secp256k1 identity', '11 ecdh confidentiality', '11 secp256k1 identity',
    '12 jwt-hs identity',
  ]);
});

// ── hashcalls ─────────────────────────────────────────────────────────────────────────────────────────────────────
test('hashcalls: @noble/hashes, js-sha*, hash-wasm and crypto-js parts', () => {
  check('a.ts', [
    'import { sha256, sha512 } from \'@noble/hashes/sha2\';',
    'import { sha1, md5 } from \'@noble/hashes/legacy\';',
    'import { hmac } from \'@noble/hashes/hmac\';',
    'import { keccak_256, sha3_512, shake256 } from \'@noble/hashes/sha3.js\';',
    'import { blake2b } from \'@noble/hashes/blake2\';',
    'const a = sha256(d); const b = sha1(d); const c = md5(d); const e = sha512.create();',
    'const f = hmac(sha256, k, m); const g = hmac.create(sha512, k);',
    'const h = keccak_256(x); const l = blake2b(x);',
    'import { sha512_256 } from \'js-sha512\';',
    'const n = sha512_256(x); const o = sha3_512(x);',
    'import jsSha from \'js-sha256\'; const q = jsSha.hmac(k, m);',
  ], [
    '4 sha3 integrity', '5 blake2 integrity', '6 md5 integrity', '6 sha-256 integrity', '6 sha-512 integrity',
    '6 sha1 integrity', '7 hmac-sha256 integrity', '7 hmac-sha512 integrity', '8 blake2 integrity',
    '8 sha3 integrity', '10 sha-512 integrity', '10 sha3 integrity',
  ]);
});
test('hashcalls: hash-wasm functions, HMAC, argon2 and bcrypt', () => {
  check('b.ts', [
    'import { md5, createSHA256, createHMAC, createSHA1, argon2id, argon2Verify, bcrypt, sha224 } from \'hash-wasm\';',
    'const a = await md5(d); const b = await createSHA256();',
    'const c = await createHMAC(createSHA1(), key);',
    'const d2 = await argon2id({ password, salt, parallelism: 1, iterations: 2, memorySize: 512, hashLength: 32 });',
    'await argon2Verify(o); await bcrypt({ password, salt, costFactor: 10 });',
    'const e = await sha224(x);',
    'import HmacSHA1 from \'crypto-js/hmac-sha1\'; HmacSHA1(m, k);',
  ], [
    '2 md5 integrity', '2 sha-256 integrity', '3 hmac-sha1 integrity', '3 sha1 integrity', '4 argon2 identity',
    '5 argon2 identity', '5 bcrypt identity', '7 hmac-sha1 integrity',
  ]);
});
test('hashcalls: the same names not imported are nothing', () => {
  check('c.js', [
    'function sha256(x) { return x; }',
    'sha256(1); md5(2); hmac(sha256, k, m); argon2id(x); createHMAC(x);',
    'const s = syncScrypt(pw, salt, 16384, 8, 1, 32); const t = await scryptAsync(pw, salt, { N: 1024 });',
  ], [
    '3 scrypt confidentiality',
  ]);
});

// ── elliptic ──────────────────────────────────────────────────────────────────────────────────────────────────────
test('elliptic: a curve made with new, then sign, verify and derive', () => {
  check('a.js', [
    'const EC = require(\'elliptic\').ec;',
    'const ec = new EC(\'secp256k1\');',
    'const key = ec.keyFromPrivate(priv, \'hex\');',
    'const sig = key.sign(hash);',
    'ec.keyFromPublic(pub, \'hex\').verify(hash, sig);',
    'const shared = key.derive(other.getPublic());',
  ], [
    '4 ecdsa identity', '5 ecdsa identity', '6 ecdh confidentiality',
  ]);
});
test('elliptic: elliptic without a curve, or a curve without elliptic, is nothing', () => {
  check('b.js', [
    'const EC = require(\'elliptic\').ec; const k = obj.sign(x);',
    'const ec2 = new Other(\'foo\'); ec2.verify(x);',
  ], []);
});
test('elliptic: a curve object without the import', () => {
  check('c.js', [
    'const ec = new EC(\'p256\'); const k = ec.sign(x);',
  ], []);
});

// ── chains ────────────────────────────────────────────────────────────────────────────────────────────────────────
test('chains: ethers: signing, Keccak, SHA-256 and HMAC helpers', () => {
  check('a.js', [
    'import { ethers, keccak256, id } from \'ethers\';',
    'const w = ethers.Wallet.createRandom(); const sig = await w.signMessage(\'hi\');',
    'const h = ethers.keccak256(ethers.toUtf8Bytes(\'x\')); const s = ethers.sha256(b); const i = id(\'Transfer(address)\');',
    'const k = keccak256(b); const r = ethers.verifyMessage(m, sig); const hm = ethers.computeHmac(\'sha512\', key, data);',
    'const h2 = ethers.utils.keccak256(x); const t = await w.signTransaction(tx);',
  ], [
    '1 secp256k1 identity', '2 secp256k1 identity', '3 sha-256 integrity', '3 sha3 integrity',
    '4 secp256k1 identity', '4 sha3 integrity', '5 secp256k1 identity', '5 sha3 integrity',
  ]);
});
test('chains: web3 and viem', () => {
  check('b.js', [
    'const Web3 = require(\'web3\');',
    'const a = web3.utils.sha3(\'x\'); const b = web3.utils.soliditySha3(x);',
    'import { sha256, recoverAddress } from \'viem\';',
    'const d = sha256(\'0x00\'); const e = await recoverAddress({ hash, signature });',
  ], [
    '1 secp256k1 identity', '2 sha3 integrity', '3 secp256k1 identity', '4 secp256k1 identity',
    '4 sha-256 integrity',
  ]);
});
test('chains: chain helpers without a chain library are nothing', () => {
  check('c.js', [
    'const h = keccak256(x); const s = await wallet.signMessage(\'x\'); const i = ethers.id(\'x\');',
  ], []);
});
test('chains: a bare helper not imported from the chain library is nothing', () => {
  check('d.js', [
    'import { ethers } from \'ethers\'; const k = keccak256(x); const r = recoverAddress(x); const q = foo.id(1);',
  ], [
    '1 secp256k1 identity',
  ]);
});
test('chains: bitcoinjs, ecpair and bip32', () => {
  check('e.js', [
    'const bitcoin = require(\'bitcoinjs-lib\');',
    'const a = bitcoin.crypto.sha256(b); const b2 = bitcoin.crypto.hash256(b); const t = bitcoin.crypto.taggedHash(\'TapLeaf\', b);',
    'const c = bitcoin.crypto.sha1(b);',
    'const { ECPairFactory } = require(\'ecpair\'); const ECPair = ECPairFactory(ecc);',
    'const kp = ECPair.fromWIF(w); psbt.signInput(0, kp);',
    'const node = bip32.fromSeed(seed);',
  ], [
    '1 secp256k1 identity', '2 sha-256 integrity', '3 sha1 integrity', '4 secp256k1 identity',
    '5 secp256k1 identity', '6 secp256k1 identity',
  ]);
});
test('chains: bitcoin helpers without the libraries are nothing', () => {
  check('f.js', [
    'const kp = ECPair.fromWIF(w); psbt.signInput(0, kp); const x = btc.crypto.sha256(b);',
  ], []);
});

// ── ssh ───────────────────────────────────────────────────────────────────────────────────────────────────────────
test('ssh: ssh2 algorithm names, host key hash', () => {
  check('a.js', [
    'const { Client } = require(\'ssh2\');',
    'const algorithms = {',
    '  kex: [\'curve25519-sha256@libssh.org\', \'ecdh-sha2-nistp521\', \'diffie-hellman-group-exchange-sha256\', \'sntrup761x25519-sha512@openssh.com\', \'mlkem768x25519-sha256\'],',
    '  cipher: [\'aes256-gcm@openssh.com\', \'aes192-ctr\', \'chacha20-poly1305@openssh.com\', \'arcfour256\', \'3des-cbc\'],',
    '  serverHostKey: [\'sk-ssh-ed25519@openssh.com\', \'rsa-sha2-512\', \'ecdsa-sha2-nistp256\', \'ssh-dss\', \'ssh-ed448\'],',
    '  hmac: [\'hmac-sha2-512-etm@openssh.com\', \'hmac-sha2-256\', \'hmac-sha1\', \'hmac-md5-96\'],',
    '};',
    'conn.connect({ host, hostHash: \'md5\' });',
  ], [
    '3 dh confidentiality', '3 ml-kem confidentiality', '3 p-521 confidentiality', '3 x25519 confidentiality',
    '4 3des confidentiality', '4 aes-192 confidentiality', '4 aes-256 confidentiality',
    '4 chacha20-poly1305 confidentiality', '4 rc4 confidentiality', '5 dsa identity', '5 ed448 identity',
    '5 p-256 identity', '5 ssh-ecdsa identity', '5 ssh-ed25519 identity', '5 ssh-rsa identity',
    '6 hmac-md5 integrity', '6 hmac-sha1 integrity', '6 hmac-sha256 integrity', '6 hmac-sha512 integrity',
    '8 md5 integrity',
  ]);
});
test('ssh: SSH names without an SSH library are nothing', () => {
  check('b.js', [
    'export const LABELS = [\'aes256-ctr\', \'ssh-ed25519\', \'hmac-sha1\']; const o = { hostHash: \'sha256\' };',
  ], []);
});

// ── bun ───────────────────────────────────────────────────────────────────────────────────────────────────────────
test('bun: password hashing, CryptoHasher and its static hash, and the hash classes', () => {
  check('a.ts', [
    'const a = await Bun.password.hash(pw);',
    'const b = await Bun.password.hash(pw, { algorithm: \'bcrypt\', cost: 10 }); const c = Bun.password.verifySync(pw, h, \'bcrypt\');',
    'const d = new Bun.CryptoHasher(\'sha256\'); const e = new Bun.CryptoHasher(\'sha512\', key); const f = new Bun.CryptoHasher(algo);',
    'const g = new Bun.CryptoHasher(\'blake2b256\'); const g2 = Bun.CryptoHasher.hash(\'sha1\', \'x\'); const g3 = Bun.CryptoHasher.hash(x, \'y\');',
    'const h = Bun.MD5.hash(\'x\'); const i = Bun.SHA512_256.hash(\'x\'); const j = Bun.SHA1.hash(\'x\'); const k = Bun.sha(\'x\');',
  ], [
    '1 argon2 identity', '2 bcrypt identity', '3 hmac-sha512 integrity', '3 sha-256 integrity', '4 blake2 integrity',
    '4 sha1 integrity', '5 md5 integrity', '5 sha-512 integrity', '5 sha1 integrity',
  ]);
});

// ── sjcl ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test('sjcl: password encryption, hashes, HMAC, ECC and AES', () => {
  check('a.js', [
    'const a = sjcl.encrypt(\'pw\', \'data\'); const b = sjcl.encrypt(\'pw\', \'data\', { ks: 256, mode: \'gcm\' });',
    'const c = sjcl.hash.sha256.hash(\'x\'); const d = sjcl.hash.sha1.hash(\'x\');',
    'const e = new sjcl.misc.hmac(key); const f = new sjcl.misc.hmac(key, sjcl.hash.sha1); const g = new sjcl.misc.hmac(key, sjcl.hash.sha512);',
    'const h = sjcl.ecc.ecdsa.generateKeys(256); const i = sjcl.ecc.elGamal.generateKeys(sjcl.ecc.curves.k256);',
    'const j = sjcl.ecc.ecdsa.generateKeys(sjcl.ecc.curves.c384); const l = new sjcl.cipher.aes(key);',
    'const k = sjcl.ecc.ecdsa.generateKeys();',
    'const k2 = sjcl.ecc.elGamal.generateKeys();',
  ], [
    '1 aes-128 confidentiality', '1 aes-256 confidentiality', '1 pbkdf2-sha256 confidentiality',
    '2 sha-256 integrity', '2 sha1 integrity', '3 hmac-sha1 integrity', '3 hmac-sha256 integrity',
    '3 hmac-sha512 integrity', '3 sha-512 integrity', '3 sha1 integrity', '4 p-256 identity',
    '4 secp256k1 confidentiality', '5 aes-unknown confidentiality', '5 p-384 identity', '6 ecdsa identity',
    '7 ecdh confidentiality',
  ]);
});

// ── small ─────────────────────────────────────────────────────────────────────────────────────────────────────────
test('small: node-rsa schemes, JSEncrypt, aes-js, asmCrypto and PASETO', () => {
  check('a.js', [
    'const NodeRSA = require(\'node-rsa\');',
    'key.setOptions({ encryptionScheme: \'pkcs1\' }); key.setOptions({ encryptionScheme: \'pkcs1_oaep\' }); key.setOptions({ signingScheme: \'pss-sha256\' });',
    'const j = new JSEncrypt();',
    'const aesjs = require(\'aes-js\'); const k2 = new Uint8Array(32);',
    'const c = new aesjs.ModeOfOperation.ctr(k2); const d = new aesjs.ModeOfOperation.cbc(unknownKey, iv);',
    'const a = asmCrypto.AES_GCM.encrypt(d, k, iv); const b = asmCrypto.SHA256.hex(\'x\'); const h = asmCrypto.HMAC_SHA1.hex(m, k);',
    'const d2 = asmCrypto.PBKDF2_HMAC_SHA1.bytes(p, s, 1, 32); const e = asmCrypto.PBKDF2_HMAC_SHA512.bytes(p, s, 1, 32);',
    'const f = asmCrypto.RSA_OAEP_SHA256.encrypt(d, k); const g = asmCrypto.RSA_PSS_SHA256.sign(d, k); const i = asmCrypto.RSA_PKCS1_v1_5_SHA256.sign(d, k);',
    'const { V1, V2, V3, V4 } = require(\'paseto\');',
    'await V4.sign(p, k);',
    'await V3.sign(p, k);',
    'await V1.sign(p, k);',
    'await V2.encrypt(p, k);',
    'await V3.encrypt(p, k);',
    'await V1.decrypt(t, k);',
  ], [
    '1 rsa identity', '2 rsa-oaep confidentiality', '2 rsa-pkcs1 confidentiality', '2 rsa-pss identity',
    '3 rsa-pkcs1 confidentiality', '4 aes-unknown confidentiality', '5 aes-256 confidentiality',
    '6 aes-unknown confidentiality', '6 hmac-sha1 integrity', '6 sha-256 integrity',
    '7 pbkdf2-sha1 confidentiality', '7 pbkdf2-sha256 confidentiality', '8 rsa-oaep confidentiality',
    '8 rsa-pkcs1 identity', '8 rsa-pss identity', '10 ed25519 identity', '11 p-384 identity', '12 rsa-pss identity',
    '13 chacha20-poly1305 confidentiality', '14 aes-256 confidentiality', '15 aes-256 confidentiality',
  ]);
});
test('small: node-rsa schemes, aes-js modes and PASETO without their libraries are nothing', () => {
  check('b.js', [
    'const o = { encryptionScheme: \'pkcs1\' };',
    'const c = new other.ModeOfOperation.ctr(k);',
    'await V4.sign(p, k);',
  ], []);
});
test('small: KMS key specs and algorithms', () => {
  check('c.ts', [
    'import { KMSClient, SignCommand } from \'@aws-sdk/client-kms\';',
    'const a = { KeySpec: \'ECC_NIST_P384\' }; const b = { SigningAlgorithm: \'RSASSA_PSS_SHA_256\' }; const c = { EncryptionAlgorithm: \'SYMMETRIC_DEFAULT\' };',
    'const d = { EncryptionAlgorithm: \'RSAES_OAEP_SHA_1\' }; const e = { SigningAlgorithm: \'RSASSA_PKCS1_V1_5_SHA_256\' }; const f = { KeySpec: \'RSA_4096\' };',
    'const g = { KeySpec: \'ECC_SECG_P256K1\' }; const h = { MacAlgorithm: \'HMAC_SHA_256\' }; const i = { KeySpec: \'HMAC_512\' }; const j = { KeySpec: \'ML_DSA_65\' };',
    'const l = { algorithm: \'EC_SIGN_P256_SHA256\' }; const m = { algorithm: \'RSA_DECRYPT_OAEP_3072_SHA256\' }; const n = { algorithm: \'GOOGLE_SYMMETRIC_ENCRYPTION\' };',
    'const o = { algorithm: \'EC_SIGN_ED25519\' }; const p = { algorithm: \'PQ_SIGN_SLH_DSA_SHA2_128S\' }; const q = { algorithm: \'AES_128_GCM\' }; const r = { algorithm: \'HMAC_SHA1\' };',
    'const s = { algorithm: \'RSA_SIGN_PKCS1_2048_SHA256\' }; const u = { SigningAlgorithm: \'ECDSA_SHA_512\' }; const v = { KeySpec: \'HMAC_384\' };',
  ], [
    '2 aes-256 confidentiality', '2 p-384 identity', '2 rsa-pss identity', '3 rsa identity',
    '3 rsa-oaep confidentiality', '3 rsa-pkcs1 identity', '4 hmac-sha512 integrity', '4 ml-dsa identity',
    '4 secp256k1 identity', '5 aes-256 confidentiality', '5 p-256 identity', '5 rsa-oaep confidentiality',
    '6 aes-128 confidentiality', '6 ed25519 identity', '6 hmac-sha1 integrity', '6 slh-dsa identity',
    '7 hmac-sha384 integrity', '7 p-521 identity', '7 rsa-pkcs1 identity',
  ]);
});
test('small: KMS names without a KMS SDK are nothing', () => {
  check('d.ts', [
    'export const SPECS = [\'ECC_NIST_P384\', \'SYMMETRIC_DEFAULT\'];',
  ], []);
});

// ── certs ─────────────────────────────────────────────────────────────────────────────────────────────────────────
test('certs: certificates made in code', () => {
  check('a.js', [
    'const selfsigned = require(\'selfsigned\');',
    'const a = selfsigned.generate(attrs, { days: 365 });',
    'const b = selfsigned.generate(attrs, { keyType: \'ec\', curve: \'P-256\' });',
    'const c = await x509.X509CertificateGenerator.createSelfSigned({ serialNumber: \'01\' });',
    'const d = await x509.Pkcs10CertificateRequestGenerator.create({ name: \'CN=x\' });',
    'const e = await acme.crypto.createPrivateKey(); const f = await acme.crypto.createPrivateEcdsaKey(); const g = await acme.crypto.createCsr({ commonName });',
    'const pem = require(\'pem\'); pem.createCertificate({ days: 1 }, cb); pem.createCSR({}, cb); pem.createPrivateKey(2048, cb); pem.createPkcs12(k, c, \'pw\', cb);',
    'const { createCA, createCert } = require(\'mkcert\'); const ca = await createCA({}); const cert = await createCert({});',
    'import * as pkijs from \'pkijs\'; const pc = new pkijs.Certificate();',
  ], [
    '1 x509-classic identity', '2 rsa identity', '2 x509-classic identity', '3 ecdsa identity',
    '3 x509-classic identity', '4 x509-classic identity', '5 x509-classic identity', '6 ecdsa identity',
    '6 rsa identity', '6 x509-classic identity', '7 rsa identity', '7 x509-classic identity', '8 rsa identity',
    '8 x509-classic identity', '9 x509-classic identity',
  ]);
});
test('certs: the same names without their libraries are nothing', () => {
  check('b.js', [
    'other.createCertificate(); createCA(); new Certificate(); crypto.createPrivateKey(pem);',
  ], []);
});

// ── exec ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test('exec: commands run from code', () => {
  check('a.js', [
    'const { execSync, spawn } = require(\'child_process\');',
    'execSync(\'openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes\');',
    'execSync(`ssh-keygen -t ed25519 -f ${p} -N ""`);',
    'spawn(\'gpg\', [\'--batch\', \'--detach-sign\', file]);',
    'execSync(\'sha256sum dist/app.tar.gz\');',
    'await $`openssl enc -aes-256-cbc -pbkdf2 -in a -out b`;',
    'exec("openssl genpkey -algorithm ed25519 -out k.pem && openssl dgst -sha1 f");',
    'execFileSync(\'openssl\', [\'ecparam\', \'-name\', \'secp384r1\', \'-genkey\']);',
    'execSync(\'git checkout 0123456789abcdef0123456789abcdef01234567\');',
    'execSync(\'gpg -e -r bob file\'); exec(\'ls -la\');',
  ], [
    '2 rsa identity', '2 x509-classic identity', '3 ssh-ed25519 identity', '4 pgp identity', '5 sha-256 integrity',
    '6 aes-256 confidentiality', '6 pbkdf2-sha256 confidentiality', '7 ed25519 identity', '7 sha1 integrity',
    '8 p-384 identity', '9 git-sha1 integrity', '10 pgp confidentiality',
  ]);
});
test('exec: more command lines', () => {
  check('b.js', [
    'execSync(\'openssl genrsa -out k.pem 2048\'); execSync(\'openssl ecparam -name prime256v1 -genkey\');',
    'execSync(\'openssl genpkey -algorithm x25519\'); execSync(\'openssl genpkey -algorithm ed448\'); execSync(\'openssl genpkey -algorithm ML-DSA-65\');',
    'execSync(\'openssl genpkey -algorithm ML-KEM-768\'); execSync(\'openssl req -newkey ec -pkeyopt ec_paramgen_curve:secp521r1\');',
    'execSync(\'openssl ecparam -name secp256k1\'); execSync(\'md5sum f; shasum f; shasum -a 384 f; sha512sum f; b2sum f\');',
    'execSync(\'openssl dgst -md5 f\'); execSync(\'openssl enc -des3 -in a\'); execSync(\'openssl pkeyutl -encrypt -in a\');',
    'execSync(\'ssh-keygen -t rsa -b 4096\'); execSync(\'ssh-keygen -t ecdsa\'); execSync(\'ssh-keygen -t dsa\'); execSync(\'gpg --decrypt f\');',
    'execSync(\'openssl enc -rc4 -in a\'); execSync(\'openssl enc -chacha20 -in a\'); execSync(\'openssl enc -des-ede3-cbc -in a\'); execSync(\'openssl enc -bf -in a\');',
  ], [
    '1 p-256 identity', '1 rsa identity', '2 ed448 identity', '2 ml-dsa identity', '2 x25519 confidentiality',
    '3 ml-kem confidentiality', '3 p-521 identity', '3 x509-classic identity', '4 blake2 integrity',
    '4 md5 integrity', '4 secp256k1 identity', '4 sha-384 integrity', '4 sha-512 integrity', '4 sha1 integrity',
    '5 3des confidentiality', '5 md5 integrity', '5 rsa confidentiality', '6 dsa identity', '6 pgp confidentiality',
    '6 ssh-ecdsa identity', '6 ssh-rsa identity', '7 3des confidentiality', '7 chacha20-poly1305 confidentiality',
    '7 rc4 confidentiality',
  ]);
});

// ── pins ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test('pins: content pinned by a git commit, and git object ids', () => {
  check('a.js', [
    'const u = \'https://raw.githubusercontent.com/org/repo/0123456789abcdef0123456789abcdef01234567/install.sh\';',
    'import x from \'https://cdn.jsdelivr.net/gh/user/lib@89abcdef0123456789abcdef0123456789abcdef/dist/x.js\';',
    'const v = `curl -L https://github.com/o/r/archive/fedcba9876543210fedcba9876543210fedcba98.tar.gz`;',
    'const g = \'https://gitlab.com/g/p/-/raw/0123456789abcdef0123456789abcdef01234567/f\';',
    'const w = \'https://raw.githubusercontent.com/org/repo/main/install.sh\';',
    'const link = \'https://github.com/o/r/commit/0123456789abcdef0123456789abcdef01234567\';',
    'const oid = crypto.createHash(\'sha1\').update(`blob ${buf.length}\\0`).update(buf).digest(\'hex\');',
    'const t = \'tree \' + entries;',
  ], [
    '1 git-sha1 integrity', '2 git-sha1 integrity', '3 git-sha1 integrity', '4 git-sha1 integrity',
    '7 git-sha1 integrity', '7 sha1 integrity', '8 git-sha1 integrity',
  ]);
});
test('pins: subresource integrity set from code', () => {
  check('b.js', [
    's.setAttribute(\'integrity\', \'sha384-abc\');',
    'fetch(u, { integrity: \'sha256-abc\' });',
    'new SubresourceIntegrityPlugin({ hashFuncNames: [\'sha256\', \'sha512\'] });',
    'const x = { integrity: \'md5-abc\' };',
  ], [
    '1 sri-sha384 integrity', '2 sri-sha256 integrity', '3 sri-sha256 integrity', '3 sri-sha512 integrity',
  ]);
});
test('pins: Content-Security-Policy hashes set from code', () => {
  check('c.js', [
    'app.use(helmet({ contentSecurityPolicy: { directives: { scriptSrc: ["\'self\'", "\'sha256-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef=\'"] } } }));',
    'res.setHeader(\'Content-Security-Policy\', "script-src \'self\' \'sha384-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef\'");',
    'const label = "\'sha256-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\'";',
  ], [
    '1 sri-sha256 integrity', '2 sri-sha384 integrity',
  ]);
});
test('pins: a page pins its inline scripts in its CSP meta tag', () => {
  check('d.html', [
    '<head><meta http-equiv="Content-Security-Policy" content="script-src \'self\' \'sha256-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef=\' \'sha512-xyz\'">',
    '<meta name="description" content="we use \'sha256-abc\' hashes"></head>',
  ], [
    '1 sri-sha256 integrity', '1 sri-sha512 integrity',
  ]);
});

// ── more ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test('more: Keygrip: SHA-1 by default', () => {
  check('a.js', [
    'const Keygrip = require(\'keygrip\');',
    'const a = Keygrip([\'k1\']); const b = new Keygrip(keys, \'sha256\'); const c = new Keygrip(keys, \'sha224\');',
  ], [
    '2 hmac-sha1 integrity', '2 hmac-sha256 integrity',
  ]);
});
test('more: Keygrip without the package is nothing', () => {
  check('b.js', [
    'const a = new Keygrip([\'k1\']);',
  ], []);
});
test('more: jsSHA', () => {
  check('c.js', [
    'import jsSHA from \'jssha\';',
    'const s = new jsSHA(\'SHA-1\', \'HEX\'); s.setHMACKey(key, \'HEX\'); const h = s.getHMAC(\'HEX\');',
    'const t = new jsSHA(\'SHA3-256\', \'TEXT\');',
  ], [
    '2 hmac-sha1 integrity', '3 sha3 integrity',
  ]);
});
test('more: jsSHA as a global, and another class given the same names', () => {
  check('d.js', [
    'const s = new jsSHA(\'SHA-512\', \'TEXT\'); const u = new Other(\'SHA-1\'); const v = new jsSHA(\'SHA-224\', \'TEXT\');',
  ], [
    '1 sha-512 integrity',
  ]);
});
test('more: hash.js, sha.js, create-hash and create-hmac', () => {
  check('e.js', [
    'const hash = require(\'hash.js\');',
    'const a = hash.sha256().update(\'abc\').digest(\'hex\'); const b = hash.sha1(); const c = hash.hmac(hash.sha512, key); const d = hash.ripemd160();',
    'const shajs = require(\'sha.js\'); const e = shajs(\'sha256\').update(\'x\');',
    'const f = require(\'create-hash\')(\'md5\');',
    'const createHmac = require(\'create-hmac\'); const g = createHmac(\'sha1\', key); const h = createHmac(\'whirlpool\', key);',
    'const i = other(\'sha1\'); const j = require(\'sha.js\')(\'sha512\');',
  ], [
    '2 hmac-sha512 integrity', '2 sha-256 integrity', '2 sha1 integrity', '3 sha-256 integrity', '4 md5 integrity',
    '5 hmac-sha1 integrity', '6 sha-512 integrity',
  ]);
});
test('more: hash classes made with new', () => {
  check('f.ts', [
    'import { Sha256 } from \'@aws-crypto/sha256-js\';',
    'const h = new Sha256();',
    'const mac = new Sha256(secret);',
    'import { Md5 } from \'https://deno.land/std@0.100.0/hash/md5.ts\'; const m = new Md5();',
    'import { Keccak256, Sha3_512 } from \'./hashes\'; const k = new Keccak256(); const s3 = new Sha3_512();',
    'const n = new Sha1();',
  ], [
    '2 sha-256 integrity', '3 hmac-sha256 integrity', '3 sha-256 integrity', '4 md5 integrity', '5 sha3 integrity',
  ]);
});
test('more: DigestStream, CryptoHasher.hash and Expo', () => {
  check('g.ts', [
    'const ds = new crypto.DigestStream(\'SHA-256\'); const d2 = new DigestStream({ name: \'MD5\' }); const d3 = new crypto.DigestStream(algo);',
    'import * as Crypto from \'expo-crypto\';',
    'const e = await Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, \'x\'); const f = Crypto.CryptoDigestAlgorithm.MD4;',
  ], [
    '1 md5 integrity', '1 sha-256 integrity', '3 sha-256 integrity',
  ]);
});
test('more: Expo names without Expo are nothing', () => {
  check('h.ts', [
    'const options = [CryptoDigestAlgorithm.SHA1];',
  ], []);
});
test('more: @noble/ciphers AES modes with the key size they show', () => {
  check('i.ts', [
    'import { gcm, cbc } from \'@noble/ciphers/aes.js\';',
    'import { randomBytes } from \'@noble/ciphers/webcrypto\';',
    'const key = randomBytes(32); const aesg = gcm(key, nonce);',
    'const k16 = hexToBytes(\'000102030405060708090a0b0c0d0e0f\'); const c = cbc(k16, iv);',
    'const k24 = Buffer.from(\'000102030405060708090a0b0c0d0e0f1011121314151617\', \'hex\'); const u = gcm(k24, n); const v = gcm(otherKey, n);',
  ], [
    '1 aes-unknown confidentiality', '3 aes-256 confidentiality', '4 aes-128 confidentiality',
    '5 aes-192 confidentiality',   ]);
});
test('more: HPKE suites', () => {
  check('j.ts', [
    'import { CipherSuite, KemId, KdfId, AeadId } from \'hpke-js\';',
    'const suite = new CipherSuite({ kem: KemId.DhkemX25519HkdfSha256, kdf: KdfId.HkdfSha256, aead: AeadId.Aes128Gcm });',
    'import { DhkemP256HkdfSha256, HkdfSha384, Aes256Gcm } from \'@hpke/core\';',
    'const s2 = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha384(), aead: new Aes256Gcm() });',
    'const s3 = new CipherSuite({ kem: KemId.DhkemX448HkdfSha512, aead: AeadId.Chacha20Poly1305 }); const s4 = new CipherSuite({ kem: KemId.DhkemP384HkdfSha384 });',
    'const s5 = new CipherSuite({ kem: KemId.DhkemP521HkdfSha512, aead: AeadId.ExportOnly }); const s6 = new XWing(); const s7 = new MlKem768();',
  ], [
    '2 aes-128 confidentiality', '2 hkdf-sha256 confidentiality', '2 x25519 confidentiality',
    '4 aes-256 confidentiality', '4 hkdf-sha256 confidentiality', '4 p-256 confidentiality',
    '5 chacha20-poly1305 confidentiality', '5 p-384 confidentiality', '5 x448 confidentiality',
    '6 ml-kem confidentiality', '6 p-521 confidentiality', '6 x25519 confidentiality',
  ]);
});
test('more: HPKE names without HPKE are nothing', () => {
  check('k.ts', [
    'const s = { kem: KemId.DhkemX25519HkdfSha256 };',
  ], []);
});
test('more: XML signature URIs and SAML', () => {
  check('l.js', [
    'const SignedXml = require(\'xml-crypto\').SignedXml;',
    'sig.signatureAlgorithm = \'http://www.w3.org/2000/09/xmldsig#rsa-sha1\';',
    'sig.addReference({ digestAlgorithm: \'http://www.w3.org/2001/04/xmlenc#sha256\' });',
    'const e = \'http://www.w3.org/2001/04/xmlenc#aes256-cbc\'; const k = \'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\';',
    'const z = \'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384\'; const tdes = \'http://www.w3.org/2001/04/xmlenc#tripledes-cbc\';',
    'const p = \'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1\'; const h = \'http://www.w3.org/2000/09/xmldsig#hmac-sha1\'; const d = \'http://www.w3.org/2000/09/xmldsig#dsa-sha1\';',
    'const kw = \'http://www.w3.org/2001/04/xmlenc#kw-aes128\'; const r15 = \'http://www.w3.org/2001/04/xmlenc#rsa-1_5\'; const m5 = \'http://www.w3.org/2001/04/xmldsig-more#md5\';',
    'const { Strategy } = require(\'@node-saml/passport-saml\');',
    'new Strategy({ signatureAlgorithm: \'sha1\', digestAlgorithm: \'sha256\' });',
  ], [
    '2 rsa-pkcs1 identity', '3 sha-256 integrity', '4 aes-256 confidentiality', '4 rsa-oaep confidentiality',
    '5 3des confidentiality', '5 ecdsa identity', '6 dsa identity', '6 hmac-sha1 integrity', '6 rsa-pss identity',
    '7 aes-128 confidentiality', '7 md5 integrity', '7 rsa-pkcs1 confidentiality', '9 rsa-pkcs1 identity',
    '9 sha-256 integrity',
  ]);
});
test('more: an XML signature URI set as an algorithm counts without a library; in a label it does not', () => {
  check('n.js', [
    'const sig = { signatureAlgorithm: \'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\' }; o.digestAlgorithm = \'http://www.w3.org/2000/09/xmldsig#sha1\';',
    'export const LABELS = { \'http://www.w3.org/2000/09/xmldsig#rsa-sha1\': \'RSA-SHA1 (legacy)\' };',
  ], [
    '1 rsa-pkcs1 identity', '1 sha1 integrity',
  ]);
});
test('more: SAML names without SAML are nothing', () => {
  check('m.js', [
    'const o = { signatureAlgorithm: \'sha1\', digestAlgorithm: \'sha256\' };',
  ], []);
});

// ── manifest ──────────────────────────────────────────────────────────────────────────────────────────────────────
test('manifest: single-purpose dependencies, commit pins and scripts', () => {
  check('package.json', [
    '{',
    '  "name": "x",',
    '  "keywords": ["bcrypt", "md5"],',
    '  "dependencies": {',
    '    "bcryptjs": "^2.4.3",',
    '    "tweetnacl": "^1.0.3",',
    '    "js-sha3": "^0.9.0",',
    '    "my-fork": "github:me/fork#0123456789abcdef0123456789abcdef01234567"',
    '  },',
    '  "devDependencies": { "@noble/ed25519": "^2", "md5.js": "1" },',
    '  "peerDependencies": { "argon2": "*" },',
    '  "optionalDependencies": { "node-rsa": "1" },',
    '  "overrides": { "x": { "bcrypt": "5" } },',
    '  "scripts": {',
    '    "certs": "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout k.pem -out c.pem",',
    '    "sum": "md5sum dist/*", "build": "vite build"',
    '  }',
    '}',
  ], [
    '5 bcrypt identity', '7 sha3 integrity', '8 git-sha1 integrity', '10 ed25519 identity', '10 md5 integrity',
    '11 argon2 identity', '12 rsa identity', '15 p-256 identity', '15 x509-classic identity', '16 md5 integrity',
  ]);
});
test('manifest: a package.json in a folder; config and other fields are not dependencies', () => {
  check('sub/package.json', [
    '{ "config": { "bcrypt": "yes", "cmd": "openssl req -x509" }, "x": "y#0123456789abcdef0123456789abcdef01234567", "crypto": "createHash(\'md5\')" }',
  ], []);
});

// ── reading ───────────────────────────────────────────────────────────────────────────────────────────────────────
test('reading: a call quoted in a string, a template or a comment is not a call', () => {
  check('a.js', [
    'const help = "call crypto.createHmac(ALG, key) or sign(null, data, key)"; const ALG = \'sha1\';',
    'const it = \'it\\\'s crypto.createHmac(ALG, k)\'; crypto.createHmac(ALG, k);',
    'const t = `doc: crypto.createHmac(ALG, k)',
    'and crypto.createCipheriv(ALG, k, iv) on the next line`;',
    '// crypto.createHmac(ALG, k)',
    'const s = `id: ${crypto.createHash(H).update(x).digest(\'hex\')}`; const H = \'md5\';',
    'const re = /[\'`]/g; const a = crypto.createHash(Z); const Z = \'sha384\';',
    'const q = s.replace(/"/g, \'\'); crypto.createHmac(Z, k);',
  ], [
    '2 hmac-sha1 integrity', '6 md5 integrity', '7 sha-384 integrity', '8 hmac-sha384 integrity',
  ]);
});
test('reading: templates nest, and braces inside them are counted', () => {
  check('b.js', [
    'const H = \'sha512\'; const x = `a ${ `b ${ {k: 1}.k } c` } d ${ crypto.createHash(H) } e`;',
    'const y = `crypto.createHash(H) ${ obj } crypto.createHash(H)`;',
    'const z = `\\` crypto.createHash(H) \\${ crypto.createHash(H) }`; crypto.createHmac(H, k);',
  ], [
    '1 sha-512 integrity', '3 hmac-sha512 integrity',
  ]);
});
test('reading: a regular expression literal is stepped over, division is not one', () => {
  check('c.js', [
    'const r = /[/\'"`]/; const r2 = /\\/\'/; crypto.createHash(A); const A = \'md5\';',
    'const half = total / 2; crypto.createHmac(A, k); const q = n / \'x\'; crypto.createHmac(A, j);',
    'const r3 = x.match(/a/) ? /\'/ : 1; crypto.createHash(A);',
  ], [
    '1 md5 integrity', '2 hmac-md5 integrity', '3 md5 integrity',
  ]);
});
test('reading: a template never closed runs to the end of the file', () => {
  check('d.js', [
    'const A = \'md5\'; crypto.createHash(A); const t = `',
    'crypto.createHash(A)',
    'crypto.createHmac(A, k)',
  ], [
    '1 md5 integrity',
  ]);
});
test('reading: a quote never closed ends at its line', () => {
  check('e.js', [
    'const A = \'md5\'; const s = \'crypto.createHash(A)',
    'crypto.createHmac(A, k);',
  ], [
    '2 hmac-md5 integrity',
  ]);
});
test('reading: declarations are not calls: TypeScript signatures, methods and functions', () => {
  check('f.ts', [
    'interface Provider {',
    '  createHash(alg: \'sha1\' | \'md5\'): Hasher;',
    '  pbkdf2(password: string, salt?: string): Buffer;',
    '  generateKeyPair(...opts: string[]): void;',
    '}',
    'class Fake {',
    '  createHmac(algo) { return algo; }',
    '  async scryptAsync(pw): Promise<string> { return pw; }',
    '}',
    'function createHmac(alg, key) { return alg + key; }',
    'const x = ok ? crypto.createHash(\'md5\') : fallback;',
    'const y = crypto.createHmac(ALG, k); const ALG = \'sha1\';',
    'if (crypto.createHash(ALG)) { run(); }',
  ], [
    '11 md5 integrity', '12 hmac-sha1 integrity', '13 sha1 integrity',
  ]);
});
test('reading: an HTML page reads its scripts only, and not those that hold data', () => {
  check('p.html', [
    '<html><body><p>We use crypto.createHash(algo) and new window.RTCPeerConnection().</p>',
    '<script type="module">const pc = new window.RTCPeerConnection({}); const ALG = \'md5\'; crypto.createHash(ALG);</script>',
    '<script type="application/json">{"alg": "RS256", "code": "crypto.createHash(ALG)"}</script>',
    '<script type=\'importmap\'>{ "imports": { "x": "./x.js" } }</script>',
    '<script type="text/x-template">new window.RTCPeerConnection()</script>',
    '<script type="text/babel">new window.RTCPeerConnection()</script>',
    '<p>new window.RTCPeerConnection()</p>',
    '<script>new window.RTCPeerConnection()',
  ], [
    '2 dtls-webrtc confidentiality', '2 md5 integrity', '6 dtls-webrtc confidentiality',
    '8 dtls-webrtc confidentiality',
  ]);
});
test('reading: a page without scripts shows nothing', () => {
  check('p.htm', [
    '<p>crypto.createHash(ALG) new window.RTCPeerConnection() const ALG = \'md5\';</p>',
  ], []);
});
test('reading: Vue and Svelte components read their script blocks only', () => {
  check('c.vue', [
    '<template>',
    '  <p>crypto.createHmac(ALG, k) and new window.RTCPeerConnection()</p>',
    '</template>',
    '<script setup lang="ts">',
    'import { createHash } from \'node:crypto\';',
    'const ALG = \'sha1\'; const h = createHash(ALG);',
    '</script>',
  ], [
    '6 sha1 integrity',
  ]);
});
test('reading: Svelte markup is not code', () => {
  check('c.svelte', [
    '<script>',
    '  const pc = new window.RTCPeerConnection();',
    '</script>',
    '<p>new window.RTCPeerConnection() inside markup</p>',
  ], [
    '2 dtls-webrtc confidentiality',
  ]);
});
test('reading: a JSON file other than package.json is not code', () => {
  check('tsconfig.json', [
    '{ "dependencies": { "bcrypt": "5" }, "x": "new window.RTCPeerConnection()" }',
  ], []);
});

// ── decoys ────────────────────────────────────────────────────────────────────────────────────────────────────────
test('decoys: names in labels, enums, types, logs, variables and docs', () => {
  check('decoy.ts', [
    '// labels for the settings page: we use createHmac(ALGO) with sha256',
    'export const HASHES = [{ value: \'sha1\', label: \'SHA-1 (legacy)\' }, { value: \'sha256\', label: \'SHA-256\' }];',
    'export const CIPHERS = [\'aes-128-cbc\', \'aes-256-gcm\', \'des-ede3-cbc\'];',
    'export enum Alg { RS256 = \'RS256\', ES256 = \'ES256\' }',
    'const help = `Run: openssl req -x509 -newkey rsa:2048 or ssh-keygen -t ed25519`;',
    'export type JwtAlg = \'HS256\' | \'RS256\';',
    'console.log(\'createHash(\\\'md5\\\') is deprecated\');',
    'const md5Hash = props.md5Hash; const sha1 = row.sha1; const rsaKey = form.rsaKey;',
    'export function describe(alg) { return alg === \'ed25519\' ? \'Edwards\' : \'other\'; }',
    'export const LABELS = { algorithm: \'RSA-OAEP\', hash: \'SHA-1\', alg: \'RS256\', minVersion: \'2.1.0\', kty: \'RSA\' };',
    'const tip = \'call sign(null, data, key) or ed25519.sign(msg, sk) or crypto.createHmac(algo)\';',
    'export const curves = [\'P-256\', \'secp256k1\']; const md5 = \'checksum\'; const sha256Label = \'SHA-256 digest\';',
    'function sign(x) { return x; } sign(1); hash(2); box(3); expand(rows); id(4);',
    'export const KEY_TYPE_LABELS = { ed25519: \'Ed25519 (recommended)\', rsa: \'RSA (legacy)\' };',
  ], []);
});
test('decoys: a component that explains its cryptography in words', () => {
  check('Page.jsx', [
    'export default function Page() {',
    '  return (<section>',
    '    <h2>How we protect your data</h2>',
    '    <p>Files are encrypted with AES-256-GCM; keys are wrapped with RSA-OAEP and signatures use Ed25519.</p>',
    '    <p>We don\'t use MD5 or SHA-1 anywhere. Our TLS uses X25519MLKEM768.</p>',
    '  </section>);',
    '}',
  ], []);
});
test('decoys: test names and fixtures that mention algorithms', () => {
  check('policy.test.ts', [
    'import { describe, it, expect } from \'vitest\';',
    'import { isAllowed } from \'../src/policy\';',
    'describe(\'crypto policy\', () => {',
    '  it(\'rejects RS256 tokens signed with sha1\', () => { expect(isAllowed({ alg: \'RS256\', hash: \'sha1\' })).toBe(false); });',
    '  it(\'accepts ES256\', () => expect(isAllowed({ alg: \'ES256\' })).toBe(true));',
    '});',
  ], []);
});
test('decoys: a settings module with algorithm names as values', () => {
  check('settings.js', [
    'module.exports = {',
    '  ui: { title: \'Security\', subtitle: \'We use TLS 1.3 with X25519\' },',
    '  docs: { cipher: \'AES-256-GCM\', kdf: \'Argon2id\', hash: \'BLAKE3\' },',
    '  minVersion: \'1.2.0\', ciphers: [\'aes\', \'chacha\'], algorithms: [\'none\'],',
    '};',
  ], []);
});
test('decoys: a documentation snippet in a template literal', () => {
  check('docs.js', [
    'export const SNIPPET = `',
    'import jwt from \'jsonwebtoken\';',
    'const algorithm = \'aes-128-cbc\'; const cipher = crypto.createCipheriv(algorithm, key, iv);',
    'const t = jwt.sign(payload, secret); new window.RTCPeerConnection();',
    '`;',
  ], []);
});
test('decoys: imports and contexts quoted in a doc string give no context', () => {
  check('docs2.js', [
    'export const SNIPPET = `',
    'import { Client } from \'ssh2\'; import * as jose from \'jose\'; import crypto from \'node-forge\';',
    'const k = forge.pki.rsa.generateKeyPair(2048); const s = crypto.subtle; https.createServer(o);',
    '`;',
    'export const LABELS = { kex: [\'curve25519-sha256\'], alg: \'RS256\', minVersion: \'TLSv1.2\' };',
    'const AL = \'HMAC\'; const n = { name: AL, hash: \'SHA-512\' }; const d = md.sha1.create(); const t = \'use crypto.subtle\';',
  ], []);
});
test('decoys: the same contexts in code do count', () => {
  check('live.js', [
    'const nf = require(\'node-forge\'); const k = nf.pki.rsa.generateKeyPair(2048);',
    'import rs from \'jsrsasign\'; const a = { alg: \'SHA256withRSA\' };',
    'const s = window.crypto.subtle; const AL = \'HMAC\'; const n = { name: AL, hash: \'SHA-512\' };',
  ], [
    '1 rsa identity', '2 rsa-pkcs1 identity', '3 hmac-sha512 integrity',
  ]);
});
test('decoys: a type declaration file never runs', () => {
  check('types/x.d.ts', [
    'export declare function createHmac(alg: string): Hmac;',
    'export declare const ALG = \'sha1\'; createHmac(ALG);',
  ], []);
});

// ── the helpers the rules read with ───────────────────────────────────────────────────────────────────────────────
test('args and parts: the pieces of a call up to its closing bracket, and where that bracket is', () => {
  assert.deepEqual(W.args('f(a, b)', 2), { parts: ['a', 'b'], end: 6 });
  assert.deepEqual(W.args('f(a, [b, c], { d: 1, e }, g(h, i), "j, k", \'l)\', `m, ${n}`) tail', 2).parts, ['a', '[b, c]', '{ d: 1, e }', 'g(h, i)', '"j, k"', "'l)'", '`m, ${n}`']);
  assert.deepEqual(W.args('f(a, b', 2), { parts: ['a', 'b'], end: -1 }, 'no closing bracket: the pieces run to the end');
  assert.deepEqual(W.args('f()', 2), { parts: [''], end: 2 });
  assert.deepEqual(W.parts('x = a, b;\nc', 4, true), ['a', 'b'], 'an expression ends at a semicolon');
  assert.deepEqual(W.parts('x = a\nb', 4, true), ['a'], 'and at a line end');
  assert.deepEqual(W.parts('x = f(a;\nb), c', 4, true), ['f(a;\nb)', 'c'], 'but not inside brackets');
  assert.deepEqual(W.parts('f(a;\nb)', 2), ['a;\nb'], 'a call is not an expression');
  assert.deepEqual(W.parts('f(' + 'x'.repeat(3000), 2), ['x'.repeat(2000)], 'read at most 2,000 characters');
});

test('declared: a function being declared is not a call', () => {
  const at = (s, re) => { const m = re.exec(s); return W.declared(s, m.index, m); };
  assert.equal(at('createHash(alg: string): Hash;', /createHash\(/), true, 'a typed parameter');
  assert.equal(at('createHash(alg?: string): Hash;', /createHash\(/), true, 'an optional typed parameter');
  assert.equal(at('createHash(...a: string[]): Hash;', /createHash\(/), true, 'a typed rest parameter');
  assert.equal(at('createHash(algo) { return 1; }', /createHash\(/), true, 'a body');
  assert.equal(at('createHash(algo): Promise<Hash> { return 1; }', /createHash\(/), true, 'a return type, then a body');
  assert.equal(at("createHash('md5') ", /createHash\(/), false);
  assert.equal(at("x ? createHash('md5') : y;", /createHash\(/), false, 'a ternary is a call');
  assert.equal(at('if (createHash(a)) {', /createHash\(/), false, 'the body after another bracket is not this one');
  assert.equal(at('f(A::B)', /f\(/), false, 'a double colon is not a type');
  assert.equal(at('createHash', /createHash/), false, 'a match that does not end at a bracket');
  assert.equal(at('{ createHash(a', /createHash\(/), false, 'no closing bracket: the text before is not read as a body');
});

test('strings and mask: what is not code', () => {
  const show = (path, s) => { W.MEMO.path = path; const m = W.mask(s, path); return [...s].map((c, i) => (m[i] && c !== '\n' ? '#' : c)).join(''); };
  assert.equal(show('a.js', "a('x') + \"y\" + `z`"), "a('#') + \"#\" + `#`");
  assert.equal(show('a.js', "a('it\\'s') b"), "a('#####') b", 'an escaped quote does not close');
  assert.equal(show('a.js', "a('open\nb('x')"), "a('####\nb('#')", 'a quote ends at its line');
  assert.equal(show('a.js', '`a\nb` c'), '`#\n#` c', 'a template crosses lines');
  assert.equal(show('a.js', '`a ${ b } c`'), '`##${ b }##`', 'its ${…} is code');
  assert.equal(show('a.js', '`a ${ {k: 1}.k } c` d'), '`##${ {k: 1}.k }##` d', 'braces inside are counted');
  assert.equal(show('a.js', '`a ${ `b ${ c } d` } e` f'), '`##${ `##${ c }##` }##` f', 'templates nest');
  assert.equal(show('a.js', '`a \\` b \\${ c }` d'), '`##############` d', 'escapes in a template');
  assert.equal(show('a.js', "x = /['`]/; y('z')"), "x = /['`]/; y('#')", 'a regex literal is stepped over');
  assert.equal(show('a.js', "x = /[/']/; y('z')"), "x = /[/']/; y('#')", 'a slash inside a class does not close it');
  assert.equal(show('a.js', "x = /\\/'/; y('z')"), "x = /\\/'/; y('#')", 'nor an escaped slash');
  assert.equal(show('a.js', "x = a / 2; y = b / 'c'"), "x = a / 2; y = b / '#'", 'division is not a regex');
  assert.equal(show('a.js', "x = /a'b/; y('z')"), "x = /a'b/; y('#')", 'a regex runs to its closing slash');
  assert.equal(show('a.js', "if (a) { /'/.test(b) } y('z')"), "if (a) { /'/.test(b) } y('#')", 'a regex may open a block');
  assert.equal(show('a.js', '`a{b} $5` c'), '`#######` c', 'a brace or a dollar alone in a template is text');
  assert.equal(show('a.js', '`${/`/.test(a)}` b'), '`${/`/.test(a)}` b', 'a regex may open a ${…}');
  assert.equal(show('a.js', "a('x\\\ny') b"), "a('##\n#') b", 'an escaped line end continues a string');
  assert.equal(show('a.js', "s = 'unterminated"), "s = '############", 'a quote never closed runs to the end of the text');
  assert.equal(show('a.js', "x = /'\ny('z')"), "x = /'\ny('#')", 'a regex ends at its line');
  assert.equal(show('a.js', 'a `b\nc'), 'a `#\n#', 'a template never closed runs to the end');
  assert.equal(show('a.js', 'a `b ${ c'), 'a `##${ c', 'and its open ${…} is code');
  assert.equal(show('a.js', '{ a } `b` } c'), '{ a } `#` } c', 'a brace outside any template is code');
  const hide = (s) => '#'.repeat(s.length);
  assert.equal(show('p.html', "<p>a('x')</p><script>b('y')</script><i>c</i>"), hide("<p>a('x')</p>") + "<script>b('#')</script>" + hide('<i>c</i>'));
  assert.equal(show('p.htm', '<script type="application/json">a</script><script type=module>b</script>'), hide('<script type="application/json">a</script>') + '<script type=module>b</script>');
  assert.equal(show('c.vue', '<template>x</template><script setup lang="ts">y</script>'), hide('<template>x</template>') + '<script setup lang="##">y</script>', 'an attribute value is a string');
  assert.equal(show('c.svelte', '<p>x</p><script>y'), hide('<p>x</p>') + '<script>y', 'a script never closed runs to the end');
  assert.equal(show('p.html', '<script type="text/babel">a</script>'), '<script type="##########">a</script>', 'a script of a JS type is code');
  W.MEMO.path = '';
  assert.equal(W.code("a('x')", 0, 'p.json'), false, 'a JSON file is never code');
  assert.equal(W.code("a('x')", 0, 'a.js'), true);
  assert.equal(W.code("a('x')", 3, 'a.js'), false);
});

test('names held elsewhere: bound, valuesOf, passed and expand', () => {
  const t = "const C = 'md5'; const B = C; const A = B; let x = 1; const N = 256;\nconst o = { algorithm: 'sha1', k: [1, 'aes-128-gcm'] };";
  assert.deepEqual(W.bound(t, 'B'), ['C']);
  assert.deepEqual(W.bound(t, 'x'), ['1']);
  assert.deepEqual(W.valuesOf(t, "f('a', \"b\", `c`)"), ['a', 'b', 'c'], 'literals written in the expression');
  assert.deepEqual(W.valuesOf(t, 'N'), ['256'], 'a size');
  assert.deepEqual(W.valuesOf(t, 'C'), ['md5']);
  assert.deepEqual(W.valuesOf(t, 'B'), ['md5'], 'two names deep');
  assert.deepEqual(W.valuesOf(t, 'A'), [], 'and no further');
  assert.deepEqual(W.valuesOf(t, 'cfg.algorithm'), ['sha1'], 'a member path takes its last name');
  assert.deepEqual(W.valuesOf(t, 'o[k]'), ['sha1', 'aes-128-gcm'], 'every value of a map');
  assert.deepEqual(W.valuesOf(t, 'f()'), [], 'a call shows nothing');
  assert.deepEqual(W.valuesOf(t, ''), []);
  const u = "const T = 'sha1'; const T2 = T; const R = T;";
  assert.deepEqual(W.valuesOf(u, 'R'), ['sha1']);
  assert.deepEqual(W.valuesOf(u, 'T2'), ['sha1']);
  const w = "function h(d, alg) { return crypto.createHash(alg); }\nh(x, 'md5'); this.h(y, 'sha1'); h(z);\nconst k = (a, b = 'x') => a; k(1, 'sha1');";
  assert.deepEqual(W.passed(w, w.indexOf('crypto'), 'alg'), ['md5', 'sha1']);
  assert.deepEqual(W.passed(w, w.indexOf('crypto'), 'd'), []);
  assert.deepEqual(W.passed(w, w.indexOf('crypto'), 'nope'), []);
  assert.deepEqual(W.passed(w, w.indexOf('crypto'), 'f(x)'), []);
  assert.deepEqual(W.passed(w, w.indexOf('=> a') + 3, 'b'), ['sha1']);
  assert.equal(W.expand("const S = 192;", 'aes-${S}-cbc'), 'aes-192-cbc');
  assert.equal(W.expand('', 'aes-${S}-cbc'), 'aes-?-cbc');
});

test('package names: pkgOf and rootOf read a specifier as a package path', () => {
  assert.equal(W.pkgOf('npm:bcryptjs@2.4.3'), 'bcryptjs');
  assert.equal(W.pkgOf('node:crypto'), 'crypto');
  assert.equal(W.pkgOf('jsr:@std/crypto@1.0.0'), '@std/crypto');
  assert.equal(W.pkgOf('https://esm.sh/@noble/hashes@1.4.0/sha256.js'), '@noble/hashes/sha256');
  assert.equal(W.pkgOf('https://cdn.jsdelivr.net/npm/js-sha256@0.9.0/src/sha256.min.js'), 'js-sha256/src/sha256');
  assert.equal(W.pkgOf('https://deno.land/x/bcrypt@v0.4.1/mod.ts'), 'bcrypt/mod');
  assert.equal(W.pkgOf('Crypto-JS/SHA256.mjs'), 'crypto-js/sha256');
  assert.equal(W.pkgOf('hash.js'), 'hash.js', 'a package named with .js keeps its name');
  assert.equal(W.rootOf('@noble/curves/ed25519'), '@noble/curves');
  assert.equal(W.rootOf('md5/dist/x'), 'md5');
});

test('JOSE names, ciphers, keys, signers, curves, tables', () => {
  assert.deepEqual(W.jose('ES256K').map((h) => h[0]), ['jwt-es', 'secp256k1']);
  assert.deepEqual(W.jose('ECDH-ES+A256KW').map((h) => h[0]), ['ecdh', 'aes-256']);
  assert.deepEqual(W.jose('A128GCM'), [['aes-128', 'confidentiality', 'JOSE A128GCM']]);
  assert.deepEqual(W.jose('none'), []);
  assert.deepEqual(W.jose('RS1'), []);
  assert.equal(W.cipher('id-aes128-GCM'), 'aes-128');
  assert.equal(W.cipher('des-ede'), '3des');
  assert.equal(W.cipher('des-ede3-cbc'), '3des');
  assert.equal(W.cipher('des-cbc'), 'des');
  assert.deepEqual(W.keygen('ML-KEM-1024'), [['ml-kem', 'confidentiality']]);
  assert.deepEqual(W.keygen('ml-dsa-87'), [['ml-dsa', 'identity']]);
  assert.deepEqual(W.keygen('ec'), [['ecdsa', 'identity']]);
  assert.deepEqual(W.keygen('constructor'), [], 'an inherited name is not a table entry');
  assert.deepEqual(W.signer('RSA-SHA1', ''), [['rsa']]);
  assert.deepEqual(W.signer('ecdsa-with-SHA1', ''), [['ecdsa']]);
  assert.deepEqual(W.signer('DSA', ''), [['dsa']]);
  assert.deepEqual(W.signer('md5', "generateKeyPairSync('dsa')"), [['dsa']]);
  assert.deepEqual(W.signer('whirlpool', "generateKeyPairSync('rsa')"), []);
  assert.deepEqual(W.curveCall('secp256k1', 'getSharedSecret'), [['ecdh', 'confidentiality', 'secp256k1 getSharedSecret']]);
  assert.deepEqual(W.curveCall('secp256k1', 'utils'), [['secp256k1', 'identity', 'secp256k1 utils']]);
  assert.deepEqual(W.curveCall('schnorr', 'sign'), [['secp256k1', 'identity', 'schnorr sign']]);
  assert.deepEqual(W.curveCall('p256', 'ecdh'), [['p-256', 'confidentiality', 'p256 ecdh']]);
  assert.deepEqual(W.curveCall('ml_kem768_p256', 'encapsulate').map((h) => h[0] + ' ' + h[1]), ['ml-kem confidentiality', 'p-256 confidentiality']);
  assert.deepEqual(W.curveCall('xwing', 'keygen').map((h) => h[0]), ['ml-kem', 'x25519']);
  assert.deepEqual(W.curveCall('lodash', 'sign'), []);
  assert.deepEqual(W.byName(W.SSH, 'aes128-ctr', 'SSH '), [['aes-128', 'confidentiality', 'SSH aes128-ctr']]);
  assert.deepEqual(W.byName(W.XMLSEC, '#aes192-gcm', 'X '), [['aes-192', 'confidentiality', 'X #aes192-gcm']]);
  assert.deepEqual(W.csp("'sha256-a' 'sha256-b' 'sha384-c'"), [['sri-sha256', 'integrity', 'CSP hash source sha256'], ['sri-sha384', 'integrity', 'CSP hash source sha384']]);
  assert.deepEqual(W.csp(null), []);
  assert.equal(W.webAlg('SLH-DSA-SHAKE-256f')[0], 'slh-dsa');
  assert.equal(W.webAlg('nope'), null);
  assert.equal(W.hashOf('KECCAK-256'), 'sha3');
  assert.equal(W.esc('a.b(c)'), 'a\\.b\\(c\\)');
  assert.deepEqual(W.one(undefined), []);
  assert.deepEqual(W.lits("f('a', 12, 3, 45678, x1, 1.5, \"b\")"), ['a', '12', 'b']);
});

test('key sizes: bitsOf reads the bytes a key is made of', () => {
  const cases = { 'randomBytes(16)': '128', 'crypto.getRandomValues(new Uint8Array(32))': '256', 'Buffer.alloc(24)': '192',
    "Hex.parse('000102030405060708090a0b0c0d0e0f')": '128', "hexToBytes('000102030405060708090a0b0c0d0e0f1011121314151617')": '192',
    "Buffer.from('000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f', 'hex')": '256', "Utf8.parse('0123456789abcdef01234567')": '192',
    '{ keySize: 256 / 32 }': '256', "pbkdf2Sync(pw, salt, 1000, 16, 'sha256')": '128', 'other': null, "Buffer.from('000102030405060708090a0b0c0d0e0f')": null };
  for (const [e, want] of Object.entries(cases)) assert.equal(W.bitsOf('', e), want, e);
  assert.equal(W.bitsOf('const k = randomBytes(32);', 'k'), '256', 'what a name is bound to');
  assert.equal(W.bitsOf('const k = randomBytes(32);', 'f()'), null);
});

test('files: what reading a key or certificate file uses', () => {
  assert.deepEqual(W.files('', "'./a/server.key'", ''), [['private-key-file', 'confidentiality', 'private key file read from the repository']]);
  assert.deepEqual(W.files('', "'./a/x.pem'", 'key'), [['private-key-file', 'confidentiality', 'private key file read from the repository']]);
  assert.deepEqual(W.files('', "'./a/x.pem'", 'cert'), [['x509-classic', 'identity', 'certificate file']]);
  assert.deepEqual(W.files('', "'./a/x.pem'", ''), []);
  assert.deepEqual(W.files('', "'./a/public.key'", ''), [], 'a public key is not a private key');
  assert.deepEqual(W.files('', "'/srv/x.key'", 'key'), [], 'an absolute path is not the repository');
  assert.deepEqual(W.files('', 'process.env.KEY', 'key'), []);
  assert.deepEqual(W.files('', '`${process.env.HOME}/k.key`', 'key'), []);
  assert.deepEqual(W.files('', "'id_ed25519_sk'", ''), [['ssh-ed25519', 'identity', 'SSH key file']]);
  assert.deepEqual(W.files('', "'ca-bundle.pem'", ''), [['x509-classic', 'identity', 'certificate file']]);
});

test('commands: cmd reads what a command line uses', () => {
  assert.deepEqual(W.cmd('openssl dgst -sha256 f && shasum -a 256 g'), [['sha-256', 'integrity', 'command line']]);
  assert.deepEqual(W.cmd('openssl enc -aes128 -in f'), [['aes-128', 'confidentiality', 'openssl enc aes128']]);
  assert.deepEqual(W.cmd('ls -la'), []);
  assert.deepEqual(W.cmd(null), []);
});

test('one-time passwords: otp reads the configured hash, else SHA-1', () => {
  assert.deepEqual(W.otp('', 'v'), [['hmac-sha1', 'identity', 'v (one-time passwords)']]);
  assert.deepEqual(W.otp("algorithm: 'SHA-256'", 'v')[0][0], 'hmac-sha256');
  assert.deepEqual(W.otp('algorithm: OTP.Algorithm.sha512', 'v')[0][0], 'hmac-sha512');
  assert.deepEqual(W.otp('HashAlgorithms.SHA1', 'v')[0][0], 'hmac-sha1');
});

// ── reading many files ────────────────────────────────────────────────────────────────────────────────────────────
test('facts are worked out per text: a second file never reads what the first one showed', () => {
  assert.deepEqual(hits('a.js', "const s = 'crypto.createHmac(H, k); const H = \"md5\";';"), []);
  assert.deepEqual(hits('b.js', "crypto.createHmac(H, k); const H = 'md5';"), ['1 hmac-md5 integrity']);
  assert.deepEqual(hits('c.js', "import jwt from 'jsonwebtoken'; jwt.sign(p, s);"), ['1 jwt-hs identity']);
  assert.deepEqual(hits('d.js', 'jwt.sign(p, s);'), []);
  const text = '<p>new window.RTCPeerConnection()</p>';
  assert.deepEqual(hits('e.js', text), ['1 dtls-webrtc confidentiality'], 'the same text as code');
  assert.deepEqual(hits('e.html', text), [], 'and as a page');
  assert.deepEqual(hits('e.js', text), ['1 dtls-webrtc confidentiality'], 'and as code again');
  const ssh = "export const SNIPPET = `import { Client } from 'ssh2';`;\nexport const L = ['ssh-ed25519'];";
  assert.deepEqual(hits('f.js', ssh), []);
  assert.deepEqual(hits('f.html', '<script>' + ssh + '</script>'), []);
  assert.deepEqual(hits('g.html', "<script type=module>import { Client } from 'ssh2';</script><p>x</p><script>const L = ['ssh-ed25519'];</script>"), ['1 ssh-ed25519 identity']);
});

test('vias name the API or the algorithm, never the line', () => {
  assert.deepEqual(vias('a.js', "const A = 'md5'; crypto.createHash(A); crypto.createHash(f());"), ['createHash md5']);
  assert.deepEqual(vias('b.js', 'crypto.createHash(f());'), ['createHash (algorithm not shown)']);
  for (const [path, text] of FIXTURES) {
    for (const h of scanWith([MOD], path, text)) {
      assert.ok(h.primitive === 'unknown' || Object.hasOwn(P.PRIMITIVES, h.primitive), h.primitive);
      assert.ok(P.AXES.includes(h.axis), h.axis);
      assert.ok(h.via.length > 0 && h.via.length <= 80 && !/\n|[\w$]\(/.test(h.via), h.via);
    }
  }
});

test('every rule is total: on its own matches in every fixture it returns hits and never throws', () => {
  assert.ok(FIXTURES.length > 100);
  for (const [path, text] of FIXTURES) {
    const t = strip(text, kindOf(path));
    W.MEMO.path = path;
    for (const [re, fn] of MOD.RULES) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(t)) !== null) {
        const r = fn(m, t, m.index, path);
        assert.ok(Array.isArray(r));
        for (const h of r) assert.ok(Array.isArray(h) && h.length === 3 && typeof h[0] === 'string' && typeof h[2] === 'string', re.source);
      }
    }
  }
});

test('hostile input: anything at all gives an array, never a throw', () => {
  const odd = ['\u0000￿\ud800'.repeat(500), '('.repeat(5000), "'".repeat(5000), '`${'.repeat(3000), '<script>'.repeat(2000), '/'.repeat(5000), '\\'.repeat(5000), '{'.repeat(3000) + '}'.repeat(3000), 'crypto.createHash('.repeat(500), 'jwt.sign(' + 'a,'.repeat(3000)];
  for (const bad of [...HOSTILE, ...odd]) for (const p of ['a.js', 'p.html', 'c.vue', 'package.json', ...HOSTILE]) assert.ok(Array.isArray(scanWith([MOD], p, bad)));
  for (const bad of HOSTILE) {
    assert.ok(Array.isArray(W.lits(bad)));
    assert.ok(Array.isArray(W.parts(bad, 0)));
    assert.ok(Array.isArray(W.jose(bad)));
    assert.ok(Array.isArray(W.cmd(bad)));
    assert.ok(Array.isArray(W.csp(bad)));
    assert.equal(typeof W.pkgOf(bad), 'string');
  }
});

test('a 2 MB file is read whole and in time; a larger one is not read', () => {
  const head = "import { createHash } from 'node:crypto'; const A = 'md5'; createHash(A);\n";
  const filler = 'let total = price * count + tax; // nothing here\n';
  const body = filler.repeat(Math.floor((2 * 1024 * 1024 - 2 * head.length) / filler.length));
  const big = head + body + "const B = 'sha1'; createHash(B);\n";
  assert.ok(big.length <= 2 * 1024 * 1024);
  const t0 = Date.now(), found = hits('big.js', big), lines = big.split('\n').length - 1;
  assert.deepEqual(found, ['1 md5 integrity', `${lines} sha1 integrity`]);
  assert.ok(Date.now() - t0 < 30000);
  assert.deepEqual(hits('big.js', big + 'x'.repeat(1000)), []);
});
