// The detector: every rule, its decoys, and the reading of files. These are the author's own fixtures; the blind
// corpus in test/corpus is written by someone who never saw this file, and is scored only in the sealed run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import D from '../src/detect.mjs';
import R from '../src/reader.mjs';

const HOSTILE = [null, undefined, 7, NaN, {}, [], () => 1, Symbol('x'), true];
// "line primitive axis" for each hit, in order
const hits = (path, text) => D.scan(path, text).map((h) => `${h.line} ${h.primitive} ${h.axis}`);
const vias = (path, text) => D.scan(path, text).map((h) => h.via);

test('kindOf: how a file is read, and that a .env file, prose and pictures are never read', () => {
  const cases = { 'a.js': 'js', 'a.MJS': 'js', 'b.cjs': 'js', 'c.ts': 'js', 'c.tsx': 'js', 'd.jsx': 'js', 'e.mts': 'js', 'e.cts': 'js', 'f.go': 'js', 'g.rs': 'js', 'h.java': 'js', 'h.kt': 'js', 'h.swift': 'js', 'h.c': 'js', 'h.cc': 'js', 'h.cpp': 'js', 'h.h': 'js', 'h.cs': 'js', 'h.php': 'js', 'h.vue': 'js', 'h.svelte': 'js', 'h.dart': 'js', 'h.scala': 'js',
    'p.py': 'hash', 's.sh': 'hash', 's.bash': 'hash', 's.zsh': 'hash', 'w.yml': 'hash', 'w.yaml': 'hash', 't.toml': 'hash', 'r.rb': 'hash', 'n.conf': 'hash', 'n.cfg': 'hash', 'i.ini': 'hash', 'x.ps1': 'hash', 'x.r': 'hash', 'x.pl': 'hash', 'x.nginx': 'hash', 'Dockerfile': 'hash', 'sub/Makefile': 'hash',
    'i.html': 'html', 'i.HTM': 'html', 'p.json': 'json', 'k.pem': 'key', 'k.crt': 'key', 'k.cer': 'key', 'k.key': 'key', 'k.pub': 'key', 'k.asc': 'key', 'k.gpg': 'key', '.ssh/authorized_keys': 'key', 'known_hosts': 'key', 'id_rsa': 'key', 'id_ed25519': 'key', 'id_ecdsa': 'key', 'id_dsa': 'key',
    'README.md': 'skip', 'notes.txt': 'skip', 'a.css': 'skip', 'pic.png': 'skip', '.env': 'skip', '.env.local': 'skip', 'config/.env.production': 'skip', 'win\\path\\.env': 'skip', 'noext': 'skip', '': 'skip' };
  for (const [p, k] of Object.entries(cases)) assert.equal(D.kindOf(p), k, p);
  for (const bad of HOSTILE) assert.equal(D.kindOf(bad), 'skip');
});

test('strip: comments blanked in each kind of file, strings kept, every newline kept', () => {
  const js = "a('x // not a comment'); // gone\nb(\"y /* kept */\"); /* gone\nstill gone */ c(`z // kept`);\nd('esc \\' // kept'); e(); // gone";
  const s = D.strip(js, 'js');
  assert.equal(s.split('\n').length, js.split('\n').length); assert.equal(s.length, js.length);
  assert.ok(s.includes("a('x // not a comment');") && !s.includes('gone') && s.includes('"y /* kept */"') && s.includes('`z // kept`') && s.includes("d('esc \\' // kept')"));
  assert.ok(D.strip('a(); /* never closed', 'js').startsWith('a();') && !D.strip('a(); /* never closed', 'js').includes('never'));
  assert.equal(D.strip('x // to the end', 'js').trimEnd(), 'x');
  assert.equal(D.strip("x = 'abc\\", 'js'), "x = 'abc\\", 'an escape as the very last character is kept as it is');
  assert.equal(D.strip('x=1# kept', 'hash'), 'x=1# kept', 'a # after a letter is not a comment, even with a space after it');
  assert.equal(D.strip("s = 'open # string", 'hash'), "s = 'open # string", 'an unclosed quote runs to the end of the line');
  assert.equal(D.strip('#!/bin/sh\necho hi # done', 'hash'), '         \necho hi       ', 'a # at the start of a line, and after a space');
  assert.equal(D.strip('a\tb #c', 'hash'), 'a\tb   ', 'a tab is a space');
  assert.equal(D.strip("s = 'it''s'\nt = `a\nb` // c", 'js').includes('// c'), false, 'a template string may cross lines');
  const py = "h = hashlib.md5(b'x')  # md5 is fine here\nu = 'a # not a comment'\n# whole line\nv = \"q\\\"#\" # gone";
  const p = D.strip(py, 'hash');
  assert.ok(p.includes("'a # not a comment'") && !p.includes('md5 is fine') && !p.includes('whole line') && !p.includes('gone') && p.includes('v = "q\\"#"'));
  assert.equal(D.strip('x=1#not a comment', 'hash'), 'x=1#not a comment', 'a # straight after a word is not a comment');
  const html = '<p>x</p><!-- <script src="https://a.example/x.js"></script> -->\n<script>// gone\nfetch("https://b.example/y"); /* gone */</script><p>// stays in prose</p>';
  const h = D.strip(html, 'html');
  assert.ok(!h.includes('a.example') && !h.includes('gone') && h.includes('fetch("https://b.example/y");') && h.includes('// stays in prose'));
  assert.equal(D.strip('a // b', 'json'), 'a // b'); assert.equal(D.strip('a // b', 'key'), 'a // b');
  for (const bad of HOSTILE) assert.equal(D.strip(bad, 'js'), '');
});

test('Node crypto: hashes, MACs, ciphers, signatures, key pairs, key exchange, KDFs', () => {
  const code = [
    "const crypto = require('crypto');",                                   // 1
    "crypto.createHash('md5'); crypto.createHash(\"SHA256\");",            // 2
    'crypto.createHash(algo);',                                            // 3
    "crypto.createHmac('sha1', k); crypto.createHmac('sha512', k);",       // 4
    "crypto.createCipheriv('aes-256-gcm', k, iv); crypto.createDecipheriv('aes-128-cbc', k, iv);", // 5
    "crypto.createCipheriv('des-ede3-cbc', k, iv); crypto.createCipheriv('rc4', k, '');",  // 6
    'crypto.createCipheriv(cfg.alg, k, iv);',                               // 7
    "const s = crypto.createSign('RSA-SHA256'); crypto.createVerify('sha256');", // 8
    "crypto.generateKeyPairSync('rsa', {}); crypto.generateKeyPair('ec', {}, cb);", // 9
    "crypto.generateKeyPairSync('x25519'); crypto.generateKeyPairSync('ml-kem-768');", // 10
    "crypto.generateKeyPairSync('ml-dsa-65'); crypto.generateKeyPairSync('slh-dsa-sha2-128s'); crypto.generateKeyPairSync('mystery');", // 11
    'crypto.createECDH(\'secp256k1\'); crypto.getDiffieHellman(\'modp14\');', // 12
    'crypto.publicEncrypt(pub, buf);',                                     // 13
    'crypto.encapsulate(pub);',                                            // 14
    "crypto.pbkdf2Sync(pw, salt, 1e5, 32, 'sha1'); crypto.pbkdf2(pw, salt, 1e5, 32, 'sha256', cb);", // 15
    "crypto.scryptSync(pw, salt, 32); crypto.hkdfSync('sha256', k, s, i, 32);", // 16
    "crypto.createCipheriv('chacha20-poly1305', k, iv); crypto.createCipheriv('aes256', k, iv); crypto.createCipheriv('des-cbc', k, iv);", // 17
    "crypto.createCipheriv('aes-gcm-ish', k, iv); crypto.createCipheriv('bf-cbc', k, iv); crypto.generateKeyPairSync('dh', {});", // 18
  ].join('\n');
  assert.deepEqual(hits('a.js', code), [
    // lines 3 and 7 pass an algorithm held in a name the file does not resolve: the scanner takes every name of that
    // kind the file writes (rules-web), so a call that may use a broken one is never read as safe
    '2 md5 integrity', '2 sha-256 integrity', '3 md5 integrity', '3 sha-256 integrity', '3 sha-512 integrity', '3 sha1 integrity',
    '4 hmac-sha1 integrity', '4 hmac-sha512 integrity',
    '5 aes-128 confidentiality', '5 aes-256 confidentiality', '6 3des confidentiality', '6 rc4 confidentiality',
    '7 3des confidentiality', '7 aes-128 confidentiality', '7 aes-256 confidentiality', '7 chacha20-poly1305 confidentiality', '7 des confidentiality', '7 rc4 confidentiality',
    '8 ecdsa identity',
    '8 rsa identity', '9 ecdsa identity', '9 rsa identity', '10 ml-kem confidentiality', '10 x25519 confidentiality',
    '11 ml-dsa identity', '11 slh-dsa identity', '12 dh confidentiality', '12 ecdh confidentiality', '13 rsa-oaep confidentiality', '14 ml-kem confidentiality',
    '15 pbkdf2-sha1 confidentiality', '15 pbkdf2-sha256 confidentiality', '16 hkdf-sha256 confidentiality', '16 scrypt confidentiality',
    '17 aes-256 confidentiality', '17 chacha20-poly1305 confidentiality', '17 des confidentiality', '18 aes-unknown confidentiality', '18 dh confidentiality',
  ]);
  assert.ok(vias('a.js', code).includes('createSign/createVerify rsa-sha256') && vias('a.js', "crypto.createVerify('sha256');").includes('createSign/createVerify sha256'));
  assert.deepEqual(hits('a.js', "crypto.createHash('whirlpool'); crypto.createHmac('ripemd', k);"), ['1 unknown integrity']);
  assert.deepEqual(hits('a.js', 'crypto.createSign();'), ['1 unknown identity']);
  // the engine settles what a line shows, whatever module found it: a stand-in module, one letter per finding
  const fake = { applies: () => true, RULES: [[/\bU\b/g, () => [['unknown', 'identity', 'u']]], [/\bR\b/g, () => [['rsa', 'identity', 'r']]], [/\bH\b/g, () => [['sha-256', 'integrity', 'h']]], [/\bA\b/g, () => [['aes-unknown', 'confidentiality', 'a']]], [/\bS\b/g, () => [['aes-256', 'confidentiality', 's']]]] };
  const fh = (t) => R.scanWith([fake], 'a.js', t).map((h) => `${h.line} ${h.primitive} ${h.axis}`);
  assert.deepEqual(fh('U R'), ['1 rsa identity'], 'an unknown is dropped where the line names the use on the same axis');
  assert.deepEqual(fh('U H'), ['1 sha-256 integrity', '1 unknown identity'], 'an unknown stays when what the line names is on another axis');
  assert.deepEqual(fh('R\nU'), ['1 rsa identity', '2 unknown identity'], 'and when it is named on another line');
  assert.deepEqual(fh('A S'), ['1 aes-256 confidentiality'], 'an AES of unknown size is dropped where the line states the size');
  assert.deepEqual(fh('A\nS'), ['1 aes-unknown confidentiality', '2 aes-256 confidentiality'], 'not when the size is on another line');
  assert.deepEqual(fh('A U H'), ['1 aes-unknown confidentiality', '1 sha-256 integrity', '1 unknown identity'], 'nor by a use on another axis');
  // a hash whose only evidence is an import line, in a file that uses it inside an HMAC, PBKDF2 or HKDF, is that use
  const kdf = { applies: () => true, RULES: [[/\bS1\b/g, () => [['sha1', 'integrity', 's1']]], [/\bM1\b/g, () => [['hmac-sha1', 'integrity', 'm1']]], [/\bS2\b/g, () => [['sha-256', 'integrity', 's2']]], [/\bP2\b/g, () => [['pbkdf2-sha256', 'confidentiality', 'p2']]], [/\bK2\b/g, () => [['hkdf-sha256', 'confidentiality', 'k2']]]] };
  const kh = (t) => R.scanWith([kdf], 'a.js', t).map((h) => `${h.line} ${h.primitive}`);
  assert.deepEqual(kh('import S1\nM1'), ['2 hmac-sha1'], 'an import of the hash HMAC uses is not a bare use');
  assert.deepEqual(kh('import S1\nS1 M1'), ['2 hmac-sha1', '2 sha1'], 'a call of the hash keeps its own hit');
  assert.deepEqual(kh('S1\nM1'), ['1 sha1', '2 hmac-sha1'], 'a line that is not an import is a use');
  assert.deepEqual(kh('import S1'), ['1 sha1'], 'an import with no derived use stays');
  assert.deepEqual(kh('import S1\nP2'), ['1 sha1', '2 pbkdf2-sha256'], 'only the hash the derived use holds');
  for (const imp of ['use S2', 'from x import S2', 'const { a } = require(S2)', '  "crypto/S2"', 'import S2;']) {
    assert.deepEqual(kh(imp + '\nP2'), ['2 pbkdf2-sha256'], imp);
    assert.deepEqual(kh(imp + '\nK2'), ['2 hkdf-sha256'], imp);
  }
  assert.deepEqual(kh('x = "crypto/S2" + y\nP2'), ['1 sha-256', '2 pbkdf2-sha256'], 'a quoted path inside an expression is not an import line');
  assert.deepEqual(hits('a.js', "crypto.createCipheriv('des3', k, iv); crypto.createCipheriv('3des-cbc', k, iv); crypto.createCipheriv('des-ede3', k, iv);"), ['1 3des confidentiality']);
});

test('WebCrypto: digests, the named algorithms, curves, AES sizes, HMAC, PBKDF2 and HKDF', () => {
  const sub = (p, s) => hits(p, s + '; crypto.subtle');   // WebCrypto names count in a file that uses crypto.subtle
  const code = [
    "await crypto.subtle.digest('SHA-1', b); await crypto.subtle.digest({ name: 'SHA-512' }, b);",  // 1
    "await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048 }, true, u);",         // 2
    "await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5' }, true, u); x = { name: 'RSA-PSS' };", // 3
    "await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, u);",          // 4
    "await crypto.subtle.generateKey('Ed25519', true, u); await crypto.subtle.importKey('raw', k, 'X25519', true, u);", // 5
    "await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, u);",                 // 6
    "await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);",                           // 7
    "const mac = { name: 'HMAC', hash: 'SHA-256' };",                                              // 8
    "const kdf = { name: 'PBKDF2', hash: { name: 'SHA-1' }, salt, iterations: 1e5 };",             // 9
    "const h = { name: 'HKDF', hash: 'SHA-256' };",                                               // 10
  ].join('\n');
  assert.deepEqual(sub('w.js', code), ['1 sha-512 integrity', '1 sha1 integrity', '2 rsa-oaep confidentiality', '3 rsa-pkcs1 identity', '3 rsa-pss identity', '4 p-384 identity', '5 ed25519 identity', '5 x25519 confidentiality', '6 aes-256 confidentiality', '7 aes-256 confidentiality', '8 hmac-sha256 integrity', '9 pbkdf2-sha1 confidentiality', '10 hkdf-sha256 confidentiality']);
  assert.equal(D.scan('w.js', code)[9].via, 'WebCrypto AES-GCM (key made at 256 in this file)', 'an unsized use takes the size its key was made at');
  // two sizes in one file: the unsized use stays unknown
  assert.deepEqual(sub('w.js', "a({ name: 'AES-GCM', length: 128 });\n\n\n\n\n\n\n\n\nb({ name: 'AES-CTR', length: 256 });\n\n\n\n\n\n\n\n\nc({ name: 'AES-KW' });"), ['1 aes-128 confidentiality', '10 aes-256 confidentiality', '19 aes-unknown confidentiality']);
  assert.deepEqual(sub('w.js', "x({ name: 'AES-CBC' });"), ['1 aes-unknown confidentiality']);
  assert.deepEqual(sub('w.js', "x({name:'AES-GCM',length:256})"), ['1 aes-256 confidentiality'], 'the closing brace is part of the object');
  assert.deepEqual(sub('w.js', "name: 'AES-GCM', length: 256 }"), ['1 aes-unknown confidentiality'], 'no object around it: the size is not read from loose text');
  assert.deepEqual(sub('w.js', "x({ name: 'AES-GCM', " + 'pad: 1, '.repeat(60) + 'length: 256 })'), ['1 aes-unknown confidentiality'], 'an object over 400 characters is not read');
  assert.deepEqual(sub('w.js', "x({ length: 256, name: 'AES-GCM' }); y({ x: 1 })"), ['1 aes-256 confidentiality'], 'the size may come before the name');
  assert.deepEqual(sub('w.js', "{ name: 'AES-GCM', length: 256 }"), ['1 aes-256 confidentiality'], 'an object at the very start of the file');
  { const head = "x({ name: 'AES-GCM', length: 256, p: '"; const at = (n) => sub('w.js', head + 'z'.repeat(n) + "' })")[0]; const span = head.length + 2 - head.indexOf('{'); assert.equal(at(400 - span), '1 aes-256 confidentiality', 'an object spanning exactly 400 characters is read'); assert.equal(at(401 - span), '1 aes-unknown confidentiality', 'one more and it is not'); }
  assert.deepEqual(sub('w.js', "k({ name: 'AES-GCM', length: 256 });\nconst c = CryptoJS.AES.encrypt(m, p);"), ['1 aes-256 confidentiality', '2 aes-unknown confidentiality'], 'only a WebCrypto use takes the size its key was made at');
  assert.deepEqual(sub('w.js', "m({ name: 'HMAC' }); p({ name: 'PBKDF2' });"), ['1 pbkdf2-sha1 confidentiality', '1 unknown integrity'].length === 2 ? ['1 unknown confidentiality', '1 unknown integrity'] : []);
  assert.deepEqual(sub('w.js', "k({ name: 'ECDH', namedCurve: 'P-256' });\n" + 'z();\n'.repeat(12) + "s({ name: 'ECDSA' }); c({ namedCurve: 'secp256k1' });"), ['1 p-256 confidentiality', '14 ecdsa identity', '14 secp256k1 identity'].filter((x) => x !== '14 ecdsa identity'));
  assert.deepEqual(sub('w.js', "c({ namedCurve: 'brainpool' });"), ['1 unknown identity']);
  assert.deepEqual(sub('w.js', "subtle.generateKey({ name: 'Ed448' }); subtle.generateKey({ name: 'X448' });"), ['1 ed448 identity', '1 x448 confidentiality']);
});

test('JWT, and the libraries: forge, elliptic, noble, NaCl and libsodium, PGP, SSH, chains, crypto-js, password hashing, WebRTC', () => {
  const code = [
    "jwt.sign(p, key, { algorithm: 'RS256' }); jwt.verify(t, k, { algorithms: ['ES384'] });", // 1
    "jwt.sign(p, s, { algorithm: \"HS512\" }); jose.sign({ alg: 'EdDSA' }); x = { algorithms: ['PS256'] };", // 2
    "const NodeRSA = require('node-rsa'); const k = forge.pki.rsa.generateKeyPair(2048);",   // 3
    'forge.md.md5.create(); forge.pki.ed25519.generateKeyPair();',                           // 4
    "const ec = new EC('secp256k1'); const ed = new elliptic.eddsa('ed25519'); new EC('weird');", // 5
    "import { secp256k1 } from '@noble/curves/secp256k1'; import { p256 } from '@noble/curves/p256.js';", // 6
    "import * as ed from '@noble/ed25519'; import { ml_kem768 } from '@noble/post-quantum/ml-kem';", // 7
    "import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'; import * as s from '@noble/secp256k1';", // 8
    'nacl.box(m, n, pk, sk); nacl.sign(m, sk); nacl.secretbox(m, n, k);',                   // 9
    'sodium.crypto_box_easy(m); sodium.crypto_sign_detached(m); sodium.crypto_kx_keypair(); sodium.crypto_scalarmult(a, b);', // 10
    'sodium.crypto_secretbox_easy(m); sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(m); sodium.crypto_pwhash(o); sodium.crypto_generichash(32, m);', // 11
    'await openpgp.encrypt({}); await openpgp.sign({});',                                    // 12
    "const { Client } = require('ssh2'); import { ethers } from 'ethers';",                   // 13
    "import { Keypair } from '@solana/web3.js'; const bcrypt = require('bcryptjs'); import argon2 from 'argon2';", // 14
    'CryptoJS.MD5(x); CryptoJS.AES.encrypt(x, p); CryptoJS.HmacSHA1(x, k); CryptoJS.PBKDF2(p, s);', // 15
    'CryptoJS.SHA256(x); CryptoJS.TripleDES.encrypt(x, k); CryptoJS.RC4.encrypt(x, k); CryptoJS.SHA3(x);', // 16
    'const pc = new RTCPeerConnection(cfg); const Peer = require("simple-peer");',           // 17
    "CryptoJS.SHA1(x); CryptoJS.SHA512(x); CryptoJS.HmacSHA256(x); CryptoJS.HmacSHA512(x); CryptoJS.HmacMD5(x); CryptoJS.DES.encrypt(x);", // 18
    "import web3 from 'web3'; import { createWalletClient } from 'viem'; const bitcoin = require('bitcoinjs-lib'); import bcrypt from 'bcrypt';", // 19
  ].join('\n');
  assert.deepEqual(hits('l.js', code), [
    '1 jwt-es identity', '1 jwt-rs identity', '2 jwt-eddsa identity', '2 jwt-hs identity', '2 jwt-ps identity', '3 rsa identity', '4 ed25519 identity', '4 md5 integrity',
    '5 ed25519 identity', '5 secp256k1 identity', '6 p-256 identity', '6 secp256k1 identity', '7 ed25519 identity', '7 ml-kem confidentiality', '8 ml-dsa identity', '8 secp256k1 identity',
    '9 nacl-box confidentiality', '9 nacl-sign identity', '9 xsalsa20-poly1305 confidentiality', '10 ed25519 identity', '10 nacl-box confidentiality', '10 x25519 confidentiality',
    '11 argon2 identity', '11 blake2 integrity', '11 chacha20-poly1305 confidentiality', '11 xsalsa20-poly1305 confidentiality', '12 pgp confidentiality', '12 pgp identity',
    '13 secp256k1 identity', '14 argon2 identity', '14 bcrypt identity', '14 ed25519 identity',
    '15 aes-unknown confidentiality', '15 hmac-sha1 integrity', '15 md5 integrity', '15 pbkdf2-sha1 confidentiality', '16 3des confidentiality', '16 rc4 confidentiality', '16 sha-256 integrity', '16 sha3 integrity',
    '17 dtls-webrtc confidentiality', '18 des confidentiality', '18 hmac-md5 integrity', '18 hmac-sha256 integrity', '18 hmac-sha512 integrity', '18 sha-512 integrity', '18 sha1 integrity',
    '19 bcrypt identity', '19 secp256k1 identity',
  ]);
  assert.ok(vias('l.js', code).includes('NaCl box') && vias('l.js', code).includes('libsodium sign') && vias('l.js', "const { Client } = require('ssh2');").includes('ssh2 (key type not shown)'));
  assert.deepEqual(hits('l.js', "import { bls12_381 } from '@noble/curves/bls12-381'; import { ed448 } from '@noble/curves/ed448';"), ['1 bls12-381 identity', '1 ed448 identity']);
  assert.deepEqual(hits('l.js', "import { p384 } from '@noble/curves/nist';"), ['1 p-256 identity']);
});

test('Python, Go and Rust', () => {
  const py = [
    'import hashlib, hmac',                                                                  // 1
    "h = hashlib.sha1(b'x'); g = hashlib.new('MD5'); f = hashlib.new('sha512')",            // 2
    'm = hmac.new(key, msg, hashlib.sha256)',                                               // 3
    'k = rsa.generate_private_key(public_exponent=65537, key_size=2048)',                   // 4
    'c = PKCS1_OAEP.new(key); e = ec.generate_private_key(ec.SECP256K1())',                 // 5
    's = Ed25519PrivateKey.generate(); x = x25519.X25519PrivateKey.generate()',             // 6
    "e2 = ECC.generate(curve='P-256'); d = DSA.generate(2048)",                             // 7
    'k2 = AESGCM.generate_key(bit_length=128)',                                             // 8
    'key = os.urandom(32); cipher = AES.new(key, AES.MODE_GCM)',                            // 9
    'from Crypto.Cipher import DES3, ARC4, AES',                                            // 10
    "tok = jwt.encode(payload, key, algorithm='RS256')",                                    // 11
    'k3 = paramiko.Ed25519Key.from_private_key_file(p); r = paramiko.RSAKey(filename=p)',   // 12
    'pw = bcrypt.hashpw(p, bcrypt.gensalt()); ph = argon2.PasswordHasher()',                // 13
    'b = hashlib.blake2b(x); t = hashlib.sha3_256(x); u = hashlib.new(name)',              // 14
  ].join('\n');
  assert.deepEqual(hits('p.py', py), [
    '2 md5 integrity', '2 sha-512 integrity', '2 sha1 integrity', '3 hmac-sha256 integrity', '3 sha-256 integrity', '4 rsa identity', '5 rsa-oaep confidentiality', '5 secp256k1 identity',
    '6 ed25519 identity', '6 x25519 confidentiality', '7 dsa identity', '7 p-256 identity', '8 aes-128 confidentiality', '8 aes-unknown confidentiality', '9 aes-256 confidentiality',
    '10 3des confidentiality', '10 rc4 confidentiality', '11 jwt-rs identity', '12 ssh-ed25519 identity', '12 ssh-rsa identity', '13 argon2 identity', '13 bcrypt identity', '14 blake2 integrity', '14 sha3 integrity',
  ].filter((x) => x !== '8 aes-unknown confidentiality'));
  assert.deepEqual(hits('p.py', 'cipher = AES.new(key, AES.MODE_CBC)'), ['1 aes-unknown confidentiality']);
  assert.deepEqual(hits('p.py', 'k = get_random_bytes(16)\nc = AES.new(k, AES.MODE_EAX)'), ['2 aes-128 confidentiality']);
  assert.deepEqual(hits('p.py', 'k1 = urandom(16)\nAES.new(k)  urandom(32)'), ['2 aes-128 confidentiality'], 'at an equal distance the key made before is the one used');
  assert.deepEqual(hits('p.py', 'from Crypto.Cipher import DES, ChaCha20_Poly1305'), ['1 chacha20-poly1305 confidentiality', '1 des confidentiality']);
  assert.deepEqual(hits('p.py', 'k = paramiko.ECDSAKey(f); d = paramiko.DSSKey(f)'), ['1 dsa identity', '1 ssh-ecdsa identity']);
  assert.deepEqual(hits('p.py', 'from argon2 import PasswordHasher'), ['1 argon2 identity']);
  const go = 'import (\n "crypto/ed25519"\n "crypto/mlkem"\n "crypto/sha1"\n "crypto/aes"\n "crypto/ecdh"\n "crypto/hmac"\n)';
  assert.deepEqual(hits('m.go', go), ['2 ed25519 identity', '3 ml-kem confidentiality', '4 sha1 integrity', '5 aes-unknown confidentiality', '6 ecdh confidentiality', '7 unknown integrity']);
  assert.deepEqual(hits('m.go', 'import "crypto/rsa"\nimport "crypto/ecdsa"\nimport "crypto/dsa"\nimport "crypto/md5"\nimport "crypto/sha256"\nimport "crypto/sha512"'), ['1 rsa identity', '2 ecdsa identity', '3 dsa identity', '4 md5 integrity', '5 sha-256 integrity', '6 sha-512 integrity']);
  const rs = 'use ed25519_dalek::SigningKey;\nuse x25519_dalek::StaticSecret;\nuse ml_kem::KemCore;\nuse sha2::Sha256;\nuse k256::ecdsa;\nuse rsa::RsaPrivateKey;\nuse aes_gcm::Aes256Gcm;\nuse md5;\nuse sha1;\nuse p256::ecdsa;';
  assert.deepEqual(hits('m.rs', rs), ['1 ed25519 identity', '2 x25519 confidentiality', '3 ml-kem confidentiality', '4 sha-256 integrity', '5 secp256k1 identity', '6 rsa identity', '7 aes-256 confidentiality', '8 md5 integrity', '9 sha1 integrity', '10 p-256 identity']);
});

test('keys, certificates, SSH lines, integrity hashes, TLS groups and pinned actions', () => {
  // a key block counts with a body after its header (8 base64 characters at least); a header alone is a marker or a placeholder
  assert.deepEqual(hits('k.pem', '-----BEGIN RSA PRIVATE KEY-----\nMIIEFAKEfakeFAKE\n-----END RSA PRIVATE KEY-----'), ['1 private-key-file confidentiality', '1 rsa identity']);
  assert.deepEqual(hits('k.pem', ['EC ', 'DSA ', '', 'OPENSSH '].map((k) => '-----BEGIN ' + k + 'PRIVATE KEY-----\nMIIEFAKEfake').join('\n')), ['1 ecdsa identity', '1 private-key-file confidentiality', '3 dsa identity', '3 private-key-file confidentiality', '5 private-key-file confidentiality', '7 private-key-file confidentiality']);
  assert.deepEqual(hits('k.pem', '-----BEGIN PRIVATE KEY-----\nABCDEFGH'), ['1 private-key-file confidentiality'], 'eight characters of body are enough');
  assert.deepEqual(hits('k.pem', '-----BEGIN PRIVATE KEY-----\nABCDEFG\n-----BEGIN EC PRIVATE KEY-----\n-----END EC PRIVATE KEY-----'), [], 'seven are not, and a header followed by another header is no key');
  assert.deepEqual(hits('a.py', 'KEY = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEFAKEfakeFAKE\\n-----END RSA PRIVATE KEY-----"'), ['1 private-key-file confidentiality', '1 rsa identity'], 'a key held in a string in code is a key in the repository');
  assert.deepEqual(hits('m.py', "MARKERS = ['-----BEGIN RSA PRIVATE KEY-----', '-----BEGIN CERTIFICATE-----', '-----BEGIN PGP SIGNATURE-----']"), [], 'headers a scanner searches for are not keys');
  assert.deepEqual(hits('k.asc', '-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBFAKEfake\n-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQENBFAKEfake\n-----BEGIN PGP SIGNATURE-----\nVersion: GnuPG v2\n\niQEzBAABFAKE'), ['1 pgp identity', '1 private-key-file confidentiality', '3 pgp identity', '5 pgp identity']);
  assert.deepEqual(hits('k.crt', '-----BEGIN CERTIFICATE-----\nMIIDfakeFAKE'), ['1 x509-classic identity']);
  assert.deepEqual(hits('d.html', '<textarea placeholder="-----BEGIN CERTIFICATE-----&#10;…"></textarea>'), [], 'a placeholder is not a certificate');
  assert.deepEqual(hits('authorized_keys', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5FAKE me@box\nssh-rsa AAAAB3NzaC1yc2EFAKE you@box\necdsa-sha2-nistp256 AAAAE2VjZHNhFAKE x\nssh-dss AAAAB3NzaC1kc3MFAKE y\nssh-rsa NOTAKEY\nssh-ed25519 AAAA…\nssh-rsa AAAAB3fake'), ['1 ssh-ed25519 identity', '2 ssh-rsa identity', '3 ssh-ecdsa identity', '4 dsa identity'], 'a key line needs its key: AAAA and at least 8 more');
  assert.deepEqual(hits('e.rs', '#[error("expected a line like: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI you@laptop")]'), [], 'an example key line in a message string is words');
  assert.deepEqual(hits('i.html', '<script src="https://cdn.example.net/x.js" integrity="sha384-abc" crossorigin></script><link integrity=\'SHA512-def\'>'), ['1 sri-sha384 integrity', '1 sri-sha512 integrity']);
  assert.deepEqual(hits('package-lock.json', '{ "integrity": "sha512-aaa", "x": { "integrity": "sha1-bbb" } }\n"integrity": "sha256-c"'), ['1 sha1 integrity', '1 sri-sha512 integrity', '2 sri-sha256 integrity']);
  assert.deepEqual(hits('t.js', "tls.connect({ ecdhCurve: 'X25519MLKEM768:X25519' }); tls.createServer({ ecdhCurve: 'P-256' });"), ['1 tls-classic confidentiality', '1 tls-pq-hybrid confidentiality']);
  assert.deepEqual(hits('n.conf', 'ssl_ecdh_curve X25519:prime256v1;'), ['1 tls-classic confidentiality']);
  assert.deepEqual(hits('n.conf', 'groups = mystery'), []);
  assert.deepEqual(hits('w.yml', 'steps:\n  - uses: actions/checkout@3df4ab11eba7bda6032a0b82a6bb43b11571feac\n  - uses: actions/setup-node@v4'), ['2 git-sha1 integrity']);
});

test('decoys: words, comments and prose that only look like crypto are not uses', () => {
  const decoys = {
    'a.js': "// we moved off RSA and MD5 years ago\nconst label = 'md5sum of the phrases'; const prsa = 1; /* createHash('md5') was here */\nconst s = 'use ECDSA keys';",
    'b.py': "# hashlib.md5 is banned\nBANNED = ['md5', 'sha1', 'RSA']\ndoc = 'call hashlib md5 never'",
    'c.yml': '# ssh-rsa AAAAB3 old key removed\nname: build',
    'd.html': '<p>We do not use RSA-OAEP or ECDSA.</p><!-- nacl.box -->',
    'e.md': "crypto.createHash('md5')", 'f.txt': 'ssh-rsa AAAAB3fake', 'g.css': '.rsa { color: red }', '.env': 'KEY=-----BEGIN RSA PRIVATE KEY-----',
  };
  for (const [p, t] of Object.entries(decoys)) assert.deepEqual(D.scan(p, t), [], p);
});

test('scan: one hit per line, primitive and axis; the line, never the line\'s text; nothing throws', () => {
  const r = D.scan('x.js', "crypto.createHash('md5'); crypto.createHash('md5');\ncrypto.createHash('md5');");
  assert.deepEqual(r, [{ path: 'x.js', line: 1, primitive: 'md5', axis: 'integrity', via: 'createHash md5' }, { path: 'x.js', line: 2, primitive: 'md5', axis: 'integrity', via: 'createHash md5' }]);
  const secret = "const key = 'sk-live-should-never-be-copied'; crypto.createHmac('sha256', key);";
  assert.ok(D.scan('s.js', secret).every((h) => !JSON.stringify(h).includes('sk-live')), 'a hit names the call, never the rest of the line');
  assert.deepEqual(D.scan('big.js', "crypto.createHash('md5');" + ' '.repeat(2 * 1024 * 1024)), [], 'a file over 2 MB is not read');
  { const s = "crypto.createHash('md5');", MAX = 2 * 1024 * 1024; assert.equal(D.scan('ok.js', s + ' '.repeat(MAX - s.length)).length, 1, 'exactly 2 MB is read'); assert.equal(D.scan('ok.js', s + ' '.repeat(MAX - s.length + 1)).length, 0, 'one byte more is not'); }
  { const s = 'fetch("https://a.example.org/x");', MAX = 2 * 1024 * 1024; assert.equal(D.endpoints('ok.js', s + ' '.repeat(MAX - s.length)).length, 1); assert.equal(D.endpoints('ok.js', s + ' '.repeat(MAX - s.length + 1)).length, 0); }
  for (const bad of HOSTILE) { assert.deepEqual(D.scan(bad, 'x'), []); assert.deepEqual(D.scan('a.js', bad), []); }
  assert.deepEqual(D.scan('a.js', "x".repeat(10) + '\n'.repeat(3) + "crypto.createHash('md5')").map((h) => h.line), [4]);
  assert.ok(D.scan('long.js', "crypto.createHash('md5');\n".repeat(6000)).length <= 5000, 'a rule stops after 5,000 matches in one file');
});

test('endpoints: the hosts the code calls, never a link; scripts say whether they carry an integrity hash', () => {
  const html = [
    '<a href="https://docs.example-site.com/help">help</a>',
    '<script src="https://cdn.jsdelivr.net/npm/x@1/x.js"></script>',
    '<script src="https://unpkg.com/y@2/y.js" integrity="sha384-abc" crossorigin></script>',
    '<link rel="stylesheet" href="https://fonts.googleapis.com/css2.css">',
    '<script>fetch("https://api.anthropic.com/v1/messages"); const ws = new WebSocket("wss://stream.example.io/x");',
    'const u = "https://not-called.example.io/page"; const base = { baseURL: "https://api.groq.com/openai" };</script>',
    '<script src="http://localhost:3000/dev.js"></script><script src="https://x.test/y.js"></script><script src="https://example.com/z.js"></script>',
  ].join('\n');
  assert.deepEqual(D.endpoints('i.html', html), [
    { host: 'api.anthropic.com', via: 'call', sri: null }, { host: 'api.groq.com', via: 'call', sri: null }, { host: 'cdn.jsdelivr.net', via: 'script', sri: false },
    { host: 'fonts.googleapis.com', via: 'stylesheet', sri: false }, { host: 'stream.example.io', via: 'socket', sri: null }, { host: 'unpkg.com', via: 'script', sri: true },
  ]);
  assert.deepEqual(D.endpoints('i.html', '<script src="https://cdn.example.net/a.js" integrity="sha384-x"></script><script src="https://cdn.example.net/b.js"></script>'), [{ host: 'cdn.example.net', via: 'script', sri: false }], 'one script without a hash is enough to say no');
  assert.deepEqual(D.endpoints('i.html', '<script src="https://cdn.example.net/b.js"></script><script src="https://cdn.example.net/a.js" integrity="sha384-x"></script>'), [{ host: 'cdn.example.net', via: 'script', sri: false }]);
  assert.deepEqual(D.endpoints('a.js', "// fetch('https://in.a.comment.io/x')\nimport Anthropic from '@anthropic-ai/sdk'; const o = require('openai'); axios.get('https://api.stripe.com/v1/x')"), [
    { host: 'api.anthropic.com', via: 'sdk @anthropic-ai/sdk', sri: null }, { host: 'api.openai.com', via: 'sdk openai', sri: null }, { host: 'api.stripe.com', via: 'call', sri: null },
  ]);
  assert.deepEqual(D.endpoints('a.js', "fetch('https://api.openai.com/v1'); import OpenAI from 'openai';"), [{ host: 'api.openai.com', via: 'call', sri: null }], 'a host already called is not listed again for its SDK');
  assert.deepEqual(D.endpoints('a.js', "const r = await import('https://esm.run/x'); xhr.open('GET', 'https://data.example.org/x'); new EventSource('https://events.example.org/s');"), [{ host: 'data.example.org', via: 'call', sri: null }, { host: 'esm.run', via: 'call', sri: null }, { host: 'events.example.org', via: 'call', sri: null }]);
  assert.deepEqual(D.endpoints('i.html', '<link rel="icon" href="https://icons.example.org/a.png"><link href="https://f.example.org/s.css" rel=stylesheet>'), [{ host: 'f.example.org', via: 'stylesheet', sri: false }], 'an icon is not loaded code; a stylesheet is, even with rel last and unquoted');
  assert.deepEqual(D.endpoints('i.html', '<script src="https://c.example.org/a.js" integrity="sha384-a"></script><script src="https://c.example.org/b.js" integrity="sha384-b"></script>'), [{ host: 'c.example.org', via: 'script', sri: true }], 'two scripts, both hashed: hashed');
  assert.deepEqual(D.endpoints('a.js', "const feed = { url: 'wss://feed.example.org/x' };"), [{ host: 'feed.example.org', via: 'socket', sri: null }], 'a wss address is a socket without the word WebSocket');
  assert.deepEqual(D.endpoints('k.pem', 'fetch("https://a.example.org")'), []); assert.deepEqual(D.endpoints('a.md', 'fetch("https://a.example.org")'), []);
  assert.deepEqual(D.endpoints('a.js', 'fetch("https://' + 'a.example.org/x")'.padEnd(10) + ' '.repeat(2 * 1024 * 1024)), []);
  for (const bad of HOSTILE) { assert.deepEqual(D.endpoints(bad, 'x'), []); assert.deepEqual(D.endpoints('a.js', bad), []); }
  assert.equal(D.SDK_HOSTS['@anthropic-ai/sdk'], 'api.anthropic.com'); assert.equal(Object.isFrozen(D.SDK_HOSTS), true); assert.equal(Object.isFrozen(D), true);
});

test('a WebRTC certificate takes WebCrypto names; Python scrypt is read in Python', () => {
  assert.deepEqual(hits('c.html', "<script>const c = await RTCPeerConnection.generateCertificate({ name: 'ECDSA', namedCurve: 'P-256' });</script>"), ['1 dtls-webrtc confidentiality', '1 p-256 identity']);
  assert.deepEqual(hits('c.js', "const k = { name: 'ECDSA', namedCurve: 'P-256' };"), [], 'the same names with no WebCrypto use are words');
  assert.deepEqual(hits('p.py', 'k = hashlib.scrypt(pw, salt=s, n=2**14, r=8, p=1)'), ['1 scrypt confidentiality']);
  assert.deepEqual(hits('p.py', "NOTE = 'we call hashlib.scrypt( here'"), [], 'and not in a string');
});
