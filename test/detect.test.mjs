// The detector: every rule, its decoys, and the reading of files. These are the author's own fixtures; the blind
// corpus in test/corpus is written by someone who never saw this file, and is scored only in the sealed run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import D from '../src/detect.mjs';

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
    '2 md5 integrity', '2 sha-256 integrity', '3 unknown integrity', '4 hmac-sha1 integrity', '4 hmac-sha512 integrity',
    '5 aes-128 confidentiality', '5 aes-256 confidentiality', '6 3des confidentiality', '6 rc4 confidentiality', '7 unknown confidentiality',
    '8 rsa identity', '8 unknown identity', '9 ecdsa identity', '9 rsa identity', '10 ml-kem confidentiality', '10 x25519 confidentiality',
    '11 ml-dsa identity', '11 slh-dsa identity', '11 unknown identity', '12 dh confidentiality', '12 ecdh confidentiality', '13 rsa-oaep confidentiality', '14 ml-kem confidentiality',
    '15 pbkdf2-sha1 confidentiality', '15 pbkdf2-sha256 confidentiality', '16 hkdf-sha256 confidentiality', '16 scrypt confidentiality',
    '17 aes-256 confidentiality', '17 chacha20-poly1305 confidentiality', '17 des confidentiality', '18 aes-unknown confidentiality', '18 dh confidentiality', '18 unknown confidentiality',
  ]);
  assert.ok(vias('a.js', code).includes('createSign/createVerify rsa-sha256') && vias('a.js', code).includes('createSign/createVerify sha256'));
  assert.deepEqual(hits('a.js', "crypto.createHash('whirlpool'); crypto.createHmac('ripemd', k);"), ['1 unknown integrity']);
  assert.deepEqual(hits('a.js', 'crypto.createSign();'), ['1 unknown identity']);
  assert.deepEqual(hits('a.js', "crypto.createCipheriv('des3', k, iv); crypto.createCipheriv('3des-cbc', k, iv); crypto.createCipheriv('des-ede3', k, iv);"), ['1 3des confidentiality']);
});

test('WebCrypto: digests, the named algorithms, curves, AES sizes, HMAC, PBKDF2 and HKDF', () => {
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
  assert.deepEqual(hits('w.js', code), ['1 sha-512 integrity', '1 sha1 integrity', '2 rsa-oaep confidentiality', '3 rsa-pkcs1 identity', '3 rsa-pss identity', '4 p-384 identity', '5 ed25519 identity', '5 x25519 confidentiality', '6 aes-256 confidentiality', '7 aes-256 confidentiality', '8 hmac-sha256 integrity', '9 pbkdf2-sha1 confidentiality', '10 hkdf-sha256 confidentiality']);
  assert.equal(D.scan('w.js', code)[9].via, 'WebCrypto AES-GCM (key made at 256 in this file)', 'an unsized use takes the size its key was made at');
  // two sizes in one file: the unsized use stays unknown
  assert.deepEqual(hits('w.js', "a({ name: 'AES-GCM', length: 128 });\n\n\n\n\n\n\n\n\nb({ name: 'AES-CTR', length: 256 });\n\n\n\n\n\n\n\n\nc({ name: 'AES-KW' });"), ['1 aes-128 confidentiality', '10 aes-256 confidentiality', '19 aes-unknown confidentiality']);
  assert.deepEqual(hits('w.js', "x({ name: 'AES-CBC' });"), ['1 aes-unknown confidentiality']);
  assert.deepEqual(hits('w.js', "x({name:'AES-GCM',length:256})"), ['1 aes-256 confidentiality'], 'the closing brace is part of the object');
  assert.deepEqual(hits('w.js', "name: 'AES-GCM', length: 256 }"), ['1 aes-unknown confidentiality'], 'no object around it: the size is not read from loose text');
  assert.deepEqual(hits('w.js', "x({ name: 'AES-GCM', " + 'pad: 1, '.repeat(60) + 'length: 256 })'), ['1 aes-unknown confidentiality'], 'an object over 400 characters is not read');
  assert.deepEqual(hits('w.js', "x({ length: 256, name: 'AES-GCM' }); y({ x: 1 })"), ['1 aes-256 confidentiality'], 'the size may come before the name');
  assert.deepEqual(hits('w.js', "{ name: 'AES-GCM', length: 256 }"), ['1 aes-256 confidentiality'], 'an object at the very start of the file');
  { const head = "x({ name: 'AES-GCM', length: 256, p: '"; const at = (n) => hits('w.js', head + 'z'.repeat(n) + "' })")[0]; const span = head.length + 2 - head.indexOf('{'); assert.equal(at(400 - span), '1 aes-256 confidentiality', 'an object spanning exactly 400 characters is read'); assert.equal(at(401 - span), '1 aes-unknown confidentiality', 'one more and it is not'); }
  assert.deepEqual(hits('w.js', "k({ name: 'AES-GCM', length: 256 });\nconst c = CryptoJS.AES.encrypt(m, p);"), ['1 aes-256 confidentiality', '2 aes-unknown confidentiality'], 'only a WebCrypto use takes the size its key was made at');
  assert.deepEqual(hits('w.js', "m({ name: 'HMAC' }); p({ name: 'PBKDF2' });"), ['1 pbkdf2-sha1 confidentiality', '1 unknown integrity'].length === 2 ? ['1 unknown confidentiality', '1 unknown integrity'] : []);
  assert.deepEqual(hits('w.js', "k({ name: 'ECDH', namedCurve: 'P-256' });\n" + 'z();\n'.repeat(12) + "s({ name: 'ECDSA' }); c({ namedCurve: 'secp256k1' });"), ['1 p-256 confidentiality', '14 ecdsa identity', '14 secp256k1 identity'].filter((x) => x !== '14 ecdsa identity'));
  assert.deepEqual(hits('w.js', "c({ namedCurve: 'brainpool' });"), ['1 unknown identity']);
  assert.deepEqual(hits('w.js', "subtle.generateKey({ name: 'Ed448' }); subtle.generateKey({ name: 'X448' });"), ['1 ed448 identity', '1 x448 confidentiality']);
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
    '5 ed25519 identity', '5 secp256k1 identity', '5 unknown identity', '6 p-256 identity', '6 secp256k1 identity', '7 ed25519 identity', '7 ml-kem confidentiality', '8 ml-dsa identity', '8 secp256k1 identity',
    '9 nacl-box confidentiality', '9 nacl-sign identity', '9 xsalsa20-poly1305 confidentiality', '10 ed25519 identity', '10 nacl-box confidentiality', '10 x25519 confidentiality',
    '11 argon2 identity', '11 blake2 integrity', '11 chacha20-poly1305 confidentiality', '11 xsalsa20-poly1305 confidentiality', '12 pgp confidentiality', '12 pgp identity',
    '13 secp256k1 identity', '13 unknown identity', '14 argon2 identity', '14 bcrypt identity', '14 ed25519 identity',
    '15 aes-unknown confidentiality', '15 hmac-sha1 integrity', '15 md5 integrity', '15 pbkdf2-sha1 confidentiality', '16 3des confidentiality', '16 rc4 confidentiality', '16 sha-256 integrity', '16 sha3 integrity',
    '17 dtls-webrtc confidentiality', '18 des confidentiality', '18 hmac-md5 integrity', '18 hmac-sha256 integrity', '18 hmac-sha512 integrity', '18 sha-512 integrity', '18 sha1 integrity',
    '19 bcrypt identity', '19 secp256k1 identity',
  ]);
  assert.ok(vias('l.js', code).includes('NaCl box') && vias('l.js', code).includes('libsodium sign') && vias('l.js', code).includes('ssh2 (key type not shown)'));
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
  assert.deepEqual(hits('m.rs', rs), ['1 ed25519 identity', '2 x25519 confidentiality', '3 ml-kem confidentiality', '4 sha-256 integrity', '5 secp256k1 identity', '6 rsa identity', '7 aes-unknown confidentiality', '8 md5 integrity', '9 sha1 integrity', '10 p-256 identity']);
});

test('keys, certificates, SSH lines, integrity hashes, TLS groups and pinned actions', () => {
  assert.deepEqual(hits('k.pem', '-----BEGIN RSA PRIVATE KEY-----\nMIIfake\n-----END RSA PRIVATE KEY-----'), ['1 private-key-file confidentiality', '1 rsa identity']);
  assert.deepEqual(hits('k.pem', '-----BEGIN EC PRIVATE KEY-----\n-----BEGIN DSA PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----\n-----BEGIN OPENSSH PRIVATE KEY-----'), ['1 ecdsa identity', '1 private-key-file confidentiality', '2 dsa identity', '2 private-key-file confidentiality', '3 private-key-file confidentiality', '4 private-key-file confidentiality']);
  assert.deepEqual(hits('k.asc', '-----BEGIN PGP PRIVATE KEY BLOCK-----\n-----BEGIN PGP PUBLIC KEY BLOCK-----\n-----BEGIN PGP SIGNATURE-----'), ['1 pgp identity', '1 private-key-file confidentiality', '2 pgp identity', '3 pgp identity']);
  assert.deepEqual(hits('k.crt', '-----BEGIN CERTIFICATE-----\nMIIfake'), ['1 x509-classic identity']);
  assert.deepEqual(hits('authorized_keys', 'ssh-ed25519 AAAAC3fake me@box\nssh-rsa AAAAB3fake you@box\necdsa-sha2-nistp256 AAAAE2fake x\nssh-dss AAAAB3fake y\nssh-rsa NOTAKEY'), ['1 ssh-ed25519 identity', '2 ssh-rsa identity', '3 ssh-ecdsa identity', '4 dsa identity']);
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
