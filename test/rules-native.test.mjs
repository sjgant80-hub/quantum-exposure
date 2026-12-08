// The native rules: Go, Rust, Java and Kotlin (Scala, Groovy), C# and .NET, Swift, C and C++ (and Objective-C). Each
// rule: a realistic file that uses it (every rule must fire on one), the same names where they are not a use (comments,
// strings, text blocks, labels, enums, variable names, files without the library), and every edge the code tests.
// These are the author's fixtures; the blind corpus is scored only in the sealed run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scanWith, kindOf, strip } from '../src/reader.mjs';
import MOD from '../src/rules-native.mjs';
import * as NS from '../src/rules-native.mjs';
import BASE from '../src/rules-base.mjs';

const AX = { confidentiality: 'C', integrity: 'I', identity: 'ID' };
// "line primitive axis" for each hit, in order, with this module alone (axis as C, I or ID)
const hits = (path, text) => scanWith([MOD], path, text).map((h) => h.line + ' ' + h.primitive + ' ' + AX[h.axis]);
const vias = (path, text) => scanWith([MOD], path, text).map((h) => h.via);
const lines = (...ls) => ls.join('\n');

test('shape: the name, the exports, and rules that are global and never match nothing', () => {
  assert.equal(MOD.NAME, 'native');
  assert.equal(NS.NAME, 'native');
  assert.equal(NS.default, MOD);
  assert.ok(Object.isFrozen(MOD));
  assert.deepEqual(Object.keys(MOD).sort(), ['NAME', 'RULES', 'applies']);
  assert.ok(MOD.RULES.length > 140);
  for (const [re, fn] of MOD.RULES) {
    assert.ok(re instanceof RegExp && re.flags.includes('g'), String(re));
    assert.equal(typeof fn, 'function');
    re.lastIndex = 0;
    assert.equal(re.exec(''), null, 'matches the empty string: ' + re);
  }
});

test('applies: Go, Rust, JVM, C#, Swift, C, C++ and Objective-C sources, and nothing else', () => {
  const yes = ['main.go', 'src/lib.rs', 'App.java', 'Main.kt', 'script.kts', 'core/Hash.scala', 'ci/Sign.groovy', 'Svc.cs', 'K.swift',
    'a.c', 'a.cc', 'a.cpp', 'a.cxx', 'a.h', 'a.hpp', 'Hash.m', 'Hash.mm', 'C:\\repo\\SRC\\MAIN.GO'];
  for (const p of yes) assert.equal(MOD.applies(kindOf(p), p), true, p);
  const no = ['app.js', 'a.ts', 'x.py', 'run.sh', 'go.mod', 'pom.xml', 'a.php', 'README.md', '.env', 'key.pem', 'build.gradle',
    'index.html', 'a.dart', 'a.zig', 'Jenkinsfile', 'config.yaml', 'main.tf', 'package.json'];
  for (const p of no) assert.equal(MOD.applies(kindOf(p), p), false, p);
  assert.equal(MOD.applies('hash', 'a.go'), false, 'a Go name read as another kind');
  assert.equal(MOD.applies('js', null), false);
  assert.equal(MOD.applies(undefined, 7), false);
});

test('hostile input: arrays, never a throw; a 2 MB file read whole; past the limit nothing', () => {
  for (const bad of [null, undefined, 7, NaN, {}, [], true]) {
    assert.deepEqual(scanWith([MOD], 'a.go', bad), []);
    assert.deepEqual(scanWith([MOD], bad, 'sum := md5.Sum(b)'), []);
  }
  const B = String.fromCharCode(92);
  for (const [re, fn] of MOD.RULES) {
    for (const t of ['', 'x', '\u0000\uffff', '((((', '))))', '"' + B, "'", '`', 'r#"', '@"', '"""']) {
      re.lastIndex = 0; const m = re.exec(t); if (m) assert.ok(Array.isArray(fn(m, t, m.index, 'a.go')));
    }
  }
  const binary = Array.from({ length: 5000 }, (_, i) => String.fromCharCode(i % 256)).join('');
  for (const p of ['blob.go', 'blob.rs', 'blob.java', 'blob.cs', 'blob.swift', 'blob.c']) assert.ok(Array.isArray(scanWith([MOD], p, binary)), p);
  const filler = lines('\tx := y + 1', '\tlog.Printf("value %d", x)', '\tif err != nil { return err }', '');
  const big = filler.repeat(Math.floor((2 * 1024 * 1024 - 200) / filler.length)) + lines('sum := sha256.Sum256(b)', 'blk, _ := des.NewCipher(k)');
  const t0 = Date.now();
  assert.deepEqual(scanWith([MOD], 'big.go', big).map((h) => h.primitive), ['sha-256', 'des']);
  assert.ok(Date.now() - t0 < 20000, 'a 2 MB file is read in under 20 seconds');
  assert.deepEqual(scanWith([MOD], 'too-big.go', 'sum := md5.Sum(b)\n' + 'x'.repeat(2 * 1024 * 1024)), [], 'past the reader limit');
});

test('performance: unclosed quotes, brackets and raw strings never make the string mask or a rule back up', () => {
  const B = String.fromCharCode(92), Q = '"';
  for (const unit of [Q + B, Q + B + B, "'" + B, '@' + Q + Q + Q, Q + Q + Q + Q, 'r#' + Q + Q, '`' + B, 'f(', 'Hmac<a.', 'Cipher.getInstance(x', 'EVP_sha1()(']) {
    const t = unit.repeat(Math.floor(2e6 / unit.length)) + ' ', t0 = Date.now();
    NS.masked(t);
    for (const [re, fn] of MOD.RULES) { re.lastIndex = 0; let m, n = 0; while ((m = re.exec(t)) !== null && n++ < 200) assert.ok(Array.isArray(fn(m, t, m.index, 'a.c'))); }
    assert.ok(Date.now() - t0 < 20000, JSON.stringify(unit));
  }
});

test('performance: thousands of distinct names, each a lookup, stay within the budget', () => {
  const t0 = Date.now(), body = lines(...Array.from({ length: 6000 }, (_, k) => `blk${k}, _ := aes.NewCipher(key${k}[:]); md${k} := EVP_MD_fetch(NULL, name${k}, NULL); h${k} := hmac.New(f${k}, k)`));
  const big = lines(body, 'x'.repeat(Math.max(0, 2 * 1024 * 1024 - 200 - body.length)));
  assert.ok(Array.isArray(scanWith([MOD], 'big.go', big)));
  assert.ok(Date.now() - t0 < 30000, 'read in under 30 seconds');
  const t = lines(...Array.from({ length: 400 }, (_, k) => `const n${k} = "SHA1"`));
  assert.equal(NS.bound(t, 'n0'), 'SHA1');
  for (let k = 1; k < 400; k++) NS.bound(t, 'n' + k);
  assert.equal(NS.bound(t, 'n0'), 'SHA1', 'a name already read is kept');
  assert.equal(NS.bound(t, 'n399'), undefined, 'past the budget a name is not read');
  assert.equal(NS.look(t, 'fresh', () => 1), undefined);
});

test('its own source shows nothing', () => {
  const src = readFileSync(new URL('../src/rules-native.mjs', import.meta.url), 'utf8');
  assert.deepEqual(scanWith([MOD], 'src/rules-native.mjs', src), []);
  assert.deepEqual(scanWith([BASE, MOD], 'src/rules-native.mjs', src), [], 'nor with the first rules beside it');
});

// ── reading helpers ──────────────────────────────────────────────────────────────────────────────────────────────────
test('once and has: a fact is worked out once per text, and afresh for another text', () => {
  let calls = 0;
  const make = () => ++calls;
  assert.equal(NS.once('text a', 'k', make), 1);
  assert.equal(NS.once('text a', 'k', make), 1, 'the same text: the fact is kept');
  assert.equal(NS.once('text b', 'k', make), 2, 'another text: worked out again');
  assert.equal(NS.MEMO.t, 'text b');
  assert.equal(NS.has('abc', /b/), true);
  assert.equal(NS.has('xyz', /b/), false);
  assert.equal(NS.get({ a: 1 }, 'a'), 1);
  assert.equal(NS.get({ a: 1 }, 'constructor'), undefined, 'never an inherited name');
});

test('inString: every string form of these languages, and the code around it', () => {
  const at = (t, s, k = 0) => { let i = -1; for (let n = 0; n <= k; n++) i = t.indexOf(s, i + 1); return NS.inString(t, i); };
  const go = 'x := "md5.Sum(a)"; y := md5.Sum(b)';
  assert.equal(at(go, 'md5', 0), true);
  assert.equal(at(go, 'md5', 1), false);
  const raw = lines('const usage = `', '  md5.Sum(x)', '`', 'z := md5.Sum(y)');
  assert.equal(at(raw, 'md5', 0), true, 'a Go raw string runs over lines');
  assert.equal(at(raw, 'md5', 1), false);
  const block = lines('val t = """', '  MessageDigest.getInstance("MD5")', '"""', 'val d = MessageDigest.getInstance("SHA-1")');
  assert.equal(at(block, 'MessageDigest', 0), true, 'a text block');
  assert.equal(at(block, 'MessageDigest', 1), false);
  const rust = lines('let h = r#"Sha256::digest(x) and "quotes""#;', 'let d = Sha256::digest(x);');
  assert.equal(at(rust, 'Sha256', 0), true, 'a Rust raw string with quotes inside');
  assert.equal(at(rust, 'Sha256', 1), false);
  const cs = lines('var h = @"SHA256.Create() ""quoted""', 'MD5.Create()";', 'var m = MD5.Create();');
  assert.equal(at(cs, 'MD5', 0), true, 'a C# verbatim string with doubled quotes');
  assert.equal(at(cs, 'MD5', 1), false);
  assert.equal(at("if (c == '\"') { x = MD5(b); }", 'MD5'), false, 'a quote in a character literal opens nothing');
  assert.equal(at('s = "unclosed MD5(x)\ny = MD5(z)', 'MD5', 1), false, 'an unclosed string ends at its line');
  assert.equal(at("fn f<'a>(x: &'a [u8]) { Sha256::digest(x) }", 'Sha256'), false, 'Rust lifetimes are not quotes');
  assert.equal(at("fn f(x: &'static [u8]) -> Vec<u8> { Sha256::digest(x) }", 'Sha256'), false, 'a lone lifetime is not a quote');
  assert.equal(at("println 'MessageDigest.getInstance(MD5) is old'", 'MessageDigest'), true, 'a Groovy single-quoted string');
  assert.equal(NS.masked('a "b" c'), 'a     c');
});

test('lineOf, args, callee, strs: the line, a call\'s arguments, the call around an index, the strings written', () => {
  const t = 'one\nx := f(a, g(b), c) + d\nthree';
  assert.equal(NS.lineOf(t, t.indexOf('g(')), 'x := f(a, g(b), c) + d');
  assert.equal(NS.lineOf('only', 2), 'only');
  assert.equal(NS.args(t, t.indexOf('f(') + 2), 'a, g(b), c');
  assert.equal(NS.args('a(b', 0), 'a(b', 'no closing bracket: the window');
  assert.equal(NS.args(')x', 0), '');
  assert.equal(NS.args('', 0), '');
  const c = 'HMAC_Init_ex(h, k, kl, EVP_sha512(), NULL); HMAC(EVP_sha1(), k); f(g(x), EVP_md5()); x = EVP_md5(); obj.method (a, EVP_sha256())';
  assert.equal(NS.callee(c, c.indexOf('EVP_sha512')), 'HMAC_Init_ex');
  assert.equal(NS.callee(c, c.indexOf('EVP_sha1')), 'HMAC');
  assert.equal(NS.callee(c, c.indexOf('EVP_md5')), 'f');
  assert.equal(NS.callee(c, c.lastIndexOf('EVP_md5')), '');
  assert.equal(NS.callee(c, c.indexOf('EVP_sha256')), 'obj.method');
  assert.equal(NS.callee('EVP_md5()', 0), '');
  assert.deepEqual(NS.strs(`f("a", 'b', "c\\"d", x)`), ['a', 'b', 'c\\"d']);
});

test('valueOf: a string written in the argument, else the string its name is bound to, else the name', () => {
  const t = lines('private static final String ALGO = "SHA-1";', 'const val CIPHER: String = "AES/GCM/NoPadding"', 'if (algo == "MD5") {}', "def g = 'SHA-512'");
  assert.equal(NS.valueOf(t, '"SHA-256"'), 'SHA-256');
  assert.equal(NS.valueOf(t, "'MD5'"), 'MD5');
  assert.equal(NS.valueOf(t, 'ALGO'), 'SHA-1');
  assert.equal(NS.valueOf(t, 'Config.CIPHER'), 'AES/GCM/NoPadding');
  assert.equal(NS.valueOf(t, 'g'), 'SHA-512');
  assert.equal(NS.valueOf(t, 'algo'), 'algo', 'a comparison is not a binding');
  assert.equal(NS.valueOf(t, 'KeyProperties.KEY_ALGORITHM_EC'), 'KEY_ALGORITHM_EC');
  assert.equal(NS.valueOf(t, 'getAlgo()'), 'getAlgo');
  assert.equal(NS.valueOf(t, '"SHA-" + bits'), 'SHA-bits');
  assert.equal(NS.valueOf(t, 'ALGO + "/x"'), 'SHA-1/x', 'a concatenation, each part read');
  assert.equal(NS.valueOf(t, '"$g/x ${ALGO}"'), 'SHA-512/x SHA-1', 'a template, each name read through its binding');
  assert.equal(NS.valueOf(t, '"$missing"'), '$missing');
  assert.equal(NS.valueOf(t, '"a+b"'), 'a+b', 'a plus inside a string is not a concatenation');
  assert.equal(NS.valueOf(t, '---'), '---');
  assert.equal(NS.bound(t, 'ALGO'), 'SHA-1');
  assert.equal(NS.bound(t, 'nothing'), undefined);
  const g = 'h := sha512.New\nvar mk = md5.New';
  assert.equal(NS.goBound(g, 'h'), 'sha512.New');
  assert.equal(NS.goBound(g, 'mk'), 'md5.New');
  assert.equal(NS.goBound(g, 'x'), undefined);
  assert.equal(NS.goBound(g, 'a.b'), undefined, 'only a plain name');
  assert.equal(NS.digestOf(g, 'pw, salt, 1, 32, sha1.New'), 'SHA1');
  assert.equal(NS.digestOf(g, 'pw, salt, 1, 32, h'), 'SHA512');
  assert.equal(NS.digestOf(g, 'pw, salt, 1, 32, other'), '');
  const j = 'enum A { X("MD5"), Y("SHA-256"), Z("HmacSHA1"), W("AES/GCM/NoPadding") }';
  assert.deepEqual(NS.written(j, 'MessageDigest'), ['md5', 'sha-256']);
  assert.deepEqual(NS.written(j, 'Mac'), ['hmac-sha1']);
  assert.deepEqual(NS.written(j, 'Cipher'), ['aes-unknown']);
  assert.deepEqual(NS.written(j, 'KEM'), [], 'an API with no list of kinds');
});

// ── names ────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('named: algorithm names in the spellings of JCA, .NET, OpenSSL, Botan, Tink, NSec and the constant prefixes', () => {
  const cases = [
    ['SHA-256', '', ['sha-256']], ['SHA', '', ['sha1']], ['sha1', '', ['sha1']], ['MD5', '', ['md5']], ['SHA-512/256', '', ['sha-512']], ['SHA2-384', '', ['sha-384']],
    ['SHA3-256', '', ['sha3']], ['KECCAK-256', '', ['sha3']], ['BLAKE2b512', '', ['blake2']], ['BLAKE3', '', ['blake3']], ['SHA-224', '', ['sha-256']], ['SHA512999', '', []],
    ['HmacSHA256', '', ['hmac-sha256']], ['HmacSHA1', '', ['hmac-sha1']], ['HMAC(SHA-384)', '', ['hmac-sha384']], ['HmacSha256_256', '', ['hmac-sha256']], ['HMACSHA3-512', '', ['hmac-sha512']], ['HmacMD5', '', ['hmac-md5']], ['HMAC', '', []],
    ['PBKDF2WithHmacSHA1', '', ['pbkdf2-sha1']], ['PBKDF2WithHmacSHA512', '', ['pbkdf2-sha256']], ['PBKDF2', '', ['pbkdf2-sha1']], ['PBKDF2(SHA-256)', '', ['pbkdf2-sha256']],
    ['PBEWithMD5AndDES', '', ['md5', 'des']], ['PBEWithSHA1AndDESede', '', ['sha1', '3des']], ['PBEWithHmacSHA256AndAES_256', '', ['pbkdf2-sha256', 'aes-256']],
    ['HKDF-SHA256', '', ['hkdf-sha256']], ['HkdfSha512', '', ['hkdf-sha256']], ['HKDF', '', []],
    ['SHA256withRSA', '', ['rsa-pkcs1']], ['SHA1withRSA', '', ['rsa-pkcs1', 'sha1']], ['MD5withRSA', '', ['rsa-pkcs1', 'md5']], ['SHA256withRSA/PSS', '', ['rsa-pss']], ['SHA256withRSAandMGF1', '', ['rsa-pss']],
    ['SHA384withECDSA', '', ['ecdsa']], ['SHA256withECDSAinP1363Format', '', ['ecdsa']], ['SHA1withDSA', '', ['dsa', 'sha1']], ['NONEwithECDSA', '', ['ecdsa']],
    ['RSASSA-PSS', '', ['rsa-pss']], ['EMSA4(SHA-256)', '', ['rsa-pss']], ['EMSA3(SHA-256)', '', ['rsa-pkcs1']], ['PKCS1v15(SHA-256)', '', ['rsa-pkcs1']], ['OAEP(SHA-256)', '', ['rsa-oaep']], ['EME-OAEP(SHA-1)', '', ['rsa-oaep']],
    ['RSA/ECB/OAEPWithSHA-256AndMGF1Padding', 'cipher', ['rsa-oaep']], ['RSA/ECB/PKCS1Padding', 'cipher', ['rsa-pkcs1']], ['RSA/NONE/NoPadding', 'cipher', ['rsa']], ['RSA', 'cipher', ['rsa-pkcs1']], ['RSA', '', ['rsa']], ['rsaEncryption', '', ['rsa']],
    ['Ed25519', '', ['ed25519']], ['EdDSA', '', ['ed25519']], ['Ed448', '', ['ed448']], ['X25519', '', ['x25519']], ['XDH', '', ['x25519']], ['X448', '', ['x448']], ['CURVE448', '', ['x448']],
    ['X25519MLKEM768', '', ['ml-kem']], ['ML-KEM-768', '', ['ml-kem']], ['Kyber768', '', ['ml-kem']], ['ML-DSA-65', '', ['ml-dsa']], ['Dilithium3', '', ['ml-dsa']], ['SLH-DSA-SHA2-128s', '', ['slh-dsa']], ['SphincsPlus', '', ['slh-dsa']],
    ['EC', '', ['ecdsa']], ['EC', 'agree', ['ecdh']], ['ECDSA', '', ['ecdsa']], ['ECDH', '', ['ecdh']], ['ECIES', '', ['ecdh']], ['ECDSA_P384', '', ['p-384']], ['ECDH_P521', '', ['p-521']],
    ['DH', '', ['dh']], ['DiffieHellman', '', ['dh']], ['DH14SHA256', '', ['dh']], ['DSA', '', ['dsa']],
    ['AES', '', ['aes-unknown']], ['AES/GCM/NoPadding', '', ['aes-unknown']], ['AES_256/GCM/NoPadding', '', ['aes-256']], ['aes-128-cbc', '', ['aes-128']], ['AES-192', '', ['aes-192']], ['Rijndael', '', ['aes-unknown']],
    ['DESede/CBC/PKCS5Padding', '', ['3des']], ['TripleDES', '', ['3des']], ['3DES', '', ['3des']], ['DES/ECB/PKCS5Padding', '', ['des']], ['RC4', '', ['rc4']], ['ARCFOUR', '', ['rc4']],
    ['ChaCha20-Poly1305', '', ['chacha20-poly1305']], ['XChaCha20Poly1305', '', ['chacha20-poly1305']], ['XSalsa20Poly1305', '', ['xsalsa20-poly1305']],
    ['Argon2id', '', ['argon2']], ['SCRYPT', '', ['scrypt']], ['bcrypt', '', ['bcrypt']], ['TLSv1.2', '', ['tls-classic']], ['TLS', '', ['tls-classic']], ['SSLv3', '', ['tls-classic']], ['X.509', '', ['x509-classic']], ['PKCS12', '', ['x509-classic']],
    ['secp256r1', '', ['p-256']], ['prime256v1', '', ['p-256']], ['P-384', '', ['p-384']], ['nistP521', '', ['p-521']], ['secp256k1', '', ['secp256k1']], ['NID_X9_62_prime256v1', '', ['p-256']], ['X9_62_PRIME256V1', '', ['p-256']],
    ['KEY_ALGORITHM_EC', '', ['ecdsa']], ['KEY_ALGORITHM_HMAC_SHA256', '', ['hmac-sha256']], ['BCRYPT_SHA256_ALGORITHM', '', ['sha-256']], ['CALG_AES_256', '', ['aes-256']],
    ['1.2.840.10045.3.1.7', '', ['p-256']], [' 1.3.132.0.10 ', '', ['secp256k1']], ['brainpoolP256r1', '', []], ['Blowfish', '', []], ['', '', []], [null, '', []],
  ];
  for (const [s, api, want] of cases) assert.deepEqual(NS.named(s, api), want, String(s) + ' ' + api);
  assert.deepEqual(NS.named('EC'), ['ecdsa'], 'no api given');
  assert.equal(NS.UP('NID_X9_62_prime256v1'), 'PRIME256V1');
  assert.equal(NS.UP('ALGORITHM'), 'ALGORITHM', 'a whole name is never cut away');
});

test('pbk, joseOf, groupsOf, suitesOf, sshOf: the lists TLS, SSH and JOSE settings take', () => {
  assert.equal(NS.pbk(''), 'pbkdf2-sha1');
  assert.equal(NS.pbk('SHA1'), 'pbkdf2-sha1');
  assert.equal(NS.pbk('MD5'), 'pbkdf2-sha1');
  assert.equal(NS.pbk('SHA256'), 'pbkdf2-sha256');
  assert.equal(NS.pbk('XYZ'), 'unknown');
  const jose = [['RS256', ['jwt-rs']], ['RSA', ['jwt-rs']], ['RSA256', ['jwt-rs']], ['RsaSha256Signature', ['jwt-rs']], ['RSA_USING_SHA256', ['jwt-rs']], ['PS384', ['jwt-ps']], ['RSAPSS', ['jwt-ps']], ['pss', ['jwt-ps']],
    ['RsaSsaPssSha256', ['jwt-ps']], ['ES256', ['jwt-es']], ['ECDSA', ['jwt-es']], ['EcdsaSha384', ['jwt-es']], ['ECDSA_USING_P256_CURVE_AND_SHA256', ['jwt-es']], ['ES256K', ['jwt-es', 'secp256k1']], ['ECDSA256K', ['jwt-es', 'secp256k1']],
    ['HS512', ['jwt-hs']], ['HMAC', ['jwt-hs']], ['HMAC256', ['jwt-hs']], ['HmacSha256', ['jwt-hs']], ['EdDSA', ['jwt-eddsa']], ['Ed25519', ['jwt-eddsa']], ['RSA_OAEP_256', ['rsa-oaep']], ['RSA1_5', ['rsa-pkcs1']],
    ['ECDH_ES_A256KW', ['ecdh']], ['A128GCM', ['aes-128']], ['A192KW', ['aes-192']], ['A256CBC_HS512', ['aes-256']], ['Aes256Gcm', ['aes-256']], ['none', []], ['Header', []]];
  for (const [n, want] of jose) assert.deepEqual(NS.joseOf(n), want, n);
  assert.deepEqual(NS.groupsOf('X25519MLKEM768:X25519'), ['tls-pq-hybrid'], 'a classic fallback beside a hybrid is still a post-quantum offer');
  assert.deepEqual(NS.groupsOf('X25519:secp384r1'), ['tls-classic', 'tls-classic']);
  assert.deepEqual(NS.groupsOf('Header'), []);
  assert.deepEqual(NS.groupsOf('tls.SecP256r1MLKEM768, tls.CurveP384'), ['tls-pq-hybrid']);
  assert.deepEqual(NS.groupsOf('secp256r1,ffdhe2048,P-521,x448,brainpoolP256r1,X25519Kyber768Draft00'), ['tls-pq-hybrid']);
  assert.deepEqual(NS.groupsOf('admins, devs'), []);
  assert.deepEqual(NS.suitesOf('TLS_RSA_WITH_3DES_EDE_CBC_SHA'), ['tls-classic', '3des']);
  assert.deepEqual(NS.suitesOf('RC4-SHA:DES-CBC3-SHA'), ['tls-classic', '3des', 'rc4']);
  assert.deepEqual(NS.suitesOf('EDH-RSA-DES-CBC-SHA'), ['tls-classic', 'des']);
  assert.deepEqual(NS.suitesOf('TLS_RSA_WITH_DES_CBC_SHA'), ['tls-classic', 'des']);
  assert.deepEqual(NS.suitesOf('TLS_AES_128_GCM_SHA256'), ['tls-classic']);
  assert.deepEqual(NS.sshOf('curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1,mlkem768x25519-sha256'), ['tls-pq-hybrid'], 'a hybrid offer: the classic exchanges are its fallbacks');
  assert.deepEqual(NS.sshOf('curve25519-sha256,ecdh-sha2-nistp384,diffie-hellman-group14-sha256,curve448-sha512,ecdh-sha2-nistp521,ecdh-sha2-nistp256'), ['x25519', 'ecdh', 'p-384', 'dh', 'x448', 'ecdh', 'p-521', 'ecdh', 'p-256'], 'no hybrid: what it names');
  assert.deepEqual(NS.sshOf('sntrup761x25519-sha512@openssh.com,curve25519-sha256'), ['tls-pq-hybrid']);
  assert.deepEqual(NS.sshOf('mlkem768x25519-sha256,curve25519-sha256,aes256-gcm@openssh.com,hmac-sha1,ssh-ed25519'), ['tls-pq-hybrid', 'aes-256', 'hmac-sha1', 'ssh-ed25519'], 'ciphers, MACs and host keys beside a hybrid still count');
  assert.deepEqual(NS.sshOf('{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519, "curve25519-sha256"}'), ['tls-pq-hybrid'], 'a Go list with a hybrid constant');
  assert.deepEqual(NS.sshHits('ecdh-sha2-nistp256', 'v').map((x) => x[0] + ' ' + AX[x[1]]), ['ecdh C', 'p-256 C'], 'the curve of a key exchange is confidentiality');
  assert.deepEqual(NS.sshHits('ecdsa-sha2-nistp256', 'v').map((x) => x[0] + ' ' + AX[x[1]]), ['ssh-ecdsa ID']);
  assert.deepEqual(NS.sshOf('ssh-ed25519, rsa-sha2-512, ssh-rsa, ecdsa-sha2-nistp384, sk-ssh-ed25519@openssh.com, ssh-dss'), ['ssh-ed25519', 'ssh-rsa', 'ssh-rsa', 'ssh-ecdsa', 'ssh-ed25519', 'dsa']);
  assert.deepEqual(NS.sshOf('"aes128-ctr","aes192-cbc","aes256-gcm@openssh.com","chacha20-poly1305@openssh.com","3des-cbc","arcfour256"'), ['aes-128', 'aes-192', 'aes-256', 'chacha20-poly1305', '3des', 'rc4']);
  assert.deepEqual(NS.sshOf('hmac-sha2-256-etm@openssh.com hmac-sha2-512 hmac-sha1 hmac-md5 umac-64@openssh.com'), ['hmac-sha256', 'hmac-sha512', 'hmac-sha1', 'hmac-md5']);
});

test('fileAes, sized and keyAes: AES takes the size the call names, else the one size the file shows, else unknown', () => {
  assert.equal(NS.fileAes('kg.init(256);'), 'aes-256');
  assert.equal(NS.fileAes('key := make([]byte, 24)'), 'aes-192');
  assert.equal(NS.fileAes('aes.KeySize = 128;'), 'aes-128');
  assert.equal(NS.fileAes('let key = SymmetricKey(size: .bits256)'), 'aes-256');
  assert.equal(NS.fileAes('private static final int KEY_LENGTH_BITS = 128;'), 'aes-128');
  assert.equal(NS.fileAes('byte[] key = new byte[32]; kg.init(256);'), 'aes-256', 'one size stated twice');
  assert.equal(NS.fileAes('kg.init(128); byte[] macKey = new byte[32];'), 'aes-unknown', 'two sizes');
  assert.equal(NS.fileAes('Cipher c = Cipher.getInstance(T); byte[] iv = new byte[16];'), 'aes-unknown', 'an IV is not a key');
  assert.equal(NS.fileAes('unsigned char key[16]; mbedtls_aes_setkey_enc(&ctx, key, 128);'), 'aes-128');
  assert.equal(NS.fileAes('dk := pbkdf2.Key(pw, salt, 4096, 32, sha256.New)'), 'aes-256');
  assert.equal(NS.sized('kg.init(192);')('aes-unknown'), 'aes-192');
  assert.equal(NS.sized('kg.init(192);')('aes-128'), 'aes-128');
  assert.equal(NS.sized('kg.init(192);')('rsa'), 'rsa');
  assert.equal(NS.keyAes('', 'key[:16]'), 'aes-128');
  assert.equal(NS.keyAes('', 'key[..32]'), 'aes-256');
  assert.equal(NS.keyAes('', 'k[0..24]'), 'aes-192');
  assert.equal(NS.keyAes('', '[]byte("0123456789abcdef")'), 'aes-128');
  assert.equal(NS.keyAes('var key [32]byte', 'key[:]'), 'aes-256');
  assert.equal(NS.keyAes('', 'key'), 'aes-unknown');
});

test('keyFiles, digestIn, pad, axisOf, curveAx: key files, digests, RSA paddings and axes', () => {
  const kf = (s) => NS.keyFiles(s).map((h) => h[0] + ' ' + AX[h[1]]);
  assert.deepEqual(kf('"certs/server.key", "certs/server.crt"'), ['private-key-file C']);
  assert.deepEqual(kf('"keys/signing-key.pem"'), ['private-key-file C']);
  assert.deepEqual(kf('"private.pem"'), ['private-key-file C']);
  assert.deepEqual(kf('"config/keystore.jks"'), ['private-key-file C']);
  assert.deepEqual(kf('"deploy/id_ed25519"'), ['private-key-file C', 'ssh-ed25519 ID']);
  assert.deepEqual(kf('"id_rsa"'), ['private-key-file C', 'ssh-rsa ID']);
  for (const s of ['"/etc/ssl/private/server.key"', '"~/.ssh/id_rsa"', '"C:/keys/a.key"', '"$HOME/k.key"', '"certs/ca.pem"', '"cert.crt"', '"keys/id_rsa.pub"', 'path']) assert.deepEqual(kf(s), [], s);
  assert.equal(NS.digestIn('EVP_sha1()'), 'SHA1');
  assert.equal(NS.digestIn('HashAlgorithmName.SHA512'), 'SHA512');
  assert.equal(NS.digestIn('kCCPRFHmacAlgSHA256'), 'SHA256');
  assert.equal(NS.digestIn('MessageDigest::sha3_256()'), 'SHA3256');
  assert.equal(NS.digestIn('md5.New'), 'MD5');
  assert.equal(NS.digestIn('SHA-384'), 'SHA384');
  assert.equal(NS.digestIn('SHA2560'), '', 'not a digest name');
  assert.equal(NS.digestIn('nothing'), '');
  const pd = (s) => NS.pad(s, 'v').map((h) => h[0] + ' ' + AX[h[1]]);
  assert.deepEqual(pd('Oaep::new'), ['rsa-oaep C']);
  assert.deepEqual(pd('Pss::new'), ['rsa-pss ID']);
  assert.deepEqual(pd('Pkcs1v15Encrypt'), ['rsa-pkcs1 C']);
  assert.deepEqual(pd('Pkcs1v15Sign::new'), ['rsa-pkcs1 ID']);
  assert.deepEqual(pd('RsaKeyPair'), ['rsa ID']);
  assert.deepEqual(pd(''), []);
  assert.equal(NS.axisOf('hmac-sha1'), 'integrity');
  assert.equal(NS.axisOf('git-sha1'), 'integrity');
  assert.equal(NS.axisOf('private-key-file'), 'confidentiality');
  assert.equal(NS.axisOf('dh'), 'confidentiality');
  assert.equal(NS.axisOf('dsa'), 'identity');
  assert.equal(NS.axisOf('ecdsa'), 'identity');
  assert.equal(NS.curveAx('ECDiffieHellman.Create(c)', 0, 'p-256'), 'confidentiality');
  assert.equal(NS.curveAx('ECDsa.Create(c)', 0, 'p-384'), 'identity');
  assert.equal(NS.curveAx('ECDsa.Create(c)', 0), 'identity');
  assert.equal(NS.curveAx('x.ScalarMult(a)', 0, 'secp256k1'), 'confidentiality');
  assert.equal(NS.curveAx('ECDH', 0, 'sha1'), 'integrity');
});

test('crate, fetched, mbed, mbedConst, wolf, cpp: the readers several rules share', () => {
  const p = (out) => out.map((h) => h[0] + ' ' + AX[h[1]]);
  assert.deepEqual(p(NS.crate('sha2', 'sha2::{Sha512, Digest};', 0)), ['sha-512 I']);
  assert.deepEqual(p(NS.crate('sha2', 'sha2::Digest;', 0)), ['sha-256 I']);
  assert.deepEqual(p(NS.crate('aes_gcm', 'aes_gcm::{Aes256Gcm, Key};', 0)), ['aes-256 C']);
  assert.deepEqual(p(NS.crate('aes', 'aes::cipher::KeyInit;\nfn f() { kg.init(128); }', 0)), ['aes-128 C']);
  assert.deepEqual(p(NS.crate('p256', 'p256::ecdh::EphemeralSecret;', 0)), ['p-256 C', 'ecdh C']);
  assert.deepEqual(p(NS.crate('p256', 'p256::ecdsa::SigningKey;\nuse x::ecdh;', 0)), ['p-256 ID'], 'only the statement it sits in');
  assert.deepEqual(p(NS.crate('pqcrypto_traits', 'pqcrypto_traits::kem;', 0)), []);
  assert.deepEqual(p(NS.crate('k256', 'k256::ecdsa', 0)), ['secp256k1 ID']);
  assert.deepEqual(p(NS.crate('crypto_box', 'crypto_box::SalsaBox', 0)), ['nacl-box C']);
  assert.deepEqual(p(NS.crate('crypto_secretbox', 'crypto_secretbox::XSalsa20Poly1305', 0)), ['xsalsa20-poly1305 C']);
  assert.deepEqual(NS.xmlDsig('RSASHA1'), ['rsa-pkcs1', 'sha1']);
  assert.deepEqual(NS.xmlDsig('RSASHA256'), ['rsa-pkcs1']);
  assert.deepEqual(NS.xmlDsig('DSA'), ['dsa', 'sha1']);
  assert.deepEqual(NS.xmlDsig('HMACSHA1'), ['hmac-sha1']);
  assert.deepEqual(NS.xmlDsig('SHA512'), ['sha-512']);
  assert.deepEqual(NS.xmlDsig('ExcC14NTransform'), []);
  assert.deepEqual(p(NS.fetched('EVP_MAC_fetch', '"HMAC"', 'OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA512", 0)')), ['hmac-sha512 I']);
  assert.deepEqual(p(NS.fetched('EVP_KDF_fetch', '"HKDF"', 'x = EVP_sha256();')), ['hkdf-sha256 C']);
  assert.deepEqual(p(NS.fetched('EVP_KDF_fetch', '"HKDF"', '')), ['unknown C']);
  assert.deepEqual(p(NS.fetched('EVP_KDF_fetch', 'NULL, "PBKDF2", NULL', '"digest", "SHA1"')), ['pbkdf2-sha1 C']);
  assert.deepEqual(p(NS.fetched('EVP_PKEY_CTX_new_from_name', 'NULL, "X448", NULL', '')), ['x448 C']);
  assert.deepEqual(p(NS.fetched('EVP_KEYEXCH_fetch', 'NULL, "EC", NULL', '')), ['ecdh C']);
  assert.deepEqual(p(NS.fetched('EVP_PKEY_Q_keygen', 'NULL, NULL, "SM2"', '')), ['unknown ID']);
  assert.deepEqual(p(NS.fetched('EVP_CIPHER_fetch', 'NULL, "AES-128-CBC", NULL', '')), ['aes-128 C']);
  const mb = (fam, rest, a, t = '') => p(NS.mbed([0, fam, rest], t, a));
  assert.deepEqual(mb('aes', '_setkey_enc', '&ctx, key, 256'), ['aes-256 C']);
  assert.deepEqual(mb('aes', '_crypt_cbc', '&ctx, MBEDTLS_AES_ENCRYPT, n, iv, in, out', 'mbedtls_aes_setkey_dec(&c, k, 192);'), ['aes-192 C']);
  assert.deepEqual(mb('rsa', '_rsassa_pss_sign', ''), ['rsa-pss ID']);
  assert.deepEqual(mb('rsa', '_gen_key', ''), ['rsa ID']);
  assert.deepEqual(mb('hkdf', '', 'mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), s'), ['hkdf-sha256 C']);
  assert.deepEqual(mb('hkdf', '', 'info, s'), ['unknown C']);
  assert.deepEqual(mb('ssl_conf', '_max_version', ''), ['tls-classic C']);
  assert.deepEqual(mb('ssl_conf', '_authmode', ''), []);
  assert.deepEqual(mb('sha512', '', 'in, n, out, 0'), ['sha-512 I']);
  assert.deepEqual(mb('sha512', '_starts', '&ctx, 1'), ['sha-384 I']);
  assert.deepEqual(mb('arc4', '_setup', ''), ['rc4 C']);
  const mc = (kind, x, t = '') => p(NS.mbedConst(['MBEDTLS_' + kind + '_' + x, kind, x], t, 0));
  assert.deepEqual(mc('PK', 'RSA'), ['rsa ID']);
  assert.deepEqual(mc('PK', 'NONE'), []);
  assert.deepEqual(mc('MD', 'SHA1'), ['sha1 I']);
  assert.deepEqual(mc('MD', 'SHA1', 'mbedtls_md_hmac_starts(&c, k, n);'), ['hmac-sha1 I']);
  assert.deepEqual(mc('SSL_IANA_TLS_GROUP', 'X25519'), ['tls-classic C']);
  assert.deepEqual(mc('RSA_PKCS', 'V15'), ['rsa-pkcs1 ID']);
  assert.deepEqual(mc('RSA_PKCS', 'V21'), ['rsa ID']);
  assert.deepEqual(mc('CIPHER', 'AES_128_CBC'), ['aes-128 C']);
  assert.deepEqual(mc('ECP_DP', 'SECP256K1'), ['secp256k1 ID']);
  const wf = (name, a, t = '') => p(NS.wolf(name, a, t));
  assert.deepEqual(wf('AesSetKey', '&aes, key, 32, iv, AES_ENCRYPTION'), ['aes-256 C']);
  assert.deepEqual(wf('AesSetKey', '&aes, key, sizeof(key), iv, AES_ENCRYPTION'), ['aes-unknown C']);
  assert.deepEqual(wf('HmacSetKey', '&h, SHA512, k, n'), ['hmac-sha512 I']);
  assert.deepEqual(wf('HmacSetKey', '&h, type, k, n'), ['unknown I']);
  assert.deepEqual(wf('HKDF', 'SHA1, ik'), ['hmac-sha1 C']);
  assert.deepEqual(wf('HKDF', 'type, ik'), ['unknown C']);
  assert.deepEqual(wf('MakeRsaKey', ''), ['rsa ID']);
  assert.deepEqual(wf('FreeRng', ''), []);
  const cp = (name, t = '') => p(NS.cpp(name, t, 0));
  assert.deepEqual(cp('RSASS', 'RSASS<PSS, SHA256>'), ['rsa-pss ID']);
  assert.deepEqual(cp('RSASS', 'RSASS<PKCS1v15, SHA1>'), ['rsa-pkcs1 ID']);
  assert.deepEqual(cp('secp384r1'), ['p-384 ID']);
  assert.deepEqual(cp('SHA3_256'), ['sha3 I']);
  assert.deepEqual(cp('AES', 'kg = 32; AES::DEFAULT_KEYLENGTH; byte key[32];'), ['aes-256 C']);
  assert.deepEqual(cp('StringSink'), []);
});

// ── fixtures: realistic files, one or two uses a line (the comment gives the line number) ──
const FX = {
  go: ['svc/crypto.go', lines(
    'package svc',
    'import (',
    '\t"golang.org/x/crypto/nacl/box"',
    '\t"golang.org/x/crypto/nacl/sign"',
    '\t"github.com/ProtonMail/gopenpgp/v2/helper"',
    ')',
    'func all() {',
    '\tsum := sha256.Sum256(data)',                                   // 8
    '\th := sha512.New384()',                                         // 9
    '\tm5 := md5.New()',                                              // 10
    '\tb := blake2b.Sum256(data); k3 := sha3.NewLegacyKeccak256()',   // 11
    '\thh := crypto.SHA3_256.New()',                                  // 12
    '\tmac := hmac.New(func() hash.Hash { return sha1.New() }, key)', // 13
    '\tmac2 := hmac.New(sha512.New384, key); mac3 := hmac.New(newHash, key)', // 14
    '\tct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)', // 15
    '\tsig, _ := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, d[:], nil)', // 16
    '\tsig2, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.MD5, d[:])', // 17
    '\tpk, _ := rsa.GenerateKey(rand.Reader, 3072); _ = rsa.PublicKey{}', // 18
    '\tder, _ := x509.CreateCertificateRequest(rand.Reader, &tpl, priv)', // 19
    '\tkey1, _ := x509.ParsePKCS1PrivateKey(blk.Bytes); key2, _ := x509.ParsePKCS8PrivateKey(b2); _ = x509.NewCertPool()', // 20
    '\tek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)',     // 21
    '\tx, y := elliptic.P521().ScalarMult(px, py, d)',                // 22
    '\tok := ecdsa.VerifyASN1(&ek.PublicKey, d[:], sig)',              // 23
    '\tpub, priv, _ := ed25519.GenerateKey(rand.Reader)',              // 24
    '\tcurve := ecdh.P384(); shared, _ := curve25519.X25519(sk, pk)',  // 25
    '\tdsig, _ := dsa.Sign(rand.Reader, dk, d[:])',                    // 26
    '\tblock, _ := aes.NewCipher(master[:16])',                        // 27
    '\tblock2, _ := aes.NewCipher([]byte("0123456789abcdef01234567"))', // 28
    '\tblock3, _ := aes.NewCipher(sessionKey)',                         // 29
    '\td1, _ := des.NewCipher(k8); d3, _ := des.NewTripleDESCipher(k24)', // 30
    '\trc, _ := rc4.NewCipher(k)',                                       // 31
    '\taead, _ := chacha20poly1305.New(k32)',                            // 32
    '\tak := argon2.Key(pw, salt, 3, 32*1024, 4, 32); bh, _ := bcrypt.GenerateFromPassword(pw, 12)', // 33
    '\tsk2, _ := scrypt.Key(pw, salt, 1<<15, 8, 1, 32)',                // 34
    '\tdk := pbkdf2.Key(pw, salt, 600000, 32, sha256.New); dk2 := pbkdf2.Key(pw, salt, 1000, 32, h)', // 35
    '\tr := hkdf.New(sha1.New, s, salt, info); r2 := hkdf.Expand(newHash, prk, info)', // 36
    '\tbpub, bpriv, _ := box.GenerateKey(rand.Reader); out := secretbox.Seal(nil, m, &n, &k)', // 37
    '\tsigned := sign.Sign(nil, msg, sk)',                                // 38
    '\tsigner, _ := ssh.NewSignerFromKey(priv); _ = ssh.InsecureIgnoreHostKey()', // 39
    '\tcfg := ssh.Config{MACs: []string{ssh.HMACSHA256ETM, "hmac-sha1"}, Ciphers: []string{"aes128-ctr", "3des-cbc", ssh.InsecureCipherRC4}}', // 40
    '\tcc := &ssh.ClientConfig{HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoECDSA256}}', // 41
    '\tcc.KeyExchanges = []string{"ecdh-sha2-nistp256", "mlkem768x25519-sha256"}', // 42
    '\tprefs := []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}',     // 43
    '\ttc := &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA}}', // 44
    '\tlog.Fatal(http.ListenAndServeTLS(":443", "deploy/tls/server.crt", "deploy/tls/server.key", nil))', // 45
    '\ttok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims); _, isRSA := t.Method.(*jwt.SigningMethodRSAPSS)', // 46
    '\tp := jwt.NewParser(jwt.WithValidMethods([]string{"HS256", "ES384"}))', // 47
    '\tenc, _ := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.RSA_OAEP_256, Key: pub}, nil)', // 48
    '\tkem, _ := mlkem.GenerateKey1024(); sk3, _ := mldsa65.GenerateKey(rand.Reader); s4 := slhdsa.Sign(k, m)', // 49
    '\tents, _ := openpgp.ReadArmoredKeyRing(f); w, _ := openpgp.Encrypt(buf, ents, nil, nil, nil)', // 50
    '\tarm, _ := helper.EncryptMessageArmored(pubKey, "hello")',          // 51
    '}')],
  rust: ['src/crypto.rs', lines(
    'use ring::{aead, agreement, digest, hmac, pbkdf2, signature};',             // 1
    'use sha2::{Sha384, Digest};',                                               // 2
    'use aes_gcm::{Aes128Gcm, KeyInit};',                                        // 3
    'use p384::ecdsa::{SigningKey, Signature};',                                 // 4
    'use p256::ecdh::EphemeralSecret;',                                          // 5
    'use k256::ecdsa::SigningKey as K;',                                         // 6
    'use ml_kem::{MlKem768, KemCore};',                                          // 7
    'type HmacSha512 = Hmac<Sha512>;',                                           // 8
    'fn all(data: &[u8]) {',                                                     // 9
    '    let d = Sha3_256::digest(data); let m = md5::compute(data);',          // 10
    '    let b = blake3::hash(data); let s1 = sha1::Sha1::from(data);',          // 11
    '    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm); let hk1 = SimpleHkdf::<Sha1>::new(None, ikm);', // 12
    '    pbkdf2_hmac::<Sha256>(pw, salt, 600_000, &mut out); pbkdf2::pbkdf2::<Hmac<Sha1>>(pw, salt, 1000, &mut o2);', // 13
    '    let ph = Pbkdf2.hash_password(pw, &salt);',                             // 14
    '    let sk = RsaPrivateKey::new(&mut rng, 2048)?; let r = Rsa::generate(2048)?;', // 15
    '    let enc = pk.encrypt(&mut rng, Pkcs1v15Encrypt, msg)?; let s = rsa::pss::BlindedSigningKey::<Sha256>::new(sk);', // 16
    '    let sig = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &h)?; let p = Padding::PKCS1_OAEP;', // 17
    '    let c = Cipher::des_ede3_cbc(); let md = MessageDigest::sha1();',        // 18
    '    let ed = PKey::generate_ed25519()?; let ec = EcKey::generate(&group)?;', // 19
    '    let mut xb = X509::builder()?; let g = EcGroup::from_curve_name(Nid::SECP384R1)?;', // 20
    '    let ver = signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_ASN1, pk);', // 21
    '    let kp = signature::Ed25519KeyPair::from_pkcs8(doc)?; let rv = &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY;', // 22
    '    let eph = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)?;', // 23
    '    let ub = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, k)?;',          // 24
    '    let dd = digest::digest(&digest::SHA512, data); let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, k), m);', // 25
    '    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA512, n, salt, pw, &mut out); let x = hkdf::Salt::new(hkdf::HKDF_SHA256, s);', // 26
    '    let a = Aes256Gcm::new(&key); let cb = cbc::Encryptor::<aes::Aes192>::new(k, iv);', // 27
    '    let cc = XChaCha20Poly1305::new(&k); let sb = XSalsa20Poly1305::new(&k); let bx = SalsaBox::new(&pk, &sk);', // 28
    '    let kp2 = mlkem::MlKem1024::generate(&mut rng); let alg = oqs::sig::Algorithm::Dilithium3;', // 29
    '    let ed2 = ed25519_dalek::SigningKey::generate(&mut csprng);',            // 30
    '    let cfg = CryptoProvider { kx_groups: vec![X25519MLKEM768, SECP256R1], ..rustls::crypto::aws_lc_rs::default_provider() };', // 31
    '    let pr = rustls::crypto::ring::default_provider();',                    // 32
    '    let cert = rcgen::generate_simple_self_signed(names)?; let kpr = KeyPair::generate_for(&rcgen::PKCS_ED25519)?;', // 33
    '    let pem = include_str!("../keys/signing-key.pem");',                    // 34
    '}')],
  sodium: ['src/box.rs', lines(
    'use sodiumoxide::crypto::{box_, secretbox, sign, pwhash};',
    'fn f() {',
    '    let (pk, sk) = box_::gen_keypair(); let c = secretbox::seal(m, &n, &k);',
    '    let s = sign::sign(m, &ssk); let h = pwhash::pwhash(pw, ops, mem);',
    '}')],
  java: ['src/main/java/app/Crypto.java', lines(
    'package app;',                                                                   // 1
    'import com.nimbusds.jose.*;',                                                    // 2
    'public class Crypto {',                                                          // 3
    '  private static final String DIGEST = "SHA-512";',                              // 4
    '  private static final int KEY_SIZE = 128;',                                     // 5
    '  void all() throws Exception {',                                                // 6
    '    MessageDigest a = MessageDigest.getInstance(DIGEST); MessageDigest b = MessageDigest.getInstance("SHA");', // 7
    '    MessageDigest c = MessageDigest.getInstance(algorithmFromConfig);',          // 8
    '    Mac m = Mac.getInstance("HmacMD5"); KeyGenerator kg = KeyGenerator.getInstance("HmacSHA384");', // 9
    '    Cipher ci = Cipher.getInstance("AES/CBC/PKCS5Padding"); Cipher c2 = Cipher.getInstance("AES_256/GCM/NoPadding");', // 10
    '    Cipher r1 = Cipher.getInstance("RSA"); Cipher r2 = Cipher.getInstance("RSA/ECB/NoPadding");', // 11
    '    Cipher d1 = Cipher.getInstance("DES/ECB/PKCS5Padding"); Cipher a4 = Cipher.getInstance("ARCFOUR");', // 12
    '    Cipher cc = Cipher.getInstance("ChaCha20-Poly1305"); Cipher pbe = Cipher.getInstance("PBEWithMD5AndDES");', // 13
    '    Signature s1 = Signature.getInstance("RSASSA-PSS"); Signature s2 = Signature.getInstance("SHA256withRSA/PSS");', // 14
    '    Signature s3 = Signature.getInstance("Ed25519"); Signature s4 = Signature.getInstance("SHA1withDSA");', // 15
    '    Signature s5 = Signature.getInstance("ML-DSA-65"); KEM kem = KEM.getInstance("ML-KEM");', // 16
    '    KeyPairGenerator g1 = KeyPairGenerator.getInstance("RSA"); KeyPairGenerator g2 = KeyPairGenerator.getInstance("XDH");', // 17
    '    KeyPairGenerator g3 = KeyPairGenerator.getInstance("DiffieHellman"); KeyFactory kf = KeyFactory.getInstance("EC");', // 18
    '    KeyAgreement ka = KeyAgreement.getInstance("ECDH"); KeyAgreement kb = KeyAgreement.getInstance("EC");', // 19
    '    SecretKeyFactory f1 = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); SecretKeyFactory f2 = SecretKeyFactory.getInstance("DESede");', // 20
    '    SSLContext ssl = SSLContext.getInstance("TLS"); CertificateFactory cf = CertificateFactory.getInstance("X.509");', // 21
    '    KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); KeyStore k2 = KeyStore.getInstance("JKS");', // 22
    '    kpg.initialize(new ECGenParameterSpec("secp384r1")); NamedParameterSpec n = NamedParameterSpec.ED448;', // 23
    '    X9ECParameters p = CustomNamedCurves.getByName("secp256k1");',             // 24
    '    Digest d = new SHA3Digest(256); HMac hm = new HMac(new SHA512Digest()); HMac h2 = new HMac(digest);', // 25
    '    PKCS5S2ParametersGenerator gen = new PKCS5S2ParametersGenerator(new SHA256Digest());', // 26
    '    HKDFBytesGenerator hk = new HKDFBytesGenerator(new SHA256Digest()); Ed448Signer e4 = new Ed448Signer(ctx);', // 27
    '    AsymmetricBlockCipher oa = new OAEPEncoding(new RSAEngine()); ECDHBasicAgreement ag = new ECDHBasicAgreement();', // 28
    '    BlockCipher bc = new AESEngine(); byte[] sc = SCrypt.generate(pw, salt, 16384, 8, 1, 32);', // 29
    '    X509v3CertificateBuilder xb = new JcaX509v3CertificateBuilder(issuer, serial, from, to, subject, pub);', // 30
    '    ContentSigner cs = new JcaContentSignerBuilder("SHA256withECDSA").build(priv);', // 31
    '    PGPSignatureGenerator pg = new PGPSignatureGenerator(new BcPGPContentSignerBuilder(alg, HashAlgorithmTags.SHA256));', // 32
    '    MLKEMKeyPairGenerator mk = new MLKEMKeyPairGenerator(); SLHDSASigner sl = new SLHDSASigner();', // 33
    '    PasswordEncoder p1 = new Pbkdf2PasswordEncoder("s"); PasswordEncoder p2 = Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();', // 34
    '    PasswordEncoder p3 = new MessageDigestPasswordEncoder("SHA-1"); PasswordEncoder p4 = new ShaPasswordEncoder(256);', // 35
    '    PasswordEncoder p5 = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); PasswordEncoder p6 = PasswordEncoderFactories.createDelegatingPasswordEncoder();', // 36
    '    String hp = BCrypt.hashpw(pw, BCrypt.gensalt()); Argon2 ar = Argon2Factory.create();', // 37
    '    JWSSigner js = new RSASSASigner(priv); JWSSigner es = new ECDSASigner(ecKey); JWSHeader hd = new JWSHeader(JWSAlgorithm.PS256);', // 38
    '    ECKey jwk = new ECKeyGenerator(Curve.P_521).generate(); JWEHeader jh = new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);', // 39
    '    String t = Jwts.builder().signWith(k, Jwts.SIG.EdDSA).compact(); Algorithm al = Algorithm.HMAC512(secret);', // 40
    '    sslSocket.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});',      // 41
    '    params.setNamedGroups(new String[] {"X25519MLKEM768"});',                   // 42
    '    engine.setEnabledCipherSuites(new String[] {"TLS_RSA_WITH_3DES_EDE_CBC_SHA"});', // 43
    '    System.setProperty("jdk.tls.namedGroups", "secp256r1,x25519");',          // 44
    '    session.setConfig("kex", "curve25519-sha256,diffie-hellman-group14-sha256"); jsch.addIdentity("deploy/id_ed25519");', // 45
    '    ks.load(new FileInputStream("config/keystore.jks"), pw);',                  // 46
    '  }',
    '}')],
  kotlin: ['app/src/main/kotlin/Keys.kt', lines(
    'private const val TRANSFORMATION = "AES/GCM/NoPadding"',                       // 1
    'fun keys() {',                                                                  // 2
    '  val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")', // 3
    '  kg.init(KeyGenParameterSpec.Builder("k", PURPOSES).setKeySize(256).setDigests(KeyProperties.DIGEST_SHA1).build())', // 4
    '  val c = Cipher.getInstance(TRANSFORMATION)',                                  // 5
    '  val s = KeyGenParameterSpec.Builder("s", SIGN).setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1)', // 6
    '  val prefs = EncryptedSharedPreferences.create(f, mk, ctx, PrefKeyEncryptionScheme.AES256_SIV, PrefValueEncryptionScheme.AES256_GCM)', // 7
    '  val h = KeysetHandle.generateNew(KeyTemplates.get("ECDSA_P256")); val a = AesGcmKeyManager.aes128GcmTemplate()', // 8
    '  val p = PredefinedSignatureParameters.ED25519',                               // 9
    '  val spec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_3).build()', // 10
    '  val sig = Ed25519Signer(); val sha = SHA256Digest()',                         // 11
    '  val j = JWT.require(Algorithm.ECDSA256K(pub, null)).build()',                  // 12
    '}')],
  groovy: ['ci/Sign.groovy', lines(
    "def md = java.security.MessageDigest.getInstance('SHA-1')",
    "def s = java.security.Signature.getInstance('SHA512withECDSA')",
    "println 'MessageDigest.getInstance(\"MD5\") is not used here'")],
  scala: ['core/src/Hash.scala', lines(
    'object Hash {',
    '  def sha(b: Array[Byte]) = java.security.MessageDigest.getInstance("SHA-384").digest(b)',
    '  val mac = javax.crypto.Mac.getInstance("HmacSHA1")',
    '}')],
  cs: ['src/Api/Crypto.cs', lines(
    'using System.Security.Cryptography;',                                            // 1
    'public class Crypto {',                                                          // 2
    '  public void All() {',                                                          // 3
    '    var a = SHA512.HashData(data); var b = SHA1.Create(); using var c = new SHA256Managed();', // 4
    '    var d = HMACSHA256.HashData(key, data); using var e = new HMACMD5(key); using var f = new HMACSHA512(key);', // 5
    '    using var ih = IncrementalHash.CreateHash(HashAlgorithmName.SHA384);',        // 6
    '    var g = HashAlgorithm.Create("MD5"); var hk = HMAC.Create("HMACSHA1"); var cc = CryptoConfig.CreateFromName("SHA256");', // 7
    '    using var rsa = new RSACryptoServiceProvider(2048); var x = rsa.Encrypt(data, true); var y = rsa.Decrypt(ct, false);', // 8
    '    var s1 = rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);', // 9
    '    var c1 = rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1); var c2 = rsa.Encrypt(data, RSAEncryptionPadding.CreateOaep(HashAlgorithmName.SHA256));', // 10
    '    rsa.ImportRSAPrivateKey(der, out _); var fmt = new RSAPKCS1SignatureFormatter(rsa);', // 11
    '    using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP521); using var ec2 = ECDsa.Create(ECCurve.CreateFromFriendlyName("secp256k1"));', // 12
    '    using var dh = ECDiffieHellman.Create(); using var ds = DSA.Create(); using var ecv = ECDsa.Create(ECCurve.CreateFromValue("1.3.132.0.34"));', // 13
    '    using var aes = Aes.Create(); using var rij = new RijndaelManaged(); using var t3 = new TripleDESCryptoServiceProvider();', // 14
    '    using var des = DES.Create(); using var rc2 = RC2.Create(); using var gcm = new AesGcm(key[..16]); using var ccm = new AesCcm(Encoding.UTF8.GetBytes("0123456789abcdef01234567"));', // 15
    '    using var cp = new ChaCha20Poly1305(key);',                                  // 16
    '    var k1 = new Rfc2898DeriveBytes(pw, salt, 1000, HashAlgorithmName.SHA1); var k2 = KeyDerivation.Pbkdf2(pw, salt, KeyDerivationPrf.HMACSHA256, 100000, 32);', // 17
    '    var okm = HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm, 32); var hs = new PasswordHasher<AppUser>();', // 18
    '    var req = new CertificateRequest("CN=a", ec, HashAlgorithmName.SHA256); var cert = X509CertificateLoader.LoadCertificateFromFile(path);', // 19
    '    opts.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13; var pol = new CipherSuitesPolicy(new[] { TlsCipherSuite.TLS_RSA_WITH_RC4_128_SHA });', // 20
    '    var creds = new SigningCredentials(key, SecurityAlgorithms.RsaSsaPssSha256); var jwe = SecurityAlgorithms.RsaOAEP;', // 21
    '    var p = new TokenValidationParameters { ValidAlgorithms = new List<string> { "EdDSA", "HS512" } };', // 22
    '    var hp = BCrypt.Net.BCrypt.EnhancedHashPassword(pw); var ar = new Argon2i(pwBytes);', // 23
    '    var sb = SecretBox.Create(m, n, k); var sg = PublicKeyAuth.Sign(m, sk); var ph = PasswordHash.ScryptHashString(pw);', // 24
    '    var alg = KeyAgreementAlgorithm.X25519; var ae = AeadAlgorithm.Aes256Gcm;',      // 25
    '    var bytes = File.ReadAllBytes("certs/api-private.pem");',                     // 26
    '    var mk = MD5.Create().ComputeHash(x); var label = "SHA1.Create() is banned";',  // 27
    '  }',
    '}')],
  swift: ['Sources/App/Crypto.swift', lines(
    'import CryptoKit',                                                               // 1
    'import Security',                                                                // 2
    'func all() throws {',                                                            // 3
    '  let a = SHA512.hash(data: d); let b = Insecure.SHA1.hash(data: d); var h = SHA384()', // 4
    '  let key = SymmetricKey(size: .bits128); let box = try AES.GCM.seal(d, using: key); let cp = try ChaChaPoly.seal(d, using: key)', // 5
    '  let s = P384.Signing.PrivateKey(); let ka = P521.KeyAgreement.PrivateKey(); let ed = Curve25519.Signing.PrivateKey()', // 6
    '  let se = try SecureEnclave.P256.Signing.PrivateKey(); let kem = try MLKEM768.PrivateKey()', // 7
    '  let mac = HMAC<Insecure.MD5>.authenticationCode(for: d, using: key); let okm = HKDF<SHA384>.deriveKey(inputKeyMaterial: ikm, outputByteCount: 32)', // 8
    '  let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly',                    // 9
    '  CC_MD5(p, n, &o); CC_SHA256_Init(&ctx); CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA512), k, kl, d, dl, &out)', // 10
    '  CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), opts, k, kCCKeySizeDES, iv, d, dl, &o, ol, &moved)', // 11
    '  CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, pl, s, sl, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 1000, &dk, 32)', // 12
    '  let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom]', // 13
    '  let sig = SecKeyCreateSignature(priv, .ecdsaSignatureMessageX962SHA256, d as CFData, &err)', // 14
    '  let sg2 = SecKeyCreateSignature(priv, .rsaSignatureMessagePSSSHA256, d as CFData, &err)', // 15
    '  sec_protocol_options_set_min_tls_protocol_version(opts, .TLSv12)',                // 16
    '  print("SHA256.hash(data:) and Insecure.MD5 are fine to mention")',               // 17
    '}')],
  c: ['src/tls.c', lines(
    '#include <openssl/evp.h>',                                                       // 1
    'int all(void) {',                                                                // 2
    '  SHA1(buf, n, out); SHA256_Init(&c); MD5_Update(&m, p, n);',                    // 3
    '  EVP_DigestInit_ex(ctx, EVP_md5(), NULL); HMAC_Init_ex(h, k, kl, EVP_sha512(), NULL);', // 4
    '  PKCS5_PBKDF2_HMAC_SHA1(pw, pl, s, sl, 1000, 32, out); EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256());', // 5
    '  EVP_DigestSignInit(mctx, NULL, EVP_ripemd160(), NULL, pkey);',                 // 6
    '  EVP_EncryptInit_ex(c, EVP_aes_192_gcm(), NULL, k, iv); EVP_EncryptInit_ex(c, EVP_des_ede_cbc(), NULL, k, iv);', // 7
    '  EVP_EncryptInit_ex(c, EVP_rc4(), NULL, k, NULL); EVP_EncryptInit_ex(c, EVP_chacha20_poly1305(), NULL, k, n); EVP_EncryptInit_ex(c, EVP_bf_cbc(), NULL, k, iv);', // 8
    '  EVP_CIPHER *ci = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL); EVP_PKEY *pk = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");', // 9
    '  EVP_SIGNATURE *sg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL); EVP_KDF *kd = EVP_KDF_fetch(NULL, "SCRYPT", NULL);', // 10
    '  unsigned char *m2 = EVP_Q_mac(NULL, "HMAC", NULL, "SHA1", NULL, k, kl, d, dl, o, os, &ol); EVP_MD *md = EVP_MD_fetch(NULL, "SM3", NULL);', // 11
    '  EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL); EVP_PKEY_CTX *r = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA_PSS, NULL);', // 12
    '  RSA_sign(NID_sha1, m, ml, sig, &sl, rsa); RSA_public_encrypt(n, in, out, rsa, RSA_PKCS1_PADDING);', // 13
    '  EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING); EC_KEY *ek = EC_KEY_new_by_curve_name(NID_secp521r1);', // 14
    '  ECDSA_do_sign(d, dl, ek); ECDH_compute_key(o, ol, pub, ek, NULL); DH_generate_key(dh); DSA_sign(0, d, dl, s, &sl, dsa);', // 15
    '  AES_set_encrypt_key(k, 128, &ak); DES_ede3_cbc_encrypt(i, o, l, &k1, &k2, &k3, &iv, 1); DES_ecb_encrypt(&i, &o, &ks, 1); RC4_set_key(&rk, 16, k);', // 16
    '  X509_REQ_sign(req, pkey, EVP_sha256()); SSL_CTX_use_certificate_file(ctx, "server.crt", SSL_FILETYPE_PEM);', // 17
    '  SSL_CTX_set_cipher_list(ctx, "DES-CBC3-SHA:RC4-SHA"); SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);', // 18
    '  mbedtls_sha512(in, n, out, 1); mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, k, 192); mbedtls_des3_set3key_enc(&d3, k);', // 19
    '  mbedtls_rsa_pkcs1_sign(&rsa, NULL, NULL, MBEDTLS_MD_SHA256, 32, h, sig); mbedtls_ecdh_gen_public(&grp, &d, &q, f, p);', // 20
    '  mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), s, sl, ik, il, in, nl, o, ol); mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);', // 21
    '  mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)); mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);', // 22
    '  mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA512, pw, pl, s, sl, 1000, 32, o); mbedtls_rsa_set_padding(&rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_NONE);', // 23
    '  wc_Sha256Hash(d, dl, o); wc_AesGcmSetKey(&aes, key, 24); wc_ecc_make_key(&rng, 32, &ecc); wc_HKDF(WC_SHA256, ik, il, s, sl, in, nl, o, ol); wc_FreeRng(&rng);', // 24
    '  ssh_options_set(s, SSH_OPTIONS_HOSTKEYS, "ssh-ed25519,ecdsa-sha2-nistp256"); ssh_pki_generate(SSH_KEYTYPE_RSA, 3072, &key);', // 25
    '  libssh2_session_method_pref(sess, LIBSSH2_METHOD_CRYPT_CS, "aes256-ctr,arcfour128");', // 26
    '  libssh2_userauth_publickey_fromfile(sess, "git", "keys/id_rsa.pub", "keys/id_rsa", NULL);', // 27
    '  BCryptOpenAlgorithmProvider(&h, BCRYPT_ECDH_P384_ALGORITHM, NULL, 0); CryptGenKey(prov, CALG_3DES, 0, &k);', // 28
    '  printf("SHA256(data) and EVP_md5() are only named here\\n");',                  // 29
    '  return 0;',
    '}')],
  cpp: ['src/sig.cpp', lines(
    'using namespace CryptoPP;',                                                       // 1
    'void all() {',                                                                    // 2
    '  RSAES_OAEP_SHA_Encryptor e(pub); RSASS<PKCS1v15, SHA1>::Verifier v(pub); ECIES<ECP>::Decryptor dec(rng, ASN1::secp256r1());', // 3
    '  CryptoPP::Weak::MD5 m; CryptoPP::DES_EDE3 d; CryptoPP::x25519 xk(rng); CryptoPP::ed25519::Signer es(rng);', // 4
    '  CBC_Mode<DES_EDE2>::Encryption c2; CryptoPP::ARC4 a4; CryptoPP::InvertibleRSAFunction irf; CryptoPP::AutoSeededRandomPool rng;', // 5
    '  HMAC<SHA256> hm(k, kl); PKCS5_PBKDF2_HMAC<SHA1> pb; HKDF<SHA512> hk;',           // 6
    '  auto kdf = Botan::PasswordHashFamily::create("Argon2id"); Botan::Ed25519_PrivateKey ed(rng); Botan::ML_KEM_PrivateKey mk(rng, mode);', // 7
    '  Botan::PK_Encryptor_EME enc(pub, rng, "OAEP(SHA-256)"); Botan::X509_CA ca(cert, key, "SHA-256", rng);', // 8
    '  Botan::EC_Group grp("secp256r1");',                                              // 9
    '}')],
  objc: ['Classes/Hash.m', lines(
    '- (NSData *)digest:(NSData *)d {',
    '  CC_SHA1(d.bytes, (CC_LONG)d.length, out);',
    '  SecKeyRef k = SecKeyCreateRandomKey((__bridge CFDictionaryRef)@{(id)kSecAttrKeyType: (id)kSecAttrKeyTypeRSA}, NULL);',
    '  NSData *e = (__bridge NSData *)SecKeyCreateEncryptedData(k, kSecKeyAlgorithmRSAEncryptionPKCS1, (__bridge CFDataRef)d, NULL);',
    '  NSLog(@"CC_MD5(x) is not called");',
    '}')],
  rustls: ['src/tls.rs', lines(
    'use rustls::crypto::ring;',
    'let provider = rustls::crypto::ring::default_provider();',
    'let cfg = ServerConfig::builder_with_provider(provider.into()).with_protocol_versions(&[&rustls::version::TLS13])?;',
    'let params = rcgen::CertificateParams::new(vec!["a.example".into()])?; let kp = KeyPair::generate()?; let cert = params.self_signed(&kp)?;')],
  csCert: ['src/Certs.cs', lines(
    'using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);',
    'var req = new CertificateRequest("CN=svc", key, HashAlgorithmName.SHA256);',
    'using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(2));')],
  swiftLib: ['Sources/App/Lib.swift', lines(
    'import CryptoSwift',
    'import JWTKit',
    'let enc = try AES(key: key, blockMode: GCM(iv: iv), padding: .noPadding)',
    'let h = data.sha1(); let x = "s".bytes.sha256()',
    'let mac = try HMAC(key: k, variant: .sha2(.sha256)).authenticate(m)',
    'let dk = try PKCS5.PBKDF2(password: pw, salt: s, iterations: 4096, keyLength: 16, variant: .sha1).calculate()',
    'try await keys.add(ecdsa: ES256PrivateKey(pem: pem)); let s = JWTSigner.hs256(key: secret)')],
  cGroups: ['src/pq.c', lines(
    'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");',
    'SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);',
    'SSL_CTX_set1_groups(ctx, nids, 2); ssh_pki_generate(SSH_KEYTYPE_ED25519, 0, &key);')],
  goPem: ['pkg/keys/pem.go', lines(
    'func save(k *rsa.PrivateKey) {',
    '\tpem.Encode(f, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})',
    '\tpem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der}); pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: p8})',
    '}')],
  rustJwt: ['src/auth.rs', lines(
    'let header = Header::new(Algorithm::RS256);',
    'let key = EncodingKey::from_rsa_pem(include_bytes!("../keys/jwt-private.pem"))?;',
    'let v = Validation::new(Algorithm::EdDSA); let dk = DecodingKey::from_secret(secret.as_ref());',
    'acceptor.set_private_key_file("certs/server.key", SslFiletype::PEM)?; acceptor.set_certificate_chain_file("certs/chain.pem")?;')],
  javaHelpers: ['src/main/java/app/Helpers.java', lines(
    'private static final String ALG = "AES";',
    'String a = DigestUtils.md5Hex(body); String b = DigestUtils.sha256Hex(body); byte[] c = DigestUtils.sha(body);',
    'HashCode h = Hashing.sha1().hashBytes(b); HashFunction m = Hashing.hmacSha256(key);',
    'byte[] mac = new HmacUtils(HmacAlgorithms.HMAC_SHA_1, key).hmac(data); String x = HmacUtils.hmacSha512Hex(k, d);',
    'DigestUtils d = new DigestUtils(MessageDigestAlgorithms.SHA_224);',
    'SecretKeySpec k1 = new SecretKeySpec("0123456789abcdef".getBytes(), ALG); SecretKeySpec k2 = new SecretKeySpec(raw, "HmacSHA512");',
    'Cipher c1 = Cipher.getInstance(ALG + "/CBC/PKCS5Padding"); Key k3 = Keys.hmacShaKeyFor(secretBytes);',
    'val mode = "$ALG/GCM/NoPadding"')],
  csMore: ['src/Xml/Sign.cs', lines(
    'signedXml.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA1Url; reference.DigestMethod = SignedXml.XmlDsigSHA256Url;',
    'var d = new Sha256Digest(); var s = new RsaDigestSigner(new Sha256Digest()); var e = new OaepEncoding(new RsaEngine());',
    'var dsa = SignedXml.XmlDsigDSAUrl; var hm = SignedXml.XmlDsigHMACSHA1Url; var c = SignedXml.XmlDsigC14NTransformUrl;')],
  cMore: ['drivers/crypto.c', lines(
    'tfm = crypto_alloc_shash("hmac(sha1)", 0, 0); aead = crypto_alloc_aead("gcm(aes)", 0, 0); sk = crypto_alloc_skcipher("cbc(des3_ede)", 0, 0);',
    'gnutls_priority_set_direct(session, "NORMAL:-VERS-ALL:+VERS-TLS1.2", NULL); gnutls_hash_fast(GNUTLS_DIG_SHA1, d, n, out);',
    'gnutls_cipher_init(&h, GNUTLS_CIPHER_AES_256_GCM, &key, &iv); gnutls_x509_crt_sign2(crt, ca, key, GNUTLS_DIG_SHA256, 0);',
    'gcry_md_open(&hd, GCRY_MD_MD5, 0); gcry_cipher_open(&c, GCRY_CIPHER_AES128, GCRY_CIPHER_MODE_GCM, 0); gcry_mac_open(&m, GCRY_MAC_HMAC_SHA384, 0, NULL);',
    'QByteArray h = QCryptographicHash::hash(data, QCryptographicHash::Sha1); conf.setProtocol(QSsl::TlsV1_2OrLater);',
    'uECC_make_key(pub, priv, uECC_secp256k1()); tc_sha256_init(&s); tc_aes128_set_encrypt_key(&ks, key);',
    'br_sha256_init(&ctx); br_aes_ct_cbcenc_init(&ac, key, 32); br_rsa_pkcs1_sign(...);',
    'gnutls_priority_init(&p, "SECURE256:+GROUP-X25519-MLKEM768", NULL); GNUTLS_PK_EDDSA_ED25519; GNUTLS_MAC_SHA256;')],
  goMore: ['internal/sign/more.go', lines(
    'func f() {',
    '\tnewHash := sha1.New',
    '\tmac := hmac.New(newHash, key); dk := pbkdf2.Key(pw, salt, 4096, 32, newHash)',
    '\tr := hkdf.New(newHash, secret, salt, nil); fp := ssh.FingerprintLegacyMD5(pub); fp2 := ssh.FingerprintSHA256(pub)',
    '\ttpl := x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA}; t2 := x509.Certificate{SignatureAlgorithm: x509.ECDSAWithSHA384}',
    '\tt3 := x509.Certificate{SignatureAlgorithm: x509.PureEd25519}',
    '}')],
  javaEnum: ['src/main/java/app/Hasher.java', lines(
    'enum Algo { LEGACY("MD5"), MODERN("SHA-256"); final String jca; Algo(String j) { jca = j; } }',
    'class Hasher {',
    '  byte[] hash(Algo a, byte[] d) throws Exception { return MessageDigest.getInstance(a.jca).digest(d); }',
    '  byte[] seal(String transformation, byte[] d) throws Exception { return Cipher.getInstance(transformation).doFinal(d); }',
    '}')],
  csKeys: ['src/Keys.cs', lines(
    'using var rsa = cert.GetRSAPrivateKey(); using var ec = cert.GetECDsaPublicKey();')],
  goKeys: ['internal/tlsx/keys.go', lines(
    'package tlsx',                                                                  // 1
    'import "github.com/cloudflare/circl/kem/schemes"',                             // 2
    'var kex = []string{"ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"}',    // 3
    'var newMAC = sha1.New',                                                         // 4
    'type Config struct { Hash func() hash.Hash }',                                  // 5
    'func f() {',                                                                    // 6
    '\tmac := hmac.New(newMAC, key); m2 := hmac.New(cfg.Hash, key)',                // 7
    '\tsc := ssh.Config{KeyExchanges: kex}',                                         // 8
    '\tcc := ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}}', // 9
    '\tc2 := ssh.Config{Ciphers: []string{ssh.CipherAES128GCM}, KeyExchanges: []string{ssh.KeyExchangeCurve25519}}', // 10
    '\tpicked := map[string]string{"kex": ssh.KeyExchangeMLKEM768X25519, "cipher": ssh.CipherChaCha20Poly1305}', // 11
    '\tp := x509.NewCertPool(); p.AppendCertsFromPEM(caPEM)',                        // 12
    '\tk, _ := jwt.ParseRSAPrivateKeyFromPEM(pemBytes); e, _ := jwt.ParseECPublicKeyFromPEM(pub)', // 13
    '\ts := schemes.ByName("Kyber768")',                                             // 14
    '\tcreds, _ := credentials.NewServerTLSFromFile("certs/server.crt", keyFile)',   // 15
    '\tsig, _ := rsa.SignPKCS1v15(rand.Reader, priv, legacyHash, d)',               // 16
    '\tkey2 := make([]byte, keyLen); blk, _ := aes.NewCipher(key2)',                 // 17
    '\tdk := pbkdf2.Key(pw, salt, 4096, 32, pickHash(cfg)); r := hkdf.New(pickHash(cfg), s, nil, nil)', // 18
    '}',                                                                             // 19
    'var cfg = Config{Hash: sha256.New}',                                            // 20
    'const keyFile = "certs/server.key"',                                            // 21
    'const legacyHash = crypto.SHA1',                                                // 22
    'const keyLen = 24')],                                                           // 23
  rustPq: ['src/pq_tls.rs', lines(
    'use pqcrypto::kem::mlkem768;',                                                  // 1
    'use fips204::ml_dsa_65;',                                                       // 2
    'use jwt_simple::prelude::*;',                                                   // 3
    'use aes_gcm::{AesGcm, KeyInit};',                                               // 4
    'const KEY_LEN: usize = 32;',                                                    // 5
    'fn f() -> Result<()> {',                                                        // 6
    '    let kp = RS256KeyPair::generate(2048)?; let hk = HS256Key::generate();',   // 7
    '    let certs = rustls_pemfile::certs(&mut BufReader::new(File::open("certs/server.crt")?));', // 8
    '    let key = PrivateKeyDer::from_pem_file("certs/server.key")?;',              // 9
    '    let cfg = ServerConfig::builder().with_no_client_auth().with_single_cert(certs, key)?;', // 10
    '    let id = reqwest::Identity::from_pem(&buf)?; let ca = reqwest::Certificate::from_pem(&ca_pem)?;', // 11
    '    let key_bytes = [0u8; KEY_LEN];',                                           // 12
    '}')],
  javaSec: ['src/main/java/app/Security.java', lines(
    'package app;',                                                                  // 1
    'import com.nimbusds.jose.jwk.*;',                                               // 2
    'import com.goterl.lazysodium.LazySodiumJava;',                                  // 3
    'public class Security {',                                                       // 4
    '  private static final int KEY_BYTES = 16;',                                    // 5
    '  JwtDecoder a() { return NimbusJwtDecoder.withPublicKey(key).build(); }',      // 6
    '  JwtDecoder b() { return NimbusJwtDecoder.withSecretKey(k).macAlgorithm(MacAlgorithm.HS512).build(); }', // 7
    '  JwtDecoder c() { return NimbusJwtDecoder.withJwkSetUri(uri).build(); }',      // 8
    '  PasswordEncoder d() { return new DelegatingPasswordEncoder("argon2@spring5.8", encoders); }', // 9
    '  RSAKey e() { return new RSAKey.Builder(pub).privateKey(priv).build(); }',     // 10
    '  OctetSequenceKey f() { return new OctetSequenceKey.Builder(secret).build(); }', // 11
    '  void g() throws Exception {',                                                 // 12
    '    KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", "BC"); kpg.initialize(MLKEMParameterSpec.ml_kem_768);', // 13
    '    KeyEncapsulation client = new KeyEncapsulation("ML-KEM-768"); Signature sg = new Signature("ML-DSA-65");', // 14
    '    CertificatePinner pinner = new CertificatePinner.Builder().add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").build();', // 15
    '    sshd.setKeyExchangeFactories(kex(BuiltinDHFactories.mlkem768x25519, BuiltinDHFactories.curve25519)); sshd.setCipherFactories(Arrays.asList(BuiltinCiphers.aes256gcm));', // 16
    '    sshd.setCipherFactories(Arrays.asList(BuiltinCiphers.aes128ctr, BuiltinCiphers.tripledescbc)); sshd.setKeyExchangeFactories(kex(BuiltinDHFactories.ecdhp384));', // 17
    '    byte[] c = lazySodium.cryptoBoxEasy(msg, nonce, pk, sk); boolean ok = lazySodium.cryptoSecretBoxEasy(c2, m, n, k);', // 18
    '    InputStream in = getClass().getResourceAsStream("/keys/jwt-signing.pem");', // 19
    '    KeyPairGenerator s = KeyPairGenerator.getInstance("ML-DSA"); s.initialize(NamedParameterSpec.ML_DSA_65);', // 20
    '    byte[] raw = new byte[KEY_BYTES]; SecretKeySpec ks = new SecretKeySpec(Arrays.copyOf(digest, 32), "AES");', // 21
    '  }',                                                                           // 22
    '}')],
  csSec: ['src/Api/Security.cs', lines(
    'using Org.BouncyCastle.Security;',                                              // 1
    'public class Sec {',                                                            // 2
    '  private const int KeyBytes = 16;',                                            // 3
    '  private const string HashName = "SHA1";',                                     // 4
    '  private static readonly HashAlgorithmName Prf = HashAlgorithmName.SHA256;',   // 5
    '  private readonly HashAlgorithmName _sig = HashAlgorithmName.MD5;',           // 6
    '  public void All(string alg, X509Certificate2 cert) {',                        // 7
    '    var aes = Aes.Create(); aes.KeySize = KeyBytes * 8; aes.Key = kdf.GetBytes(KeyBytes);', // 8
    '    using var h = HashAlgorithm.Create(HashName); using var ih = IncrementalHash.CreateHMAC(Prf, key);', // 9
    '    var k = new Rfc2898DeriveBytes(pw, salt, 100_000, Prf); var s = rsa.SignData(d, _sig, RSASignaturePadding.Pkcs1);', // 10
    '    var cng = CngKey.Create(CngAlgorithm.ECDsaP384);',                          // 11
    '    ISigner sg = SignerUtilities.GetSigner("SHA1withRSA"); IMac mac = MacUtilities.GetMac(MacName);', // 12
    '    IBufferedCipher bc = CipherUtilities.GetCipher("AES/GCM/NoPadding"); IDigest dg = DigestUtilities.GetDigest(alg);', // 13
    '    services.AddDataProtection().UseCryptographicAlgorithms(new AuthenticatedEncryptorConfiguration { EncryptionAlgorithm = EncryptionAlgorithm.AES_256_GCM, ValidationAlgorithm = ValidationAlgorithm.HMACSHA512 });', // 14
    '    using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); using var ds = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);', // 15
    '    var pin = cert.GetCertHashString(HashAlgorithmName.SHA256); var legacy = cert.GetCertHashString();', // 16
    '    bool ok = cert.Thumbprint == Pinned;',                                       // 17
    '    o.ListenAnyIP(443, l => l.UseHttps("certs/api.pfx", "pw"));',               // 18
    '    var banned = new[] { nameof(MD5.Create), nameof(SHA1.HashData) }; var dh = CngKey.Create(CngAlgorithm.ECDiffieHellmanP256);', // 19
    '  }',                                                                           // 20
    '  private const string MacName = "HMAC-SHA256";',                               // 21
    '}')],
  swiftSec: ['Sources/App/Keys.swift', lines(
    'import CryptoKit',                                                              // 1
    'import Security',                                                               // 2
    'import Sodium',                                                                 // 3
    'let keySize = SymmetricKeySize(bitCount: 192)',                                 // 4
    'func all() throws {',                                                           // 5
    '  let key = SymmetricKey(size: keySize)',                                       // 6
    '  let box = try AES.GCM.seal(data, using: key)',                                // 7
    '  let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 384]', // 8
    '  let se: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeEC,',      // 9
    '    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave]',                  // 10
    '  let s1 = SecKeyCreateSignature(k, .rsaSignatureMessagePKCS1v15SHA1, d as CFData, &e)', // 11
    '  let url = Bundle.main.url(forResource: "client", withExtension: "p12")',     // 12
    '  let cert = SecCertificateCreateWithData(nil, der as CFData)',                  // 13
    '  let sodium = Sodium(); let sealed = sodium.box.seal(message: m, recipientPublicKey: pk, senderSecretKey: sk)', // 14
    '  CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), kb, kCCKeySizeAES256, iv, d, n, o, ol, &moved)', // 15
    '}')],
  objcSec: ['Classes/Legacy.m', lines(
    'OSStatus s = SecKeyRawSign(key, kSecPaddingPKCS1SHA1, digest, CC_SHA1_DIGEST_LENGTH, sig, &sigLen);', // 1
    'OSStatus e = SecKeyEncrypt(pub, kSecPaddingPKCS1, plain, plainLen, cipher, &cipherLen);', // 2
    'OSStatus o = SecKeyEncrypt(pub, kSecPaddingOAEP, plain, plainLen, cipher, &cipherLen);', // 3
    'NSString *path = [[NSBundle mainBundle] pathForResource:@"device" ofType:@"key"];', // 4
    'NSDictionary *a = @{(id)kSecAttrKeyType: (id)kSecAttrKeyTypeEC, (id)kSecAttrKeySizeInBits: @256};', // 5
    'CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, iv, key, kCCKeySizeAES128, NULL, 0, 0, 0, &ref);', // 6
    'CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, keyLength, iv, d, n, o, ol, &moved);')], // 7
  cPq: ['src/pq_tls.c', lines(
    '#include <sodium.h>',                                                           // 1
    '#include <oqs/oqs.h>',                                                          // 2
    '#define KEY_BITS 256',                                                          // 3
    '#define TLS_GROUPS "X25519MLKEM768:X25519"',                                    // 4
    'static const char *kDigest = "SHA2-256";',                                      // 5
    'static unsigned char key[KEY_BITS / 8];',                                       // 6
    'int all(void) {',                                                               // 7
    '  crypto_sign_detached(sig, NULL, m, n, sk); crypto_aead_aes256gcm_encrypt(c, &cl, m, n, NULL, 0, NULL, nonce, k);', // 8
    '  crypto_auth_hmacsha256(mac, m, n, k); crypto_hash_sha256(h, m, n); crypto_hash(h2, m, n);', // 9
    '  crypto_secretstream_xchacha20poly1305_init_push(&st, hdr, k); crypto_kdf_derive_from_key(sub, 32, 1, "ctx", mk);', // 10
    '  crypto_auth(a, m, n, k); crypto_pwhash_scryptsalsa208sha256(o, 32, pw, pl, salt, ops, mem); crypto_sign_ed25519_pk_to_curve25519(xpk, epk);', // 11
    '  crypto_kdf_hkdf_sha256_extract(prk, salt, sl, ikm, il);',                     // 12
    '  OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768); OQS_SIG *sg = OQS_SIG_new(OQS_SIG_alg_sphincs_sha2_128f_simple); OQS_SIG_free(sg);', // 13
    '  EVP_MD *md = EVP_MD_fetch(NULL, kDigest, NULL);',                             // 14
    '  OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "P-384", 0), OSSL_PARAM_END };', // 15
    '  EVP_PKEY_CTX_set_group_name(ctx, SN_X9_62_prime256v1); EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md); EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072);', // 16
    '  SSL_CTX_set1_groups_list(ctx, TLS_GROUPS);',                                  // 17
    '  AES_KEY ak; AES_set_encrypt_key(key, sizeof(key) * 8, &ak);',                 // 18
    '  const EVP_MD *legacy = EVP_sha1(); HMAC(legacy, k, kl, d, n, out, &ol);',     // 19
    '  wolfSSL_CTX_set_groups(wctx, wgroups, 2);',                                   // 20
    '  wc_ecc_make_key_ex(&rng, 48, &ek, ECC_SECP384R1);',                           // 21
    '  wolfSSL_CTX_use_certificate_file(wctx, "certs/server-cert.pem", WOLFSSL_FILETYPE_PEM); wolfSSL_CTX_use_PrivateKey_file(wctx, "certs/server-key.pem", WOLFSSL_FILETYPE_PEM);', // 22
    '  SSL_CTX_load_verify_locations(sctx, "certs/ca.pem", NULL);',                  // 23
    '  return 0;',                                                                   // 24
    '}',                                                                             // 25
    'static int wgroups[] = { WOLFSSL_X25519MLKEM768, WOLFSSL_ECC_X25519 };')],      // 26
  cTls: ['src/tls_server.c', lines(
    'int setup(SSL_CTX *ctx) {',                                                     // 1
    '  SSL_CTX_set_ecdh_auto(ctx, 1);',                                              // 2
    '  wolfSSL_CTX_UseSupportedCurve(wctx, WOLFSSL_ECC_SECP256R1);',                 // 3
    '  return SSL_CTX_use_PrivateKey_file(ctx, "certs/server.key", SSL_FILETYPE_PEM);', // 4
    '}')],
  cppJwt: ['src/auth.cpp', lines(
    'auto token = jwt::create().set_issuer("auth0").sign(jwt::algorithm::hs256{"secret"});', // 1
    'auto verifier = jwt::verify().allow_algorithm(jwt::algorithm::rs256(pub, "", "", ""));', // 2
    'constexpr std::size_t kKeyLen = 32;',                                           // 3
    'std::array<uint8_t, kKeyLen> key{};',                                           // 4
    'void f() { mbedtls_aes_setkey_enc(&a, key.data(), kKeyLen * 8); mbedtls_md_setup(&md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), 1); }')], // 5
  cppTls: ['src/net/client.cpp', lines(
    '#include <curl/curl.h>',                                                        // 1
    'void setup(CURL *curl) {',                                                      // 2
    '  curl_easy_setopt(curl, CURLOPT_SSLCERT, "certs/client.pem"); curl_easy_setopt(curl, CURLOPT_SSLKEY, "certs/client.key");', // 3
    '  curl_easy_setopt(curl, CURLOPT_CAINFO, kCaBundle); curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);', // 4
    '  curl_easy_setopt(curl, CURLOPT_SSL_CIPHER_LIST, "ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA"); curl_easy_setopt(curl, CURLOPT_SSL_EC_CURVES, "X25519MLKEM768:X25519");', // 5
    '  curl_easy_setopt(curl, CURLOPT_PINNEDPUBLICKEY, "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);', // 6
    '  boost::asio::ssl::context ctx(boost::asio::ssl::context::tlsv12_client);',    // 7
    '  ctx.use_certificate_chain_file("certs/chain.pem"); ctx.use_private_key_file("certs/client.key", boost::asio::ssl::context::pem);', // 8
    '  QSslKey key(&keyFile, QSsl::Ec); QFile keyFile2("certs/device.key"); conf.setLocalCertificate(QSslCertificate::fromPath("certs/device.crt").first());', // 9
    '}',                                                                             // 10
    'static const char *kCaBundle = "certs/ca-bundle.crt";')],                       // 11
  jvmKeys: ['src/main/java/app/Keys.java', lines(
    'class Keys {',                                                                  // 1
    '  void f() {',                                                                  // 2
    '    Ed25519PrivateKeyParameters sk = new Ed25519PrivateKeyParameters(random); X25519PrivateKeyParameters xk = new X25519PrivateKeyParameters(random);', // 3
    '    RSAKeyParameters pub = new RSAKeyParameters(false, n, e);',                  // 4
    '    Server s = NettyServerBuilder.forPort(8443).sslContext(GrpcSslContexts.forServer(new File("certs/server.crt"), new File("certs/server.key")).build()).build();', // 5
    '    ServerCredentials c = TlsServerCredentials.create(certChain, privateKey);', // 6
    '  }',                                                                           // 7
    '}')],                                                                           // 8
  csJwt: ['src/Auth/Tokens.cs', lines(
    'var p = new TokenValidationParameters { IssuerSigningKey = new RsaSecurityKey(rsa) };', // 1
    'var q = new TokenValidationParameters { IssuerSigningKey = new ECDsaSecurityKey(ecdsa) };')], // 2
  swiftNio: ['Sources/Server/TLS.swift', lines(
    'let chain = try NIOSSLCertificate.fromPEMFile("certs/cert.pem")',              // 1
    'let key = try NIOSSLPrivateKey(file: "certs/key.pem", format: .pem)')],        // 2
  cOssl3: ['src/provider.c', lines(
    '#include <openssl/core_names.h>',                                               // 1
    '#define QF_TOKEN_MAC "HMAC"',                                                   // 2
    '#define QF_TOKEN_V2_DIGEST "SHA2-256"',                                         // 3
    '#define QF_KDF_NAME OSSL_KDF_NAME_PBKDF2',                                      // 4
    'enum qf_alg { QF_ALG_V1, QF_ALG_V2, QF_ALG_MAX };',                             // 5
    'static const char *const qf_kem[QF_ALG_MAX] = { [QF_ALG_V1] = "X25519", [QF_ALG_V2] = "ML-KEM-768" };', // 6
    'static const char *const qf_sig[] = { "ED25519", "ML-DSA-65" };',               // 7
    'int all(void) {',                                                               // 8
    '  char digest[] = QF_TOKEN_V2_DIGEST;',                                         // 9
    '  EVP_MAC *mac = EVP_MAC_fetch(NULL, QF_TOKEN_MAC, NULL);',                     // 10
    '  OSSL_PARAM mp[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,', // 11
    '                                                       digest, 0), OSSL_PARAM_construct_end() };', // 12
    '  EVP_KDF *kdf = EVP_KDF_fetch(NULL, QF_KDF_NAME, NULL);',                      // 13
    '  OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_KDF_PARAM_DIGEST, OSSL_DIGEST_NAME_SHA2_512, 0);', // 14
    '  EVP_MAC *cm = EVP_MAC_fetch(NULL, OSSL_MAC_NAME_CMAC, NULL);',                // 15
    '  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, (char *)"AES-256-CBC", 0);', // 16
    '  EVP_MAC *km = EVP_MAC_fetch(NULL, "KMAC-256", NULL);',                        // 17
    '  EVP_KEM *kem = EVP_KEM_fetch(NULL, qf_kem[QF_ALG_V2], NULL); EVP_SIGNATURE *sg = EVP_SIGNATURE_fetch(NULL, qf_sig[QF_ALG_V2], NULL);', // 18
    '  EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);',            // 19
    '  OSSL_PARAM gp[] = { OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"prime256v1", 0), OSSL_PARAM_END };', // 20
    '  OSSL_PARAM rp[] = { OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_RSA_BITS, &bits), OSSL_PARAM_END }; EVP_PKEY_CTX_set_params(rc, rp);', // 21
    '  OSSL_PARAM sp[] = { OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, OSSL_PKEY_RSA_PAD_MODE_PSS, 0), OSSL_PARAM_END };', // 22
    '  OSSL_PARAM ap[] = { OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, (char *)"oaep", 0), OSSL_PARAM_END };', // 23
    '  EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-384", NULL); HMAC(md, k, kl, d, n, out, &ol);', // 24
    '  return 0;',                                                                   // 25
    '}')],
};
const EXPECT = {
  go: [
    '8 sha-256 I', '9 sha-384 I', '10 md5 I', '11 blake2 I', '11 sha3 I', '12 sha3 I', '13 hmac-sha1 I',
    '13 sha1 I', '14 hmac-sha1 I', '14 hmac-sha256 I', '14 hmac-sha384 I', '15 rsa-oaep C', '15 sha-256 I', '16 rsa-pss ID', '17 md5 I',
    '17 rsa-pkcs1 ID', '18 rsa ID', '19 x509-classic ID', '20 rsa ID', '21 p-256 ID', '22 p-521 C', '23 ecdsa ID',
    '24 ed25519 ID', '25 p-384 C', '25 x25519 C', '26 dsa ID', '27 aes-128 C', '28 aes-192 C', '29 aes-256 C',
    '30 3des C', '30 des C', '31 rc4 C', '32 chacha20-poly1305 C', '33 argon2 C', '33 bcrypt C', '34 scrypt C',
    '35 pbkdf2-sha256 C', '36 hkdf-sha256 C', '36 hmac-sha1 C', '37 nacl-box C', '37 xsalsa20-poly1305 C', '38 nacl-sign ID',
    '39 ssh-ecdsa ID', '39 ssh-ed25519 ID', '39 ssh-rsa ID', '40 3des C', '40 aes-128 C', '40 hmac-sha1 I',
    '40 hmac-sha256 I', '40 rc4 C', '41 ssh-ecdsa ID', '41 ssh-ed25519 ID', '41 ssh-rsa ID',
    '42 tls-pq-hybrid C', '43 tls-pq-hybrid C', '44 rc4 C', '44 tls-classic C',
    '45 private-key-file C', '45 x509-classic ID', '46 jwt-eddsa ID', '46 jwt-ps ID', '47 jwt-es ID',
    '47 jwt-hs ID', '48 aes-128 C', '48 rsa-oaep C', '49 ml-dsa ID', '49 ml-kem C', '49 slh-dsa ID', '50 pgp C',
    '50 pgp ID', '51 pgp ID'],
  rust: [
    '2 sha-384 I', '3 aes-128 C', '4 p-384 ID', '5 p-256 C', '6 secp256k1 ID', '7 ml-kem C', '8 hmac-sha512 I',
    '10 md5 I', '10 sha3 I', '11 blake3 I', '11 sha1 I', '12 hkdf-sha256 C', '12 hmac-sha1 C', '13 hmac-sha1 I',
    '13 pbkdf2-sha1 C', '13 pbkdf2-sha256 C', '14 pbkdf2-sha256 C', '15 rsa ID', '16 rsa ID', '16 rsa-pkcs1 C',
    '16 rsa-pss ID', '17 rsa-oaep C', '17 rsa-pkcs1 ID', '18 3des C', '18 sha1 I', '19 ecdsa ID', '19 ed25519 ID',
    '20 p-384 ID', '20 x509-classic ID', '21 p-384 ID', '22 ed25519 ID', '22 rsa-pkcs1 ID', '22 sha1 I',
    '23 p-256 C', '24 chacha20-poly1305 C', '25 hmac-sha1 I', '25 sha-512 I', '26 hkdf-sha256 C',
    '26 pbkdf2-sha256 C', '27 aes-192 C', '27 aes-256 C', '28 chacha20-poly1305 C', '28 nacl-box C',
    '28 xsalsa20-poly1305 C', '29 ml-dsa ID', '29 ml-kem C', '30 ed25519 ID',
    '31 tls-pq-hybrid C', '33 ed25519 ID', '33 p-256 ID', '33 x509-classic ID', '34 private-key-file C'],
  sodium: [
    '3 nacl-box C', '3 xsalsa20-poly1305 C', '4 argon2 C', '4 nacl-sign ID'],
  java: [
    '7 sha-512 I', '7 sha1 I', '8 md5 I', '8 sha-512 I', '8 sha1 I', '9 hmac-md5 I', '9 hmac-sha384 I',
    '10 aes-128 C', '10 aes-256 C', '11 rsa C', '11 rsa-pkcs1 C', '12 des C', '12 rc4 C',
    '13 chacha20-poly1305 C', '13 des C', '13 md5 I', '14 rsa-pss ID', '15 dsa ID', '15 ed25519 ID', '15 sha1 I',
    '16 ml-dsa ID', '16 ml-kem C', '17 rsa ID', '17 x25519 C', '18 dh C', '18 ecdsa ID', '19 ecdh C', '20 3des C',
    '20 pbkdf2-sha256 C', '21 tls-classic C', '21 x509-classic ID', '22 x509-classic ID', '23 ed448 ID',
    '23 p-384 ID', '24 secp256k1 ID', '25 hmac-sha512 I', '25 sha-512 I', '25 sha3 I', '26 pbkdf2-sha256 C',
    '26 sha-256 I', '27 ed448 ID', '27 hkdf-sha256 C', '27 sha-256 I', '28 ecdh C', '28 rsa ID', '28 rsa-oaep C',
    '29 aes-128 C', '29 scrypt C', '30 x509-classic ID', '31 ecdsa ID', '32 pgp ID', '33 ml-kem C',
    '33 slh-dsa ID', '34 pbkdf2-sha1 C', '34 pbkdf2-sha256 C', '35 sha-256 I', '35 sha1 I', '36 argon2 C',
    '36 bcrypt C', '37 argon2 C', '37 bcrypt C', '38 jwt-es ID', '38 jwt-ps ID', '38 jwt-rs ID', '39 aes-256 C',
    '39 p-521 ID', '39 rsa-oaep C', '40 jwt-eddsa ID', '40 jwt-hs ID', '41 tls-classic C', '42 tls-pq-hybrid C',
    '43 3des C', '43 tls-classic C', '44 tls-classic C', '45 dh C', '45 private-key-file C', '45 ssh-ed25519 ID',
    '45 x25519 C', '46 private-key-file C'],
  kotlin: [
    '3 aes-256 C', '4 sha1 I', '5 aes-256 C', '6 rsa-pkcs1 C', '6 rsa-pss ID', '7 aes-256 C', '8 aes-128 C',
    '8 p-256 ID', '9 ed25519 ID', '10 tls-classic C', '11 ed25519 ID', '11 sha-256 I', '12 jwt-es ID',
    '12 secp256k1 ID'],
  groovy: [
    '1 sha1 I', '2 ecdsa ID'],
  scala: [
    '2 sha-384 I', '3 hmac-sha1 I'],
  cs: [
    '4 sha-256 I', '4 sha-512 I', '4 sha1 I', '5 hmac-md5 I', '5 hmac-sha256 I', '5 hmac-sha512 I', '6 sha-384 I',
    '7 hmac-sha1 I', '7 md5 I', '7 sha-256 I', '8 rsa ID', '8 rsa-oaep C', '8 rsa-pkcs1 C', '9 rsa-pkcs1 ID',
    '9 sha1 I', '10 rsa-oaep C', '10 rsa-pkcs1 C', '11 rsa ID', '11 rsa-pkcs1 ID', '12 p-521 ID',
    '12 secp256k1 ID', '13 dsa ID', '13 ecdsa ID', '13 p-384 C', '14 3des C', '14 aes-unknown C', '15 aes-128 C',
    '15 aes-192 C', '15 des C', '16 chacha20-poly1305 C', '17 pbkdf2-sha1 C', '17 pbkdf2-sha256 C',
    '18 hkdf-sha256 C', '18 pbkdf2-sha256 C', '19 x509-classic ID', '20 rc4 C', '20 tls-classic C',
    '21 jwt-ps ID', '21 rsa-oaep C', '22 jwt-eddsa ID', '22 jwt-hs ID', '23 argon2 C', '23 bcrypt C',
    '24 nacl-sign ID', '24 scrypt C', '24 xsalsa20-poly1305 C', '25 aes-256 C', '25 x25519 C',
    '26 private-key-file C', '27 md5 I'],
  swift: [
    '4 sha-384 I', '4 sha-512 I', '4 sha1 I', '5 aes-128 C', '5 chacha20-poly1305 C', '6 ed25519 ID',
    '6 p-384 ID', '6 p-521 C', '7 ml-kem C', '7 p-256 ID', '8 hkdf-sha256 C', '8 hmac-md5 I', '8 md5 I',
    '9 x25519 C', '10 hmac-sha512 I', '10 md5 I', '10 sha-256 I', '11 des C', '12 pbkdf2-sha256 C', '13 ecdsa ID',
    '14 ecdsa ID', '15 rsa-pss ID', '16 tls-classic C'],
  c: [
    '3 md5 I', '3 sha-256 I', '3 sha1 I', '4 hmac-sha512 I', '4 md5 I', '5 hkdf-sha256 C', '5 pbkdf2-sha1 C',
    '6 unknown I', '7 3des C', '7 aes-192 C', '8 chacha20-poly1305 C', '8 rc4 C', '9 aes-256 C', '9 p-384 ID',
    '10 ml-dsa ID', '10 scrypt C', '11 hmac-sha1 I', '12 rsa-pss ID', '12 x25519 C', '13 rsa C', '13 rsa-pkcs1 C',
    '13 rsa-pkcs1 ID', '13 sha1 I', '14 p-521 ID', '14 rsa-pss ID', '15 dh C', '15 dsa ID', '15 ecdh C',
    '15 ecdsa ID', '16 3des C', '16 aes-128 C', '16 des C', '16 rc4 C', '17 sha-256 I', '17 x509-classic ID',
    '18 3des C', '18 rc4 C', '18 tls-classic C', '19 3des C', '19 aes-192 C', '19 sha-384 I', '20 ecdh C',
    '20 rsa-pkcs1 ID', '20 sha-256 I', '21 hmac-sha1 C', '21 sha1 I', '21 tls-classic C', '22 ecdsa ID',
    '22 x25519 C', '23 pbkdf2-sha256 C', '23 rsa ID', '23 rsa-pkcs1 ID', '23 sha-512 I', '24 aes-192 C',
    '24 hkdf-sha256 C', '24 p-256 ID', '24 sha-256 I', '25 ssh-ecdsa ID', '25 ssh-ed25519 ID', '25 ssh-rsa ID',
    '26 aes-256 C', '26 rc4 C', '27 private-key-file C', '27 ssh-rsa ID', '28 3des C', '28 p-384 C'],
  cpp: [
    '3 ecdh C', '3 p-256 ID', '3 rsa-oaep C', '3 rsa-pkcs1 ID', '4 3des C', '4 ed25519 ID', '4 md5 I',
    '4 x25519 C', '5 3des C', '5 rc4 C', '5 rsa ID', '6 hkdf-sha256 C', '6 hmac-sha256 I', '6 pbkdf2-sha1 C',
    '7 argon2 C', '7 ed25519 ID', '7 ml-kem C', '8 rsa-oaep C', '8 x509-classic ID', '9 p-256 ID'],
  objc: [
    '2 sha1 I', '3 rsa ID', '4 rsa-pkcs1 C'],
  rustls: [
    '2 tls-classic C', '3 tls-classic C', '4 p-256 ID', '4 x509-classic ID'],
  csCert: [
    '1 p-256 ID', '2 x509-classic ID', '3 x509-classic ID'],
  swiftLib: [
    '3 aes-128 C', '4 sha-256 I', '4 sha1 I', '5 hmac-sha256 I', '6 pbkdf2-sha1 C', '7 jwt-es ID', '7 jwt-hs ID'],
  cGroups: [
    '1 tls-pq-hybrid C', '3 ssh-ed25519 ID', '3 tls-pq-hybrid C'],
  goPem: [
    '2 rsa ID', '3 x509-classic ID'],
  rustJwt: [
    '1 jwt-rs ID', '2 jwt-rs ID', '2 private-key-file C', '3 jwt-eddsa ID', '3 jwt-hs ID', '4 private-key-file C',
    '4 x509-classic ID'],
  javaHelpers: [
    '2 md5 I', '2 sha-256 I', '2 sha1 I', '3 hmac-sha256 I', '3 sha1 I', '4 hmac-sha1 I', '4 hmac-sha512 I',
    '5 sha-256 I', '6 aes-128 C', '6 hmac-sha512 I', '7 aes-unknown C', '7 jwt-hs ID'],
  csMore: [
    '1 rsa-pkcs1 ID', '1 sha-256 I', '1 sha1 I', '2 rsa ID', '2 rsa-oaep C', '2 rsa-pkcs1 ID', '2 sha-256 I',
    '3 dsa ID', '3 hmac-sha1 I', '3 sha1 I'],
  cMore: [
    '1 3des C', '1 aes-unknown C', '1 hmac-sha1 I', '2 sha1 I', '2 tls-classic C', '3 aes-256 C', '3 sha-256 I',
    '3 x509-classic ID', '4 aes-128 C', '4 hmac-sha384 I', '4 md5 I', '5 sha1 I', '5 tls-classic C',
    '6 aes-128 C', '6 secp256k1 ID', '6 sha-256 I', '7 aes-unknown C', '7 rsa ID', '7 sha-256 I', '8 ed25519 ID',
    '8 hmac-sha256 I', '8 tls-pq-hybrid C'],
  goMore: [
    '3 hmac-sha1 I', '3 pbkdf2-sha1 C', '4 hmac-sha1 C', '4 md5 I', '4 sha-256 I', '5 ecdsa ID', '5 rsa-pkcs1 ID',
    '5 sha1 I', '6 ed25519 ID'],
  javaEnum: [
    '3 md5 I', '3 sha-256 I', '4 unknown C'],
  csKeys: [
    '1 ecdsa ID', '1 rsa ID'],
  goKeys: ['7 hmac-sha1 I', '7 hmac-sha256 I', '8 dh C', '8 p-256 C', '9 tls-pq-hybrid C', '10 aes-128 C', '10 x25519 C', '11 chacha20-poly1305 C', '11 tls-pq-hybrid C', '12 x509-classic ID', '13 ecdsa ID', '13 rsa ID', '14 ml-kem C', '15 private-key-file C', '15 x509-classic ID', '16 rsa-pkcs1 ID', '16 sha1 I', '17 aes-192 C', '18 hkdf-sha256 C', '18 hmac-sha1 C', '18 pbkdf2-sha1 C', '18 pbkdf2-sha256 C'],
  rustPq: ['1 ml-kem C', '2 ml-dsa ID', '4 aes-256 C', '7 jwt-hs ID', '7 jwt-rs ID', '8 x509-classic ID', '9 private-key-file C', '10 x509-classic ID', '11 x509-classic ID'],
  javaSec: ['6 jwt-rs ID', '7 jwt-hs ID', '8 jwt-rs ID', '9 argon2 C', '10 jwt-rs ID', '11 jwt-hs ID', '13 ml-kem C', '14 ml-dsa ID', '14 ml-kem C', '15 sha-256 I', '16 aes-256 C', '16 tls-pq-hybrid C', '17 3des C', '17 aes-128 C', '17 p-384 C', '18 nacl-box C', '18 xsalsa20-poly1305 C', '19 private-key-file C', '20 ml-dsa ID', '21 aes-256 C'],
  csSec: ['8 aes-128 C', '9 hmac-sha256 I', '9 sha1 I', '10 md5 I', '10 pbkdf2-sha256 C', '10 rsa-pkcs1 ID', '11 p-384 ID', '12 hmac-sha256 I', '12 rsa-pkcs1 ID', '12 sha1 I', '13 aes-128 C', '13 unknown I', '14 aes-256 C', '14 hmac-sha512 I', '15 ml-dsa ID', '15 ml-kem C', '16 sha-256 I', '16 sha1 I', '17 sha1 I', '18 private-key-file C', '18 x509-classic ID', '19 p-256 C'],
  swiftSec: ['7 aes-192 C', '8 p-384 ID', '9 p-256 ID', '11 rsa-pkcs1 ID', '11 sha1 I', '12 private-key-file C', '13 x509-classic ID', '14 nacl-box C', '15 aes-256 C'],
  objcSec: ['1 rsa-pkcs1 ID', '1 sha1 I', '2 rsa-pkcs1 C', '3 rsa-oaep C', '4 private-key-file C', '5 p-256 ID', '6 aes-128 C', '7 aes-128 C'],
  cPq: ['8 aes-256 C', '8 nacl-sign ID', '9 hmac-sha256 I', '9 sha-256 I', '9 sha-512 I', '10 blake2 C', '10 chacha20-poly1305 C', '11 hmac-sha512 I', '11 scrypt C', '11 x25519 C', '12 hkdf-sha256 C', '13 ml-kem C', '13 slh-dsa ID', '14 sha-256 I', '15 p-384 ID', '16 p-256 ID', '16 rsa ID', '16 rsa-oaep C', '17 tls-pq-hybrid C', '18 aes-256 C', '19 hmac-sha1 I', '20 tls-pq-hybrid C', '21 p-384 ID', '22 private-key-file C', '22 x509-classic ID', '23 x509-classic ID'],
  cTls: ['2 tls-classic C', '3 tls-classic C', '4 private-key-file C'],
  cppJwt: ['1 jwt-hs ID', '2 jwt-rs ID', '5 aes-256 C', '5 hmac-sha1 I'],
  cppTls: ['3 private-key-file C', '3 x509-classic ID', '4 x509-classic ID', '5 3des C', '5 tls-pq-hybrid C', '6 sha-256 I', '7 tls-classic C', '8 private-key-file C', '8 x509-classic ID', '9 ecdsa ID', '9 private-key-file C', '9 x509-classic ID'],
  jvmKeys: ['3 ed25519 ID', '3 x25519 C', '4 rsa ID', '5 private-key-file C', '5 x509-classic ID', '6 x509-classic ID'],
  csJwt: ['1 jwt-rs ID', '2 jwt-es ID'],
  swiftNio: ['1 x509-classic ID', '2 private-key-file C'],
  cOssl3: ['10 hmac-sha256 I', '13 pbkdf2-sha256 C', '15 aes-256 I', '17 sha3 I', '18 ml-dsa ID', '18 ml-kem C', '19 ecdsa ID', '20 p-256 ID',
    '21 rsa ID', '22 rsa-pss ID', '23 rsa-oaep C', '24 hmac-sha384 I'],
};
// ── decoys: the same names in comments, strings, text blocks, labels, enums, variable names and help text ──
const DECOYS = {
  go: ['internal/policy/names.go', lines(
    'package policy',
    '// Allowed lists the algorithm names a client may ask for; nothing in this file hashes, signs or encrypts.',
    '// sha256.Sum256(x), md5.Sum(x), rsa.EncryptOAEP and aes.NewCipher(key) were removed in v2.',
    'var Banned = []string{"md5", "sha1", "des", "3des", "rc4", "RSA-1024", "ssh-rsa", "diffie-hellman-group1-sha1"}',
    'var Labels = map[string]string{"sha256": "SHA-256", "ed25519": "Ed25519 (recommended)", "rsa": "RSA (legacy)", "X25519MLKEM768": "hybrid"}',
    'const usage = `Usage: keytool [-alg rsa|ecdsa|ed25519]',
    '  Example: hmac.New(sha256.New, key) computes a MAC; tls.Config{MinVersion: tls.VersionTLS12} pins TLS.',
    '  x509.CreateCertificate(rand.Reader, ...) issues a certificate.`',
    'type Algo struct { Name string; KeyBits int; SHA256 string; UsesAES bool }',
    'const KeyExchangeCurve25519 = "curve25519-sha256"',
    'var curveNames = map[string]string{"CurveP256": "P-256", "X25519": "X25519"}',
    'func Label(a Algo) string {',
    '\tsha256Label, md5Hex, rsaKeyBits, aesKeyBytes := "SHA-256", "deprecated", 2048, 32',
    '\tlog.Printf("ecdsa.GenerateKey(elliptic.P256(), rand.Reader) is used by the CA, not here: %s %s %d %d", sha256Label, md5Hex, rsaKeyBits, aesKeyBytes)',
    '\treturn fmt.Sprintf("jwt.SigningMethodRS256 / %s", a.Name)',
    '}',
    'func TestMD5IsRejected(t *testing.T) { if Allowed("md5") { t.Fatal("md5 must be rejected") } }')],
  java: ['src/main/java/app/AlgorithmLabels.java', lines(
    'package app;',
    '/** Shows algorithm names on the settings screen. {@code MessageDigest.getInstance("MD5")} is never called. */',
    'public final class AlgorithmLabels {',
    '  public static final String SHA256 = "SHA-256";',
    '  public static final String TRANSFORMATION_LABEL = "AES/GCM/NoPadding";',
    '  public static final List<String> BANNED = List.of("MD5", "SHA-1", "DES", "DESede", "RC4", "SHA1withRSA", "PBKDF2WithHmacSHA1");',
    '  enum Kind { MD5("md5"), SHA1("sha1"), SHA256("sha-256"), AES_256_GCM("aes"), ECDSA_P256_SHA256_ASN1("x"); Kind(String s) {} }',
    '  @Value("${jwt.algorithm:RS256}") String jwtAlgorithm;',
    '  String describe(String alg) {',
    '    switch (alg) { case "AES/GCM/NoPadding": return "AES-GCM (Cipher.getInstance)"; case "RSA": return "RSA 2048 via KeyPairGenerator"; default: return alg; }',
    '  }',
    '  String help() { int aesKeySize = 256; String hmacSha256Label = "HmacSHA256"; return "Signature.getInstance(\\"SHA256withRSA\\") / new BCryptPasswordEncoder() / SSLContext.getInstance(\\"TLSv1.2\\")"; }',
    '  @Test void sha1IsRejected() { assertFalse(Policy.allows("SHA-1")); }',
    '}')],
  kotlin: ['app/src/main/kotlin/Labels.kt', lines(
    '// MessageDigest.getInstance("SHA-1") was replaced; see ADR 7.',
    'enum class Hash(val label: String) { MD5("MD5 (broken)"), SHA1("SHA-1"), SHA256("SHA-256") }',
    'data class Algo(val name: String, val keySize: Int)',
    'val ALGOS = listOf(Algo("AES-256-GCM", 256), Algo("RSA", 2048), Algo("Ed25519", 256))',
    'fun title(h: Hash) = "Uses ${h.label}; call Cipher.getInstance(\\"AES/GCM/NoPadding\\") yourself"',
    'val text = """',
    '  KeyPairGenerator.getInstance("RSA") makes a key.',
    '  Mac.getInstance("HmacSHA1") makes a MAC.',
    '"""')],
  cs: ['src/Ui/Labels.cs', lines(
    '// SHA256.Create() is what the server uses; this file only shows labels.',
    'namespace Ui {',
    '  public enum HashKind { MD5, SHA1, SHA256, HMACSHA256 }',
    '  public enum HashAlgorithm { MD5, SHA1, SHA256 }',
    '  public static class Labels {',
    '    public const string Rsa = "RSA (RSASignaturePadding.Pss)";',
    '    public static readonly string[] Weak = { "MD5", "SHA1", "TripleDES", "RC2", "TLS 1.0" };',
    '    public static string Describe(HashKind k) => k switch { HashKind.MD5 => "MD5 (broken)", HashKind.SHA1 => "SHA-1", _ => "SHA-256" };',
    '    public static string Of(HashAlgorithm a) => a == HashAlgorithm.MD5 ? "md5" : "sha";',
    '    public static string Help = @"Call Aes.Create() and set KeySize = 256.',
    'ECDsa.Create(ECCurve.NamedCurves.nistP256) makes a key; new Rfc2898DeriveBytes(pw, salt) derives one.";',
    '    [Description("SHA-256 hash")] public string Sha256Hex { get; set; }',
    '    public const int Aes256KeySizeBits = 256; public string AlgorithmName => nameof(SHA256);',
    '    public string Tls = $"Pinned to {\"Tls12\"} by ops";',
    '  }',
    '}')],
  rust: ['src/names.rs', lines(
    '//! Algorithm names for the CLI. `Sha256::digest` is used by the server crate, not here.',
    '/// Use `ring::digest::SHA256` or `Hmac<Sha256>` for MACs.',
    '#[derive(Debug, Clone, Copy)]',
    'pub enum HashAlg { Sha256, Sha512, Md5, Blake3 }',
    'pub enum CipherKind { Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, XSalsa20Poly1305 }',
    'impl HashAlg {',
    '    pub fn name(&self) -> &\'static str {',
    '        match self { HashAlg::Sha256 => "sha256", HashAlg::Sha512 => "sha512", HashAlg::Md5 => "md5 (legacy)", HashAlg::Blake3 => "blake3" }',
    '    }',
    '}',
    'pub const HELP: &str = "rsa::RsaPrivateKey::new is slow; prefer ed25519_dalek::SigningKey::generate or kx_group::X25519MLKEM768";',
    'pub const RAW: &str = r#"Aes256Gcm::new(&key) and Pkcs1v15Encrypt are examples"#;',
    'pub fn label(k: CipherKind) -> String { let aes_256_gcm_label = "AES-256-GCM"; let sha1_count = 0; format!("{:?} {} {}", k, aes_256_gcm_label, sha1_count) }')],
  swift: ['Sources/App/Labels.swift', lines(
    '// CryptoKit: SHA256.hash(data:) and Insecure.MD5 are mentioned in docs only.',
    'enum DigestKind: String, CaseIterable { case sha256 = "SHA-256", md5 = "MD5", sha1 = "SHA-1" }',
    'struct AlgoRow { let name: String; let note: String }',
    'let rows = [AlgoRow(name: "P256.Signing", note: "ECDSA"), AlgoRow(name: "Curve25519.KeyAgreement", note: "X25519")]',
    'func title(_ k: DigestKind) -> String { return "Uses \\(k.rawValue); see AES.GCM.seal in the guide" }',
    'let sha256Title = "SHA-256"; let aesKeyBits = 256',
    'let help = """',
    '  Call CC_SHA1(data, len, out) only for legacy servers.',
    '  HMAC<SHA256> signs webhooks.',
    '"""')],
  c: ['src/names.c', lines(
    '/* Algorithm names for the help screen. EVP_sha256() and MD5() are used elsewhere. */',
    'static const char *names[] = { "md5", "sha1", "sha256", "aes-128-cbc", "des-ede3-cbc", "rc4", "X25519" };',
    '#define HELP "Call EVP_aes_256_gcm() or SSL_CTX_set1_groups_list(ctx, \\"X25519MLKEM768\\")"',
    'enum algo { ALGO_MD5, ALGO_SHA1, ALGO_SHA256, ALGO_RSA, ALGO_ECDSA };',
    'int md5_enabled = 0; int sha256_rounds = 1; const char *rsa_label = "RSA-2048"; int aes_key_bits = 256;',
    'void usage(void) { printf("usage: tool --hash sha256|md5 (RSA_generate_key_ex is not called)\\n"); }',
    '// mbedtls_sha256(in, n, out, 0) and wc_Sha256Hash(d, n, o) are the library calls',
    'const char *ssh_help = "ssh_options_set(s, SSH_OPTIONS_HOSTKEYS, \\"ssh-rsa\\")";')],
  cpp: ['src/names.cpp', lines(
    '// CryptoPP::SHA256 and Botan::HashFunction::create("SHA-256") are used by the engine.',
    'std::map<std::string, int> kBits = { {"AES-128", 128}, {"AES-256", 256}, {"RSA", 2048} };',
    'std::string help = R"(HMAC<SHA256> hm(key); RSASS<PSS, SHA256>::Signer s(k);)";',
    'struct Algo { std::string name; }; Algo md5{"MD5"}; Algo sha1{"SHA1"};')],
  goLint: ['tools/lint/kexcheck.go', lines(
    'package lint',
    '// KeyExchanges: []string{"curve25519-sha256"} is flagged; hmac.New(sha1.New, k) too.',
    'var advice = map[string]string{"KeyExchanges": "use mlkem768x25519-sha256", "credentials.NewServerTLSFromFile": "load from the vault"}',
    'var kexNames = []string{"mlkem768x25519-sha256", "ecdh-sha2-nistp256"}',
    'const keyLen = 32',
    'type Finding struct { KeyExchanges []string; Hash string }',
    'func describe(f Finding) string { return fmt.Sprintf("KeyExchanges=%v AppendCertsFromPEM jwt.ParseRSAPrivateKeyFromPEM", f.KeyExchanges) }')],
  javaHelp: ['src/main/java/app/ui/SecurityHelp.java', lines(
    'package app.ui;',
    '/** Explains settings. NimbusJwtDecoder.withPublicKey(key) defaults to RS256; new DelegatingPasswordEncoder("bcrypt", m) too. */',
    'public final class SecurityHelp {',
    '  static final int KEY_BYTES = 32;',
    '  static final String PIN_EXAMPLE = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";',
    '  static final String[] KEMS = { "ML-KEM-768", "X25519MLKEM768" };',
    '  String text() { return "Use new KeyEncapsulation(\\"ML-KEM-768\\") or BuiltinDHFactories.mlkem768x25519"; }',
    '  String file() { return "/keys/example-private.pem is not shipped"; }',
    '}')],
  csAnalyzer: ['src/Analyzers/CryptoRules.cs', lines(
    'public sealed class CryptoRules : DiagnosticAnalyzer {',
    '  private static readonly string[] Banned = { nameof(MD5.Create), nameof(SHA1.HashData), nameof(System.Security.Cryptography.SHA256.Create) };',
    '  private static readonly Type[] Types = { typeof(TripleDES), typeof(RSACryptoServiceProvider) };',
    '  private const int KeySize = 128;',
    '  public string Describe(Item item) => $"Thumbprint {item.Thumbprint} uses CngAlgorithm.ECDsaP256";',
    '  public string Shown(Item item) { var t = item.Thumbprint; return t; }',
    '}')],
  swiftHelp: ['Sources/App/Settings/KeyHelp.swift', lines(
    'import SwiftUI',
    'struct KeyHelp: View {',
    '  let note = "kSecAttrKeySizeInBits 256 with kSecAttrKeyTypeECSECPrimeRandom; sodium.box.seal(...)"',
    '  let doc = Bundle.main.url(forResource: "privacy", withExtension: "md")',
    '  var body: some View { Text("AES.GCM.seal(data, using: key) and CCCrypt(kCCEncrypt, kCCAlgorithmAES, ...)") }',
    '}')],
  cNames: ['src/algos.c', lines(
    '#include <stdio.h>',
    '#define KEY_BITS 256',
    '#define DEFAULT_GROUPS "X25519MLKEM768:X25519"',
    'static const char *names[] = { "crypto_auth", "OQS_KEM_alg_ml_kem_768", "kCCKeySizeAES256" };',
    'void print_crypto_hash_help(void) { printf("crypto_hash(out, in, n) uses SHA-512; wc_ecc_make_key(&rng, 32, &key)\\n"); }',
    'int key_bits(void) { return KEY_BITS; }')],
  cppHelp: ['src/net/help.cpp', lines(
    '// curl_easy_setopt(curl, CURLOPT_SSLCERT, "certs/client.pem") loads a client certificate',
    'const char *kHelp = "Set CURLOPT_SSLVERSION to CURL_SSLVERSION_TLSv1_2; ssl::context::tlsv12 in Boost.Asio";',
    'enum class KeyKind { Rsa, Ec, Dsa };',
    'std::string label(KeyKind k) { return k == KeyKind::Rsa ? "QSsl::Rsa" : "QSsl::Ec"; }',
    'int curl_option_count = 3;')],
  cOsslHelp: ['src/provider_help.c', lines(
    '/* v2 tokens: EVP_MAC_fetch(NULL, QF_MAC, NULL) with OSSL_MAC_PARAM_DIGEST set to SHA2-256; OSSL_PKEY_PARAM_RSA_BITS 3072 */',
    '#include <stdio.h>',
    '#define QF_MAC "HMAC"',
    '#define QF_HELP "EVP_KDF_fetch(NULL, \\"PBKDF2\\", NULL) takes OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, \\"SHA1\\", 0)"',
    'static const char *const qf_labels[] = { [0] = "HMAC", [1] = "KMAC-256", [2] = "ML-KEM-768", [3] = "prime256v1" };',
    'enum qf_field { QF_FIELD_GROUP, QF_FIELD_PAD };',
    'void form(struct ui *u) { ui_add_field(u, "group", "Key group"); ui_add_field(u, "pad-mode", "Padding"); ui_add_field(u, "digest", qf_labels[0]); }',
    'void usage(void) { printf("--group prime256v1 (OSSL_PKEY_PARAM_GROUP_NAME, OSSL_PKEY_PARAM_RSA_BITS, OSSL_SIGNATURE_PARAM_PAD_MODE, pss)\\n"); }')],
};

test('every fixture shows exactly its uses, line by line', () => {
  assert.deepEqual(Object.keys(FX), Object.keys(EXPECT));
  for (const [k, [path, text]] of Object.entries(FX)) assert.deepEqual(hits(path, text), EXPECT[k], k);
});

test('every rule fires on a fixture, and no rule fires on a decoy', () => {
  const read = (o) => Object.values(o).map(([p, t]) => [p, strip(t, kindOf(p))]);
  const fires = (re, fn, texts) => texts.some(([p, t]) => { re.lastIndex = 0; let m; while ((m = re.exec(t)) !== null) if (fn(m, t, m.index, p).length) return true; return false; });
  const fx = read(FX), dx = read(DECOYS);
  MOD.RULES.forEach(([re, fn], k) => {
    assert.ok(fires(re, fn, fx), 'rule ' + k + ' never fires: ' + re.source.slice(0, 80));
    assert.ok(!fires(re, fn, dx), 'rule ' + k + ' fires on a decoy: ' + re.source.slice(0, 80));
  });
});

test('decoys: every language, names everywhere and no use, stay clean', () => {
  for (const [k, [path, text]] of Object.entries(DECOYS)) assert.deepEqual(hits(path, text), [], k);
});

test('vias name the API or algorithm, never a bracket or the raw line', () => {
  for (const [path, text] of Object.values(FX)) for (const v of vias(path, text)) { assert.ok(!v.includes('('), v); assert.ok(v.length <= 80, v); }
  assert.deepEqual(vias('a.go', 'sum := md5.Sum(b)'), ['Go md5.Sum']);
  assert.deepEqual(vias('A.java', 'md = MessageDigest.getInstance("SHA-1");'), ['JCA MessageDigest SHA-1']);
});

test('context: a library constant or call counts only in a file that uses that library', () => {
  const none = [
    ['a.rs', 'let v = &signature::ECDSA_P256_SHA256_ASN1; let k = Ed25519KeyPair::generate_pkcs8(&r); let a = &AES_128_GCM; let d = &digest::SHA256; let x = HMAC_SHA256;'],
    ['a.rs', 'let e = EphemeralPrivateKey::generate(&X25519, &rng); let r = RSA_PKCS1_SHA256;'],
    ['a.rs', 'use ring::agreement; let k = kx_groups_len(X25519);'],
    ['a.rs', 'let (pk, sk) = box_::gen_keypair(); let s = sign::sign(m, &k);'],
    ['a.rs', 'let p = CertificateParams::new(names); let k = KeyPair::generate(); let c = p.self_signed(&k);'],
    ['a.rs', 'let cfg = ClientConfig::builder().with_protocol_versions(&[&TLS13]);\nlet name = "X25519MLKEM768";'],
    ['a.go', 'pub, priv, _ := box.GenerateKey(rand.Reader); s := sign.Sign(nil, m, k)'],
    ['a.go', 'cfg := &tls.Config{InsecureSkipVerify: true}'],
    ['a.go', 'cfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: prefs}'],
    ['a.go', 'x := helper.EncryptMessageArmored(k, m); y := crypto.NewKeyFromArmored(a)'],
    ['a.go', 'h := hmac.Equal(a, b); r := rsa.PublicKey{N: n}; x := x509.NewCertPool()'],
    ['A.java', 'Curve c = Curve.P_256; ECDSASigner s = null;'],
    ['A.java', 'sslSocket.setEnabledProtocols(protocols); builder.protocols(listOf(Protocol.HTTP_2)); b.ciphers(list);'],
    ['A.java', 'KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); KeyStore k2 = KeyStore.getInstance(KeyStore.getDefaultType());'],
    ['A.cs', 'var x = rsa.Encrypt(data, true);'],
    ['A.cs', 'var a = Algorithm.RS256; var b = HashAlgorithm.MD5; var s = SslProtocols.None;'],
    ['A.swift', 'let k = try AES(key: key, blockMode: CBC(iv: iv)); let h = d.md5(); let m = try HMAC(key: k, variant: .sha1).authenticate(b)'],
    ['A.swift', 'let s = Signer.hs256(key: k); await keys.add(hmac: "s", digestAlgorithm: .sha256)'],
    ['A.java', 'byte[] h = SHA256(data); Kind k = Kind.MD5("md5");'],
    ['a.cpp', 'RSAES_OAEP_SHA_Encryptor e(pub); ECDSA<ECP, SHA256>::Signer s;'],
  ];
  for (const [p, t] of none) assert.deepEqual(hits(p, t), [], p + ': ' + t);
  // the same calls where the file does use the library
  assert.deepEqual(hits('a.rs', 'use ring::signature;\nlet v = &signature::ECDSA_P256_SHA256_ASN1;'), ['2 p-256 ID']);
  assert.deepEqual(hits('a.rs', 'use ring::agreement;\nlet e = agreement::EphemeralPrivateKey::generate(&X25519, &rng);'), ['2 x25519 C']);
  assert.deepEqual(hits('a.rs', 'use ring::agreement;\nlet e = &ECDH_P384;'), ['2 p-384 C']);
  assert.deepEqual(hits('a.go', 'import "golang.org/x/crypto/nacl/box"\npub, priv, _ := box.GenerateKey(rand.Reader)'), ['2 nacl-box C']);
  assert.deepEqual(hits('a.go', 'cfg := &tls.Config{MaxVersion: tls.VersionTLS12}'), ['1 tls-classic C']);
  assert.deepEqual(hits('A.java', 'import com.nimbusds.jose.jwk.*;\nCurve c = Curve.P_256;'), ['2 p-256 ID']);
  assert.deepEqual(hits('A.java', 'ECDSASigner s = new ECDSASigner();'), ['1 ecdsa ID'], 'BouncyCastle, not Nimbus');
  assert.deepEqual(hits('A.cs', 'var r = new RSACryptoServiceProvider();\nvar x = r.Encrypt(data, false);'), ['1 rsa ID', '2 rsa-pkcs1 C']);
  assert.deepEqual(hits('a.cpp', 'using namespace CryptoPP;\nRSAES_OAEP_SHA_Encryptor e(pub); ECDSA<ECP, SHA256>::Signer s;'), ['2 ecdsa ID', '2 rsa-oaep C']);
  assert.deepEqual(hits('a.c', 'byte h[32]; SHA256(data, n, h);'), ['1 sha-256 I']);
  assert.deepEqual(hits('a.c', 'SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);\nSSL_CTX_set1_groups_list(ctx, g);'), ['2 tls-classic C'], 'a pin says nothing once the file sets its groups');
  assert.deepEqual(hits('a.c', 'SSL_CTX_set1_groups(ctx, nids, n); /* X25519MLKEM768 */'), ['1 tls-classic C'], 'the hybrid named only in a comment');
});

test('round 1: the Go and Rust files of the seen corpus', () => {
  const read = (f) => readFileSync(new URL('./corpus/' + f, import.meta.url), 'utf8');
  assert.deepEqual(hits('go/signer.go', read('go/signer.go')), ['11 sha-256 I', '12 ed25519 ID', '16 sha-256 I', '17 ed25519 ID']);
  assert.deepEqual(hits('go/tlsclient.go', read('go/tlsclient.go')), ['14 tls-pq-hybrid C', '21 rsa-oaep C', '21 sha-256 I']);
  assert.deepEqual(hits('rust/verify.rs', read('rust/verify.rs')), ['5 p-256 ID', '10 blake3 I']);
});

// ── round 3: sizes through constants, names through constants, key exchange lists, and the libraries added ──────────
test('splitArgs, strsOf, encl, within, bound: a call\'s own arguments, the names they hold, the calls around a point', () => {
  assert.deepEqual(NS.splitArgs('a, f(b, c), [d, e], {g, h}, "i, j", \'k,l\'  ,  m'), ['a', 'f(b, c)', '[d, e]', '{g, h}', '"i, j"', '\'k,l\'', 'm']);
  assert.deepEqual(NS.splitArgs(''), []);
  assert.deepEqual(NS.splitArgs('x'), ['x']);
  assert.deepEqual(NS.splitArgs('"a\\"b", c'), ['"a\\"b"', 'c'], 'an escaped quote is read as text');
  assert.deepEqual(NS.splitArgs('"a\\", b", c'), ['"a\\", b"', 'c'], 'a comma after an escaped quote is still inside the string');
  const t = lines('#define DIGEST "SHA1"', '#  define  CIPHER  "AES-128-CBC"', 'static const char *kKem = "ML-KEM-768";', 'int n = 3;');
  assert.equal(NS.bound(t, 'DIGEST'), 'SHA1');
  assert.equal(NS.bound(t, 'CIPHER'), 'AES-128-CBC');
  assert.equal(NS.bound(t, 'kKem'), 'ML-KEM-768');
  assert.equal(NS.bound(t, 'n'), undefined);
  assert.equal(NS.bound('public string HashAlgorithm { get; set; } = "SHA1";', 'HashAlgorithm'), 'SHA1', 'a C# property initializer');
  assert.equal(NS.bound('public string Alg { get; init; } = "SHA384";', 'Alg'), 'SHA384');
  assert.deepEqual(hits('A.cs', lines('public class Opts { public string Hash { get; set; } = "MD5"; }', 'using var h = HashAlgorithm.Create(opts.Hash);')), ['2 md5 I']);
  assert.deepEqual(NS.strsOf(t, 'NULL, DIGEST, "HMAC", kKem, 7, f(x)'), ['SHA1', 'HMAC', 'ML-KEM-768']);
  assert.deepEqual(NS.strsOf(t, '"a", "b"'), ['a', 'b']);
  const c = 'CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), opts, k, kCCKeySizeAES256, iv)';
  assert.deepEqual(NS.encl(c, c.indexOf('kCCAlgorithmAES')), ['CCAlgorithm', c.indexOf('(kCCAlgorithmAES')]);
  assert.deepEqual(NS.encl('x', 0), ['', 0]);
  assert.deepEqual(NS.within(c, c.indexOf('kCCAlgorithmAES'), /CCCrypt$/), ['CCCrypt', 'CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), opts, k, kCCKeySizeAES256, iv']);
  assert.equal(NS.within(c, c.indexOf('kCCAlgorithmAES'), /Nothing$/), undefined);
  assert.equal(NS.within('a(b(c(d(e(X)))))', 10, /^a$/), undefined, 'only three calls out');
  assert.deepEqual(NS.within('a(b(c(X)))', 6, /^a$/), ['a', 'b(c(X))']);
});

test('valueOf: a template reads ${A.NAME} as its binding, else as NAME (an Android KeyProperties constant)', () => {
  const t = 'const val ALG = "AES"';
  assert.equal(NS.valueOf(t, '"${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_GCM}/NoPadding"'), 'KEY_ALGORITHM_AES/BLOCK_MODE_GCM/NoPadding');
  assert.equal(NS.valueOf(t, '"${Config.ALG}/GCM"'), 'AES/GCM', 'a dotted name bound in the file');
  assert.equal(NS.valueOf(t, '"${missing}/x"'), '${missing}/x', 'a plain name not bound stays as written');
  assert.deepEqual(hits('K.kt', 'val c = Cipher.getInstance("${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_GCM}/${KeyProperties.ENCRYPTION_PADDING_NONE}")\nkg.init(KeyGenParameterSpec.Builder("k", P).setKeySize(256).build())'), ['1 aes-256 C']);
});

test('ints, num, term, declOf: integer constants and the expressions code writes sizes with', () => {
  const t = lines(
    '#define KEY_BITS 256', '#define KEY_BYTES (KEY_BITS / 8)', 'private const int KeyBytes = 16;', 'static final int KEY_LEN = 32;', 'const val SIZE: Int = 24',
    'const KEY_LEN2: usize = 32;', 'constexpr std::size_t kLen = 16u;', 'enum { AES_KEY_BYTES = 24 };', 'const keyLen int = 16', 'let big = 600_000;', 'int hex = 0x20;',
    'unsigned char key[KEY_BYTES];', 'std::array<uint8_t, kLen> buf{};', 'let k: [u8; KEY_LEN2] = [0; 32];', 'var gk [KeyBytes]byte', '#define LOOP LOOP2', '#define LOOP2 LOOP',
    'uint8_t iv;', 'if (a == 16) { b = c; }');
  const ints = NS.ints(t);
  assert.equal(ints.get('KEY_BITS'), '256');
  assert.equal(ints.get('KEY_BYTES'), 'KEY_BITS / 8');
  assert.equal(ints.get('KeyBytes'), '16');
  assert.equal(ints.get('SIZE'), '24');
  assert.equal(ints.get('AES_KEY_BYTES'), '24');
  assert.equal(ints.get('keyLen'), '16');
  assert.equal(ints.get('int'), undefined, 'a type word is never a name');
  assert.equal(ints.get('a'), undefined, 'a comparison is not a definition');
  assert.equal(ints.get('b'), 'c');
  for (const [e, v] of [['KEY_BITS', 256], ['KEY_BYTES', 32], ['KeyBytes * 8', 128], ['KEY_LEN', 32], ['SIZE', 24], ['KEY_LEN2', 32], ['kLen', 16], ['AES_KEY_BYTES', 24], ['keyLen', 16],
    ['big', 600000], ['hex', 32], ['32u8', 32], ['16UL', 16], ['sizeof(key)', 32], ['sizeof key * 8', 256], ['sizeof(buf)', 16], ['sizeof(k)', 32], ['sizeof(gk)', 16], ['Config.KeyBytes', 16],
    ['AES_256_KEY_SIZE', 32], ['kCCKeySizeAES128', 16], ['KEY_BITS / KeyBytes', 16]]) assert.equal(NS.num(t, e), v, e);
  for (const e of ['LOOP', 'nothing', '', 'sizeof(iv)', 'sizeof(nothing)', 'c', 'x.y']) assert.ok(Number.isNaN(NS.num(t, e)), e);
  assert.equal(NS.declOf(t, 'key'), 'KEY_BYTES');
  assert.equal(NS.declOf(t, 'iv'), undefined, 'a byte that is not a buffer');
  assert.equal(NS.term(t, 'KEY_BITS', new Set(['KEY_BITS'])).toString(), 'NaN', 'a name already being read');
  assert.equal(NS.bitsOf(t, 'KeyBytes', 'bytes'), '128');
  assert.equal(NS.bitsOf(t, 'KeyBytes', 'bits'), undefined, '16 bits is no AES key');
  assert.equal(NS.bitsOf(t, 'KEY_BITS', 'either'), '256');
  assert.equal(NS.bitsOf(t, 'KeyBytes', 'either'), '128');
  assert.equal(NS.bitsOf(t, 'KEY_BITS', 'bytes'), undefined);
});

test('fileAes: every place a file states an AES key size, through constants and expressions', () => {
  const cases = [
    ['private const int KeyBytes = 16;\naes.KeySize = KeyBytes * 8;\naes.Key = kdf.GetBytes(KeyBytes);', 'aes-128'],
    ['const int KeySizeBits = 256;\nbyte[] key = Rfc2898DeriveBytes.Pbkdf2(pw, salt, 1000, alg, KeySizeBits / 8);', 'aes-256'],
    ['var k2 = KeyDerivation.Pbkdf2(pw, salt, prf, 1000, 32);', 'aes-unknown'],
    ['static final int AES_KEY_BITS = 192;\nkg.init(AES_KEY_BITS);', 'aes-192'],
    ['val g = KeyGenerator.getInstance("AES").apply { init(BITS) }\nconst val BITS = 128', 'aes-128'],
    ['b.setKeySize(SIZE); const SIZE = 192', 'aes-192'],
    ['let s = SymmetricKeySize(bitCount: 192)', 'aes-192'], ['let k = SymmetricKey(size: .bits128)', 'aes-128'], ['let s = SymmetricKeySize.bits256', 'aes-256'],
    ['keySize := 32', 'aes-256'], ['aesKeyLength: 16', 'aes-128'], ['KEY_BYTES = 24', 'aes-192'],
    ['byte[] keyBytes = new byte[KEY_LEN]; static final int KEY_LEN = 24;', 'aes-192'], ['key := make([]byte, n)\nconst n = 16', 'aes-128'], ['val key = ByteArray(32)', 'aes-256'],
    ['let key = vec![0u8; 16];', 'aes-128'], ['let key: [u8; 32] = rand();', 'aes-256'], ['type S struct { key [KeySize]byte }\nconst KeySize = 24', 'aes-192'],
    ['uint8_t aes_key[16];', 'aes-128'], ['std::array<uint8_t, 32> enc_key{};', 'aes-256'], ['let okm = HKDF<SHA256>.deriveKey(inputKeyMaterial: s, outputByteCount: 16)', 'aes-128'],
    ['aes.Key = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef");', 'aes-256'], ['aes.Key = Encoding.UTF8.GetBytes(Secret); const string Secret = "0123456789abcdef";', 'aes-128'],
    ['aes.Key = Encoding.UTF8.GetBytes(input);', 'aes-unknown'],
    ['KeySpec s = new PBEKeySpec(pw, salt, 65536, 256);', 'aes-256'], ['KeySpec s = new PBEKeySpec(pw, salt, 65536, BITS); static final int BITS = 128;', 'aes-128'],
    ['dk := pbkdf2.Key(pw, salt, 4096, 32, sha256.New)', 'aes-256'], ['dk := pbkdf2.Key(sha256.New, pw, salt, 4096, keyLen)\nconst keyLen = 16', 'aes-128'], ['k := argon2.IDKey(pw, s, 1, 64*1024, 4, 24)', 'aes-192'],
    ['mbedtls_aes_setkey_enc(&ctx, key, KEY_BITS);\n#define KEY_BITS 128', 'aes-128'], ['mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);', 'aes-256'], ['mbedtls_cipher_setkey(&c, key, 192, MBEDTLS_ENCRYPT);', 'aes-192'],
    ['AES_set_encrypt_key(k, sizeof(k) * 8, &ak);\nstatic const unsigned char k[16] = {0};', 'aes-128'], ['wc_AesSetKey(&aes, key, AES_256_KEY_SIZE, iv, AES_ENCRYPTION);', 'aes-256'],
    ['EVP_CIPHER_CTX_set_key_length(ctx, 24);', 'aes-192'], ['CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, k, kCCKeySizeAES128, iv, d, n, o, ol, &m);', 'aes-128'],
    ['CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, iv, key, 32, NULL, 0, 0, 0, &ref);', 'aes-256'],
    ['kg.init(128); byte[] macKey = new byte[32];', 'aes-unknown'], ['int keyLen = key.length;', 'aes-unknown'], ['keySize = 2048', 'aes-unknown'], ['keySize == 32', 'aes-unknown'],
    ['cipher.init(Cipher.ENCRYPT_MODE, k);', 'aes-unknown'],
  ];
  for (const [t, want] of cases) assert.equal(NS.fileAes(t), want, t);
  assert.equal(NS.KEYPOS.every(([re]) => re.flags.includes('g')), true);
});

test('keyBits and keyAes: the size a key argument itself shows, before the file\'s', () => {
  const t = lines('const keyLen = 24', 'let keySize = SymmetricKeySize(bitCount: 192)', 'let key = SymmetricKey(size: keySize)', 'key2 := make([]byte, keyLen)',
    'byte[] k3 = Arrays.copyOf(sha.digest(pw), 16);', 'unsigned char k4[32];', 'const string Secret = "0123456789abcdef";', 'a = b', 'b = a', 'loop = loop');
  for (const [a, want] of [['key', '192'], ['key2', '192'], ['k3', '128'], ['k4', '256'], ['&k4[0]', '256'], ['Encoding.UTF8.GetBytes(Secret)', '128'], ['Arrays.copyOf(raw, 32), "AES"', '256'],
    ['Arrays.copyOfRange(raw, 0, 24)', '192'], ['key[:16]', '128'], ['k[..32]', '256'], ['SymmetricKey(size: .bits256)', '256'], ['new byte[24]', '192'], ['"0123456789abcdef"', '128'], ['s.key2[:]', '192']])
    assert.equal(NS.keyBits(t, a), want, a);
  for (const a of ['a', 'loop', 'nothing', 'raw, "AES"', 'Arrays.copyOf(raw, n)']) assert.equal(NS.keyBits(t, a), undefined, a);
  const d = lines('key := sha256.Sum256([]byte(pass))', 'k2 := md5.Sum(seed)', 'byte[] k3 = MessageDigest.getInstance("SHA-256").digest(pw);', 'var k4 = SHA256.HashData(secret);', 'unsigned char k5[SHA256_DIGEST_LENGTH];', 'uint8_t k6[AES_BLOCK_SIZE];', 'k7 := sha1.Sum(seed)');
  for (const [a, want] of [['key[:]', '256'], ['k2[:]', '128'], ['k3', '256'], ['k4', '256'], ['k5', '256'], ['k6', '128']]) assert.equal(NS.keyBits(d, a), want, 'a key that is a digest: ' + a);
  assert.equal(NS.keyBits(d, 'k7[:16]'), '128', 'a cut of a digest');
  assert.equal(NS.keyBits(d, 'k7[:]'), undefined, 'a SHA-1 digest is no AES key');
  assert.deepEqual(hits('A.java', lines('MessageDigest sha = MessageDigest.getInstance("MD5");', 'SecretKeySpec k = new SecretKeySpec(sha.digest(pw), "AES");')), ['1 md5 I', '2 aes-128 C']);
  assert.deepEqual(hits('a.go', lines('key := sha256.Sum256([]byte(pass))', 'block, _ := aes.NewCipher(key[:])')), ['1 sha-256 I', '2 aes-256 C']);
  assert.equal(NS.keyBits(t, 'key', new Set(), []), undefined, 'no budget left');
  assert.equal(NS.keyBits(t, 'key', new Set(), [1]), undefined, 'one step reads the argument, not the names it holds');
  assert.equal(NS.keyBits(t, 'key2', new Set(['key2'])), undefined, 'a name already being read');
  assert.equal(NS.keyAes(t, 'k3'), 'aes-128');
  assert.equal(NS.keyAes('kg.init(256);', 'unknownKey'), 'aes-256', 'else the size the file shows');
  assert.equal(NS.rhsOf(t, 'key2'), 'make([]byte, keyLen)');
  assert.equal(NS.rhsOf('if (key == x) {}', 'key'), undefined, 'a comparison is not an assignment');
});

test('KEYPATH and keyFiles: keys in key folders, SSH host keys, names bound to paths, joined paths, resources', () => {
  const kf = (a, t = '', res = false) => NS.keyFiles(a, t, res).map((x) => x[0] + ' ' + AX[x[1]]);
  for (const s of ['"keys/signing.pem"', '"./keys/signing.pem"', '"config/private/jwt.der"', '"secrets/app.pem"', '"deploy/ssh_host_ed25519_key"', '"certs/client.p8"'])
    assert.deepEqual(kf(s).slice(0, 1), ['private-key-file C'], s);
  assert.deepEqual(kf('"deploy/ssh_host_rsa_key"'), ['private-key-file C', 'ssh-rsa ID']);
  for (const s of ['"keys/server-cert.pem"', '"keys/ca.pem"', '"keys/chain.pem"', '"keys/public.pem"', '"keys/pubkey.pem"', '"keys/ca-bundle.pem"', '"keys/server.crt"', '"/etc/ssh/ssh_host_rsa_key"', '"/keys/a.pem"'])
    assert.deepEqual(kf(s), [], s);
  assert.deepEqual(kf('keyPath', 'const keyPath = "certs/dev.key"'), ['private-key-file C'], 'a name bound to a path');
  assert.deepEqual(kf('"keys", "signing.pem"'), ['private-key-file C'], 'path parts joined');
  assert.deepEqual(kf('dir, "server.key"', 'const dir = "/etc/ssl"'), [], 'parts under an absolute folder are outside the project');
  assert.deepEqual(kf('"~/.ssh", "id_ed25519"'), []);
  assert.deepEqual(kf('Path.Combine(AppContext.BaseDirectory, "keys", "private.pem")'), ['private-key-file C'], 'parts nested in a call');
  assert.deepEqual(kf('"certs/server.key", "r"'), ['private-key-file C'], 'a mode after the path');
  assert.deepEqual(kf('"/keys/jwt.pem"', '', true), ['private-key-file C'], 'a resource path starts at the project root');
  assert.deepEqual(kf('"classpath:keys/jwt.pem"', '', true), ['private-key-file C']);
  assert.deepEqual(kf('"classpath:keys/jwt.pem"'), [], 'not a resource: a scheme is not a folder');
  assert.deepEqual(hits('A.java', 'InputStream in = getClass().getResourceAsStream("/keys/private_key.pem");\nURL u = Resources.getResource("certs/server.key");'), ['1 private-key-file C', '2 private-key-file C']);
  assert.deepEqual(hits('A.java', 'InputStream in = getClass().getResourceAsStream("/templates/mail.html");'), []);
  assert.deepEqual(hits('a.go', 'const signingKeyPath = "keys/signing.pem"\nfunc load() ([]byte, error) { return os.ReadFile(signingKeyPath) }'), ['2 private-key-file C']);
});

test('Go: hashes held in names, struct fields and switches; SSH lists held in names; constants beside a hybrid', () => {
  const g = lines('var newMAC = sha1.New', 'var cfg = Config{Hash: sha256.New}', 'func pick(n string) func() hash.Hash { if n == "x" { return md5.New }; return sha512.New384 }', 'h := sha3.New256()');
  assert.equal(NS.goField(g, 'Hash'), 'sha256.New');
  assert.equal(NS.goField(g, 'Nothing'), undefined);
  assert.deepEqual(NS.goHashes(g), ['sha1.New', 'sha256.New', 'md5.New', 'sha512.New384'], 'a hash called, not handed on, is not one');
  assert.deepEqual(NS.goHashes('s := "sha1.New"; x := crypto.SHA256.New'), ['crypto.SHA256.New'], 'a hash named in a string is not handed on');
  assert.equal(NS.goList('var kex = []string{"a", "b"}', 'kex'), '"a", "b"');
  assert.equal(NS.goList('var kex = other', 'kex'), '');
  assert.equal(NS.goExpand('h := sha1.New', 'k, h'), 'k, h  sha1.New');
  assert.deepEqual(hits('a.go', 'm := hmac.New(pick(alg), k)\nfunc pick(a string) func() hash.Hash { if a == "1" { return sha1.New }; return sha256.New }'), ['1 hmac-sha1 I', '1 hmac-sha256 I']);
  assert.deepEqual(hits('a.go', 'm := hmac.New(pick(alg), k)'), ['1 unknown I'], 'nothing handed on: unknown');
  assert.deepEqual(hits('a.go', 'dk := pbkdf2.Key(pw, salt, 1000, 32, pick(a))'), ['1 unknown C']);
  assert.deepEqual(hits('a.go', 'r := hkdf.New(pick(a), s, nil, nil)'), ['1 unknown C']);
  assert.deepEqual(hits('a.go', 'c := ssh.Config{KeyExchanges: kex}'), [], 'a list the file does not write');
  assert.deepEqual(hits('a.go', 'c := ssh.Config{KeyExchanges: append(kex, "curve25519-sha256")}'), []);
  assert.deepEqual(hits('a.go', 'var kex = []string{"mlkem768x25519-sha256", "curve25519-sha256"}\nc := ssh.Config{KeyExchanges: kex}'), ['2 tls-pq-hybrid C']);
  assert.deepEqual(hits('a.go', 'c := ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519, ssh.InsecureKeyExchangeDH1SHA1}}'), ['1 dh C', '1 x25519 C']);
  assert.deepEqual(hits('a.go', 'c := ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}, Ciphers: []string{ssh.CipherAES256GCM}}'), ['1 aes-256 C', '1 tls-pq-hybrid C']);
  assert.deepEqual(hits('a.go', 'x := ssh.KeyExchangeMLKEM768X25519'), ['1 tls-pq-hybrid C'], 'a hybrid constant alone');
  assert.deepEqual(hits('a.go', 'k, _ := jwt.ParseEdPrivateKeyFromPEM(b)\ns := schemes.ByName("X25519")\nt := schemes.ByName("FrodoKEM-640-SHAKE")'), ['1 ed25519 ID', '2 x25519 C']);
});

test('.NET: hash names held in fields, a switch over them, names through constants, nameof', () => {
  const t = lines('var name = alg switch { "legacy" => HashAlgorithmName.SHA1, _ => HashAlgorithmName.SHA384 };', 'private static readonly HashAlgorithmName Fixed = HashAlgorithmName.SHA512;');
  assert.deepEqual(NS.netHashes(t, 'Fixed, key'), ['SHA512']);
  assert.deepEqual(NS.netHashes(t, 'HashAlgorithmName.MD5, key'), ['MD5']);
  assert.deepEqual(NS.netHashes(t, 'name, key'), ['SHA1', 'SHA384', 'SHA512'], 'chosen by a switch: each the file writes');
  assert.deepEqual(NS.netHashes('x = 1;', 'name'), []);
  assert.deepEqual(hits('A.cs', t + '\nusing var ih = IncrementalHash.CreateHMAC(name, key);'), ['3 hmac-sha1 I', '3 hmac-sha384 I', '3 hmac-sha512 I']);
  assert.deepEqual(hits('A.cs', 'using var ih = IncrementalHash.CreateHash(hashName);'), ['1 unknown I']);
  assert.deepEqual(hits('A.cs', 'var sig = rsa.SignData(d, hashAlg, RSASignaturePadding.Pss);\nvar x = HashAlgorithmName.SHA256;'), ['1 rsa-pss ID'], 'a strong hash is not reported on a signature');
  assert.deepEqual(hits('A.cs', 'using var h = HMAC.Create(Name);\nconst string Name = "HMACSHA1";\nvar r = RSA.Create(2048);'), ['1 hmac-sha1 I', '3 rsa ID']);
  assert.deepEqual(hits('A.cs', 'var n = nameof(MD5.Create); var t = typeof(SHA1); var m = nameof( System.Security.Cryptography.SHA256.HashData );'), []);
  assert.deepEqual(hits('A.cs', 'var h = MD5.Create(); var n = nameof(Foo);'), ['1 md5 I'], 'nameof elsewhere on the line hides nothing');
  assert.deepEqual(hits('A.cs', 'var a = CngAlgorithm.ECDiffieHellman; var b = CngAlgorithm.Sha1; var c = CngAlgorithm.Rsa;'), ['1 ecdh C', '1 rsa ID', '1 sha1 I']);
  assert.deepEqual(hits('A.cs', 'var s = SignerUtilities.GetSigner(Alg); var a = AgreementUtilities.GetBasicAgreement("ECDH"); var g = GeneratorUtilities.GetKeyPairGenerator("Ed25519");\nconst string Alg = "SHA256withECDSA";'), ['1 ecdh C', '1 ecdsa ID', '1 ed25519 ID']);
  assert.deepEqual(hits('A.cs', 'var e = EncryptionAlgorithm.AES_128_CBC; var v = ValidationAlgorithm.HMACSHA256; var s = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);'), ['1 aes-128 C', '1 hmac-sha256 I', '1 slh-dsa ID']);
  assert.deepEqual(hits('A.cs', 'var h = cert.GetCertHash(HashAlgorithmName.SHA384);\nvar t = item.Thumbprint;'), ['1 sha-384 I'], 'a thumbprint outside certificate code is a name');
  assert.deepEqual(hits('A.cs', 'handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => c.Thumbprint == Pin;'), ['1 sha1 I']);
  assert.deepEqual(hits('A.cs', 'var s = "X509Certificate2"; var t = item.Thumbprint;'), [], 'certificate code named only in a string');
});

test('Swift, Objective-C and CommonCrypto: AES at the call\'s own size, Security keys and paddings, bundled keys', () => {
  assert.equal(NS.ccAes('CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, k, kCCKeySizeAES256, iv);', 18), 'aes-256');
  assert.equal(NS.ccAes('CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES, 0, k, 16, iv, &r);', 28), 'aes-128');
  assert.equal(NS.ccAes('CCCryptorCreateWithMode(op, mode, kCCAlgorithmAES, pad, iv, key, kCCKeySizeAES192, t, 0, 0, 0, &r);', 34), 'aes-192');
  assert.equal(NS.ccAes('CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, k, n, iv); kCCKeySizeAES128', 18), 'aes-128', 'the call says nothing: the file');
  assert.equal(NS.ccAes('other(kCCAlgorithmAES)', 7), 'aes-unknown');
  const sec = (t) => NS.secCurve(t, t.indexOf('kSecAttrKeyType')).map((x) => x[0]);
  assert.deepEqual(sec('[kSecAttrKeyType: kSecAttrKeyTypeEC, kSecAttrKeySizeInBits: 521]'), ['p-521']);
  assert.deepEqual(sec('@{(id)kSecAttrKeyType: (id)kSecAttrKeyTypeEC, (id)kSecAttrTokenID: (id)kSecAttrTokenIDSecureEnclave}'), ['p-256']);
  assert.deepEqual(sec('[kSecAttrKeyType: kSecAttrKeyTypeEC]\n[kSecAttrKeySizeInBits: 384]'), [], 'a size in another dictionary');
  assert.deepEqual(sec('kSecAttrKeyType: kSecAttrKeyTypeEC'), []);
  assert.deepEqual(hits('K.swift', 'let a: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]'), ['1 rsa ID']);
  assert.deepEqual(hits('K.swift', 'let s = SecKeyCreateSignature(k, .ecdsaSignatureMessageX962SHA1, d as CFData, nil)'), ['1 ecdsa ID', '1 sha1 I']);
  assert.deepEqual(hits('K.m', 'SecKeyRawSign(k, kSecPaddingPKCS1MD5, d, n, s, &l); SecKeyRawSign(k, kSecPaddingNone, d, n, s, &l);'), ['1 md5 I', '1 rsa ID', '1 rsa-pkcs1 ID']);
  assert.deepEqual(hits('K.m', 'SecKeyDecrypt(k, kSecPaddingPKCS1SHA256, c, n, p, &l);'), ['1 rsa-pkcs1 C']);
  assert.deepEqual(hits('K.swift', 'let u = Bundle.main.path(forResource: "server", ofType: "pem")\nlet v = Bundle.main.url(forResource: "private", withExtension: "pem")'), ['2 private-key-file C']);
  assert.deepEqual(hits('K.swift', 'import Sodium\nlet sodium = Sodium()\nlet s = sodium.sign.signature(message: m, secretKey: sk); let h = sodium.genericHash.hash(message: m); let p = sodium.pwHash.str(passwd: pw, opsLimit: o, memLimit: l)'), ['3 argon2 C', '3 blake2 I', '3 nacl-sign ID']);
  assert.deepEqual(hits('K.swift', 'let s = sodium.box.seal(message: m, recipientPublicKey: pk, senderSecretKey: sk)'), [], 'no Sodium imported');
  assert.deepEqual(hits('K.swift', 'let key = SymmetricKey(size: .bits256)\nlet b = try AES.GCM.seal(d, using: key); let c = try AES.GCM.seal(d, using: SymmetricKey(size: .bits128))\nlet k = SymmetricKey(size: .bits192)'), ['2 aes-128 C', '2 aes-256 C']);
});

test('C: libsodium beyond the first rules, liboqs, OpenSSL 3 names and groups, digests handed on in variables', () => {
  assert.deepEqual(hits('a.c', 'crypto_auth(a, m, n, k); crypto_hash(h, m, n); crypto_kdf_keygen(mk);'), [], 'no libsodium in the file');
  assert.deepEqual(hits('a.c', '#include <sodium.h>\ncrypto_auth_hmacsha512_init(&s, k, kl); crypto_auth_hmacsha512256(o, m, n, k); crypto_hash_sha512(h, m, n);\ncrypto_sign_seed_keypair(pk, sk, seed); crypto_sign_ed25519_sk_to_curve25519(xsk, esk); crypto_kdf_hkdf_sha512_expand(o, ol, c, cl, prk);'),
    ['2 hmac-sha512 I', '2 sha-512 I', '3 hkdf-sha256 C', '3 nacl-sign ID', '3 x25519 C']);
  assert.deepEqual(hits('a.c', 'const char *s = "#include <sodium.h>";\ncrypto_auth(a, m, n, k);'), [], 'the library named only in a string');
  assert.deepEqual(hits('a.c', 'OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_dilithium_3); OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_kyber_768); OQS_SIG *f = OQS_SIG_new(OQS_SIG_alg_falcon_512);\nOQS_KEM_ml_kem_1024_keypair(pk, sk); OQS_SIG_ml_dsa_87_sign(s, &sl, m, ml, sk);'),
    ['1 ml-dsa ID', '1 ml-kem C', '2 ml-dsa ID', '2 ml-kem C']);
  assert.deepEqual(hits('a.c', 'OSSL_PARAM p = OSSL_PARAM_utf8_string("group", "X25519", 0); EVP_PKEY_CTX_set_group_name(c, "secp384r1");\nEVP_PKEY_CTX_set_group_name(c, LN_brainpoolP256r1);'), ['1 p-384 ID', '1 x25519 C']);
  assert.deepEqual(hits('a.c', 'EVP_PKEY_CTX_set_rsa_pss_saltlen(c, 32); EVP_PKEY_CTX_set_rsa_mgf1_md(c, md); EVP_PKEY_CTX_set_rsa_keygen_pubexp(c, e);'), ['1 rsa ID', '1 rsa-pss ID']);
  assert.deepEqual(hits('a.c', 'const EVP_MD *md = EVP_sha256();\nPKCS5_PBKDF2_HMAC(pw, n, s, sl, 1000, md, 32, out);'), ['1 pbkdf2-sha256 C', '2 pbkdf2-sha256 C']);
  assert.deepEqual(hits('a.c', 'const EVP_MD *md = EVP_sha1();\nEVP_PKEY_CTX_set_hkdf_md(p, md);'), ['1 hmac-sha1 C'], 'HKDF over SHA-1 is that HMAC');
  assert.deepEqual(hits('a.c', 'const EVP_MD *md = EVP_sha1();\nEVP_DigestInit_ex(c, md, NULL);'), ['1 sha1 I'], 'a digest handed to a digest is a digest');
  assert.equal(NS.mdUser('x = EVP_md5(); HMAC_Init_ex(h, k, n, x, NULL);', 4), 'HMAC_Init_ex');
  assert.equal(NS.mdUser('EVP_md5();', 0), '');
  assert.deepEqual(hits('a.c', lines('const EVP_MD *md = legacy ? EVP_sha1() : EVP_sha256();', 'HMAC(md, k, kl, d, n, o, &ol);')), ['1 hmac-sha1 I', '1 hmac-sha256 I'], 'a digest chosen by a condition');
  assert.deepEqual(hits('a.c', 'if (x == y) EVP_DigestInit(c, EVP_md5());'), ['1 md5 I']);
  assert.deepEqual(hits('a.c', 'EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, CIPHER, NULL);\n#define CIPHER "AES-192-GCM"'), ['1 aes-192 C']);
  assert.deepEqual(hits('a.c', 'SSL_CTX_set1_groups_list(ctx, groups);\nstatic const char *groups = "secp384r1:x25519";'), ['1 tls-classic C']);
  assert.deepEqual(hits('a.c', 'wolfSSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:secp256r1"); wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_X25519);'), ['1 tls-pq-hybrid C']);
  assert.deepEqual(hits('a.c', 'wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_X25519);'), ['1 tls-classic C']);
  assert.deepEqual(hits('a.c', 'int c = ECC_SECP256R1;'), [], 'a wolfSSL curve name without wolfSSL ECC calls');
  assert.deepEqual(hits('a.c', 'wc_ecc_init(&k); wc_ecc_make_key(&rng, keySz, &k);\nconst int keySz = 66;'), ['1 p-521 ID']);
  assert.deepEqual(hits('a.c', 'wc_ecc_make_key(&rng, 20, &k);'), ['1 ecdsa ID']);
  assert.deepEqual(hits('a.c', 'SSL_CTX_set_tmp_ecdh(ctx, ecdh); SSL_CTX_set1_curves_list(ctx, "P-256");'), ['1 tls-classic C'], 'the groups say it; the pin does not again');
  assert.deepEqual(hits('a.cpp', 'auto v = jwt::verify().allow_algorithm(jwt::algorithm::es256k(pub)).allow_algorithm(jwt::algorithm::ed25519(pub)).allow_algorithm(jwt::algorithm::ps384(pub));'), ['1 jwt-eddsa ID', '1 jwt-ps ID']);
  assert.deepEqual(hits('a.c', 'gnutls_certificate_set_x509_key_file(cred, "certs/server.crt", "certs/server.key", GNUTLS_X509_FMT_PEM);'), ['1 private-key-file C', '1 x509-classic ID']);
});

test('OpenSSL 3 names: a string, a cast, a #define, a const char *, a name set from another, a name macro, a condition, a table entry', () => {
  for (const [s, d] of [['SHA2-256', 'SHA256'], ['SHA2_512', 'SHA512'], ['SHA2-512/256', 'SHA512'], ['SHA2-224', 'SHA224'], ['sha2-384', 'SHA384'], ['SHA-1', 'SHA1'], ['SHA224', 'SHA224'], ['OSSL_DIGEST_NAME_SHA2_256', 'SHA256'], ['SHA21', ''], ['SHA2', '']]) assert.equal(NS.digestIn(s), d, s);
  const n = (t, e) => NS.namesOf(t, e);
  assert.deepEqual(n('', '"HMAC"'), ['HMAC']);
  assert.deepEqual(n('', '(const char *)"SHA1"'), ['SHA1']);
  assert.deepEqual(n('', '(char*) "KMAC-128"'), ['KMAC-128']);
  assert.deepEqual(n('', 'const_cast<char *>("SHA2-256")'), ['SHA2-256'], 'a C++ cast');
  assert.deepEqual(n('static const std::string kDigest = "SHA2-384";', 'const_cast<char*>(kDigest.c_str())'), ['SHA2-384']);
  assert.deepEqual(n('const std::string kMac = "HMAC";', 'kMac.data()'), ['HMAC']);
  assert.deepEqual(n('static const std::string_view kMd{"SHA2-512"};', 'kMd'), ['SHA2-512'], 'a brace initializer');
  assert.deepEqual(n('cfg->digest = kDefault;\nstatic const char *kDefault = "SHA1";', 'digest'), ['SHA1'], 'a field set from a name');
  assert.deepEqual(n('#define M "HMAC"', 'M'), ['HMAC']);
  assert.deepEqual(n('static const char *kMac = "CMAC";', 'kMac'), ['CMAC']);
  assert.deepEqual(n('#define D "SHA2-256"\nchar d[] = D;', 'd'), ['SHA2-256'], 'a buffer set from a #define');
  assert.deepEqual(n('#define M OSSL_MAC_NAME_GMAC', 'M'), ['GMAC'], 'a #define of a name macro');
  assert.deepEqual(n('static const char *const kKdf = OSSL_KDF_NAME_ARGON2ID;', 'kKdf'), ['ARGON2ID']);
  assert.deepEqual([n('', 'SN_sha256'), n('', 'SN_id_scrypt'), n('', 'LN_sha512'), n('', 'OSSL_CIPHER_NAME_AES_128_GCM_SIV')], [['sha256'], ['scrypt'], ['sha512'], ['AES_128_GCM_SIV']]);
  assert.deepEqual(n('#define A "SHA1"\n#define B "SHA2-256"', 'v2 ? B : A'), ['SHA2-256', 'SHA1'], 'both sides of a condition');
  assert.deepEqual(n('', 'legacy ? "SHA1" : "SHA2-256"'), ['SHA1', 'SHA2-256']);
  for (const e of ['getenv("QF_DIGEST")', 'NULL', 'libctx', '&bits', '7', '']) assert.deepEqual(n('const char *libctx_name = "x";', e), [], e);
  assert.deepEqual(n('#define A B\n#define B A', 'A'), [], 'a definition that loops ends');
  assert.equal(NS.defOf('#define M OSSL_MAC_NAME_HMAC', 'M'), 'OSSL_MAC_NAME_HMAC');
  assert.equal(NS.defOf('char d[] = D;', 'd'), 'D');
  assert.equal(NS.defOf('if (d == D) x = 1;', 'd'), undefined, 'a comparison is not a definition');
  // tables: the entry an index names, else each entry
  const des = 'enum k { K1, K2 };\nstatic const char *const T[K_MAX] = { [K1] = "SHA1", [K2] = "SHA2-256" };';
  assert.deepEqual(n(des, 'T[K2]'), ['SHA2-256']);
  assert.deepEqual(n(des, 'T[ K1 ]'), ['SHA1']);
  assert.deepEqual(n(des, 'T[ver]'), ['SHA1', 'SHA2-256'], 'an index the file does not settle: each entry');
  assert.deepEqual(n(des, 'T[v->alg]'), ['SHA1', 'SHA2-256']);
  const pos = 'static const char *T[] = { "HMAC", "KMAC-128" };';
  assert.deepEqual([n(pos, 'T[0]'), n(pos, 'T[1]'), n(pos, 'T[2]')], [['HMAC'], ['KMAC-128'], ['HMAC', 'KMAC-128']]);
  const en = 'enum alg { A_ONE, A_TWO, A_THREE };\nstatic const char *T[] = { "MD5", "SHA1", "SHA2-512" };';
  assert.deepEqual([n(en, 'T[A_ONE]'), n(en, 'T[A_THREE]')], [['MD5'], ['SHA2-512']], 'an enum constant is its place');
  assert.deepEqual(n('enum alg { A_X = 2, A_Y };\nstatic const char *T[] = { "a", "b", "c", "SHA1" };', 'T[A_Y]'), ['SHA1'], 'one past the number before it');
  assert.deepEqual([NS.ordinal('enum e { A, B = 5, C };', 'C'), NS.ordinal('enum e { A, B, C };', 'B'), NS.ordinal('', 'C'), NS.ordinal('enum e { A };', '*p'), NS.ordinal('enum e { A };', '(')], [6, 1, undefined, undefined, undefined]);
  assert.deepEqual(n('#define V2 "SHA2-256"\nstatic const char *T[] = { "SHA1", V2 };', 'T[1]'), ['SHA2-256'], 'an entry that is a name');
  assert.deepEqual(n('', 'T[0]'), [], 'no table in the file');
  // tables of structs: a field by .field =, by its place in the struct (declared with the table, by tag, by typedef)
  const sd = 'static const struct alg { const char *mac; const char *digest; } A[] = { [0] = { .mac = "HMAC", .digest = "SHA1" }, [1] = { .mac = "HMAC", .digest = "SHA2-256" } };';
  assert.deepEqual([n(sd, 'A[1].digest'), n(sd, 'A[v].mac')], [['SHA2-256'], ['HMAC', 'HMAC']]);
  const si = 'static const struct { const char *mac; const char *digest; } A[] = { { "HMAC", "SHA1" }, { "CMAC", "AES-128-CBC" } };';
  assert.deepEqual([n(si, 'A[i].digest'), n(si, 'A[1].mac'), n(si, 'A[1]')], [['SHA1', 'AES-128-CBC'], ['CMAC'], ['CMAC', 'AES-128-CBC']]);
  assert.deepEqual(NS.fields(si, 'A'), ['mac', 'digest', '']);
  const tag = 'struct qf_alg { const char *mac; const char *digest; };\nstatic const struct qf_alg algs[] = { { "HMAC", "SHA1" } };';
  assert.deepEqual([n(tag, 'algs[0].digest'), n(tag, 'algs[0]->mac')], [['SHA1'], ['HMAC']]);
  assert.deepEqual(n('typedef struct { const char *name; int bits; } qf_curve_t;\nstatic const qf_curve_t curves[] = { { "P-384", 384 } };', 'curves[0].name'), ['P-384']);
  assert.deepEqual(n('static const struct x A[] = { { "HMAC", "SHA1" } };', 'A[0].digest'), ['HMAC', 'SHA1'], 'a struct the file does not show: each string');
  assert.deepEqual(n('static const char *T[] = { "SHA1" };', 'T[0].name'), ['SHA1'], 'a field of an entry that is a string');
  assert.deepEqual(NS.entries('static const char *T[2] = { "a", "b,c" };', 'T'), ['"a"', '"b,c"']);
  assert.deepEqual(NS.entries('T[0] = "x";', 'T'), [], 'an assignment is not an initializer');
  // past the lookup budget a table is read as far as it was already read, and nothing throws
  const big = lines('static const struct { const char *mac; const char *digest; } Z[] = { { "HMAC", "SHA1" } };', ...Array.from({ length: 300 }, (_, k) => `const n${k} = "x"`));
  NS.entries(big, 'Z');
  for (let k = 0; k < 300; k++) NS.bound(big, 'n' + k);
  assert.deepEqual(n(big, 'Z[0].digest'), ['HMAC', 'SHA1']);
  assert.deepEqual(n(big, 'Q[0]'), []);
});

test('OpenSSL 3 parameters and fetches: a MAC with its digest or cipher, a KDF with its digest, a digest handed to HMAC', () => {
  assert.equal(NS.param('MAC', 'CIPHER'), String.raw`OSSL_(?:MAC|ALG)_PARAM_CIPHER\b|"cipher"`);
  const P = (t, k = NS.param('MAC', 'DIGEST')) => NS.paramsOf(t, k);
  assert.deepEqual(P('OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA1", 0)'), ['SHA1']);
  assert.deepEqual(P('OSSL_PARAM_utf8_string("digest", (char *)"SHA2-512", 0)'), ['SHA2-512']);
  assert.deepEqual(P('static const char *kD = "SHA2-384";\nOSSL_PARAM_BLD_push_utf8_string(b, OSSL_ALG_PARAM_DIGEST,\n  kD, 0); f(OSSL_MAC_PARAM_DIGEST, OSSL_DIGEST_NAME_SHA1)'), ['SHA2-384', 'SHA1']);
  assert.deepEqual(P('puts("OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, \\"SHA1\\", 0)");'), [], 'a call written in a string');
  assert.deepEqual(P('f(OSSL_KDF_PARAM_DIGEST, "SHA1")'), [], 'a KDF parameter is not a MAC one');
  assert.deepEqual(P('OSSL_MAC_PARAM_DIGEST, "SHA1"'), [], 'a key outside a call or list');
  const k = (t, kind, name, subs = []) => NS.keyed(t, kind, name, subs);
  assert.deepEqual(k('', 'mac', 'HMAC'), [], 'HMAC with no digest the file names');
  assert.deepEqual(k('x = EVP_sha512();', 'mac', 'HMAC'), ['hmac-sha512'], 'else the digest the file names');
  assert.deepEqual(k('', 'mac', 'HMAC', ['SHA2-256', 'provider=default', 'SHA1']), ['hmac-sha256', 'hmac-sha1']);
  assert.deepEqual(k('', 'kdf', 'PBKDF2'), ['pbkdf2-sha1'], 'the OpenSSL default digest');
  assert.deepEqual(k('', 'kdf', 'pbkdf2', ['SHA2-256']), ['pbkdf2-sha256']);
  assert.deepEqual(k('', 'kdf', 'HKDF', ['SHA1']), ['hmac-sha1'], 'HKDF over SHA-1 is that HMAC');
  assert.deepEqual(k('', 'kdf', 'HKDF', ['SHA2-384']), ['hkdf-sha256']);
  const both = 'f(OSSL_MAC_PARAM_DIGEST, "SHA1"); g(OSSL_KDF_PARAM_DIGEST, "SHA2-256");';
  assert.deepEqual([k(both, 'mac', 'HMAC'), k(both, 'kdf', 'PBKDF2')], [['hmac-sha1'], ['pbkdf2-sha256']], 'each takes its own digest');
  assert.deepEqual(k('', 'mac', 'CMAC'), [], 'CMAC with no cipher named');
  assert.deepEqual(k('f(OSSL_MAC_PARAM_CIPHER, "AES-128-CBC")', 'mac', 'CMAC'), ['aes-128']);
  assert.deepEqual(k('f(OSSL_ALG_PARAM_CIPHER, "aes-256-gcm")', 'mac', 'GMAC'), ['aes-256']);
  assert.deepEqual(k('f("cipher", "AES-GCM"); key_len = 32;', 'mac', 'GMAC'), ['aes-256'], 'an AES the file sizes');
  assert.deepEqual(k('', 'mac', 'CMAC', ['DES-EDE3-CBC']), ['3des']);
  assert.deepEqual([k('', 'mac', 'KMAC-128'), k('', 'mac', 'KMAC256'), k('', 'mac', 'BLAKE2BMAC'), k('', 'mac', 'SIPHASH')], [['sha3'], ['sha3'], ['blake2'], []]);
  assert.deepEqual([k('', 'kdf', 'SCRYPT'), k('', 'kdf', 'ARGON2ID'), k('', 'kdf', 'TLS1-PRF'), k('', 'kdf', 'HKDF-SHA256')], [['scrypt'], ['argon2'], [], ['hkdf-sha256']]);
  assert.equal(NS.fileDigest('#define D "SHA2-384"\nOSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, D, 0); EVP_sha1();'), 'SHA384', 'a parameter before an EVP digest');
  assert.equal(NS.fileDigest('f(OSSL_MAC_PARAM_DIGEST, d); EVP_sha1();'), 'SHA1');
  assert.equal(NS.fileDigest(''), '');
  const p = (out) => out.map((x) => x[0] + ' ' + AX[x[1]]);
  assert.deepEqual(p(NS.fetched('EVP_Q_mac', 'NULL, "HMAC", NULL, "SHA2-256", NULL, k, kl', '')), ['hmac-sha256 I']);
  assert.deepEqual(p(NS.fetched('EVP_MAC_fetch', 'NULL, "SIPHASH", NULL', '')), ['unknown I']);
  assert.deepEqual(p(NS.fetched('EVP_KEM_fetch', 'NULL, "EC", NULL', '')), ['ecdh C'], 'a KEM over EC agrees');
  assert.deepEqual(p(NS.fetched('EVP_KEM_fetch', 'NULL, pq ? "ML-KEM-768" : "RSA", NULL', '')), ['ml-kem C', 'rsa C']);
  assert.deepEqual(p(NS.fetched('EVP_SIGNATURE_fetch', 'NULL, kSig, NULL', '#define kSig "SLH-DSA-SHA2-128s"')), ['slh-dsa ID']);
  assert.deepEqual(p(NS.fetched('EVP_MD_fetch', 'NULL, "SHA2-256", NULL', '')), ['sha-256 I']);
  assert.deepEqual(p(NS.fetched('EVP_MD_fetch', 'NULL, "SHA2-256", NULL', '', 'EVP_DigestInit_ex')), ['sha-256 I']);
  assert.deepEqual(p(NS.fetched('EVP_MD_fetch', 'NULL, "SHA2-256", NULL', '', 'HMAC')), ['hmac-sha256 I']);
  assert.deepEqual(p(NS.fetched('EVP_MD_fetch', 'NULL, "SHA2-256", NULL', '', 'PKCS5_PBKDF2_HMAC')), ['pbkdf2-sha256 C']);
  assert.deepEqual(p(NS.fetched('EVP_get_digestbyname', '"SHA1"', '', 'EVP_PKEY_CTX_set_hkdf_md')), ['hmac-sha1 C']);
  assert.deepEqual(p(NS.fetched('EVP_MD_fetch', 'NULL, "SM3", NULL', '', 'HMAC')), ['unknown I']);
  assert.deepEqual(p(NS.fetched('EVP_KDF_fetch', 'NULL, "id-scrypt", NULL', '')), ['scrypt C'], 'an id- alias');
  assert.deepEqual(p(NS.fetched('EVP_CIPHER_fetch', 'NULL, "id-aes256-GCM", NULL', '')), ['aes-256 C']);
  assert.deepEqual(p(NS.fetched('EVP_SIGNATURE_fetch', 'NULL, "ECDSA-SHA384", NULL', '')), ['ecdsa ID']);
  assert.deepEqual(NS.named('ffdhe3072'), ['dh']);
  assert.deepEqual(NS.named('modp_2048'), ['dh']);
  assert.deepEqual(NS.named('ffdhe'), []);
});

test('OpenSSL 3 in files: the token MAC, the KDF, the key group, the RSA size and padding, in many spellings', () => {
  // the shape the scanner missed: a MAC fetched by a #define, its digest a parameter given through a buffer
  assert.deepEqual(hits('src/device_token.c', lines(
    '#define QF_TOKEN_MAC        "HMAC"',
    '#define QF_TOKEN_V2_DIGEST  "SHA2-256"',
    'static int v1(void) { return HMAC(EVP_sha1(), s, (int)n, m, ml, o, &ol) != NULL; }',
    'static int v2(void) {',
    '\tEVP_MAC *mac = EVP_MAC_fetch(NULL, QF_TOKEN_MAC, NULL);',
    '\tchar digest[] = QF_TOKEN_V2_DIGEST;',
    '\tparams[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,',
    '\t\t\t\t\t\t     digest, 0);',
    '\treturn EVP_MAC_init(ctx, s, n, params);',
    '}')), ['3 hmac-sha1 I', '5 hmac-sha256 I']);
  assert.deepEqual(hits('a.c', lines(
    'enum qf_ver { QF_V1, QF_V2, QF_VMAX };',
    'static const char *const qf_digest[QF_VMAX] = { [QF_V1] = OSSL_DIGEST_NAME_SHA1, [QF_V2] = "SHA2-512" };',
    'static const char *kMac = OSSL_MAC_NAME_HMAC;',
    'EVP_MAC *m = EVP_MAC_fetch(libctx, kMac, propq);',
    'OSSL_PARAM_BLD_push_utf8_string(bld, "digest", (char *)qf_digest[ver], 0);')), ['4 hmac-sha1 I', '4 hmac-sha512 I'], 'an enum-indexed table, an index the file does not settle');
  assert.deepEqual(hits('a.c', 'unsigned char *t = EVP_Q_mac(NULL, OSSL_MAC_NAME_HMAC, NULL, OSSL_DIGEST_NAME_SHA2_256, NULL, k, kl, d, dl, o, os, &ol);'), ['1 hmac-sha256 I']);
  assert.deepEqual(hits('a.c', 'HMAC(EVP_MD_fetch(NULL, "SHA2-512", NULL), k, kl, d, n, o, &ol);'), ['1 hmac-sha512 I'], 'a fetched digest handed straight to HMAC');
  assert.deepEqual(hits('a.c', 'EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", NULL);\nHMAC_Init_ex(h, k, kl, md, NULL);'), ['1 hmac-sha256 I'], 'through the variable it is assigned');
  assert.deepEqual(hits('a.c', 'EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", NULL);\nEVP_DigestInit_ex(c, md, NULL);'), ['1 sha-256 I']);
  assert.deepEqual(hits('a.c', lines(
    '#define KDF_NAME OSSL_KDF_NAME_PBKDF2',
    'EVP_KDF *kdf = EVP_KDF_fetch(NULL, KDF_NAME, NULL);',
    '*p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, SN_sha256, 0);',
    'EVP_KDF *h = EVP_KDF_fetch(NULL, "SCRYPT", NULL); EVP_KDF *a = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);')), ['2 pbkdf2-sha256 C', '4 argon2 C', '4 scrypt C']);
  assert.deepEqual(hits('a.c', 'EVP_MAC *c = EVP_MAC_fetch(NULL, "CMAC", NULL);\n*p++ = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, SN_aes_256_cbc, 0);\nEVP_MAC *k = EVP_MAC_fetch(NULL, "KMAC-256", NULL);'), ['1 aes-256 I', '3 sha3 I']);
  assert.deepEqual(hits('a.c', 'static const char *const kKem = "ML-KEM-768";\nEVP_KEM *k = EVP_KEM_fetch(ctx, kKem, NULL); EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(ctx, OSSL_SIG, NULL);\n#define OSSL_SIG "ML-DSA-65"'), ['2 ml-dsa ID', '2 ml-kem C']);
  // groups, RSA sizes and parts, paddings: set wherever the key is passed with its value
  assert.deepEqual(hits('a.c', 'OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, kCurve, 0);\nstatic const char *kCurve = "secp384r1";'), ['1 p-384 ID']);
  assert.deepEqual(hits('a.c', 'OSSL_PARAM p[] = { OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"x25519", 0), OSSL_PARAM_END };'), ['1 x25519 C']);
  assert.deepEqual(hits('a.c', 'OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,\n    curves[QF_P256], 0);\nenum { QF_P256, QF_P384 };\nstatic const char *curves[] = { "prime256v1", "secp384r1" };'), ['1 p-256 ID']);
  assert.deepEqual(hits('a.c', 'EVP_PKEY_CTX_set_group_name(ctx, OBJ_nid2sn(NID_X9_62_prime256v1)); EVP_PKEY_CTX_set_group_name(ctx, OBJ_sn2nid(SN_secp384r1));'), ['1 p-256 ID', '1 p-384 ID'], 'a group name a call is given');
  assert.deepEqual(hits('a.c', 'ui_add_field(u, "group", "Admins"); set(OSSL_PKEY_PARAM_GROUP_NAME, name);'), [], 'a group that names no curve');
  assert.deepEqual(hits('a.c', 'EVP_PKEY_CTX *d = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);\nOSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "ffdhe2048", 0);'), ['1 dh C', '2 dh C']);
  assert.deepEqual(hits('src/mac.cpp', lines(
    'static const std::string kDigest = "SHA2-256";',
    'EVP_MAC *mac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);',
    'params.push_back(OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, const_cast<char *>(kDigest.c_str()), 0));')), ['2 hmac-sha256 I'], 'C++: a cast and a std::string');
  assert.deepEqual(hits('a.c', 'OSSL_PARAM_BLD_push_uint(bld, OSSL_PKEY_PARAM_RSA_BITS, 4096);\nOSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e); f(OSSL_PKEY_PARAM_RSA_PSS_SALTLEN);'), ['1 rsa ID', '2 rsa ID', '2 rsa-pss ID']);
  assert.deepEqual(hits('a.c', lines(
    'OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, OSSL_PKEY_RSA_PAD_MODE_PKCSV15, 0);',
    'OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, (char *)"pkcs1", 0);',
    'set_param(p, "pad-mode", "pss"); set_param(p, OSSL_PKEY_PARAM_PAD_MODE, mode);',
    'static const char *mode = "x931";',
    'OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, (char *)"oaep", 0);')), ['1 rsa-pkcs1 C', '2 rsa-pkcs1 ID', '3 rsa ID', '3 rsa-pss ID', '5 rsa-oaep C']);
  assert.deepEqual(hits('a.c', 'ui_add_field(u, "pad-mode", "Padding"); OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_PAD_MODE, &pad);'), [], 'a padding that names none');
  // the same names where they are not a use: comments, strings, labels, a file with no call that takes them
  assert.deepEqual(hits('a.c', lines(
    '/* EVP_MAC_fetch(NULL, QF_TOKEN_MAC, NULL); OSSL_PKEY_PARAM_RSA_BITS */',
    '#define QF_TOKEN_MAC "HMAC"',
    '#define QF_TOKEN_V2_DIGEST "SHA2-256"',
    'static const char *labels[] = { "SHA2-256", "ML-KEM-768", "prime256v1" };',
    'const char *help = "EVP_KDF_fetch(NULL, \\"PBKDF2\\", NULL); OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, \\"P-256\\", 0)";',
    'void show(const char *digest) { printf("MAC %s digest %s (OSSL_MAC_PARAM_DIGEST, OSSL_PKEY_PARAM_RSA_E)\\n", QF_TOKEN_MAC, digest); }')), []);
});

test('JVM: Spring JWT defaults, password encoder ids, Nimbus keys, PQ parameter specs, liboqs, pins, MINA SSHD', () => {
  assert.deepEqual(hits('A.java', 'JwtDecoder d = NimbusJwtDecoder.withPublicKey(k).signatureAlgorithm(SignatureAlgorithm.ES256).build();'), ['1 jwt-es ID'], 'an algorithm the chain names');
  assert.deepEqual(hits('A.java', 'JwtDecoder d = NimbusJwtDecoder.withIssuerLocation(iss).jwsAlgorithm(SignatureAlgorithm.PS256).build();\nJwtDecoder e = NimbusJwtDecoder.withSecretKey(k).build();'), ['1 jwt-ps ID', '2 jwt-hs ID']);
  assert.deepEqual(hits('A.java', 'PasswordEncoder p = new DelegatingPasswordEncoder(ID, m); static final String ID = "scrypt";\nPasswordEncoder q = new DelegatingPasswordEncoder("noop", m);'), ['1 scrypt C']);
  assert.deepEqual(hits('A.java', 'RSAKey k = new RSAKey.Builder(pub).build(); OctetKeyPair o = new OctetKeyPair.Builder(Curve.Ed25519, x).build();'), [], 'no Nimbus in the file');
  assert.deepEqual(hits('A.java', 'import com.nimbusds.jose.jwk.*;\nECKey k = new ECKey.Builder(Curve.P_256, pub).build(); OctetKeyPair o = new OctetKeyPair.Builder(Curve.Ed25519, x).build();'), ['2 ed25519 ID', '2 jwt-eddsa ID', '2 jwt-es ID', '2 p-256 ID']);
  assert.deepEqual(hits('A.java', 'kpg.initialize(DilithiumParameterSpec.dilithium3); kg.init(SLHDSAParameterSpec.slh_dsa_sha2_128f); kp.init(KyberParameters.kyber768);'), ['1 ml-dsa ID', '1 ml-kem C', '1 slh-dsa ID']);
  assert.deepEqual(hits('A.java', 'Signature s = new Signature("SHA256withRSA"); KeyEncapsulation k = new KeyEncapsulation("X25519");'), [], 'a liboqs object named for a classic algorithm');
  assert.deepEqual(hits('a.go', 'kem := oqs.KeyEncapsulation{}\nkem.Init("ML-KEM-768", nil)'), ['2 ml-kem C']);
  assert.deepEqual(hits('a.go', 'svc.Init("ML-KEM-768", nil)'), [], 'Init without liboqs is any Init');
  assert.deepEqual(hits('a.cpp', 'oqs::KeyEncapsulation client{"ML-KEM-1024"}; oqs::Signature signer{"SLH-DSA-SHA2-128s"};'), ['1 ml-kem C', '1 slh-dsa ID']);
  assert.deepEqual(hits('A.kt', 'val p = CertificatePinner.Builder().add("api.example.com", "sha1/BBBBBBBBBBBBBBBBBBBBBBBBBBB=").build()'), ['1 sha1 I']);
  assert.deepEqual(hits('A.kt', 'list.add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")'), [], 'no certificate pinner');
  assert.deepEqual(hits('A.kt', 'val s = "CertificatePinner"\nlist.add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")'), [], 'the pinner named only in a string');
  assert.deepEqual(NS.minaOf('ecdhp521'), ['ecdh', 'p-521']);
  assert.deepEqual(NS.minaOf('dhg14_256'), ['dh']);
  assert.deepEqual(NS.minaOf('curve448'), ['x448']);
  assert.deepEqual(NS.minaOf('sntrup761x25519'), ['tls-pq-hybrid']);
  assert.deepEqual(NS.minaOf('cc20p1305_openssh'), ['chacha20-poly1305']);
  assert.deepEqual(NS.minaOf('hmacsha512etm'), ['hmac-sha512']);
  assert.deepEqual(NS.minaOf('hmacsha1'), ['hmac-sha1']);
  assert.deepEqual(NS.minaOf('hmacmd5'), ['hmac-md5']);
  assert.deepEqual(NS.minaOf('rsaSHA512'), ['ssh-rsa']);
  assert.deepEqual(NS.minaOf('nistp384'), ['ssh-ecdsa']);
  assert.deepEqual(NS.minaOf('ed25519'), ['ssh-ed25519']);
  assert.deepEqual(NS.minaOf('dsa'), ['dsa']);
  assert.deepEqual(NS.minaOf('arcfour256'), ['rc4']);
  assert.deepEqual(NS.minaOf('none'), []);
  assert.deepEqual(hits('A.java', 'f.add(BuiltinMacs.hmacsha256); f.add(BuiltinSignatures.ed25519);'), ['1 hmac-sha256 I', '1 ssh-ed25519 ID']);
  assert.deepEqual(hits('A.java', 'void k() {\n  sshd.setKeyExchangeFactories(kex(BuiltinDHFactories.curve25519));\n  /* a hybrid comes later */\n  String note = "mlkem";\n}'), ['2 x25519 C'], 'a hybrid named in a string near it is not offered');
});

test('Rust: pqcrypto, jwt-simple, rustls certificates and keys', () => {
  assert.deepEqual(hits('a.rs', 'use pqcrypto::sign::sphincssha2128fsimple;\nuse pqcrypto::sign::falcon512;\nlet (pk, sk) = pqcrypto::kem::kyber1024::keypair();'), ['1 slh-dsa ID', '3 ml-kem C']);
  assert.deepEqual(hits('a.rs', 'let kp = ES256KeyPair::generate(); let pk = PS384PublicKey::from_der(d)?;'), [], 'no jwt-simple in the file');
  assert.deepEqual(hits('a.rs', 'use jwt_simple::prelude::*;\nlet kp = ES256KeyPair::generate(); let pk = PS384PublicKey::from_der(d)?;'), ['2 jwt-es ID', '2 jwt-ps ID']);
  assert.deepEqual(hits('a.rs', 'let certs = CertificateDer::pem_file_iter("certs/chain.pem")?; let k = PrivateKeyDer::from_pem_file("/etc/tls/key.pem")?;'), ['1 x509-classic ID']);
  assert.deepEqual(hits('a.rs', 'use fips203::ml_kem_512;\nuse pqc_dilithium::*;\nlet x = fips205::slh_dsa_sha2_128s::try_keygen();'), ['1 ml-kem C', '2 ml-dsa ID', '3 slh-dsa ID']);
});

test('libcurl, Boost.Asio and Qt: a pinned TLS version is classic unless the curves are set', () => {
  assert.deepEqual(hits('a.c', lines('#define CA "certs/ca.pem"', 'curl_easy_setopt(c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3); curl_easy_setopt(c, CURLOPT_CAINFO, CA);', 'curl_easy_setopt(c, CURLOPT_TLS13_CIPHERS, "TLS_AES_256_GCM_SHA384");')), ['2 tls-classic C', '2 x509-classic ID', '3 tls-classic C']);
  assert.deepEqual(hits('a.c', 'curl_easy_setopt(c, CURLOPT_PINNEDPUBLICKEY, pinFile); curl_easy_setopt(c, CURLOPT_SSL_EC_CURVES, "P-256:X25519");'), ['1 tls-classic C']);
  assert.deepEqual(hits('a.cpp', 'ssl::context ctx{ssl::context::sslv23}; ssl::context_base::tlsv13_server;'), ['1 tls-classic C']);
  assert.deepEqual(hits('a.cpp', 'QSslKey k(&f, QSsl::Rsa); QSslKey d(&f, QSsl::Dh);'), ['1 dh C', '1 rsa ID']);
  assert.deepEqual(hits('a.cpp', 'switch (k.algorithm()) { case QSsl::Rsa: return tr("RSA"); case QSsl::Ec: return tr("EC"); }'), [], 'a key type shown, not made');
});

test('a C# object initializer constructs the class it names', () => {
  assert.deepEqual(hits('A.cs', lines('using var des = new TripleDESCryptoServiceProvider { Key = key, Mode = CipherMode.ECB };', 'using var r = new RSACryptoServiceProvider{ PersistKeyInCsp = false };')), ['1 3des C', '2 rsa ID']);
  assert.deepEqual(hits('A.cs', 'var map = new Dictionary<string, string> { ["TripleDESCryptoServiceProvider"] = "legacy" }; TripleDESCryptoServiceProvider { }'), []);
});

test('the key exchange rule: a hybrid list is one post-quantum offer, in every language', () => {
  assert.deepEqual(hits('A.java', 'session.setConfig("kex", "mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256");'), ['1 tls-pq-hybrid C']);
  assert.deepEqual(hits('A.java', 'session.setConfig("kex", "ecdh-sha2-nistp384,diffie-hellman-group14-sha256");'), ['1 dh C', '1 p-384 C']);
  assert.deepEqual(hits('a.c', 'ssh_options_set(s, SSH_OPTIONS_KEY_EXCHANGE, "sntrup761x25519-sha512@openssh.com,curve25519-sha256");'), ['1 tls-pq-hybrid C']);
  assert.deepEqual(hits('a.rs', 'let pq = vec![kx_group::X25519MLKEM768];\nlet classic = CryptoProvider { kx_groups: vec![X25519, SECP256R1], ..p };'), ['1 tls-pq-hybrid C', '2 tls-classic C']);
});
