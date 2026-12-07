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
  assert.deepEqual(NS.sshOf('curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1,mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com'), ['x25519', 'ecdh', 'dh', 'ml-kem']);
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
};
const EXPECT = {
  go: [
    '8 sha-256 I', '9 sha-384 I', '10 md5 I', '11 blake2 I', '11 sha3 I', '12 sha3 I', '13 hmac-sha1 I',
    '13 sha1 I', '14 hmac-sha384 I', '15 rsa-oaep C', '15 sha-256 I', '16 rsa-pss ID', '17 md5 I',
    '17 rsa-pkcs1 ID', '18 rsa ID', '19 x509-classic ID', '20 rsa ID', '21 p-256 ID', '22 p-521 C', '23 ecdsa ID',
    '24 ed25519 ID', '25 p-384 C', '25 x25519 C', '26 dsa ID', '27 aes-128 C', '28 aes-192 C', '29 aes-256 C',
    '30 3des C', '30 des C', '31 rc4 C', '32 chacha20-poly1305 C', '33 argon2 C', '33 bcrypt C', '34 scrypt C',
    '35 pbkdf2-sha256 C', '36 hmac-sha1 C', '37 nacl-box C', '37 xsalsa20-poly1305 C', '38 nacl-sign ID',
    '39 ssh-ecdsa ID', '39 ssh-ed25519 ID', '39 ssh-rsa ID', '40 3des C', '40 aes-128 C', '40 hmac-sha1 I',
    '40 hmac-sha256 I', '40 rc4 C', '41 ssh-ecdsa ID', '41 ssh-ed25519 ID', '41 ssh-rsa ID', '42 ecdh C',
    '42 ml-kem C', '43 tls-pq-hybrid C', '44 rc4 C', '44 tls-classic C',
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
    '24 ecdsa ID', '24 hkdf-sha256 C', '24 sha-256 I', '25 ssh-ecdsa ID', '25 ssh-ed25519 ID', '25 ssh-rsa ID',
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
