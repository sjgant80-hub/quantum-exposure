// The Python, Ruby and PHP rule module: every rule has a use it must find and the same names where nothing runs (a
// comment, a docstring, a string, a heredoc, a label, a name of the same spelling bound to something else).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scanWith } from '../src/reader.mjs';
import BASE from '../src/rules-base.mjs';
import MOD, * as PYM from '../src/rules-python.mjs';

const hits = (path, text) => scanWith([MOD], path, text).map((h) => h.line + ' ' + h.primitive + ' ' + h.axis);
const vias = (path, text) => scanWith([MOD], path, text).map((h) => h.via);
// eq(path, text, 'line primitive axis, ...') — the exact hits, in the engine's order
const eq = (path, text, want, msg) => assert.deepEqual(hits(path, text), want ? want.split(/\s*,\s*/) : [], msg || path + ': ' + text);
const none = (path, text, msg) => eq(path, text, '', msg);
const py = (text, want) => eq('app/m.py', text, want);
const rb = (text, want) => eq('lib/m.rb', text, want);
const php = (text, want) => eq('src/m.php', '<?php\n' + text, want);

test('the module: its name, what it reads, every rule global, and its own source shows nothing', () => {
  assert.equal(MOD.NAME, 'python'); assert.equal(PYM.NAME, 'python'); assert.ok(Object.isFrozen(MOD));
  for (const [k, p] of [['hash', 'app/x.py'], ['hash', 'lib/x.rb'], ['js', 'web/x.php'], ['hash', 'X.PY'], ['js', 'A.Php'], ['hash', 'C:\\src\\y.rb'], ['html', 'app/views/x.html.erb'], ['html', 'x.erb'], ['html', 'V.HTML.ERB']]) assert.equal(MOD.applies(k, p), true, p);
  for (const [k, p] of [['js', 'x.py'], ['hash', 'x.php'], ['js', 'x.rb'], ['hash', 'x.pyi'], ['hash', 'requirements.txt'], ['hash', 'Gemfile'], ['json', 'composer.json'], ['js', 'x.js'], ['hash', 'x.sh'], ['hash', 'x.py.bak'], [undefined, 'x.py'], ['hash', undefined], ['key', 'x.py'], ['hash', 'py'], ['hashx', 'a.py'],
    ['html', 'x.html'], ['hash', 'x.erb'], ['js', 'x.erb'], ['html', 'x.erb.bak'], ['xml', 'x.erb']]) assert.equal(MOD.applies(k, p), false, String(k) + ' ' + String(p));
  for (const [re] of MOD.RULES) { assert.ok(re.global, re.source); assert.equal(re.test(''), false, re.source); re.lastIndex = 0; }
  const own = readFileSync('src/rules-python.mjs', 'utf8');
  assert.deepEqual(scanWith([MOD], 'src/rules-python.mjs', own), []);
  assert.deepEqual(scanWith([BASE, MOD], 'src/rules-python.mjs', own), []);
});

test('hostile input: arrays always, never a throw, a 2 MB file read in time', () => {
  for (const bad of [null, undefined, 7, NaN, {}, [], () => 1, true]) {
    assert.deepEqual(scanWith([MOD], 'a.py', bad), []);
    assert.deepEqual(scanWith([MOD], bad, 'import hashlib\nhashlib.md5(b"x")'), []);
  }
  for (const p of ['a.py', 'a.rb', 'a.php', 'a.html.erb']) {
    assert.ok(Array.isArray(scanWith([MOD], p, '\u0000\u0001hashlib.md5(\u0000"x\n<?php md5(\'\n<<~A\n'.repeat(40))));
    assert.ok(Array.isArray(scanWith([MOD], p, '(((((' + '"\\'.repeat(3000) + "'''" + '<<<X\n'.repeat(200))));
  }
  const units = {
    py: ['def f(a, b="x, y", *c, **d):', '    """doc ' + "'" + ' it is"""', '    s = f"{a}" + r"\\d+" + \'it\\\'s\'', '    return [x for x in (a, b) if x]', 'VALUE = "a"  # note', ''].join('\n'),
    rb: ['def f(a, b = "x, #{a}")', '  s = <<~SQL', '    select 1', '  SQL', "  t = 'it\\'s' # note", '  arr << ITEM', '=begin', 'doc', '=end', 'end', ''].join('\n'),
    php: ['<?php function f($a, $b = "x, y") {', '  $s = <<<EOT', '  text $a', '  EOT;', "  $t = 'it\\'s'; # note", '  return [$a, $b]; } ?>', '<p>html</p>', ''].join('\n'),
    erb: ['<p>digest <%= x %></p>', '<% y = f("a, #{b}") # note %>', '<%# a note', '%> <% left open', '<%% literal %> <%= z -%>', ''].join('\n'),
  };
  const tail = { py: 'import hashlib\nhashlib.md5(b"x")\n', rb: 'Digest::MD5.hexdigest(x)\n', php: '<?php md5($x);\n', erb: '<%= Digest::MD5.hexdigest(x) %>\n' };
  for (const [l, unit] of Object.entries(units)) {
    const big = unit.repeat(Math.floor((2 * 1024 * 1024 - 100) / unit.length)) + tail[l], t0 = Date.now(), h = hits('big.' + l, big);
    assert.ok(Date.now() - t0 < 20000, l);
    assert.deepEqual(h.slice(-1), [big.split('\n').length - 1 + ' md5 integrity'], l);
  }
  const open = { py: 'x = """never closed\nhashlib.md5(b"x")\n', rb: 'x = <<~EOS\nDigest::MD5.hexdigest(x)\n', php: '<?php $x = <<<EOT\nmd5($x);\n', erb: '<% x = <<~EOS\nDigest::MD5.hexdigest(x)\n%>\n' };
  for (const [l, t] of Object.entries(open)) none('open.' + l, t, 'a body that never closes runs to the end: ' + l);
});

test('reading Python: strings, docstrings, f-strings and comments are not code; the code around them is', () => {
  py('"""Use hashlib.md5(x) and hmac.new(k, m, \'sha1\')."""\nimport hashlib\nh = hashlib.sha1(b"x")', '3 sha1 integrity');
  py("'''\nhashlib.new('md5')\n'''\nx = f\"{hashlib.new('md5')}\"\ny = 'hashlib.new(\"md5\")'\n# hashlib.new('md5')\nz = rb'hashlib.new(\"md5\")'", '');
  py('s = "it\\"s hashlib.new(\'md5\')"\nhashlib.new("md5")', '2 md5 integrity');
  py("s = 'unclosed hashlib.new(\"md5\")\nhashlib.new('sha1')", '2 sha1 integrity');
  py('import hashlib\ndef md5(x):\n    return x\nclass H:\n    def sha256(self): pass\nmd5(b"x")\nH().sha256()', '');
});

test('reading Ruby: strings, interpolation, heredocs and =begin blocks', () => {
  rb('puts "digest #{Digest::MD5.hexdigest(x)}"\nputs "Digest::SHA1.hexdigest(x)"\nputs \'Digest::SHA1\'', '1 md5 integrity');
  rb("x = <<~EOS\n  Digest::MD5.hexdigest(x)\n  OpenSSL::Cipher.new('des')\nEOS\nDigest::SHA1.hexdigest(y)", '5 sha1 integrity');
  rb("x = <<-'EOS'\nDigest::MD5.hexdigest(x)\n  EOS\ny = Digest::SHA1.hexdigest(y) + <<SQL\nDigest::MD5\nSQL\nDigest::SHA256.hexdigest(z)", '4 sha1 integrity, 7 sha-256 integrity');
  rb('=begin\nDigest::MD5.hexdigest(x)\n=end\nDigest::SHA1.hexdigest(x)\nclass << self\nend', '4 sha1 integrity');
  rb("a = 'it\\'s Digest::MD5'\nb = \"multi\nline Digest::MD5\"\nDigest::SHA1.digest(x)", '4 sha1 integrity');
});

test('reading PHP: only what sits inside <?php, without its strings, # comments or heredocs', () => {
  eq('v.php', '<p>md5($x) is old</p>\n<?php sha1($x); ?>\n<p>md5($y)</p>\n<?= md5($z) ?>\n<?php hash("md5", $q);', '2 sha1 integrity, 4 md5 integrity, 5 md5 integrity');
  none('v.php', '<p>md5($x) sha1($y)</p>\n<?xml version="1.0"?>');
  php("# md5($x)\n$a = 'md5($x)';\n$b = \"sha1(\\\"x\\\")\";\n$c = <<<EOT\nmd5($x)\nEOT;\n$d = <<<'EOT'\nsha1($x)\n  EOT;\n#[Attr]\nsha1($y);", '12 sha1 integrity');
  php('function md5($s) { return $s; }\n$o->md5($x);\nFoo::sha1($y);\n\\md5($z);\nnew md5_hasher();', '5 md5 integrity');
});

test('the same Python, Ruby or PHP in another language is not read', () => {
  eq('a.rb', 'hashlib.new("md5")\nimport bcrypt', '');
  eq('a.php', '<?php\nDigest::MD5.hexdigest(x);\nhashlib.new("md5");', '');
  eq('a.py', 'md5(x)\nhash("sha1", x)\nDigest::MD5.hexdigest(x)', '');
});

test('hashlib: attribute calls, from-imports, aliases, new and file_digest by name or constant, pbkdf2_hmac', () => {
  py('import hashlib\nh = hashlib.md5(b"x")\ns = hashlib.sha3_256(b"x").hexdigest()\nb = hashlib.blake2s(b"x")\nk = hashlib.shake_128(b"x")\np = hashlib.sha512_256(b"x")',
    '2 md5 integrity, 3 sha3 integrity, 4 blake2 integrity, 5 sha3 integrity, 6 sha-512 integrity');
  py('from hashlib import sha1, sha256 as S256, md5 as legacy\nimport hashlib as hl\n\na = sha1(b"x")\nb = S256(b"x")\nc = hl.sha384(b"x")\nd = legacy',
    '1 sha-256 integrity, 4 sha1 integrity, 6 sha-384 integrity');
  py('from hashlib import (\n    scrypt as kdf,\n    blake2b as B2,\n)\nkdf(b"pw", salt=b"s", n=2, r=8, p=1)\nB2(b"x")', '1 blake2 integrity');
  py('import hashlib\nALG = "sha1"\nDIGEST: str = \'sha512\'\na = hashlib.new("md5", b"x")\nb = hashlib.new(ALG)\nc = hashlib.new(name=DIGEST, data=b"x")\nd = hashlib.new(algo)\ne = hashlib.new("ripemd160")\nf = hashlib.new("SHA3-256")',
    '4 md5 integrity, 5 sha1 integrity, 6 sha-512 integrity, 7 unknown integrity, 8 unknown integrity, 9 sha3 integrity');
  py('import hashlib\nwith open(p, "rb") as f:\n    d = hashlib.file_digest(f, "sha256")\n    e = hashlib.file_digest(f, digest="md5")\n    g = hashlib.file_digest(f, lambda: hashlib.sha1())',
    '3 sha-256 integrity, 4 md5 integrity, 5 sha1 integrity');
  py('import hashlib\nHASH = "sha256"\na = hashlib.pbkdf2_hmac("sha1", pw, salt, 1000)\nb = hashlib.pbkdf2_hmac(hash_name=HASH, password=pw, salt=s, iterations=600000)\nc = hashlib.pbkdf2_hmac("md5", pw, salt, 1)\nd = hashlib.pbkdf2_hmac("sha512", pw, salt, 1)',
    '3 pbkdf2-sha1 confidentiality, 4 pbkdf2-sha256 confidentiality, 5 md5 confidentiality, 6 pbkdf2-sha256 confidentiality');
  py('import hashlib\nNAME = "md5"\na = getattr(hashlib, "sha1")(b"x")\nb = getattr(hashlib, NAME)\nc = getattr(obj, "sha1")', '3 sha1 integrity, 4 md5 integrity');
  py('import hashlib\nhashlib.algorithms_available\nhasher.md5(b"x")\nself.hashlib.sha1(b"x")\nnew(x)\nh.new("md5")', '');
  py('import nacl.hash\nfrom nacl.hash import blake2b\nimport nacl.hashlib\na = nacl.hash.sha256(m, encoder=HexEncoder)\nb = blake2b(m, digest_size=32)\nc = nacl.hashlib.blake2b(m)\nd = nacl.hash.sha512(m)',
    '1 blake2 integrity, 2 blake2 integrity, 3 blake2 integrity, 4 sha-256 integrity, 5 blake2 integrity, 6 blake2 integrity, 7 sha-512 integrity');
});

test('hmac: digestmod as a string, a hashlib attribute, an import or a constant, under any alias; compare_digest alone is nothing', () => {
  py('import hmac\nimport hashlib\nimport hmac as _hmac\nfrom hashlib import sha1 as H\nDIGEST = hashlib.sha512\na = hmac.new(k, m, digestmod="sha256")\nb = _hmac.new(k, m, hashlib.sha1)\nc = hmac.new(k, m, H)\nd = hmac.new(k, msg=m, digestmod=DIGEST)\ne = hmac.digest(k, m, "md5")\nf = hmac.HMAC(k, m, "sha384")\ng = hmac.new(k, m)\nh = hmac.new(k, f(a, b), "sha1")\ni = hmac.new(*args)\nj = hmac.compare_digest(a, b)\nl = hmac.new(k, m, digestmod="crc32")',
    '6 hmac-sha256 integrity, 7 hmac-sha1 integrity, 8 hmac-sha1 integrity, 9 hmac-sha512 integrity, 10 hmac-md5 integrity, 11 hmac-sha384 integrity, 12 hmac-md5 integrity, 13 hmac-sha1 integrity, 14 unknown integrity, 16 unknown integrity');
  py('import hmac\nx = "hmac.new(k, m, \'md5\')"\nobj.new(k, m, "sha1")\nhmac.compare_digest(a, b)\nHMAC(k)', '');
  assert.deepEqual(vias('a.py', 'import hmac\nhmac.new(k, m)\nhmac.new(k, m, "sha1")'), ['hmac new default MD5', 'hmac new']);
});

test('cryptography: Hash, HMAC and the KDFs read their algorithm; a weak hash object anywhere else is kept', () => {
  py(['from cryptography.hazmat.primitives import hashes, hmac', 'from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC', 'from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand',
    'from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF', 'from cryptography.hazmat.primitives.kdf.scrypt import Scrypt', 'from cryptography.hazmat.primitives.kdf.argon2 import Argon2id',
    'ALGO = hashes.SHA1()', 'h = hashes.Hash(hashes.SHA256())', 'm = hmac.HMAC(key, hashes.SHA512())', 'k = PBKDF2HMAC(', '    algorithm=ALGO,', '    length=32, salt=salt, iterations=1000)',
    'd = HKDF(hashes.SHA384(), 32, None, b"info")', 'e = HKDFExpand(algorithm=hashes.SHA1(), length=32, info=b"x")', 'x = X963KDF(algorithm=hashes.SHA256(), length=32, sharedinfo=None)',
    's = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)', 'a = Argon2id(salt=salt, length=32, iterations=1, lanes=4, memory_cost=65536)', 'w = hashes.Hash(hashes.MD5())'].join('\n'),
  '7 sha1 integrity, 8 sha-256 integrity, 9 hmac-sha512 integrity, 10 pbkdf2-sha1 confidentiality, 13 hkdf-sha256 confidentiality, 14 hmac-sha1 confidentiality, 15 hkdf-sha256 confidentiality, 16 scrypt confidentiality, 17 argon2 confidentiality, 18 md5 integrity');
  py(['from cryptography.hazmat.primitives import hashes', 'from cryptography.hazmat.primitives.asymmetric import padding', 'sig = key.sign(data, padding.PKCS1v15(), hashes.SHA1())',
    'ok = key.verify(sig, data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())', 'pt = key.decrypt(ct, padding.PKCS1v15())',
    'ct = pub.encrypt(m, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(), label=None))', 'other.SHA1()', 'SHA1()', 'mylib.Hash(x)', 'Scrypt(salt=s)', 'mylib.padding.OAEP()'].join('\n'),
  '3 rsa-pkcs1 identity, 3 sha1 integrity, 4 rsa-pss identity, 5 rsa-pkcs1 confidentiality, 6 rsa-oaep confidentiality, 6 sha1 integrity, 11 rsa-oaep confidentiality');
});

test('cryptography ciphers: algorithms.*, the AEAD classes with their key size, Fernet', () => {
  py(['import os', 'from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes', 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305, AESSIV, AESCCM',
    'from cryptography.fernet import Fernet, MultiFernet', 'key = os.urandom(32)', 'a = Cipher(algorithms.AES(key), modes.GCM(iv))', 'b = Cipher(algorithms.TripleDES(k3), modes.CBC(iv))',
    'c = Cipher(algorithms.ARC4(k), mode=None)', 'd = Cipher(algorithms.ChaCha20(k, n), mode=None)', 'e = Cipher(algorithms.Blowfish(k), modes.CBC(iv))', 'f = Cipher(algorithms.AES256(k), modes.GCM(iv))',
    'g = AESGCM.generate_key(bit_length=128)', 'h = ChaCha20Poly1305(k)', 'i = AESSIV.generate_key(bit_length=512)', 'j = AESSIV(k)', 'f1 = Fernet(Fernet.generate_key())', 'f2 = MultiFernet([f1])'].join('\n'),
  '6 aes-256 confidentiality, 7 3des confidentiality, 8 rc4 confidentiality, 9 chacha20-poly1305 confidentiality, 10 unknown confidentiality, 11 aes-256 confidentiality, 12 aes-128 confidentiality, 13 chacha20-poly1305 confidentiality, 14 aes-256 confidentiality, 15 aes-unknown confidentiality, 16 aes-128 confidentiality, 16 hmac-sha256 integrity, 17 aes-128 confidentiality, 17 hmac-sha256 integrity');
  py('from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nif len(key) != 16:\n    raise ValueError()\nbox = AESGCM(key)', '4 aes-128 confidentiality');
  // the file makes its keys at 192 only, so the cipher given a key from elsewhere in it is AES-192
  py('from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESOCB3\nbox = AESCCM(key)\nk = AESOCB3.generate_key(192)', '2 aes-192 confidentiality, 3 aes-192 confidentiality');
  py('from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESOCB3\nbox = AESCCM(key)\nk = AESOCB3.generate_key(192)\ndata_key = os.urandom(16)', '2 aes-unknown confidentiality, 3 aes-192 confidentiality');
  py('import secrets\nkey = secrets.token_bytes(24)\nbox = AESGCM(key)', '3 aes-192 confidentiality');
  py('from mylib import AESGCM, Fernet\nbox = AESGCM(key)\nf = Fernet(k)\nAES(key)\nmylib.algorithms_AES(k)', '');
});

test('cryptography asymmetric: curves on the axis their use shows, padding, keys and parameters, loaded keys, certificates', () => {
  const EC = 'from cryptography.hazmat.primitives.asymmetric import ec\n';
  py(EC + 'k = ec.generate_private_key(ec.SECP256R1())\ns = k.exchange(ec.ECDH(), peer)', '2 p-256 confidentiality, 3 ecdh confidentiality');
  py(EC + 'k = ec.generate_private_key(ec.SECP521R1())\nsig = k.sign(data, ec.ECDSA(hashes.SHA256()))', '2 p-521 identity, 3 ecdsa identity');
  py(EC + 'k = ec.generate_private_key(ec.SECP384R1())\ns = k.exchange(ec.ECDH(), peer)\nsig = k.sign(data, ec.ECDSA(hashes.SHA256()))', '2 p-384 confidentiality, 2 p-384 identity, 3 ecdh confidentiality, 4 ecdsa identity');
  py(EC + 'k = ec.generate_private_key(ec.SECP256K1())\nb = ec.generate_private_key(ec.BrainpoolP256R1())', '2 secp256k1 identity, 3 ecdsa identity');
  py(EC + 'k = ec.generate_private_key(ec.SECP192R1())\nz = k.exchange(ec.ECDH(), p)', '2 ecdh confidentiality, 3 ecdh confidentiality');
  py(EC + 'k = ec.generate_private_key(ec.SECP224R1())\ns = k.sign(d, ec.ECDSA(h))', '2 ecdsa identity, 3 ecdsa identity');
  py('from mylib import curves\nc = mylib.SECP256R1()\nx = curves.ECDH(k)\ny = curves.ECDSA(h)', '');
  py('from tinyec import ec\nx = ec.ECDH(k)', '2 ecdh confidentiality');
  py(['from cryptography.hazmat.primitives.asymmetric import rsa, dsa, dh, padding, ed25519, x448', 'from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey', 'from mylib import RSAPrivateKey',
    'k = rsa.generate_private_key(public_exponent=65537, key_size=3072)', 'd = dsa.generate_private_key(key_size=2048)', 'p = dh.generate_parameters(generator=2, key_size=2048)',
    'e = ed25519.Ed25519PrivateKey.generate()', 'x = x448.X448PrivateKey.generate()', 'f = Ed448PrivateKey.generate()', 'def check(key: rsa.RSAPublicKey) -> None: pass',
    'n = dh.DHParameterNumbers(p, g)', 'z = RSAPrivateKey()', 'w = X25519PublicKey.from_public_bytes(b)', 'q = mylib.generate_private_key()', 'v = ec.generate_private_key(c)'].join('\n'),
  '2 ed448 identity, 4 rsa identity, 5 dsa identity, 6 dh confidentiality, 7 ed25519 identity, 8 x448 confidentiality, 9 ed448 identity, 10 rsa identity, 11 dh confidentiality, 13 x25519 confidentiality');
  py(['from cryptography import x509', 'from cryptography.hazmat.primitives import serialization', 'c = x509.load_pem_x509_certificate(pem)', 'b = x509.CertificateBuilder().subject_name(n)',
    'r = x509.CertificateSigningRequestBuilder()', 'k = serialization.load_pem_private_key(data, password=None)', 's = serialization.load_ssh_public_key(line)', 'ctx.load_verify_locations(cafile)',
    'cr = grpc.ssl_channel_credentials(root)'].join('\n'),
  '3 x509-classic identity, 4 x509-classic identity, 5 x509-classic identity, 6 unknown identity, 7 unknown identity, 8 x509-classic identity, 9 x509-classic identity');
  py('from OpenSSL import crypto\nk = crypto.PKey()\nk.generate_key(crypto.TYPE_RSA, 2048)\nd = crypto.TYPE_DSA\nc = crypto.X509()\nr = crypto.X509Req()\nl = crypto.load_certificate(crypto.FILETYPE_PEM, pem)\nm = mylib.X509()',
    '3 rsa identity, 4 dsa identity, 5 x509-classic identity, 6 x509-classic identity, 7 x509-classic identity');
});

test('pycryptodome: Hash, Cipher and Signature modules by their .new, PublicKey, Protocol.KDF; Cryptodome is read as Crypto', () => {
  py(['from Crypto.Hash import SHA256, MD5 as M, HMAC, SHA3_256, RIPEMD160', 'from Cryptodome.Cipher import AES, DES3, PKCS1_OAEP, PKCS1_v1_5 as V15, ChaCha20_Poly1305, Salsa20, Blowfish',
    'from Crypto.Signature import pss, pkcs1_15, DSS, eddsa', 'from Crypto.PublicKey import RSA, ECC, DSA, ElGamal', 'from Crypto.Random import get_random_bytes', 'key = get_random_bytes(16)',
    'a = SHA256.new(data)', 'b = M.new(data)', 'c = HMAC.new(key, digestmod=SHA256)', 'd = HMAC.new(key)', 'e = SHA3_256.new()', 'f = RIPEMD160.new()', 'g = AES.new(key, AES.MODE_GCM)',
    'h = DES3.new(k3, DES3.MODE_CBC)', 'i = PKCS1_OAEP.new(rsa_key)', 'j = V15.new(rsa_key)', 'l = ChaCha20_Poly1305.new(key=k)', 'n = Salsa20.new(key=k)', 'o = Blowfish.new(k, Blowfish.MODE_CBC)',
    'p = pss.new(rsa_key)', 'q = pkcs1_15.new(rsa_key)', 'r = RSA.generate(2048)', 's = DSA.generate(2048)', 'u = ElGamal.generate(1024, get_random_bytes)', 'v = RSA.import_key(pem)', 'w = Random.new()'].join('\n'),
  '7 sha-256 integrity, 8 md5 integrity, 9 hmac-sha256 integrity, 10 hmac-md5 integrity, 11 sha3 integrity, 12 unknown integrity, 13 aes-128 confidentiality, 14 3des confidentiality, 15 rsa-oaep confidentiality, 16 rsa-pkcs1 confidentiality, 17 chacha20-poly1305 confidentiality, 18 unknown confidentiality, 19 unknown confidentiality, 20 rsa-pss identity, 21 rsa-pkcs1 identity, 22 rsa identity, 23 dsa identity, 24 dh confidentiality, 25 rsa identity');
  py('from Crypto.PublicKey import ECC\nfrom Crypto.Signature import DSS, eddsa\nCURVE = "P-384"\nk = ECC.generate(curve=CURVE)\ns = DSS.new(k, "fips-186-3")\ne = ECC.generate(curve="Ed25519")\nt = eddsa.new(e, "rfc8032")\ni = ECC.import_key(pem)',
    '4 p-384 identity, 5 ecdsa identity, 6 ed25519 identity, 7 ed25519 identity, 8 ecdsa identity');
  py('from Crypto.PublicKey import DSA\nfrom Crypto.Signature import DSS\nk = DSA.generate(2048)\ns = DSS.new(k, "fips-186-3")', '3 dsa identity, 4 dsa identity');
  py('from Crypto.Signature import DSS, PKCS1_PSS, PKCS1_v1_5\ns = DSS.new(key, "fips-186-3")\np = PKCS1_PSS.new(k)\nv = PKCS1_v1_5.new(k)', '2 unknown identity, 3 rsa-pss identity, 4 rsa-pkcs1 identity');
  py('from Crypto.PublicKey import ECC\nfrom Crypto.Signature import eddsa\nk = ECC.generate(curve="Ed448")\ns = eddsa.new(k, "rfc8032")', '3 ed448 identity, 4 ed448 identity');
  py('from Crypto.Cipher import AES\nfrom Crypto.Util import Counter\nc = Counter.new(128)\nx = AES.MODE_GCM\nfrom Crypto.Signature import Other\no = Other.new(k)\nfrom Crypto.Cipher import CAST\nz = CAST.new(k)\nfrom Crypto.Cipher import Unknown\nu = Unknown.new(k)',
    '8 unknown confidentiality');
  py(['from Crypto.Protocol.KDF import PBKDF2, scrypt, HKDF, bcrypt, bcrypt_check', 'from Crypto.Hash import SHA512, SHA1', 'a = PBKDF2(pw, salt, 32, count=100000, hmac_hash_module=SHA512)',
    'b = PBKDF2(pw, salt, dkLen=32)', 'c = scrypt(pw, salt, 32, N=2**14, r=8, p=1)', 'd = HKDF(master, 32, salt, SHA1)', 'e = HKDF(master, 32, salt, hashmod=SHA512)', 'f = bcrypt(pw, 12)', 'g = bcrypt_check(pw, h)'].join('\n'),
  '3 pbkdf2-sha256 confidentiality, 4 pbkdf2-sha1 confidentiality, 5 scrypt confidentiality, 6 hmac-sha1 confidentiality, 7 hkdf-sha256 confidentiality, 8 bcrypt confidentiality, 9 bcrypt confidentiality');
  py('from pbkdf2 import PBKDF2\nk = PBKDF2("pw", salt).read(32)\nmylib.PBKDF2(x)', '2 pbkdf2-sha1 confidentiality');
  assert.deepEqual(vias('a.py', 'from Crypto.Protocol.KDF import PBKDF2\nb = PBKDF2(pw, salt)\nc = PBKDF2(pw, salt, prf=lambda p, s: HMAC.new(p, s, SHA256).digest())'), ['PBKDF2 default HMAC-SHA1', 'PBKDF2']);
});

test('single-purpose modules by import; PyNaCl; python-rsa; python-ecdsa', () => {
  py(['import bcrypt, argon2', 'import nacl.public', 'from nacl.signing import SigningKey, VerifyKey', 'from nacl.secret import SecretBox, Aead', 'from nacl import pwhash', 'from nacl.pwhash import scrypt',
    'import nacl.utils', 'from pqcrypto.kem.ml_kem_768 import generate_keypair', 'from pqcrypto.sign.sphincs_sha2_128f_simple import sign', 'from coincurve import PrivateKey', 'import flask_bcrypt',
    'from cryptography.hazmat.primitives.asymmetric import rsa', 'import hashlib, os', 'from pqcrypto.sign import falcon_512', 'from pqcrypto.kem.mceliece348864 import encrypt', 'import pqcrypto'].join('\n'),
  '1 argon2 identity, 1 bcrypt identity, 2 nacl-box confidentiality, 3 nacl-sign identity, 4 chacha20-poly1305 confidentiality, 4 xsalsa20-poly1305 confidentiality, 5 argon2 confidentiality, 6 argon2 confidentiality, 6 scrypt confidentiality, 8 ml-kem confidentiality, 9 slh-dsa identity, 10 secp256k1 identity, 11 bcrypt identity, 14 unknown identity, 15 unknown confidentiality');
  py('import nacl.signing\nimport nacl.pwhash\nsk = nacl.signing.SigningKey.generate()\nh = nacl.pwhash.argon2id.str(pw)\nk = nacl.pwhash.scrypt.kdf(32, pw, salt)\nv = nacl.pwhash.argon2i.verify(h, pw)\no = other.argon2id.str(pw)',
    '1 nacl-sign identity, 2 argon2 confidentiality, 3 nacl-sign identity, 4 argon2 confidentiality, 5 scrypt confidentiality, 6 argon2 confidentiality');
  py('import rsa\n(pub, priv) = rsa.newkeys(2048)\nc = rsa.encrypt(m, pub)\ns = rsa.sign(m, priv, "SHA-1")\nt = rsa.sign(m, priv, "SHA-256")\nu = rsa.sign_hash(h, priv, "MD5")\nok = rsa.verify(m, s, pub)\nk = rsa.PrivateKey.load_pkcs1(pem)\nx = rsa.sign',
    '1 rsa identity, 2 rsa identity, 3 rsa-pkcs1 confidentiality, 4 rsa-pkcs1 identity, 4 sha1 integrity, 5 rsa-pkcs1 identity, 6 md5 integrity, 6 rsa-pkcs1 identity, 7 rsa-pkcs1 identity, 8 rsa identity, 9 rsa-pkcs1 identity');
  py('from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.newkeys(1)\nimport other as rsa2\nrsa2.sign(m, k, "SHA-1")', '');
  py('from ecdsa import SigningKey, VerifyingKey, NIST384p, SECP256k1, ECDH\nimport ecdsa\na = SigningKey.generate(curve=NIST384p)\nb = SigningKey.generate(curve=ecdsa.SECP256k1)\nc = VerifyingKey.from_pem(pem)\nd = SigningKey.generate(curve=NIST192p)\ne = ECDH(curve=NIST256p)',
    '1 ecdsa identity, 2 ecdsa identity, 3 p-384 identity, 4 secp256k1 identity, 5 ecdsa identity, 6 ecdsa identity, 7 ecdh confidentiality');
  py('from mylib import SigningKey\nk = SigningKey.generate()\nfrom other import ECDH\nECDH(c)', '');
});

test('JWT in Python: PyJWT, python-jose, authlib, jwcrypto and flask-jwt-extended; every algorithm in a list', () => {
  py(['import jwt', 'from jose import jwt as jose_jwt, jws', 'from jose.constants import ALGORITHMS', 'ALG = ALGORITHMS.ES256', 'a = jwt.encode(payload, key, algorithm="RS256")', 'b = jwt.encode(payload, secret)',
    'c = jwt.encode(payload, key, "PS384")', 'd = jose_jwt.encode(claims, key, algorithm=ALGORITHMS.RS512)', 'e = jws.sign(payload, key, algorithm=ALG)', 'f = jwt.decode(tok, key, algorithms=["ES256", "RS256", "none"])',
    'g = jwt.encode(payload, key, algorithm="none")', 'h = mylib.encode(payload, key)'].join('\n'),
  '4 jwt-es identity, 5 jwt-rs identity, 6 jwt-hs identity, 7 jwt-ps identity, 8 jwt-rs identity, 9 jwt-es identity, 10 jwt-es identity, 10 jwt-rs identity');
  py(['from authlib.jose import JsonWebToken, JsonWebKey, ECKey', 'from jwcrypto import jwk, jwt as jwjwt', 'from flask_jwt_extended import JWTManager', 'a = JsonWebToken(["ES384", "EdDSA"])',
    'b = jwk.JWK.generate(kty="RSA", size=2048)', 'c = jwk.JWK.generate(kty="EC", crv="P-256")', 'd = JsonWebKey.generate_key("OKP", "Ed25519")', 'e = jwjwt.JWT(header={"alg": "HS512"}, claims={})',
    'm = JWTManager(app)', 'o = mylib.JsonWebToken(["RS256"])', 'p = jwk.JWK.generate(kty="oct", size=256)', 'q = ECKey.generate_key("P-521")', 'r = mylib.JWK.generate(kty="RSA")'].join('\n'),
  '4 jwt-eddsa identity, 4 jwt-es identity, 5 rsa identity, 6 p-256 identity, 7 ed25519 identity, 8 jwt-hs identity, 9 jwt-hs identity, 12 p-521 identity');
  py('from flask_jwt_extended import JWTManager\napp.config["JWT_ALGORITHM"] = "RS256"\njwt = JWTManager(app)\nother = mylib.JWTManager(app)', '2 jwt-rs identity');
  py('SIMPLE_JWT = {"ALGORITHM": "RS512", "SIGNING_KEY": None}\nJWT_DECODE_ALGORITHMS = ["ES256"]\nSECRET_KEY = "x"\nALGORITHM = "HS256"\nACCESS_TOKEN_EXPIRE_MINUTES = 30',
    '1 jwt-rs identity, 2 jwt-es identity, 4 jwt-hs identity');
  py('ALGORITHMS = ["RS256", "HS256"]\nLABELS = {"alg": "RS256"}\nlabels["ALGORITHM"] = "ES256"\ndef sign(algorithm="RS256"): pass', '');
});

test('passwords in Python: passlib, CryptContext, Django hashers and helpers, werkzeug, crypt', () => {
  py(['from passlib.hash import pbkdf2_sha256, md5_crypt, sha512_crypt, bcrypt as pl_bcrypt, des_crypt', 'from passlib.context import CryptContext', 'SCHEMES = ["argon2", "pbkdf2_sha1"]',
    'ctx = CryptContext(schemes=["bcrypt", "md5_crypt"], deprecated="auto")', 'ctx2 = CryptContext(schemes=SCHEMES)', 'a = pbkdf2_sha256.hash(pw)', 'b = md5_crypt.verify(pw, h)',
    'c = sha512_crypt.using(rounds=5000).hash(pw)', 'd = pl_bcrypt.hash(pw)', 'e = des_crypt.encrypt(pw)', 'f = other.hash(pw)', 'g = CryptContext(schemes=["plaintext"])', 'h = CryptContext()'].join('\n'),
  '4 bcrypt confidentiality, 4 md5 confidentiality, 5 argon2 confidentiality, 5 pbkdf2-sha1 confidentiality, 6 pbkdf2-sha256 confidentiality, 7 md5 confidentiality, 8 sha-512 confidentiality, 9 bcrypt confidentiality, 10 des confidentiality');
  py(['from django.contrib.auth.hashers import make_password, get_hasher', 'PASSWORD_HASHERS = [', '    "django.contrib.auth.hashers.Argon2PasswordHasher",', '    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",',
    '    "django.contrib.auth.hashers.UnsaltedMD5PasswordHasher",', ']', 'a = make_password(pw)', 'b = make_password(pw, None, "bcrypt_sha256")', 'c = make_password(pw, hasher="md5")', 'd = get_hasher("pbkdf2_sha256")',
    'e = mylib.make_password(pw)'].join('\n'),
  '2 argon2 confidentiality, 2 md5 confidentiality, 2 pbkdf2-sha1 confidentiality, 7 pbkdf2-sha256 confidentiality, 8 bcrypt confidentiality, 9 md5 confidentiality, 10 pbkdf2-sha256 confidentiality');
  py('from django.utils.crypto import salted_hmac, pbkdf2\na = salted_hmac("salt", value)\nb = salted_hmac("salt", value, secret, algorithm="sha256")\nc = pbkdf2(pw, salt, 1000)\nd = pbkdf2(pw, salt, 1000, 32, hashlib.sha1)\ne = mylib.pbkdf2(pw)',
    '2 hmac-sha1 integrity, 3 hmac-sha256 integrity, 4 pbkdf2-sha256 confidentiality, 5 pbkdf2-sha1 confidentiality');
  py('from werkzeug.security import generate_password_hash\nMETHOD = "pbkdf2:sha1:1000"\na = generate_password_hash(pw)\nb = generate_password_hash(pw, method="scrypt:32768:8:1")\nc = generate_password_hash(pw, METHOD)\nd = generate_password_hash(pw, method="pbkdf2")\ne = generate_password_hash(pw, "sha1")\nf = bcrypt.generate_password_hash(pw)',
    '3 pbkdf2-sha256 confidentiality, 3 scrypt confidentiality, 4 scrypt confidentiality, 5 pbkdf2-sha1 confidentiality, 6 pbkdf2-sha256 confidentiality, 7 sha1 confidentiality');
  py('import crypt\na = crypt.crypt(pw)\nb = crypt.crypt(pw, crypt.METHOD_MD5)\nc = crypt.crypt(pw, "$6$saltsalt$")\nd = crypt.crypt(pw, "ab")\ne = crypt.mksalt(crypt.METHOD_SHA256)\nf = crypt.crypt(pw, salt)\ng = other.crypt(pw)\nh = other.METHOD_MD5',
    '2 sha-512 confidentiality, 3 md5 confidentiality, 4 sha-512 confidentiality, 5 des confidentiality, 6 sha-256 confidentiality, 7 unknown confidentiality');
});

test('shared-key signing, liboqs and paramiko in Python', () => {
  py(['import hashlib', 'from itsdangerous import URLSafeTimedSerializer, Signer, TimestampSigner', 'from itsdangerous.jws import JSONWebSignatureSerializer', 'from django.core import signing',
    'a = URLSafeTimedSerializer(secret, salt="x")', 'b = Signer(secret, digest_method=hashlib.sha256)', 'c = TimestampSigner(secret, signer_kwargs={"digest_method": hashlib.sha512})',
    'd = JSONWebSignatureSerializer(secret)', 'e = JSONWebSignatureSerializer(secret, algorithm_name="HS256")', 'f = signing.dumps(obj)', 'g = signing.Signer(algorithm="sha1")', 'h = json.dumps(obj)'].join('\n'),
  '5 hmac-sha1 integrity, 6 hmac-sha256 integrity, 7 hmac-sha512 integrity, 8 jwt-hs identity, 9 jwt-hs identity, 10 hmac-sha256 integrity, 11 hmac-sha1 integrity');
  py('import pyotp, hashlib\na = pyotp.TOTP(secret)\nb = pyotp.HOTP(secret, digest=hashlib.sha256)\nc = mylib.TOTP(secret)', '2 hmac-sha1 identity, 3 hmac-sha256 identity');
  py('import oqs\nKEM = "Kyber768"\na = oqs.KeyEncapsulation("ML-KEM-1024")\nb = oqs.Signature("ML-DSA-65")\nc = oqs.Signature("SPHINCS+-SHA2-128f-simple")\nd = oqs.KeyEncapsulation(KEM)\ne = oqs.Signature("Falcon-512")\nf = mylib.Signature("ML-DSA-65")',
    '3 ml-kem confidentiality, 4 ml-dsa identity, 5 slh-dsa identity, 6 ml-kem confidentiality, 7 unknown identity');
  py('from paramiko import RSAKey, Ed25519Key, ECDSAKey, DSSKey\nk = RSAKey.generate(2048)\ne = Ed25519Key.from_private_key_file(p)\nc = ECDSAKey.generate()\nd = DSSKey(filename=p)\nx = mylib.RSAKey',
    '1 dsa identity, 1 ssh-ecdsa identity, 1 ssh-ed25519 identity, 1 ssh-rsa identity, 2 ssh-rsa identity, 3 ssh-ed25519 identity, 4 ssh-ecdsa identity, 5 dsa identity');
});

test('TLS settings in Python: protocol constants, cipher strings, curve and group lists', () => {
  py(['import ssl', 'from OpenSSL import SSL', 'ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)', 'ctx.minimum_version = ssl.TLSVersion.TLSv1_3', 'ctx.options |= ssl.OP_NO_TLSv1', 'ctx.set_ciphers("ECDHE+AESGCM:!aNULL")',
    'ctx.set_ecdh_curve("prime256v1")', 'c2 = SSL.Context(SSL.TLSv1_2_METHOD)', 'c2.set_groups(["X25519MLKEM768", "x25519", "secp384r1"])', 'c3 = ssl.create_default_context()',
    'pool = create_urllib3_context(ciphers="HIGH", ssl_minimum_version=ssl.TLSVersion.TLSv1_2)', 'plain = create_urllib3_context()', 'other.PROTOCOL_TLS', 'c2.set_groups("X25519MLKEM768")'].join('\n'),
  '3 tls-classic confidentiality, 4 tls-classic confidentiality, 5 tls-classic confidentiality, 6 tls-classic confidentiality, 7 p-256 confidentiality, 7 tls-classic confidentiality, 8 tls-classic confidentiality, 9 tls-pq-hybrid confidentiality, 11 tls-classic confidentiality, 14 tls-pq-hybrid confidentiality');
  py('from google.cloud import kms\nalg = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256\nb = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.GOOGLE_SYMMETRIC_ENCRYPTION\nc = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EXTERNAL_SYMMETRIC_ENCRYPTION',
    '2 p-256 identity, 3 aes-256 confidentiality');
});

test('Ruby digests and HMAC: Digest, OpenSSL::Digest by name, OpenSSL::HMAC; a strong digest inside an HMAC or a signature is read there', () => {
  rb(['require "openssl"', 'a = Digest::MD5.hexdigest(x)', 'b = OpenSSL::Digest::SHA1.new', 'c = Digest::SHA2.new(512).hexdigest(x)', 'd = Digest::SHA2.hexdigest(x)', 'e = SHA3::Digest::SHA256.new',
    'f = Digest::RMD160.digest(x)', 'g = OpenSSL::Digest.new("SHA384")', 'h = OpenSSL::Digest.digest("md5", x)', 'i = OpenSSL::Digest("SHA256")', 'NAME = "sha1"', 'j = OpenSSL::Digest.new(NAME)',
    'k = OpenSSL::HMAC.hexdigest("SHA1", key, data)', 'l = OpenSSL::HMAC.hexdigest(OpenSSL::Digest.new("sha256"), key, data)', 'm = OpenSSL::HMAC.new(key, "sha512")',
    'n = OpenSSL::HMAC.digest OpenSSL::Digest::MD5.new, key, data', 'o = key.sign(OpenSSL::Digest::SHA256.new, data)', 'p = key.sign(OpenSSL::Digest::SHA1.new, data)', 'q = OpenSSL::HMAC.base64digest "sha384", key,', '  data'].join('\n'),
  '2 md5 integrity, 3 sha1 integrity, 4 sha-512 integrity, 5 sha-256 integrity, 6 sha3 integrity, 7 unknown integrity, 8 sha-384 integrity, 9 md5 integrity, 10 sha-256 integrity, 12 sha1 integrity, 13 hmac-sha1 integrity, 14 hmac-sha256 integrity, 15 hmac-sha512 integrity, 16 hmac-md5 integrity, 16 md5 integrity, 18 sha1 integrity, 19 hmac-sha384 integrity');
  rb(['enc = ActiveSupport::MessageEncryptor.new(key)', 'enc2 = ActiveSupport::MessageEncryptor.new(key, cipher: "aes-128-cbc")', 'ver = ActiveSupport::MessageVerifier.new(secret)',
    'ver2 = ActiveSupport::MessageVerifier.new(secret, digest: "SHA256")', 'gen = ActiveSupport::KeyGenerator.new(secret)', 'gen2 = ActiveSupport::KeyGenerator.new(secret, hash_digest_class: OpenSSL::Digest::SHA256)',
    'enc3 = ActiveSupport::MessageEncryptor.new key, cipher: CIPHER', 'CIPHER = "des-ede3-cbc"'].join('\n'),
  '1 aes-256 confidentiality, 2 aes-128 confidentiality, 3 hmac-sha1 integrity, 4 hmac-sha256 integrity, 5 pbkdf2-sha1 confidentiality, 6 pbkdf2-sha256 confidentiality, 7 3des confidentiality');
});

test('Ruby ciphers, keys, key exchange, certificates and KDFs', () => {
  rb(['a = OpenSSL::Cipher.new("aes-256-gcm")', 'b = OpenSSL::Cipher.new "des-ede3-cbc"', 'c = OpenSSL::Cipher::AES.new(128, :CBC)', 'd = OpenSSL::Cipher::AES256.new(:GCM)', 'e = OpenSSL::Cipher::DES.new(:EDE3_CBC)',
    'f = OpenSSL::Cipher::DES.new', 'g = OpenSSL::Cipher::RC4.new', 'h = OpenSSL::Cipher::BF.new(:CBC)', 'i = OpenSSL::Cipher::AES.new(:GCM)', 'j = OpenSSL::Cipher.new(algo)', 'k = OpenSSL::Cipher.new("chacha20-poly1305")'].join('\n'),
  '1 aes-256 confidentiality, 2 3des confidentiality, 3 aes-128 confidentiality, 4 aes-256 confidentiality, 5 3des confidentiality, 6 des confidentiality, 7 rc4 confidentiality, 8 unknown confidentiality, 9 aes-unknown confidentiality, 10 unknown confidentiality, 11 chacha20-poly1305 confidentiality');
  rb(['r = OpenSSL::PKey::RSA.new(2048)', 'r2 = OpenSSL::PKey::RSA.generate 4096', 'd = OpenSSL::PKey::DSA.new(2048)', 'h = OpenSSL::PKey::DH.new(2048)', 'e = OpenSSL::PKey::EC.generate("secp384r1")',
    'e2 = OpenSSL::PKey::EC.new(File.read("ec.pem"))', 'k = OpenSSL::PKey.generate_key("ED25519")', 'x = OpenSSL::PKey.generate_key("X25519")', 'p = OpenSSL::PKey.generate_parameters("EC", ec_paramgen_curve: "P-256")',
    'q = OpenSSL::PKey.generate_key("SM2")', 'z = OpenSSL::PKey.read(pem)', 'c = OpenSSL::X509::Certificate.new', 'cr = OpenSSL::X509::Request.new', 'p12 = OpenSSL::PKCS12.new(der)'].join('\n'),
  '1 rsa identity, 2 rsa identity, 3 dsa identity, 4 dh confidentiality, 5 p-384 identity, 6 ecdsa identity, 7 ed25519 identity, 8 x25519 confidentiality, 9 p-256 identity, 10 unknown identity, 11 unknown identity, 12 x509-classic identity, 13 x509-classic identity, 14 x509-classic identity');
  rb('key = OpenSSL::PKey::EC.generate("prime256v1")\nshared = key.dh_compute_key(peer.public_key)\nsig = key.dsa_sign_asn1(digest)', '1 p-256 confidentiality, 1 p-256 identity, 2 ecdh confidentiality, 3 ecdsa identity');
  rb(['rsa = OpenSSL::PKey::RSA.new(pem)', 'a = rsa.public_encrypt(data, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)', 'b = rsa.private_decrypt(data)', 'c = rsa.sign_pss("SHA256", data, salt_length: :max, mgf1_hash: "SHA256")',
    'd = rsa.verify_pss("SHA256", sig, data, salt_length: :auto, mgf1_hash: "SHA256")', 'dh = OpenSSL::PKey::DH.new(2048)', 's = dh.dh_compute_key(pub)', 'e = rsa.public_decrypt data'].join('\n'),
  '1 rsa identity, 2 rsa-oaep confidentiality, 3 rsa-pkcs1 confidentiality, 4 rsa-pss identity, 5 rsa-pss identity, 6 dh confidentiality, 7 dh confidentiality, 8 rsa-pkcs1 confidentiality');
  rb(['a = OpenSSL::PKCS5.pbkdf2_hmac(pw, salt, 20000, 32, OpenSSL::Digest::SHA256.new)', 'b = OpenSSL::PKCS5.pbkdf2_hmac_sha1(pw, salt, 1000, 32)', 'c = OpenSSL::KDF.pbkdf2_hmac(pw, salt: s, iterations: 1, length: 32, hash: "sha1")',
    'd = OpenSSL::KDF.scrypt(pw, salt: s, N: 16384, r: 8, p: 1, length: 32)', 'e = OpenSSL::KDF.hkdf(ikm, salt: s, info: i, length: 32, hash: "SHA256")', 'f = OpenSSL::PKCS5.pbkdf2_hmac pw, salt, 1, 32, "md5"'].join('\n'),
  '1 pbkdf2-sha256 confidentiality, 2 pbkdf2-sha1 confidentiality, 3 pbkdf2-sha1 confidentiality, 4 scrypt confidentiality, 5 hkdf-sha256 confidentiality, 6 md5 confidentiality');
});

test('Ruby TLS settings, passwords, RbNaCl and the single-purpose gems, JWT', () => {
  rb(['require "net/http"', 'http = Net::HTTP.new(host, 443)', 'http.use_ssl = true', 'http.ssl_version = :TLSv1_2', 'http.min_version = OpenSSL::SSL::TLS1_2_VERSION', 'ctx = OpenSSL::SSL::SSLContext.new',
    'ctx.ciphers = "ECDHE-ECDSA-AES256-GCM-SHA384"', 'ctx.ecdh_curves = "X25519MLKEM768:X25519:prime256v1"', 'ctx.options |= OpenSSL::SSL::OP_NO_TLSv1', 'ctx.groups = "X25519MLKEM768"'].join('\n'),
  '4 tls-classic confidentiality, 5 tls-classic confidentiality, 7 tls-classic confidentiality, 8 tls-pq-hybrid confidentiality, 9 tls-classic confidentiality, 10 tls-pq-hybrid confidentiality');
  rb('obj.ciphers = "x"\nconfig.min_version = 2\nself.groups = []', '');
  rb(['require "bcrypt"', 'class User < ApplicationRecord', '  has_secure_password', '  devise :database_authenticatable, :registerable', 'end', 'h = BCrypt::Password.create(pw)', 'a = Argon2::Password.create(pw)',
    's = SCrypt::Password.create(pw)', 'g = GPGME::Crypto.new', 'c = pw.crypt("$1$salt$")', 'c2 = pw.crypt "ab"', 'c3 = pw.crypt(salt)', 'devise :registerable'].join('\n'),
  '3 bcrypt confidentiality, 4 bcrypt confidentiality, 6 bcrypt confidentiality, 7 argon2 confidentiality, 8 scrypt confidentiality, 9 pgp identity, 10 md5 confidentiality, 11 des confidentiality');
  rb(['sk = RbNaCl::SigningKey.generate', 'box = RbNaCl::Box.new(pk, sk)', 'sb = RbNaCl::SecretBox.new(key)', 'sx = RbNaCl::SimpleBox.from_secret_key(key)', 'sp = RbNaCl::SimpleBox.from_keypair(pk, sk)',
    'h = RbNaCl::Hash.sha256(m)', 'b = RbNaCl::Hash.blake2b(m)', 'p = RbNaCl::PasswordHash.scrypt(pw, salt, 1, 2, 32)', 'q = RbNaCl::PasswordHash.argon2id(pw, salt, 1, 2, 32)', 'm = RbNaCl::HMAC::SHA256.auth(k, m)',
    'a = RbNaCl::AEAD::ChaCha20Poly1305IETF.new(k)', 'r = RbNaCl::Random.random_bytes(32)', 'e = Ed25519::SigningKey.generate', 'x = X25519::Scalar.generate', 'g = RbNaCl::GroupElement.new(pk)', 'n = RbNaCl::Hash.sha512(m)', 'o = RbNaCl::HMAC::SHA512.auth(k, m)'].join('\n'),
  '1 nacl-sign identity, 2 nacl-box confidentiality, 3 xsalsa20-poly1305 confidentiality, 4 xsalsa20-poly1305 confidentiality, 5 nacl-box confidentiality, 6 sha-256 integrity, 7 blake2 integrity, 8 scrypt confidentiality, 9 argon2 confidentiality, 10 hmac-sha256 integrity, 11 chacha20-poly1305 confidentiality, 13 ed25519 identity, 14 x25519 confidentiality, 15 x25519 confidentiality, 16 sha-512 integrity, 17 hmac-sha512 integrity');
  rb(['require "jwt"', 'a = JWT.encode(payload, key, "RS256")', 'b = JWT.encode(payload, secret)', 'c = JWT.decode(tok, pub, true, { algorithm: "ES256" })', 'd = JWT.decode(tok, pub, true, algorithms: ["RS512", "PS256"])',
    'e = JWT.encode payload, key, "HS384"', 'f = JWT.decode(tok, pub, true, algorithms: %w[ES384 EdDSA])', 'ALG = "PS512"', 'g = JWT.encode(payload, key, algorithm: "ES512")'].join('\n'),
  '2 jwt-rs identity, 3 jwt-hs identity, 4 jwt-es identity, 5 jwt-ps identity, 5 jwt-rs identity, 6 jwt-hs identity, 7 jwt-eddsa identity, 7 jwt-es identity, 8 jwt-ps identity, 9 jwt-es identity');
});

test('PHP hashes, HMAC and KDFs: md5(), sha1(), hash() and its family by name or constant; crc and xxh are not crypto', () => {
  php(['$a = md5($x);', '$b = sha1_file($p);', '$c = hash("sha256", $x);', '$d = hash_file("sha3-512", $p);', '$e = hash_hmac("sha1", $x, $k);', '$f = hash_pbkdf2("sha256", $pw, $salt, 100000, 32);',
    '$g = hash_hkdf("sha384", $ikm);', '$h = hash_init("md5", HASH_HMAC, $k);', '$i = hash_init("sha512");', '$j = openssl_digest($x, "sha1");', '$k = hash("crc32b", $x);', '$l = hash("xxh3", $x);',
    '$m = hash_hmac($this->algo, $x, $k);', 'private $algo = "sha384";', '$n = hash("whirlpool", $x);', '$o = hash_hkdf("sha1", $ikm);', '$p = hash_pbkdf2("md5", $pw, $s, 1);'].join('\n'),
  '2 md5 integrity, 3 sha1 integrity, 4 sha-256 integrity, 5 sha3 integrity, 6 hmac-sha1 integrity, 7 pbkdf2-sha256 confidentiality, 8 hkdf-sha256 confidentiality, 9 hmac-md5 integrity, 10 sha-512 integrity, 11 sha1 integrity, 14 hmac-sha384 integrity, 16 unknown integrity, 17 hmac-sha1 confidentiality, 18 md5 confidentiality');
});

test('PHP ciphers, keys, signatures, certificates and envelopes', () => {
  php(['class C { const CIPHER = "aes-128-cbc"; }', '$a = openssl_encrypt($d, "aes-256-gcm", $k, 0, $iv, $tag);', '$b = openssl_decrypt($d, self::CIPHER, $k, OPENSSL_RAW_DATA, $iv);', '$c = openssl_encrypt($d, "des-ede3-cbc", $k);',
    '$e = openssl_encrypt($d, $cipher, $k);', 'define("ALGO", "aes-192-ctr");', '$f = openssl_encrypt($d, ALGO, $k);', '$g = openssl_encrypt($d, "chacha20-poly1305", $k);'].join('\n'),
  '3 aes-256 confidentiality, 4 aes-128 confidentiality, 5 3des confidentiality, 6 unknown confidentiality, 8 aes-192 confidentiality, 9 chacha20-poly1305 confidentiality');
  php('openssl_sign($d, $sig, $priv, OPENSSL_ALGO_SHA256);\n$ok = openssl_verify($d, $sig, $pub, "sha1WithRSAEncryption");\nopenssl_sign($d, $sig, $priv);\n$ok2 = openssl_verify($d, $sig, $pub, OPENSSL_ALGO_MD5);',
    '2 rsa-pkcs1 identity, 3 rsa-pkcs1 identity, 3 sha1 integrity, 4 rsa-pkcs1 identity, 4 sha1 integrity, 5 md5 integrity, 5 rsa-pkcs1 identity');
  php('$k = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "secp384r1"]);\nopenssl_sign($d, $sig, $k, OPENSSL_ALGO_SHA384);', '2 p-384 identity, 3 ecdsa identity');
  php('$k = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_DSA]);\nopenssl_sign($d, $s, $k, OPENSSL_ALGO_DSS1);', '2 dsa identity, 3 dsa identity');
  php('$a = OPENSSL_KEYTYPE_EC;\n$b = OPENSSL_KEYTYPE_RSA;\nopenssl_sign($d, $s, $k, OPENSSL_ALGO_SHA512);', '2 ecdsa identity, 3 rsa identity, 4 rsa-pkcs1 identity');
  php('$k = openssl_pkey_new();\n$k2 = openssl_pkey_new($config);', '2 rsa identity, 3 rsa identity');
  php('$a = OPENSSL_KEYTYPE_RSA;\n$b = OPENSSL_KEYTYPE_DH;\n$c = OPENSSL_KEYTYPE_ED25519;\n$d = OPENSSL_KEYTYPE_X25519;\n$e = OPENSSL_KEYTYPE_EC;', '2 rsa identity, 3 dh confidentiality, 4 ed25519 identity, 5 x25519 confidentiality, 6 ecdsa identity');
  php('openssl_public_encrypt($d, $out, $pub, OPENSSL_PKCS1_OAEP_PADDING);\nopenssl_private_decrypt($d, $out, $priv);\nopenssl_private_encrypt($d, $out, $priv);', '2 rsa-oaep confidentiality, 3 rsa-pkcs1 confidentiality, 4 rsa-pkcs1 confidentiality');
  php('$k = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"]);\n$s = openssl_pkey_derive($peer, $k);', '2 p-256 confidentiality, 3 ecdh confidentiality');
  php('$k = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_DH]);\n$s = openssl_pkey_derive($peer, $k);', '2 dh confidentiality, 3 dh confidentiality');
  php('$s = openssl_pkey_derive($peer, $k);\n$k = openssl_pkey_get_private($pem);\n$p = openssl_get_publickey($pem);', '2 unknown confidentiality, 3 unknown identity, 4 unknown identity');
  php('$csr = openssl_csr_new($dn, $k);\n$x = openssl_x509_parse($c);\nopenssl_pkcs12_read($p12, $certs, $pw);', '2 x509-classic identity, 3 x509-classic identity, 4 x509-classic identity');
  php('$a = openssl_pbkdf2($pw, $s, 32, 1000);\n$b = openssl_pbkdf2($pw, $s, 32, 1000, "sha256");', '2 pbkdf2-sha1 confidentiality, 3 pbkdf2-sha256 confidentiality');
  php('openssl_seal($d, $sealed, $ekeys, [$pub]);\nopenssl_open($s, $out, $ek, $priv, "aes-256-cbc", $iv);', '2 rc4 confidentiality, 2 rsa-pkcs1 confidentiality, 3 aes-256 confidentiality, 3 rsa-pkcs1 confidentiality');
  php('$c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_CBC, $iv);\n$d = mcrypt_decrypt(MCRYPT_3DES, $k, $d, "ecb");\n$b = MCRYPT_BLOWFISH;', '2 aes-unknown confidentiality, 3 3des confidentiality, 4 unknown confidentiality');
});

test('PHP passwords, JWT, phpseclib, Laravel, defuse, Symfony and TLS', () => {
  php(['$a = password_hash($pw, PASSWORD_BCRYPT);', '$b = password_hash($pw, PASSWORD_ARGON2ID, ["memory_cost" => 65536]);', '$c = password_hash($pw, PASSWORD_DEFAULT);', '$d = password_hash($pw, "argon2i");',
    '$e = password_hash($pw, "2y");', '$f = password_hash($pw, $algo);', '$g = crypt($pw, \'$2y$10$abcdefghijklmnopqrstuv\');', '$h = crypt($pw, "ab");', '$i = crypt($pw, $salt);', '$j = crypt($pw, \'$argon2id$v=19$m=65536\');'].join('\n'),
  '2 bcrypt confidentiality, 3 argon2 confidentiality, 4 bcrypt confidentiality, 5 argon2 confidentiality, 6 bcrypt confidentiality, 8 bcrypt confidentiality, 9 des confidentiality, 10 unknown confidentiality, 11 argon2 confidentiality');
  php('if (password_verify($pw, $hash)) {}', '2 bcrypt confidentiality');
  php('$h = password_hash($pw, $algo);\nif (password_verify($pw, $h)) {}', '');
  php(['use Firebase\\JWT\\JWT;', 'use Firebase\\JWT\\Key;', '$a = JWT::encode($payload, $key, "RS256");', '$b = JWT::encode($payload, $secret);', '$c = JWT::decode($jwt, new Key($pub, "ES256"));',
    '$d = JWT::decode($jwt, $key, ["HS256", "HS512"]);', '$e = JWT::decode($jwt, $keys);', '$header = ["alg" => "PS256", "typ" => "JWT"];', '$algorithm = "EdDSA";'].join('\n'),
  '4 jwt-rs identity, 5 jwt-hs identity, 6 jwt-es identity, 7 jwt-hs identity, 9 jwt-ps identity, 10 jwt-eddsa identity');
  php('$k = new Key($pub, "ES256");', '');
  php('use Lcobucci\\JWT\\Signer\\Rsa\\Sha256;\nuse Lcobucci\\JWT\\Signer\\Hmac\\Sha512;\n$s = new Signer\\Eddsa();', '2 jwt-rs identity, 3 jwt-hs identity, 4 jwt-eddsa identity');
  php(['use phpseclib3\\Crypt\\RSA;', 'use phpseclib3\\Crypt\\EC;', 'use phpseclib3\\Crypt\\AES;', '$r = RSA::createKey(2048);', '$e = EC::createKey("Ed25519");', '$p = EC::createKey("secp256k1");',
    '$x = RSA::load($pem)->withPadding(RSA::ENCRYPTION_OAEP);', '$s = $r->withPadding(RSA::SIGNATURE_PSS);', '$a = new AES("gcm");', '$a->setKeyLength(256);', '$t = new \\phpseclib3\\Crypt\\TripleDES("cbc");',
    '$h = new \\phpseclib3\\Crypt\\Hash("sha1");', '$k = PublicKeyLoader::load($pem);', '$d = DH::createParameters(2048);'].join('\n'),
  '5 rsa identity, 6 ed25519 identity, 7 secp256k1 identity, 8 rsa identity, 8 rsa-oaep confidentiality, 9 rsa-pss identity, 10 aes-256 confidentiality, 12 3des confidentiality, 13 sha1 integrity, 14 unknown identity, 15 dh confidentiality');
  php('$rsa = new Crypt_RSA();\n$rsa->setEncryptionMode(CRYPT_RSA_ENCRYPTION_PKCS1);\n$h = new Crypt_Hash();\n$r = new Crypt_RC4();', '2 rsa identity, 3 rsa-pkcs1 confidentiality, 4 sha-256 integrity, 5 rc4 confidentiality');
  php('$a = new AES("x");\n$r = RSA::createKey(1);', '');
  php(['use Illuminate\\Support\\Facades\\Hash;', 'use Illuminate\\Support\\Facades\\Crypt;', '$h = Hash::make($pw);', '$a = Hash::driver("argon2id")->make($pw);', '$b = bcrypt($pw);', '$c = Crypt::encryptString($v);',
    'return ["driver" => env("HASH_DRIVER", "argon2id"), "cipher" => "AES-256-CBC"];', '$x = $obj->bcrypt($pw);', '$y = Hash::driver("bcrypt");'].join('\n'),
  '4 bcrypt confidentiality, 5 argon2 confidentiality, 6 bcrypt confidentiality, 7 aes-unknown confidentiality, 8 aes-256 confidentiality, 8 argon2 confidentiality, 10 bcrypt confidentiality');
  php('return ["driver" => "bcrypt"];', '2 bcrypt confidentiality');
  php('use Defuse\\Crypto\\Crypto;\nuse Defuse\\Crypto\\Key;\n$k = Key::createNewRandomKey();\n$c = Crypto::encrypt($m, $k);\n$x = Other::encrypt($m);', '4 aes-256 confidentiality, 4 hmac-sha256 integrity, 5 aes-256 confidentiality, 5 hmac-sha256 integrity');
  php('$c = Crypto::encrypt($m, $k);', '');
  php('$a = new NativePasswordHasher();\n$b = new \\Symfony\\Component\\PasswordHasher\\Hasher\\SodiumPasswordHasher();\n$c = new MessageDigestPasswordHasher("sha1");\n$d = new Pbkdf2PasswordHasher("sha256");\n$e = new MessageDigestPasswordHasher();',
    '2 bcrypt confidentiality, 3 argon2 confidentiality, 4 sha1 confidentiality, 5 pbkdf2-sha256 confidentiality, 6 sha-512 confidentiality');
  php(['$ctx = stream_context_create(["ssl" => ["crypto_method" => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT, "ciphers" => "HIGH", "ecdh_curve" => "secp384r1", "local_cert" => $cert]]);',
    'curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);', 'curl_setopt($ch, CURLOPT_SSLCERT, $cert);'].join('\n'),
  '2 p-384 confidentiality, 2 tls-classic confidentiality, 2 x509-classic identity, 3 tls-classic confidentiality, 4 x509-classic identity');
});

test('every language: libsodium, SSH algorithm lists and key files, key and certificate files, cloud key services', () => {
  php(['$kp = sodium_crypto_box_keypair();', '$c = sodium_crypto_box_seal($m, $pk);', '$s = sodium_crypto_secretbox($m, $n, $k);', '$g = sodium_crypto_sign_detached($m, $sk);', '$h = sodium_crypto_pwhash_str($pw, 1, 2);',
    '$i = sodium_crypto_pwhash_scryptsalsa208sha256($l, $pw, $s, 1, 2);', '$j = sodium_crypto_generichash($m);', '$k = sodium_crypto_kdf_derive_from_key(32, 1, "ctx", $mk);', '$l = sodium_crypto_kx_keypair();',
    '$m = sodium_crypto_scalarmult($a, $b);', '$n = sodium_crypto_auth($m, $k);', '$o = sodium_crypto_aead_aes256gcm_encrypt($m, $ad, $n, $k);', '$p = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($m, $ad, $n, $k);',
    '$q = sodium_crypto_secretstream_xchacha20poly1305_init_push($k);', '$r = sodium_crypto_stream_xchacha20($l, $n, $k);', '$s = ParagonIE_Sodium_Compat::crypto_box($m, $n, $kp);', '$t = sodium_crypto_shorthash($m, $k);'].join('\n'),
  '2 nacl-box confidentiality, 3 nacl-box confidentiality, 4 xsalsa20-poly1305 confidentiality, 5 nacl-sign identity, 6 argon2 confidentiality, 7 scrypt confidentiality, 8 blake2 integrity, 9 blake2 integrity, 10 x25519 confidentiality, 11 x25519 confidentiality, 12 hmac-sha512 integrity, 13 aes-256 confidentiality, 14 chacha20-poly1305 confidentiality, 15 chacha20-poly1305 confidentiality, 16 chacha20-poly1305 confidentiality, 17 nacl-box confidentiality');
  py('import pysodium\nc = pysodium.crypto_box_seal(m, pk)\nfrom nacl.bindings import crypto_sign_keypair\nk = crypto_sign_keypair()', '2 nacl-box confidentiality, 3 nacl-sign identity, 4 nacl-sign identity');
  py(['import paramiko', 't = paramiko.Transport(sock)', 'opts = t.get_security_options()', 'opts.kex = ["diffie-hellman-group14-sha1", "curve25519-sha256", "sntrup761x25519-sha512@openssh.com"]',
    'opts.ciphers = ("aes128-ctr", "aes256-gcm@openssh.com", "3des-cbc")', 'opts.digests = ["hmac-sha1", "hmac-sha2-256"]', 'opts.key_types = ["ssh-ed25519", "rsa-sha2-512", "ecdsa-sha2-nistp256", "ssh-dss"]'].join('\n'),
  '4 dh confidentiality, 4 x25519 confidentiality, 5 3des confidentiality, 5 aes-128 confidentiality, 5 aes-256 confidentiality, 6 hmac-sha1 integrity, 6 hmac-sha256 integrity, 7 dsa identity, 7 ssh-ecdsa identity, 7 ssh-ed25519 identity, 7 ssh-rsa identity');
  py('opts.kex = ["diffie-hellman-group1-sha1"]\nciphers = ["aes128-ctr"]', '');
  rb('require "net/ssh"\nNet::SSH.start(host, user, keys: ["~/.ssh/id_ed25519"], kex: ["ecdh-sha2-nistp384"], encryption: "chacha20-poly1305@openssh.com", host_key: %w[ssh-rsa ecdsa-sha2-nistp521])',
    '2 chacha20-poly1305 confidentiality, 2 p-384 confidentiality, 2 ssh-ecdsa identity, 2 ssh-ed25519 identity, 2 ssh-rsa identity');
  rb('KEY = "~/.ssh/id_rsa"\nNet::SSH.start(h, u, keys: [KEY])\nNet::SSH.start(h, u, keys: KEYS)', '1 ssh-rsa identity, 2 ssh-rsa identity');
  php('$c = ssh2_connect($host, 22, ["kex" => "diffie-hellman-group1-sha1", "hostkey" => "ssh-rsa", "client_to_server" => ["crypt" => "aes256-ctr", "mac" => "hmac-sha1"]]);\nssh2_auth_pubkey_file($c, "u", "keys/id_rsa.pub", "keys/id_rsa");',
    '2 aes-256 confidentiality, 2 dh confidentiality, 2 hmac-sha1 integrity, 2 ssh-rsa identity, 3 private-key-file confidentiality, 3 ssh-rsa identity');
  php('use phpseclib3\\Net\\SSH2;\n$ssh = new SSH2($host);\n$ssh->setPreferredAlgorithms(["kex" => ["curve25519-sha256"], "hostkey" => ["ssh-ed25519"]]);', '4 ssh-ed25519 identity, 4 x25519 confidentiality');
  py('import asyncssh\nk = asyncssh.generate_private_key("ssh-ed25519")\nc = await asyncssh.connect(h, client_keys=[KEY])\nKEY = "deploy/id_ecdsa"', '2 ssh-ed25519 identity, 3 private-key-file confidentiality, 3 ssh-ecdsa identity, 4 private-key-file confidentiality, 4 ssh-ecdsa identity');
  py('import paramiko\nc.connect(h, key_filename=path)\ndef f(key_path: str): pass\nc.connect(h, keys=k)', '2 unknown identity');
  py('c.connect(h, key_filename="deploy/id_rsa")\ndef f(key_path="x"): pass', '1 private-key-file confidentiality, 1 ssh-rsa identity');
});

test('key and certificate files read by a call: an SSH key, a private key kept in the repository, a certificate', () => {
  py(['import ssl, requests', 'ctx.load_cert_chain(certfile="certs/server.crt", keyfile="certs/server.key")', 'r = requests.get(u, cert=("client.pem", "client-key.pem"), verify="ca-bundle.pem")',
    'k = open("/etc/ssl/private/server.key").read()', 'p = open(os.path.expanduser("~/.ssh/id_rsa.pub"))', 'q = open(f"{ROOT}/deploy/id_ed25519")', 'b = Path("keys/public.pem").read_bytes()',
    'log.info("missing keys/server.key")', 'raise FileNotFoundError("keys/server.key")', 'KEYS = ["server.key"]', 'x = load(b"store.p12")', 'y = open("data/local.pem")'].join('\n'),
  '2 private-key-file confidentiality, 2 x509-classic identity, 3 private-key-file confidentiality, 3 x509-classic identity, 5 ssh-rsa identity, 6 private-key-file confidentiality, 6 ssh-ed25519 identity, 11 private-key-file confidentiality, 11 x509-classic identity');
  py('"""\nopen("keys/server.key")\n"""\nx = "open(\'keys/server.key\')"\n# open("keys/server.key")', '');
  rb('key = OpenSSL::PKey::RSA.new(File.read(Rails.root.join("config", "keys", "private.pem")))', '1 private-key-file confidentiality, 1 rsa identity');
  php('$k = openssl_pkey_get_private(file_get_contents(__DIR__ . "/../keys/private.key"));\n$c = openssl_pkey_get_private("file:///etc/ssl/private/site.key");\n$d = openssl_x509_read("file://certs/site.cer");',
    '2 private-key-file confidentiality, 2 unknown identity, 3 unknown identity, 4 x509-classic identity');
});

test('cloud key services: AWS KMS key specs and algorithms by setting, Google Cloud KMS algorithms', () => {
  py('import boto3\nkms = boto3.client("kms")\nkms.create_key(KeySpec="ECC_NIST_P384", KeyUsage="SIGN_VERIFY")\nkms.sign(KeyId=k, Message=m, SigningAlgorithm="RSASSA_PSS_SHA_256")\nkms.encrypt(KeyId=k, Plaintext=p, EncryptionAlgorithm="SYMMETRIC_DEFAULT")\nkms.generate_mac(KeyId=k, Message=m, MacAlgorithm="HMAC_SHA_512")\nkms.create_key(KeySpec="ECC_SECG_P256K1")\nkms.create_key(KeySpec="HMAC_256")\nkms.create_key(KeySpec="ECC_NIST_P521")\nkms.verify(SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_256")\nkms.create_key(KeySpec="HMAC_384")',
    '3 p-384 identity, 4 rsa-pss identity, 5 aes-256 confidentiality, 6 hmac-sha512 integrity, 7 secp256k1 identity, 8 hmac-sha256 integrity, 9 p-521 identity, 10 rsa-pkcs1 identity, 11 hmac-sha384 integrity');
  rb('client.create_key(key_spec: "RSA_4096")\nclient.sign(key_id: k, message: m, signing_algorithm: "ECDSA_SHA_256")', '1 rsa identity, 2 ecdsa identity');
  php('$kms->createKey(["KeySpec" => "ML_DSA_65"]);\n$kms->encrypt(["EncryptionAlgorithm" => "RSAES_OAEP_SHA_1"]);', '2 ml-dsa identity, 3 rsa-oaep confidentiality');
  py('key = priv.private_bytes(encoding=e, format=f, encryption_algorithm=serialization.NoEncryption())\nKeySpec = "label"', '');
  const G = 'from google.cloud import kms\nA = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm\n';
  py(G + 'a = A.RSA_SIGN_PKCS1_2048_SHA256\nb = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.RSA_DECRYPT_OAEP_3072_SHA256\nc = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_SECP256K1_SHA256\nd = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_ED25519\ne = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65\nf = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.PQ_SIGN_SLH_DSA_SHA2_128S\ng = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.HMAC_SHA256\nh = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.RSA_SIGN_RAW_PKCS1_2048\ni = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_P384_SHA384\nj = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.RSA_SIGN_PSS_2048_SHA256',
    '4 rsa-oaep confidentiality, 5 secp256k1 identity, 6 ed25519 identity, 7 ml-dsa identity, 8 slh-dsa identity, 9 hmac-sha256 integrity, 10 rsa identity, 11 p-384 identity, 12 rsa-pss identity');
});

test('AES key sizes: read from the key argument, the line that sets it, a length check of it, or a key length nearby; never an IV', () => {
  const CR = 'from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n';
  py(CR + 'key = load_key()\niv = os.urandom(16)\nc = Cipher(algorithms.AES(key), modes.CBC(iv))', '4 aes-unknown confidentiality');
  py(CR + 'self.key = os.urandom(24)\niv = os.urandom(16)\nc = Cipher(algorithms.AES(self.key), modes.CBC(iv))', '4 aes-192 confidentiality');
  py(CR + 'key = hashlib.sha256(password).digest()\nc = Cipher(algorithms.AES(key), modes.GCM(iv))', '2 sha-256 integrity, 3 aes-256 confidentiality');
  py(CR + 'kdf = HKDF(\n    algorithm=hashes.SHA256(),\n    length=32,\n    salt=None, info=b"x")\nkey = kdf.derive(shared)\nc = Cipher(algorithms.AES(key), modes.GCM(iv))', '7 aes-256 confidentiality');
  py(CR + 'def enc(key):\n    if len(key) != 16:\n        raise ValueError()\n    iv = os.urandom(32)\n    return Cipher(algorithms.AES(key), modes.CTR(iv))', '6 aes-128 confidentiality');
  py('from Crypto.Cipher import AES\nfrom Crypto.Random import get_random_bytes\nc = AES.new(get_random_bytes(32), AES.MODE_EAX)\nk = PBKDF2(pw, salt, 16, count=1000)\nd = AES.new(key=k, mode=AES.MODE_GCM)\nnonce = get_random_bytes(16)\ne = AES.new(other, AES.MODE_GCM, nonce=nonce)',
    '3 aes-256 confidentiality, 5 aes-128 confidentiality, 7 aes-unknown confidentiality');
  py('from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nk = scrypt(pw, salt, 24, n=2, r=8, p=1)\nbox = AESGCM(k)\nk2 = hashlib.pbkdf2_hmac("sha256", pw, salt, 100000, 32)\nbox2 = AESGCM(k2)\nbox3 = AESGCM(key)',
    '3 aes-192 confidentiality, 4 pbkdf2-sha256 confidentiality, 5 aes-256 confidentiality, 6 aes-unknown confidentiality');
});

test('a default the code relies on is named in the via', () => {
  assert.deepEqual(vias('a.py', 'from django.utils.crypto import salted_hmac\na = salted_hmac("s", v)\nb = salted_hmac("s", v, algorithm="sha512")'), ['Django salted_hmac default SHA-1', 'Django salted_hmac']);
  assert.deepEqual(vias('a.rb', 'a = ActiveSupport::MessageEncryptor.new(key)\nb = ActiveSupport::MessageEncryptor.new(key, cipher: "aes-256-cbc")'), ['ActiveSupport MessageEncryptor default aes-256-gcm', 'ActiveSupport MessageEncryptor']);
  assert.deepEqual(vias('a.php', '<?php\n$a = openssl_pbkdf2($pw, $s, 32, 1000);\n$b = openssl_pbkdf2($pw, $s, 32, 1000, "sha512");'), ['openssl_pbkdf2 default SHA-1', 'openssl_pbkdf2']);
  for (const v of vias('a.py', 'import oqs\nk = oqs.KeyEncapsulation("ML-KEM-768 (round 3)")\nfrom ecdsa import SigningKey\ns = SigningKey.from_pem(p)')) assert.ok(!v.includes('(') && !v.includes('undefined') && v.length <= 80, v);
  py('from solders.keypair import Keypair\nkp = Keypair()', '1 ed25519 identity');
});

test('AES key sizes held in a constant, and PHP random bytes for a phpseclib key', () => {
  const CR = 'from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n';
  py(CR + 'KEY_LEN = 32\ndata_key = os.urandom(KEY_LEN)\niv = os.urandom(16)\nenc = Cipher(algorithms.AES(data_key), modes.CBC(iv))', '5 aes-256 confidentiality');
  py(CR + 'KEY_LEN = 64\ndata_key = os.urandom(KEY_LEN)\nenc = Cipher(algorithms.AES(data_key), modes.CBC(iv))', '4 aes-unknown confidentiality');
  php('use phpseclib3\Crypt\AES;\n$a = new AES("cbc");\n$a->setKey(openssl_random_pseudo_bytes(16));', '3 aes-128 confidentiality');
});

// ── round 3: what an expression stands for ──────────────────────────────────────────────────────────────────────────
const L = (...lines) => lines.join('\n');

test('constants in Python: a dict read by key or .get, a class attribute, an Enum member, a tuple by index, one level of assignment', () => {
  py(L('import jwt', 'TOKEN_ALGORITHMS: dict[str, str] = {', '    "access": "RS256",', '    "service": "HS256",', '}',
    'a = jwt.encode(c, k, algorithm=TOKEN_ALGORITHMS["access"])', 'b = jwt.decode(t, k, algorithms=[TOKEN_ALGORITHMS["service"]])', 'c = jwt.decode(t, k, [TOKEN_ALGORITHMS.get("access")])'),
  '2 jwt-hs identity, 2 jwt-rs identity, 6 jwt-rs identity, 7 jwt-hs identity, 8 jwt-rs identity');
  py(L('import jwt', 'ALGS = {"a": "RS256", "b": "ES256"}', 'x = jwt.encode(c, k, algorithm=ALGS[kind])', 'y = jwt.encode(c, k, algorithm=ALGS.get("zz", "PS256"))'),
    '2 jwt-es identity, 2 jwt-rs identity, 3 jwt-es identity, 3 jwt-rs identity, 4 jwt-es identity, 4 jwt-ps identity, 4 jwt-rs identity');
  py(L('import jwt', 'ACCESS = "access"', 'ALGS = {"access": "RS384", "other": "ES384"}', 'x = jwt.encode(c, k, algorithm=ALGS[ACCESS])'), '3 jwt-es identity, 3 jwt-rs identity, 4 jwt-rs identity');
  py(L('import jwt', 'ALLOWED = ("RS256", "ES256", "PS256")', 'a = jwt.decode(t, k, algorithms=list(ALLOWED))', 'b = jwt.encode(c, k, algorithm=ALLOWED[1])', 'c = jwt.encode(c, k, algorithm=ALLOWED[-1])', 'd = jwt.encode(c, k, algorithm=ALLOWED[7])'),
    '3 jwt-es identity, 3 jwt-ps identity, 3 jwt-rs identity, 4 jwt-es identity, 5 jwt-ps identity, 6 jwt-es identity, 6 jwt-ps identity, 6 jwt-rs identity');
  py(L('import jwt', 'from enum import Enum, auto', 'class Alg(str, Enum):', '    RS256 = "RS256"', '    ES512 = auto()', 'a = jwt.encode(p, k, algorithm=Alg.RS256.value)', 'b = jwt.decode(t, k, algorithms=[Alg.ES512.name])'),
    '6 jwt-rs identity, 7 jwt-es identity');
  py(L('import jwt', 'class Settings:', '    JWT_ALG = "ES384"', 'settings = Settings()', 's = jwt.encode(p, k, algorithm=settings.JWT_ALG)'), '3 jwt-es identity, 5 jwt-es identity');
  py(L('import jwt', 'class Signer:', '    def __init__(self, key, algorithm="PS256"):', '        self.alg = algorithm', '    def sign(self, p):', '        return jwt.encode(p, self.key, algorithm=self.alg)'),
    '3 jwt-ps identity, 4 jwt-ps identity, 6 jwt-ps identity');
  py(L('import jwt', 'DEFAULT_ALG = "RS512"', 'ALG = DEFAULT_ALG', 'x = jwt.encode(p, k, algorithm=ALG)', 'alg = alg', 'y = jwt.encode(p, k, algorithm=alg)'), '2 jwt-rs identity, 3 jwt-rs identity, 4 jwt-rs identity');
});

test('constants in Python: defaults, dataclass and pydantic fields, settings read with a fallback, either side of or and if-else', () => {
  py(L('import jwt', 'def sign(data, key, alg="ES256"):', '    return jwt.encode(data, key, algorithm=alg)'), '2 jwt-es identity, 3 jwt-es identity');
  py(L('import jwt', 'from dataclasses import dataclass, field', 'from pydantic import Field', '@dataclass', 'class Cfg:', '    algorithm: str = field(default="EdDSA")',
    '    other: str = Field("ES512", env="X")', 'a = jwt.encode(p, k, algorithm=cfg.algorithm)', 'b = jwt.encode(p, k, algorithm=cfg.other)'),
  '6 jwt-eddsa identity, 8 jwt-eddsa identity, 8 jwt-es identity, 9 jwt-es identity');
  py(L('import os, jwt', 'from django.conf import settings', 'ALG = os.environ.get("JWT_ALG", "RS256")', 'a = jwt.encode(p, k, algorithm=ALG)', 'b = jwt.encode(p, k, algorithm=os.getenv("X", default="PS384"))',
    'c = jwt.encode(p, k, algorithm=getattr(settings, "JWT_ALGORITHM", "ES256"))', 'd = jwt.encode(p, k, algorithm=getattr(settings, name, "HS384"))', 'e = jwt.encode(p, k, algorithm=CONFIG.setdefault("alg", "ES384"))'),
  '3 jwt-rs identity, 4 jwt-rs identity, 5 jwt-ps identity, 6 jwt-es identity, 7 jwt-hs identity, 8 jwt-es identity');
  py(L('import jwt', 'class S:', '    JWT_ALGORITHM = "RS384"', 'x = jwt.encode(p, k, algorithm=getattr(S, "JWT_ALGORITHM"))'), '3 jwt-rs identity, 4 jwt-rs identity');
  py(L('import jwt', 'a = jwt.encode(p, k, algorithm="RS256" if prod else "HS256")', 'b = jwt.encode(p, k, algorithm=alg or "ES256")'), '2 jwt-hs identity, 2 jwt-rs identity, 3 jwt-es identity');
  py(L('import jwt', 'BASE = ["RS256"]', 'x = jwt.decode(t, k, algorithms=BASE + ["ES256"])'), '3 jwt-es identity, 3 jwt-rs identity');
  py(L('import jwt', 'x = jwt.encode(p, k, algorithm=dict(a="PS512")["a"])', 'y = jwt.encode(p, k, algorithm=MappingProxyType({"b": "ES512"})["b"])', 'z = jwt.decode(t, k, algorithms=frozenset({"RS512"}))'),
    '2 jwt-ps identity, 3 jwt-es identity, 4 jwt-rs identity');
});

test('constants in Python: f-strings and joined strings with constant parts, a helper\'s parameter, a nested dict, a Python annotation', () => {
  py(L('import hashlib', 'BITS = 256', 'a = hashlib.new(f"sha{BITS}")', 'b = hashlib.new(f"sha{BITS:d}")', 'c = hashlib.new("sha{BITS}")', 'd = hashlib.new("sha" + str(BITS))', 'e = hashlib.new(f"sha{UNSET}")'),
    '3 sha-256 integrity, 4 sha-256 integrity, 5 unknown integrity, 6 sha-256 integrity, 7 unknown integrity');
  py(L('import jwt', 'def _sign(payload, key, alg):', '    return jwt.encode(payload, key, algorithm=alg)', 'def issue(c):', '    return _sign(c, KEY, "RS256")', 'def other(c):', '    return _sign(c, KEY, alg="PS512")'),
    '3 jwt-ps identity, 3 jwt-rs identity, 7 jwt-ps identity');
  py(L('import jwt', 'class T:', '    def _sign(self, alg, payload):', '        return jwt.encode(payload, K, algorithm=alg)', '    def go(self):', '        return self._sign("ES384", {})', 'def _sign(alg):', '    pass'),
    '4 jwt-es identity');
  py(L('import hashlib', 'CONFIG = {"kdf": {"hash": "sha256", "n": 1}, "legacy": {"hash": "sha1"}}', 'k = hashlib.pbkdf2_hmac(CONFIG["kdf"]["hash"], pw, salt, 600000)', 'j = hashlib.pbkdf2_hmac(CONFIG["legacy"]["hash"], pw, salt, 1)'),
    '3 pbkdf2-sha256 confidentiality, 4 pbkdf2-sha1 confidentiality');
  py(L('import jwt', 'ALGORITHM: str = "ES256"', 'OTHER_ALG: str', 'x = jwt.encode(p, k, algorithm=ALGORITHM)'), '2 jwt-es identity, 4 jwt-es identity');
  none('app/m.py', L('import jwt', 'def f(alg):', '    return jwt.encode(p, k, algorithm=alg)', 'f(x)', 'g = "def f(alg="'), 'a parameter its callers do not set names nothing');
});

test('HMAC through a value: a hash the file hands on uncalled is the HMAC an attribute, subscript or parameter gives', () => {
  py(L('import hmac', 'from hashlib import sha256, sha512', 'P = {"a": Provider("X", sha256), "b": Provider("Y", sha512)}', 'def f(p, body):', '    return hmac.new(secret, body, p.digestmod).hexdigest()'),
    '5 hmac-sha256 integrity, 5 hmac-sha512 integrity');
  py(L('import hmac, hashlib', 'DIGESTS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256}', 'a = hmac.new(k, m, digestmod=DIGESTS[algo])', 'b = hmac.new(k, m, DIGESTS["sha1"])'),
    '3 hmac-sha1 integrity, 3 hmac-sha256 integrity, 4 hmac-sha1 integrity');
  py(L('import hmac', 'import hashlib as hl', 'SPEC = Spec(hash=hl.sha384)', 'def sig(spec, m):', '    return hmac.new(k, m, spec.hash)'), '5 hmac-sha384 integrity');
  py(L('import hmac', 'from hashlib import sha256, md5 as legacy', 'h = sha256(b"x")', 'def sig(p, m):', '    return hmac.new(k, m, p.digest)'), '3 sha-256 integrity, 5 unknown integrity');
  py(L('import hmac', 'from hashlib import (', '    sha1,', ')', 'def sig(p, m):', '    return hmac.new(k, m, p.digest)', 'x = sha1'), '6 hmac-sha1 integrity');
  py(L('import hmac', 'import hashlib', 'class V:', '    DIGEST = hashlib.sha512', '    def s(self, m):', '        return hmac.digest(self.key, m, self.DIGEST)'), '6 hmac-sha512 integrity');
  py(L('import hmac', 'def sig(p, m):', '    return hmac.new(k, m, p.digestmod)'), '3 unknown integrity');
  py(L('import hashlib', 'class Hasher:', '    hash_name = "sha1"', '    def derive(self, pw, salt):', '        return hashlib.pbkdf2_hmac(self.hash_name, pw, salt, 1)'), '5 pbkdf2-sha1 confidentiality');
  py(L('import hashlib', 'H = {"a": "sha256", "b": "md5"}', 'x = hashlib.new(H[name])', 'y = hashlib.new(H.get("b"))', 'z = hashlib.new(name)'), '3 md5 integrity, 3 sha-256 integrity, 4 md5 integrity, 5 unknown integrity');
  py(L('import hashlib', 'H = {"a": "crc32", "b": "whirlpool"}', 'x = hashlib.new(H["a"])', 'y = hashlib.new(H["b"])'), '4 unknown integrity');
});

test('framework settings and defaults: Django signing and signed cookies, itsdangerous, Rails encrypted attributes, Laravel config/jwt.php', () => {
  py(L('from django.http import HttpResponse', 'def v(request):', '    r = HttpResponse()', '    r.set_signed_cookie("p", "1", salt="x")', '    request.get_signed_cookie("p", salt="x")'),
    '4 hmac-sha256 integrity, 5 hmac-sha256 integrity');
  none('app/m.py', 'r.set_signed_cookie("p", "1")', 'a signed cookie in a file that is not Django');
  py(L('SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"', 'OTHER_ENGINE = "x.signed_cookies"'), '1 hmac-sha256 integrity');
  py('SESSION_ENGINE = "django.contrib.sessions.backends.db"', '');
  py(L('import hashlib', 'from itsdangerous import Signer', 'from itsdangerous.signer import HMACAlgorithm', 'a = Signer(k, algorithm=HMACAlgorithm(hashlib.sha512))', 'b = HMACAlgorithm(digest_method=hashlib.sha256)', 'c = Signer(k)', 'd = mylib.HMACAlgorithm(hashlib.md5)'),
    '4 hmac-sha512 integrity, 5 hmac-sha256 integrity, 6 hmac-sha1 integrity');
  py(L('import hashlib', 'from itsdangerous import URLSafeTimedSerializer', 'D = {"v2": hashlib.sha384}', 's = URLSafeTimedSerializer(k, signer_kwargs={"digest_method": D["v2"]})'), '4 hmac-sha384 integrity');
  rb(L('class User < ApplicationRecord', '  encrypts :ssn, deterministic: true', '  attr_encrypted :email, key: K, algorithm: "aes-128-cbc"', '  has_encrypted :phone', '  # encrypts :note', 'end', 'x.encrypts :y'),
    '2 aes-256 confidentiality, 3 aes-128 confidentiality, 4 aes-256 confidentiality');
  eq('config/jwt.php', L('<?php', 'return [', "    'secret' => env('JWT_SECRET'),", "    'algo' => env('JWT_ALGO', 'RS256'),", '];'), '3 jwt-rs identity');
  eq('src/Foo.php', L('<?php', "return ['algo' => env('X', 'RS256')];"), '', 'the same key in a file that has nothing of tokens');
});

test('where a JWT setting counts: a file that binds a JWT library, a key that names a token, a settings file that speaks of tokens; never a ban list', () => {
  py(L('import os, jwt as pyjwt', 'ALGORITHM = "ES256"'), '2 jwt-es identity');
  py(L('from jose import jwt', 'ALGORITHM = "ES256"'), '2 jwt-es identity');
  py('TOKEN_ALGORITHMS = ["RS256"]', '1 jwt-rs identity');
  eq('app/settings.py', L('ALGORITHM = "HS256"', 'ACCESS_TOKEN_EXPIRE_MINUTES = 30'), '1 jwt-hs identity');
  eq('app/settings.py', 'ALGORITHM = "HS256"', '', 'a settings file that says nothing of tokens');
  eq('config/jwt.py', 'ALGORITHM = "HS256"', '1 jwt-hs identity');
  eq('app/labels.py', L('ALGORITHM = "HS256"', 'describe_token = 1'), '', 'a file that only says token, outside settings');
  py(L('import jwt', 'BANNED_ALGORITHMS = ["none", "HS256"]', 'FORBIDDEN_ALGS = ("RS256",)', 'insecure_algorithm = "HS256"', 'ALLOWED_ALGORITHMS = ["ES256"]'), '5 jwt-es identity');
  rb(L('require "jwt"', 'DENIED_ALGS = %w[HS256]', 'ALGORITHM = "PS256"'), '3 jwt-ps identity');
  php(L('use Firebase\\JWT\\JWT;', "$weakAlgos = ['HS256'];", "$signingAlgorithm = 'ES384';"), '4 jwt-es identity');
});

test('constants in Ruby: frozen constants and hashes read by key or fetch, symbols, interpolation, ENV fallbacks, a method\'s parameter', () => {
  rb(L('class Box', '  CIPHER = "aes-256-gcm".freeze', '  DIGEST = "SHA256"', '  def initialize(key)', '    @enc = ActiveSupport::MessageEncryptor.new(key, cipher: CIPHER)', '    @ver = ActiveSupport::MessageVerifier.new(key, digest: DIGEST)', '  end', 'end'),
    '5 aes-256 confidentiality, 6 hmac-sha256 integrity');
  rb(L('require "jwt"', 'ALGORITHMS = { access: "RS256", "refresh" => "HS256", :legacy => "PS384" }.freeze', 'a = JWT.encode(p, k, ALGORITHMS[:access])', 'b = JWT.encode(p, k, ALGORITHMS.fetch("refresh"))', 'c = JWT.encode(p, k, ALGORITHMS[:legacy])'),
    '2 jwt-hs identity, 2 jwt-ps identity, 2 jwt-rs identity, 3 jwt-rs identity, 4 jwt-hs identity, 5 jwt-ps identity');
  rb(L('KEY_BITS = 256', 'HMAC_DIGEST = OpenSSL::Digest.new("SHA1")', 'c = OpenSSL::Cipher.new("aes-#{KEY_BITS}-cbc")', "d = OpenSSL::Cipher.new('aes-#{KEY_BITS}-cbc')", 'm = OpenSSL::HMAC.hexdigest(HMAC_DIGEST, key, data)'),
    '2 sha1 integrity, 3 aes-256 confidentiality, 4 aes-unknown confidentiality, 5 hmac-sha1 integrity');
  rb(L('ITER = 210_000', 'DIGEST = OpenSSL::Digest::SHA256.new', 'key = OpenSSL::PKCS5.pbkdf2_hmac(pw, salt, ITER, 32, DIGEST)'), '2 sha-256 integrity, 3 pbkdf2-sha256 confidentiality');
  rb(L('require "jwt"', 'ALG = ENV.fetch("JWT_ALG", "ES256")', 'OTHER = ENV["X"] || "PS256"', 'x = JWT.encode(p, k, ALG)', 'y = JWT.encode(p, k, prod ? "RS512" : OTHER)'),
    '2 jwt-es identity, 4 jwt-es identity, 5 jwt-ps identity, 5 jwt-rs identity');
  rb(L('require "jwt"', 'def sign_token(payload, alg)', '  JWT.encode(payload, KEY, alg)', 'end', 'token = sign_token({ sub: 1 }, "ES384")'), '3 jwt-es identity');
  rb(L('CURVE = "secp384r1"', 'k = OpenSSL::PKey::EC.generate(CURVE)'), '2 p-384 identity');
  rb(L('class S', '  def initialize(alg: :RS256)', '    @alg = alg', '  end', '  def t(p) = JWT.encode(p, K, @alg)', 'end'), '2 jwt-rs identity, 3 jwt-rs identity, 5 jwt-rs identity');
});

test('Ruby regex literals are words, not code', () => {
  rb(L('return unless node.to_s =~ /Digest::MD5|OpenSSL::Cipher.new\\("des"\\)/', 'ok = line.match(%r{Digest::SHA1})', 'when /OpenSSL::HMAC\\.hexdigest\\("md5"/ then 1', 'bad = %r[Digest::MD5]', 'x = a / Digest::SHA256.hexdigest(b) / c'),
    '5 sha-256 integrity');
});

test('constants in PHP: class constants through self:: and static::, define(), arrays by key, typed and promoted properties, interpolation, joins, enum ->value', () => {
  php(L('use Firebase\\JWT\\JWT;', 'use Firebase\\JWT\\Key;', 'final class V {', '    private const SIG_ALGO = OPENSSL_ALGO_SHA1;', "    private const JWT_ALGS = ['license' => 'ES256'];", "    private string $hashAlgo = 'sha256';",
    '    public function c($d, $s, $p) { return openssl_verify($d, $s, $p, self::SIG_ALGO); }', "    public function t($j, $p) { return JWT::decode($j, new Key($p, self::JWT_ALGS['license'])); }",
    '    public function h($f) { return hash($this->hashAlgo, $f); }', '}'),
  '6 jwt-es identity, 8 rsa-pkcs1 identity, 8 sha1 integrity, 9 jwt-es identity, 10 sha-256 integrity');
  php(L("define('APP_CIPHER', 'aes-256-gcm');", 'class Crypto {', "    const MAC = 'sha256';", '    public static function seal($p, $k) {', '        $c = openssl_encrypt($p, APP_CIPHER, $k, 0, $iv);', '        return hash_hmac(static::MAC, $c, $k);', '    }', '}'),
    '6 aes-256 confidentiality, 7 hmac-sha256 integrity');
  php(L('class X { private int $bits = 128;', '  function a($d, $k) { return openssl_encrypt($d, "aes-{$this->bits}-cbc", $k); }', '  function b($d, $k) { $n = 192; return openssl_encrypt($d, "aes-$n-ctr", $k); }',
    "  function c($d, $k) { return openssl_encrypt($d, 'aes-' . self::BITS . '-gcm', $k); }", "  const BITS = 256; function e($d, $k) { return openssl_encrypt($d, 'aes-$n-ctr', $k); } }"),
  '3 aes-128 confidentiality, 4 aes-192 confidentiality, 5 aes-256 confidentiality, 6 aes-unknown confidentiality');
  php(L('use Firebase\\JWT\\JWT;', 'class T {', "    public function __construct(private string $secret, private string $algo = 'HS512') {}", '    public function i(array $c): string { return JWT::encode($c, $this->secret, $this->algo); }', '}'),
    '4 jwt-hs identity, 5 jwt-hs identity');
  php(L("const ALGOS = ['v1' => 'sha512', 'v0' => 'md5'];", 'function s($v, $b, $k) { return hash_hmac(ALGOS[$v], $b, $k); }'), '3 hmac-md5 integrity, 3 hmac-sha512 integrity');
  php(L('function sign_payload($payload, $algo) { return hash_hmac($algo, $payload, SECRET); }', "$s = sign_payload($body, 'sha1');"), '2 hmac-sha1 integrity');
  php(L("$algo = getenv('HASH_ALGO') ?: 'sha384';", '$h = hash($algo, $x);', "$a2 = $cfg['algo'] ?? 'sha1';", '$i = hash($a2, $x);'), '3 sha-384 integrity, 5 sha1 integrity');
  php(L('enum Alg: string { case RS256 = \'RS256\'; }', 'use Firebase\\JWT\\JWT;', '$t = JWT::encode($p, $k, Alg::RS256->value);'), '4 jwt-rs identity');
  php(L("$algo = 'argon2id';", '$h = password_hash($pw, $algo);', "$salt = '$6$rounds=5000$abc$';", '$c = crypt($pw, $salt);'), '3 argon2 confidentiality, 5 sha-512 confidentiality');
});

test('a key exchange list that offers an ML-KEM hybrid is one post-quantum hybrid entry; a classic one names what it holds', () => {
  py(L('import paramiko', 'opts.kex = ["mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp256"]', 'opts.ciphers = ["aes256-gcm@openssh.com"]'), '2 tls-pq-hybrid confidentiality, 3 aes-256 confidentiality');
  rb(L('require "net/ssh"', 'Net::SSH.start(h, u, kex: %w[mlkem768x25519-sha256 diffie-hellman-group14-sha256])'), '2 tls-pq-hybrid confidentiality');
  py(L('import ssl', 'ctx.set_ecdh_curve("prime256v1")', 'ctx2.set_groups(["X25519MLKEM768", "secp256r1"])', 'ctx3.set_groups([])'), '2 p-256 confidentiality, 2 tls-classic confidentiality, 3 tls-pq-hybrid confidentiality');
});

test('key and certificate files: named by a setting or a constant, joined onto a directory, kept under keys/; never a label, an absolute path or a bare extension', () => {
  py(L('KEY_PATH = "config/keys/service.pem"', 'CERT_FILE = BASE_DIR / "certs/server.crt"', 'DATABASES = {"default": {"OPTIONS": {"sslrootcert": "certs/ca.pem", "sslkey": "certs/client.key"}}}', 'certfile = "certs/server.crt"', 'keyfile = "/etc/ssl/private/server.key"'),
    '1 private-key-file confidentiality, 2 x509-classic identity, 3 private-key-file confidentiality, 3 x509-classic identity, 4 x509-classic identity');
  py(L('LABEL = {"key_file": "server.key", "cert_help": "Upload certs/server.crt"}', 'CERT_PLACEHOLDER = "certs/server.crt"', 'KEY_SUFFIX = ".key"', 'OTHER = "server.key"', 'x = KEY_TYPES + "server.key"'), '');
  py(L('JWT_PRIVATE_KEY = open("keys/es256.pem").read()', 'SIGNING = open("signing/es.pem").read()', 'PUB = open("keys/public.pem").read()', 'C = open("certs/server.pem").read()', 'D = open("/app/keys/server.key")', 'E = open("C:\\\\keys\\\\server.key")'),
    '1 private-key-file confidentiality, 2 private-key-file confidentiality');
  php(L('$k = openssl_pkey_get_private(file_get_contents(__DIR__ . "/keys/private.key"));', '$j = openssl_pkey_get_private("/keys/private.key");'), '2 private-key-file confidentiality, 2 unknown identity, 3 unknown identity');
  rb(L('ssl_bind "0.0.0.0", "9292", {', '  key: "config/ssl/server.key",', '  cert: "config/ssl/server.crt",', '}'), '2 private-key-file confidentiality, 3 x509-classic identity');
  rb('set :ssh_options, { keys: %w(config/deploy_id_rsa), forward_agent: false }', '1 private-key-file confidentiality, 1 ssh-rsa identity');
  py(L('import paramiko', 'c.connect(h, key_filename="keys/deploy_ed25519")', 'c.connect(h, key_filename="~/.ssh/deploy_ecdsa")', 'c.connect(h, key_filename="keys/deploy.pub")'),
    '2 private-key-file confidentiality, 2 ssh-ed25519 identity, 3 ssh-ecdsa identity, 4 unknown identity');
});

test('Vault transit keys, a server\'s TLS settings beside its certificate, post-quantum names in any import', () => {
  py(L('import hvac', 'client.secrets.transit.create_key(name="o", key_type="ecdsa-p256")', 'client.secrets.transit.create_key(name="p", key_type="aes256-gcm96")', 'client.secrets.transit.create_key(name="q", key_type="managed_key")'),
    '2 p-256 identity, 3 aes-256 confidentiality');
  py('x = make(key_type="ecdsa-p256")', '');
  eq('svc/gunicorn.conf.py', L('certfile = "certs/server.crt"', 'ciphers = "ECDHE-RSA-AES256-GCM-SHA384"', 'ssl_version = 5'), '1 x509-classic identity, 2 tls-classic confidentiality, 3 tls-classic confidentiality');
  py(L('import uvicorn', 'uvicorn.run(app, ssl_certfile=CERT, ssl_ciphers="TLSv1.2")'), '2 tls-classic confidentiality');
  py('ciphers = "ECDHE"', '');
  py(L('from quantcrypt.kem import MLKEM_768', 'from quantcrypt.dss import SMALL_SPHINCS', 'from kyber_py.ml_kem import ML_KEM_768', 'from dilithium_py.ml_dsa import ML_DSA_65', 'import app.crypto.mldsa_wrapper', 'from app import models'),
    '1 ml-kem confidentiality, 2 slh-dsa identity, 3 ml-kem confidentiality, 4 ml-dsa identity, 5 ml-dsa identity');
});

test('AES key sizes held in constants: random bytes of a constant, a class attribute, bits divided by eight', () => {
  const AE = 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n';
  py(AE + 'import os\nKEY_BYTES = 32\nbox = AESGCM(os.urandom(KEY_BYTES))', '4 aes-256 confidentiality');
  py('from Crypto.Cipher import AES\nclass L:\n    KEY_LEN = 16\n    def e(self, d):\n        key = get_random_bytes(self.KEY_LEN)\n        return AES.new(key, AES.MODE_CBC)', '6 aes-128 confidentiality');
  py('from Crypto.Cipher import AES\nBITS = 192\nKEY = get_random_bytes(BITS // 8)\nc = AES.new(KEY, AES.MODE_GCM)', '4 aes-192 confidentiality');
  py('from Crypto.Cipher import AES\nN = 20\nKEY = get_random_bytes(N)\nc = AES.new(KEY, AES.MODE_GCM)', '4 aes-unknown confidentiality');
});

test('a Jupyter notebook: its code cells are read as Python, its markdown and outputs are not', () => {
  const nb = (cells) => JSON.stringify({ cells: cells.map(([type, src]) => ({ cell_type: type, metadata: {}, source: src, ...(type === 'code' ? { outputs: [], execution_count: 1 } : {}) })), metadata: {}, nbformat: 4, nbformat_minor: 5 }, null, 1);
  const a = nb([['markdown', ['Compare `hmac.new(k, m, hashlib.md5)` and `jwt.encode(p, k, algorithm="RS256")`\n']],
    ['code', ['import hmac, hashlib, jwt\n', 'DIGESTS = {"legacy": hashlib.sha1, "v2": hashlib.sha256}\n']],
    ['code', ['sig = hmac.new(key, msg, DIGESTS["legacy"]).hexdigest()\n', 'ALG = "ES256"\n', 'tok = jwt.encode({"sub": 1}, priv, algorithm=ALG)\n']]]);
  assert.deepEqual(hits('notebooks/demo.ipynb', a), ['24 hmac-sha1 integrity', '25 jwt-es identity', '26 jwt-es identity']);
  assert.equal(MOD.applies('hash', 'notebooks/demo.ipynb.py'), true);
  assert.deepEqual(hits('notebooks/words.ipynb', nb([['markdown', ['hmac.new(k, m, hashlib.md5)\n']], ['code', ['print("hashlib.md5 is weak")\n']]])), []);
});

test('hostile constants: names set from each other, long chains, a key that picks nothing, empty and odd expressions', () => {
  py(L('import jwt', 'a = b', 'b = a', 'x = jwt.encode(p, k, algorithm=a)'), '');
  const chain = Array.from({ length: 3000 }, (_, i) => `A${i} = A${i + 1}`).join('\n');
  assert.ok(Array.isArray(scanWith([MOD], 'app/m.py', 'import jwt\n' + chain + '\nA3000 = "RS256"\nx = jwt.encode(p, k, algorithm=A0)')));
  py(L('import jwt', 'x = jwt.encode(p, k, algorithm=())', 'y = jwt.encode(p, k, algorithm=[])', 'z = jwt.encode(p, k, algorithm={}["a"])', 'w = jwt.encode(p, k, algorithm=f()())', 'v = jwt.encode(p, k, algorithm=%w[])'), '');
  for (const p of ['a.py', 'a.rb', 'a.php']) assert.ok(Array.isArray(scanWith([MOD], p, 'ALG = ALG[ALG[ALG]]\nx = (((((\n' + 'f(g(h('.repeat(500) + '\nJWT.encode(p, k, ALG)\njwt.encode(p, k, algorithm=ALG)')));
});

test('the edges of reading a value: a wrapper around one dict, a PHP array(), an alias handed to an HMAC, a certificate kept under keys/', () => {
  py(L('import jwt', 'x = jwt.encode(p, k, algorithm=MappingProxyType({"b": "ES512", "c": "RS256"})["b"])'), '2 jwt-es identity');
  php(L("const ALGOS = array('v1' => 'sha512', 'v0' => 'md5');", 'function s($b, $k) { return hash_hmac(ALGOS[\'v1\'], $b, $k); }'), '3 hmac-sha512 integrity');
  py(L('import hmac', 'from hashlib import sha1 as H, sha256', 'x = sha256', 'y = hmac.new(k, m, H)'), '4 hmac-sha1 integrity');
  py(L('R = open("keys/root.crt").read()', 'S = open("private/site.crt").read()'), '1 x509-classic identity, 2 x509-classic identity');
});

test('SimpleJWT\'s default, Google Tink key templates, Azure Key Vault algorithms, WordPress wp_hash', () => {
  py(L('SIMPLE_JWT = {"ACCESS_TOKEN_LIFETIME": 5}', 'OTHER = {"ALGORITHM": "x"}'), '1 jwt-hs identity');
  py('SIMPLE_JWT = {"ALGORITHM": "RS256"}', '1 jwt-rs identity');
  py(L('from tink import aead, mac, signature, hybrid', 'a = aead.aead_key_templates.AES256_GCM', 'b = aead.aead_key_templates.AES128_CTR_HMAC_SHA256', 'c = mac.mac_key_templates.HMAC_SHA256_256BITTAG',
    'd = signature.signature_key_templates.ECDSA_P256', 'e = hybrid.hybrid_key_templates.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM', 'f = aead.aead_key_templates.XCHACHA20_POLY1305', 'g = signature.signature_key_templates.RSA_SSA_PSS_3072_SHA256_F4', 'h = aead.aead_key_templates.KMS_ENVELOPE'),
  '2 aes-256 confidentiality, 3 aes-128 confidentiality, 4 hmac-sha256 integrity, 5 p-256 identity, 6 x25519 confidentiality, 7 chacha20-poly1305 confidentiality, 8 rsa-pss identity');
  py(L('from azure.keyvault.keys import KeyClient, KeyCurveName', 'from azure.keyvault.keys.crypto import SignatureAlgorithm, EncryptionAlgorithm', 'k = client.create_rsa_key("k", size=2048)', 'e = client.create_ec_key("e", curve=KeyCurveName.p_384)',
    's = crypto.sign(SignatureAlgorithm.rs256, d)', 't = crypto.sign(SignatureAlgorithm.es256, d)', 'w = crypto.encrypt(EncryptionAlgorithm.rsa_oaep_256, p)', 'x = crypto.encrypt(EncryptionAlgorithm.a256_gcm, p)', 'y = SignatureAlgorithm.unknown', 'z = client.create_ec_key("z")'),
  '3 rsa identity, 4 p-384 identity, 5 rsa-pkcs1 identity, 6 p-256 identity, 7 rsa-oaep confidentiality, 8 aes-256 confidentiality, 10 ecdsa identity');
  py('s = crypto.sign(SignatureAlgorithm.rs256, d)\nk = client.create_rsa_key("k")', '');
  php(L('$a = wp_hash($data);', "$b = wp_hash($data, 'nonce', 'sha256');", '$c = $obj->wp_hash($data);'), '2 hmac-md5 integrity, 3 hmac-sha256 integrity');
});

test('a key under keys/ is a private key whatever holds it; a post-quantum word in a label module is not an import of one', () => {
  py(L('K = open("keys/es256.pem").read()', 'S = open("config/secrets/jwt.der", "rb").read()', 'T = open("templates/es256.pem").read()'), '1 private-key-file confidentiality, 2 private-key-file confidentiality');
  py(L('from app.ui.labels import MLKEM_LABEL', 'from app.copy import kyber_help_text', 'from app.crypto.mlkem import encapsulate'), '3 ml-kem confidentiality');
});

test('a hashlib alias handed on uncalled, where nothing sets the attribute that carries it', () => {
  py(L('import hmac', 'import hashlib as hl', 'SPECS = [Spec("x", hl.sha384)]', 'def sig(spec, m):', '    return hmac.new(k, m, spec.hash)'), '5 hmac-sha384 integrity');
});

// ── round 3, practice corpus: key sizes through constants, key files by their whole path, ERB views ──────────────────
const PAD = (n) => Array.from({ length: n }, (_, k) => `log.debug("step ${k} of the request handler, nothing to see here")`).join('\n');

test('AES key sizes held in constants for every key maker; a file that makes its keys at one size gives it to its AES uses', () => {
  const AE = 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESCCM, AESSIV\nimport os, secrets\n';
  // generate_key with its bit length in a module constant, by name or by position; the cipher far away, given a parameter
  py(AE + L('TOKEN_BITS = 256', 'def new_device_key():', '    return AESGCM.generate_key(bit_length=TOKEN_BITS)', PAD(8), 'def seal(key, data):', '    return AESGCM(key).encrypt(os.urandom(12), data, None)'),
    '5 aes-256 confidentiality, 15 aes-256 confidentiality');
  py(AE + L('class Box:', '    BITS = 128', '    def make(self):', '        return AESCCM.generate_key(self.BITS)', PAD(8), 'def open_box(k, blob):', '    return AESCCM(k, tag_length=8).decrypt(blob[:13], blob[13:], None)'),
    '6 aes-128 confidentiality, 16 aes-128 confidentiality');
  // AES-SIV keys are two keys: 512 bits make AES-256
  py(AE + L('SIV_BITS = 512', 'k = AESSIV.generate_key(bit_length=SIV_BITS)', PAD(8), 'def wrap(key, d):', '    return AESSIV(key).encrypt(d, None)'), '4 aes-256 confidentiality, 14 aes-256 confidentiality');
  // random bytes of a constant's length, held by a name or made by a function that says key, or given to a cipher
  py(AE + L('DATA_KEY_BYTES = 32', 'def new_data_key() -> bytes:', '    return secrets.token_bytes(DATA_KEY_BYTES)', PAD(8), 'def enc(dek, pt):', '    nonce = secrets.token_bytes(12)', '    return nonce + AESGCM(dek).encrypt(nonce, pt, None)'),
    '16 aes-256 confidentiality');
  py(L('from Crypto.Cipher import AES', 'class Vault:', '    def seal(self, d):', '        return AES.new(self._key, AES.MODE_GCM).encrypt_and_digest(d)', PAD(8), '    def rotate(self):', '        self._key = get_random_bytes(KEY_LEN)', 'KEY_LEN = 24'),
    '4 aes-192 confidentiality');
  py(L('from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes', 'def enc(k, iv, d):', '    return Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor()', PAD(8), 'master_key: bytes = os.urandom(16)', 'iv = os.urandom(16)'),
    '3 aes-128 confidentiality');
  // a derived key's length and a length check, each given by a constant
  py(AE + L('KEY_LEN = 32', 'kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN, salt=s, iterations=600000)', 'key = kdf.derive(pw)', 'box = AESGCM(key)'), '6 aes-256 confidentiality');
  py(AE + L('KEY_LEN = 16', 'def box(key):', '    if len(key) != KEY_LEN:', '        raise ValueError("bad key")', '    return AESGCM(key)'), '7 aes-128 confidentiality');
  // never a size that is not a key's: two sizes made, a secret or a nonce, a constant that is no AES size, names in text
  py(AE + L('a = AESGCM.generate_key(bit_length=128)', 'b = AESGCM.generate_key(bit_length=KEY_BITS)', 'KEY_BITS = 256', PAD(8), 'box = AESGCM(key)'), '3 aes-128 confidentiality, 4 aes-256 confidentiality, 14 aes-unknown confidentiality');
  py(AE + L('SECRET_KEY = os.urandom(24)', 'api_key = secrets.token_bytes(32)', 'salt = os.urandom(16)', 'session_key = os.urandom(32)', 'BITS = 100', 'c = AESGCM.generate_key(bit_length=BITS)', PAD(8), 'box = AESGCM(key)'),
    '8 aes-unknown confidentiality, 17 aes-unknown confidentiality');
  py(AE + L('TOKEN_BITS = 256', '# AESGCM.generate_key(bit_length=TOKEN_BITS)', 'HELP = "AESGCM.generate_key(bit_length=TOKEN_BITS)"', 'key = load()', PAD(8), 'box = AESGCM(key)'), '15 aes-unknown confidentiality');
  py('KEY_BYTES = 32\nkey = os.urandom(KEY_BYTES)\nsession_key = secrets.token_bytes(KEY_BYTES)', '');
  py('from mylib import AESGCM\nTOKEN_BITS = 256\nk = AESGCM.generate_key(bit_length=TOKEN_BITS)', '');
  assert.deepEqual(vias('a.py', AE + 'TOKEN_BITS = 256\nk = AESGCM.generate_key(bit_length=TOKEN_BITS)'), ['AESGCM 256']);
});

test('a private key read from a path inside the repository, the path read whole: joined onto a constant or the file\'s own folder, or loaded by a private key loader', () => {
  const PK = '1 private-key-file confidentiality';
  // pathlib: a folder constant from Path(__file__), a chain of parts, a chained joinpath, an f-string of the constant
  py(L('from pathlib import Path', 'KEYS = Path(__file__).parent / "keys"', 'def admin_token():', '    key = (KEYS / "ed_admin.pem").read_bytes()', '    return jwt.encode(c, key, algorithm="EdDSA")', 'def legacy():', '    return (KEYS / "rsa_legacy.pem").read_bytes()'),
    '4 private-key-file confidentiality, 5 jwt-eddsa identity, 7 private-key-file confidentiality');
  py(L('BASE_DIR = Path(__file__).resolve().parent.parent', 'SIGNER_PEM = BASE_DIR / "keys" / "signer.pem"', 'a = Path(__file__).parent.joinpath("keys", "site.pem").read_bytes()', 'b = open(f"{KEY_DIR}/site.pem", "rb")', 'c = open(KEY_DIR + "/site.pem")', 'KEY_DIR = "config/keys"'),
    '2 private-key-file confidentiality, 3 private-key-file confidentiality, 4 private-key-file confidentiality, 5 private-key-file confidentiality');
  // os.path.join onto the file's folder, through a folder constant that is itself a join, with os.sep between parts
  py(L('import os', 'BASE_DIR = os.path.dirname(os.path.abspath(__file__))', 'KEY_DIR = os.path.join(os.path.dirname(__file__), "keys")', 'a = open(os.path.join(BASE_DIR, "keys", "x.pem"), "rb").read()', 'b = open(os.path.join(KEY_DIR, "site.pem"), "rb")', 'c = open(BASE_DIR + os.sep + "keys" + os.sep + "y.pem")'),
    '4 private-key-file confidentiality, 5 private-key-file confidentiality, 6 private-key-file confidentiality');
  // a .pem a private key loader is handed, and load_cert_chain's key file (by name or by position); a key file setting
  py(L('from cryptography.hazmat.primitives import serialization', 'k = serialization.load_pem_private_key(open("certs/server.pem", "rb").read(), password=None)', 'j = load_der_private_key(Path("deploy/tls.der").read_bytes(), None)'),
    '2 private-key-file confidentiality, 2 unknown identity, 3 private-key-file confidentiality, 3 unknown identity');
  py(L('import paramiko', 'k = paramiko.RSAKey.from_private_key_file("deploy/bastion.pem")'), '2 private-key-file confidentiality, 2 ssh-rsa identity');
  py(L('import ssl', 'ctx.load_cert_chain(certfile="tls/server.crt", keyfile="tls/server.pem")', 'ctx.load_cert_chain("tls/server.crt", "tls/server.pem")', 'ctx.load_cert_chain("tls/site.pem")', 'r = requests.get(u, verify="tls/server.pem")'),
    '2 private-key-file confidentiality, 2 x509-classic identity, 3 private-key-file confidentiality, 3 x509-classic identity, 4 x509-classic identity');
  py(L('SSL_KEYFILE = "certs/site.pem"', 'TLS_KEY_PATH = "certs/tls.pem"', 'DATABASES = {"default": {"OPTIONS": {"sslkey": "certs/client.pem", "sslcert": "certs/client-crt.pem"}}}', 'JWT_PUBLIC_KEY_PATH = "certs/jwt.pem"', 'k = open("/".join(["keys", "server.key"]))'),
    PK + ', 2 private-key-file confidentiality, 3 private-key-file confidentiality, 5 private-key-file confidentiality');
  // Ruby: Rails.root.join, File.join onto __dir__, a folder constant joined again, an interpolated constant, a TLS key setting
  rb(L('a = OpenSSL::PKey.read(File.read(Rails.root.join("config", "keys", "site.pem")))', 'b = File.read(File.join(__dir__, "keys", "site.pem"))', 'KEY_DIR = Rails.root.join("config", "keys")', 'c = File.read(KEY_DIR.join("site.pem"))', 'd = File.read("#{DIR}/site.pem")', 'DIR = "config/keys"'),
    PK + ', 1 unknown identity, 2 private-key-file confidentiality, 4 private-key-file confidentiality, 5 private-key-file confidentiality');
  rb(L('ssl_bind "0.0.0.0", "9292", {', '  ssl_key: "config/ssl/server.pem",', '  cert: "config/ssl/server.crt",', '}'), '2 private-key-file confidentiality, 3 x509-classic identity');
  // PHP: openssl_pkey_get_private given the file, define() and class constants of the folder, DIRECTORY_SEPARATOR, file://,
  // a folder from a call the file does not explain
  php(L('$a = openssl_pkey_get_private(file_get_contents(__DIR__ . \'/../config/site.pem\'));', 'define(\'KEY_DIR\', __DIR__ . \'/keys\');', '$b = file_get_contents(KEY_DIR . \'/site.pem\');',
    '$c = file_get_contents(__DIR__ . DIRECTORY_SEPARATOR . \'keys\' . DIRECTORY_SEPARATOR . \'site.pem\');', 'class S { const DIR = __DIR__ . \'/keys\'; function k() { return file_get_contents(self::DIR . \'/s.pem\'); } }', '$e = openssl_pkey_get_private(\'file://\' . __DIR__ . \'/site.pem\');',
    '$f = file_get_contents($this->config->get(\'dir\') . \'/keys/site.pem\');'),
    '2 private-key-file confidentiality, 2 unknown identity, 4 private-key-file confidentiality, 5 private-key-file confidentiality, 6 private-key-file confidentiality, 7 private-key-file confidentiality, 7 unknown identity, 8 private-key-file confidentiality');
  // a bare key says nothing: an object store's Key=, a variable named key, a dict's key
  py(L('s3.put_object(Bucket=b, Key="certs/server.pem", Body=pem)', 'key = open("certs/server.pem").read()', 'm = {"key": "certs/server.pem"}'), '');
});

test('a key path outside the repository, or one only named, is not a private key in it', () => {
  // a home, the environment, a system folder, a temporary folder; joined or loaded, still outside
  py(L('import os', 'from cryptography.hazmat.primitives import serialization', 'a = serialization.load_pem_private_key((Path.home() / ".ssh" / "deploy.pem").read_bytes(), None)', 'b = open(os.path.join(os.environ["KEY_DIR"], "server.key"))',
    'c = open(Path(os.getenv("CERT_DIR", "/etc/ssl")) / "server.key")', 'd = open(Path("/etc/ssl/private") / "server.key")', 'e = open(os.path.join("/etc/ssl/private", "server.key"))', 'def t(tmp_path):', '    (tmp_path / "server.key").write_bytes(pem)'),
    '3 unknown identity');
  rb(L('a = File.read(File.join(ENV.fetch("KEY_DIR"), "site.key"))', 'b = File.read(File.join(Dir.home, ".ssh", "site.key"))'), '');
  php(L('$a = file_get_contents(getenv(\'KEY_DIR\') . \'/site.key\');', '$b = file_get_contents(sys_get_temp_dir() . \'/site.key\');'), '');
  // a secret manager, a log line, a print, a comment, a string, a label, a public key, a folder that is not for keys
  py(L('KEYS = Path(__file__).parent / "keys"', 'CERTS = Path(__file__).parent / "certs"', 'DATA = Path(__file__).parent / "fixtures"', 's = client.secrets.kv.read_secret_version(path="keys/site.pem")', 'log.info("key at %s", os.path.join(BASE_DIR, "keys", "x.pem"))',
    'print(KEYS / "ed_admin.pem")', '# key = (KEYS / "ed_admin.pem").read_bytes()', 'HELP = f"put the key in {KEYS / \'ed_admin.pem\'}"', 'LABEL_KEY = KEYS / "ed_admin.pem"', 'p = (KEYS / "ed_admin.pub").read_bytes()', 'c = (CERTS / "server.pem").read_bytes()', 'u = (DATA / "users.json").read_text()', 'v = shutil.copy(src, "tls/site.pem")'),
    '');
});

test('an ERB view: the Ruby inside its tags is read, the page around them, its comments and its strings are not', () => {
  const erb = (text, want) => eq('app/views/webhooks/_signature.html.erb', text, want);
  erb(L('<%# Shows the signature the partner should expect %>', '<div class="sig">', '  <label for="sig-<%= d.id %>">Expected signature</label>', '  <code><%= OpenSSL::HMAC.hexdigest("SHA256", Rails.application.credentials.webhook_secret, d.payload) %></code>', '</div>'),
    '4 hmac-sha256 integrity');
  erb(L('<% sig = OpenSSL::HMAC.hexdigest(\'SHA1\', k, d) -%>', '<%- digest = OpenSSL::Digest::SHA256.hexdigest(body) -%>', '<%', '  mac = OpenSSL::HMAC.digest(', '    "SHA512", key, data)', '%>', '<p><%= OpenSSL::HMAC.hexdigest "SHA384", key, data %> <b>x</b></p>', '<a href="#top"><%= link_to "#top", OpenSSL::HMAC.hexdigest("SHA256", k, d) %></a>'),
    '1 hmac-sha1 integrity, 2 sha-256 integrity, 4 hmac-sha512 integrity, 7 hmac-sha384 integrity, 8 hmac-sha256 integrity');
  eq('x.erb', '<%= Digest::MD5.hexdigest(x) %>', '1 md5 integrity');
  erb(L('<p>OpenSSL::HMAC.hexdigest("SHA1", k, d)</p>', '<%# OpenSSL::HMAC.hexdigest("SHA1", k, d) %>', '<%#', '  OpenSSL::HMAC.hexdigest("SHA1", k, d)', '%>', '<% # OpenSSL::HMAC.hexdigest("SHA1", k, d) %>', '<%= "OpenSSL::HMAC.hexdigest(\'SHA1\', k, d)" %>',
    '<%% OpenSSL::HMAC.hexdigest("SHA1", k, d) %>', '<!-- <%= OpenSSL::HMAC.hexdigest("SHA1", k, d) %> -->', '<label>Digest::MD5</label>', '<% x = 1 %>Digest::SHA1.hexdigest(y)'), '');
  // the same text read as Ruby is Ruby throughout; as a page that is not ERB, it is not read at all
  const both = 'OpenSSL::HMAC.hexdigest("SHA1", k, d)\n<%= OpenSSL::HMAC.hexdigest("SHA256", k, d) %>';
  eq('lib/sig.rb', both, '1 hmac-sha1 integrity, 2 hmac-sha256 integrity');
  eq('app/views/sig.html.erb', both, '2 hmac-sha256 integrity');
  eq('app/views/sig.html', both, '');
  eq('lib/sig.rb', both, '1 hmac-sha1 integrity, 2 hmac-sha256 integrity');
});
