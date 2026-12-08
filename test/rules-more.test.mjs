// The "more" rules: Perl, Lua and OpenResty, Elixir, Erlang, Haskell and Dart, and their manifests. Each rule: a
// realistic file that uses it, the same names where they are not a use (comments, POD, heredocs, long strings, doc
// strings, log lines, labels, ban lists, variable names, files without the library), and every edge the code tests.
// These are the author's fixtures; the blind corpus is scored only in the sealed run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scanWith, kindOf, readAs } from '../src/reader.mjs';
import MOD from '../src/rules-more.mjs';
import * as NS from '../src/rules-more.mjs';

// "line primitive axis" for each hit, in order, with this module alone
const hits = (path, text) => scanWith([MOD], path, text).map((h) => h.line + ' ' + h.primitive + ' ' + h.axis);
const vias = (path, text) => scanWith([MOD], path, text).map((h) => h.via);
const L = (...ls) => ls.join('\n');
const eq = (path, text, want) => assert.deepEqual(hits(path, text), want, path);
const none = (path, text) => eq(path, text, []);

test('shape: the name, the exports, and rules that are global and never match nothing', () => {
  assert.equal(MOD.NAME, 'more');
  assert.equal(NS.NAME, 'more');
  assert.equal(NS.default, MOD);
  assert.ok(Object.isFrozen(MOD));
  assert.deepEqual(Object.keys(MOD).sort(), ['NAME', 'RULES', 'applies']);
  assert.ok(MOD.RULES.length > 100);
  for (const [re, fn] of MOD.RULES) {
    assert.ok(re instanceof RegExp && re.flags.includes('g'), String(re));
    assert.equal(typeof fn, 'function');
    re.lastIndex = 0;
    assert.equal(re.exec(''), null, 'matches the empty string: ' + re);
  }
});

test('applies: each language and manifest, read as the kind the reader gives it, and nothing else', () => {
  const yes = ['lib/App/Signer.pm', 'bin/rotate.pl', 't/01-sign.t', 'cpanfile', 'Makefile.PL', 'lua/auth.lua', 'app-1.0-1.rockspec',
    'lib/vault.ex', 'config/runtime.exs', 'mix.exs', 'src/edge.erl', 'include/keys.hrl', 'bin/tool.escript', 'rebar.config', 'config/sys.config',
    'src/gate.app.src', 'src/Crypto/Store.hs', 'svc.cabal', 'package.yaml', 'lib/main.dart', 'pubspec.yaml', 'C:\\repo\\LIB\\MAIN.DART',
    'config/prod.exs.example', 'nginx/lua/jwt.lua.j2'];
  for (const p of yes) assert.equal(MOD.applies(kindOf(p), readAs(p)), true, p);
  const no = ['app.js', 'x.py', 'run.sh', 'main.go', 'a.rb', 'config.yaml', 'pubspec.lock', 'mix.lock', 'README.md', '.env', 'key.pem',
    'index.html', 'Cargo.toml', 'stack.yaml', 'a.ml', 'build.gradle', 'a.lhs', 'pubspec.yml'];
  for (const p of no) assert.equal(MOD.applies(kindOf(p), readAs(p)), false, p);
  assert.equal(MOD.applies('js', 'a.pl'), false, 'a Perl name read as another kind');
  assert.equal(MOD.applies('hash', 'a.dart'), false);
  assert.equal(MOD.applies('dash', 'a.erl'), false);
  assert.equal(MOD.applies('pct', 'a.hs'), false);
  assert.equal(MOD.applies('hash', null), false);
  assert.equal(MOD.applies(undefined, 'x.zzz'), false);
  assert.equal(MOD.applies(undefined, 7), false);
  assert.equal(NS.langOf('Sys.Config'), 'erlang');
  assert.equal(NS.langOf('deep/MIX.EXS'), 'mix');
  assert.equal(NS.langOf(''), '');
});

test('hostile input: arrays, never a throw; a 2 MB file read whole; its own source shows nothing', () => {
  for (const bad of [null, undefined, 7, NaN, {}, [], true]) {
    assert.deepEqual(scanWith([MOD], 'a.pl', bad), []);
    assert.deepEqual(scanWith([MOD], bad, 'my $x = md5_hex($y);'), []);
  }
  const odd = ['', 'x', '\u0000\uffff', '((((', '))))', '"\\', "'", '"""', "'''", '[[', '<<EOF', '=pod', '{', '}', '[', ']', ':crypto.hash(', 'crypto:mac(', '$', '?', '@', '\\\\'];
  const paths = ['a.pl', 'a.lua', 'a.ex', 'mix.exs', 'a.erl', 'a.hs', 'a.dart', 'cpanfile', 'a.rockspec', 'rebar.config', 'a.app.src', 'a.cabal', 'package.yaml', 'pubspec.yaml'];
  for (const [re, fn] of MOD.RULES) {
    for (const t of odd) for (const p of paths) { re.lastIndex = 0; const m = re.exec(t); if (m) assert.ok(Array.isArray(fn(m, t, m.index, p))); }
  }
  const binary = Array.from({ length: 5000 }, (_, i) => String.fromCharCode(i % 256)).join('');
  for (const p of paths) assert.ok(Array.isArray(scanWith([MOD], p, binary)), p);
  const filler = L('my $x = $y + 1;', 'print "value $x\\n";', 'local z = a .. b', '');
  const big = filler.repeat(Math.floor((2 * 1024 * 1024 - 200) / filler.length)) + L('use Digest::MD5 qw(md5_hex);', 'my $s = md5_hex($d);');
  const t0 = Date.now(), got = hits('big.pl', big);
  assert.ok(Date.now() - t0 < 20000, 'a 2 MB file is read in under 20 seconds');
  assert.ok(got.some((x) => /md5 integrity$/.test(x)), 'the use at the end of a 2 MB file is found');
  for (const p of ['big.lua', 'big.ex', 'big.erl', 'big.hs', 'big.dart']) assert.ok(Array.isArray(scanWith([MOD], p, big)));
  const unclosed = '"'.repeat(3) + 'x'.repeat(100000) + "<<EOF\n" + '[['.repeat(1000) + '=pod\n'.repeat(1000);
  for (const p of paths) assert.ok(Array.isArray(scanWith([MOD], p, unclosed)), p);
  const own = readFileSync(new URL('../src/rules-more.mjs', import.meta.url), 'utf8');
  assert.deepEqual(scanWith([MOD], 'src/rules-more.mjs', own), []);
});

test('names: hashes, HMACs, PBKDF2, ciphers, curves, JOSE algorithms, packages', () => {
  const H = [['sha256', 'sha-256'], ['SHA-1', 'sha1'], ['sha', 'sha1'], [':md5', 'md5'], ['SHA224', 'sha-256'], ['sha384', 'sha-384'], ['SHA512_256', 'sha-512'], ['sha512', 'sha-512'],
    ['SHA3_256', 'sha3'], ['shake128', 'sha3'], ['Blake2b_256', 'blake2'], ['blake2s', 'blake2'], ['BLAKE3', 'blake3'], ['hmac.ALGOS.SHA256', 'sha-256'], ['Keccak_256', undefined], ['ripemd160', undefined], ['', undefined]];
  for (const [x, p] of H) assert.equal(NS.hashOf(x), p, x);
  const M = [['sha', 'hmac-sha1'], ['SHA-1', 'hmac-sha1'], ['md5', 'hmac-md5'], ['sha224', 'hmac-sha256'], ['SHA256', 'hmac-sha256'], ['sha384', 'hmac-sha384'], ['sha512', 'hmac-sha512'], ['HMACSHA2', 'hmac-sha256'], ['ripemd', undefined]];
  for (const [x, p] of M) assert.equal(NS.hmacOf(x), p, x);
  const P = [['', 'pbkdf2-sha1'], ['sha', 'pbkdf2-sha1'], ['SHA-1', 'pbkdf2-sha1'], ['md5', 'pbkdf2-sha1'], ['HMACSHA1', 'pbkdf2-sha1'], ['sha256', 'pbkdf2-sha256'], ['HMACSHA2', 'pbkdf2-sha256'], ['SHA3-256', 'pbkdf2-sha256'], ['whirlpool', 'unknown']];
  for (const [x, p] of P) assert.equal(NS.pbk(x), p, x);
  const K = [['aes_256_gcm', 'aes-256'], ['aes-128-cbc', 'aes-128'], ['AES/CBC/PKCS7', 'aes-unknown'], ['aes_cbc256', 'aes-256'], ['aes_192_ctr', 'aes-192'], ['Rijndael', 'aes-unknown'], ['des_ede3_cbc', '3des'], ['DES_EDE3', '3des'],
    ['des3_cbc', '3des'], ['TripleDES', '3des'], ['DESede', '3des'], ['des_cbc', 'des'], ['DES', 'des'], ['rc4', 'rc4'], ['arcfour', 'rc4'], ['chacha20_poly1305', 'chacha20-poly1305'], ['xchacha20', 'chacha20-poly1305'], ['Blowfish', undefined], ['', undefined]];
  for (const [x, p] of K) assert.equal(NS.cipherName(x), p, x);
  const E = [['prime256v1', 'p-256'], [':secp256r1', 'p-256'], ['SEC_p256r1', 'p-256'], ['Curve_P256R1', 'p-256'], ['P-384', 'p-384'], ['nistp521', 'p-521'], ['secp256k1', 'secp256k1'], ['ECCurve_secp256k1', 'secp256k1'],
    ['x25519', 'x25519'], ['Curve25519', 'x25519'], ['Curve_X448', 'x448'], ['Curve_Edwards25519', 'ed25519'], ['ED448', 'ed448'], ['brainpoolP256r1', undefined]];
  for (const [x, p] of E) assert.equal(NS.curveOf(x), p, x);
  const J = [['HS256', ['jwt-hs']], ['RS512', ['jwt-rs']], ['ES256K', ['jwt-es']], ['PS384', ['jwt-ps']], ['EdDSA', ['jwt-eddsa']], ['Ed25519', ['jwt-eddsa']], ['RSA-OAEP-256', ['rsa-oaep']], ['RSA1_5', ['rsa-pkcs1']],
    ['ECDH-ES+A128KW', ['ecdh']], ['PBES2-HS256+A128KW', ['pbkdf2-sha256']], ['A256GCM', ['aes-256']], ['A128CBC-HS256', ['aes-128', 'hmac-sha256']], ['dir', []], ['none', []]];
  for (const [x, p] of J) assert.deepEqual(NS.jose(x), p, x);
  assert.equal(NS.norm(' Crypt::OpenSSL::RSA '), 'crypt-openssl-rsa');
  assert.equal(NS.norm('bcrypt_elixir'), 'bcrypt-elixir');
  assert.equal(NS.dep('Crypt::Eksblowfish::Bcrypt'), 'bcrypt');
  assert.equal(NS.dep('dargon2_flutter'), 'argon2');
  assert.equal(NS.dep('constructor'), undefined, 'an inherited name is not a package');
  assert.equal(NS.dep('Digest::SHA'), undefined, 'a general library is not a use');
  assert.equal(NS.axisOf('hmac-sha1'), 'integrity');
  assert.equal(NS.axisOf('pbkdf2-sha1'), 'confidentiality');
  assert.equal(NS.axisOf('ecdsa'), 'identity');
});

test('reading helpers: arguments, lists, blocks, values, docs and strings, YAML parents, key paths', () => {
  assert.equal(NS.args('a(b)c) d', 0), 'a(b)c');
  assert.equal(NS.args('[x, (y)], z]', 0), '[x, (y)], z');
  assert.equal(NS.args('no close', 0), 'no close');
  assert.equal(NS.args('x'.repeat(3000), 0).length, 2000);
  assert.deepEqual(NS.split('a, "b,c", [d, e], f(g, h), {i, j}'), ['a', '"b,c"', '[d, e]', 'f(g, h)', '{i, j}']);
  assert.deepEqual(NS.split(''), ['']);
  assert.deepEqual(NS.split("'x,y', 2"), ["'x,y'", '2']);
  assert.equal(NS.block('x [a, (b), c] y', 4), 'a, (b), c');
  assert.equal(NS.block('x [a, (b), c] y', 7), 'b');
  assert.equal(NS.block('top x', 3), 'top x');
  assert.equal(NS.block('[' + 'y'.repeat(3100) + ' z]', 3050).length, 3000 + 54, 'an opener further back than 3000 characters is not read');
  assert.equal(NS.block(L('a = [1]', 'store: x, y', 'z'), 15), 'store: x, y', 'no bracket: the line');
  const ex = L('@alg :sha256', 'defp digest_type, do: :sha512', 'alg2 = :md5', 'def go(x, kind \\\\ :sha384), do: x', 'opts = [digest: :sha]', 'def a, do: Application.get_env(:app, :hash, :sha224)');
  assert.equal(NS.val(ex, 'elixir', '@alg'), 'sha256');
  assert.equal(NS.val(ex, 'elixir', 'digest_type()'), 'sha512');
  assert.equal(NS.val(ex, 'elixir', 'alg2'), 'md5');
  assert.equal(NS.val(ex, 'elixir', 'kind'), 'sha384');
  assert.equal(NS.val(ex, 'elixir', 'opts[:digest]'), 'sha');
  assert.equal(NS.val(ex, 'elixir', 'Application.get_env(:app, :hash, :sha224)'), 'sha224');
  assert.equal(NS.val(ex, 'elixir', ':"tlsv1.2"'), 'tlsv1.2');
  assert.equal(NS.val(ex, 'elixir', 'unbound'), 'unbound');
  assert.equal(NS.val(ex, 'elixir', '"a(b"'), 'a(b');
  assert.equal(NS.val(ex, 'elixir', undefined), '');
  const erl = L('-define(DIGEST, sha256).', 'Alg = md5,', 'mode() -> aes_256_gcm.');
  assert.equal(NS.val(erl, 'erlang', '?DIGEST'), 'sha256');
  assert.equal(NS.val(erl, 'erlang', 'Alg'), 'md5');
  assert.equal(NS.val(erl, 'erlang', 'mode()'), 'aes_256_gcm');
  assert.equal(NS.val(erl, 'erlang', 'sha'), 'sha');
  assert.equal(NS.val(erl, 'erlang', '<<"RS256">>'), 'RS256');
  assert.equal(NS.val(erl, 'erlang', "'tlsv1.3'"), 'tlsv1.3');
  const pl = L("use constant HASH => 'sha1';", "my $alg = 256;", "my %cfg = (cipher => 'Crypt::DES');", "Readonly my $ONE => $TWO;", "Readonly my $TWO => $THREE;", "Readonly my $THREE => 'x';");
  assert.equal(NS.val(pl, 'perl', 'HASH'), 'sha1');
  assert.equal(NS.val(pl, 'perl', '$alg'), '256');
  assert.equal(NS.val(pl, 'perl', '$cfg{cipher}'), 'Crypt::DES');
  assert.equal(NS.val(pl, 'perl', '$ONE'), 'x', 'three steps of bindings are read');
  const chain = L('a = b', 'b = c', 'c = d', 'd = "sha1"');
  assert.equal(NS.val(chain, 'lua', 'a'), 'd', 'a fourth step is not read');
  assert.equal(NS.val(L('local x = "md5"'), 'lua', 'x'), 'md5');
  assert.equal(NS.val('final k = 3;', 'dart', 'k'), '3');
  // docs and strings are blanked; code and opening quotes are kept
  const perl = L('my $a = 1;', '=pod', 'md5_hex($x)', '=cut', 'print "sha1_hex($y)";', 'my $h = <<"EOT";', 'Digest::MD5->new', 'EOT', 'done();', '__END__', 'tail');
  const c = NS.code(perl, 'perl');
  assert.equal(c.length, perl.length);
  assert.ok(!/md5_hex|sha1_hex|Digest::MD5|tail/.test(c));
  assert.ok(/done\(\);/.test(c) && /print "/.test(c));
  assert.equal(NS.live(perl, perl.indexOf('done'), 'perl'), true);
  assert.equal(NS.live(perl, perl.indexOf('sha1_hex'), 'perl'), false);
  assert.equal(NS.live(perl, perl.indexOf('"sha1'), 'perl'), true, 'the opening quote is code');
  assert.ok(!/inner/.test(NS.code(L('my $h = <<~EOT;', '  inner', '  EOT', 'x();'), 'perl')));
  assert.ok(!/inner/.test(NS.code(L("my $h = << 'EOT';", 'inner', 'EOT'), 'perl')));
  assert.ok(!/inner|more/.test(NS.code(L('my $h = <<EOT;', 'inner', 'more'), 'perl')), 'a heredoc without its terminator runs to the end');
  assert.ok(/x\(\)/.test(NS.code(L('=head1 X', 'inner', '=cut', 'x();'), 'perl')));
  assert.ok(!/inner|x\(\)/.test(NS.code(L('=head1 X', 'inner', 'x();'), 'perl')), 'POD without =cut runs to the end');
  assert.ok(!/inner/.test(NS.code(L('@doc """', 'inner', '"""', 'x()'), 'elixir')) && /x\(\)/.test(NS.code(L('@doc """', 'inner', '"""', 'x()'), 'elixir')));
  assert.ok(!/inner/.test(NS.code(L("@doc '''", 'inner', "'''"), 'mix')));
  assert.ok(!/inner/.test(NS.code(L('@doc """', 'inner'), 'elixir')), 'an unclosed doc runs to the end');
  assert.ok(!/inner/.test(NS.code(L('-doc """', 'inner', '""".'), 'erlang')));
  assert.ok(!/inner/.test(NS.code(L('final s = """', 'inner', '""";', "final r = '''", 'inner', "''';"), 'dart')));
  const lua = L('local d = [[', 'inner', ']]', 'local e = [==[ inner ]==]', 'x()', 'local f = [=[ inner');
  assert.ok(!/inner/.test(NS.code(lua, 'lua')) && /x\(\)/.test(NS.code(lua, 'lua')));
  assert.equal(NS.code("Ch = $\", X = \"md5\"", 'erlang'), 'Ch = $", X = "    ', 'an Erlang $" is a character, not a string');
  assert.equal(NS.code("f '\"' = \"md5\"", 'haskell'), "f '\"' = \"    ", "a Haskell '\"' is a character");
  assert.equal(NS.code('x = "md5"', 'cabal'), 'x = "md5"', 'a manifest keeps its strings');
  assert.equal(NS.code(L('a = "unclosed', 'b = 1'), 'lua'), L('a = "        ', 'b = 1'), 'an unclosed string ends at its line');
  // a YAML line's parent key
  const y = L('dependencies:', '  flutter:', '    sdk: flutter', '', '  bcrypt: ^1.1.3', 'dev_dependencies:', '  x25519: any', 'deps:', '- a', 'more:', '  - name: b', '    version: 1', '  - c', 'top: 1');
  const at = (s) => y.indexOf(s) - /[ \t]*$/.exec(y.slice(0, y.indexOf(s)))[0].length;
  assert.equal(NS.parentKey(y, at('bcrypt')), 'dependencies');
  assert.equal(NS.parentKey(y, at('sdk')), 'flutter');
  assert.equal(NS.parentKey(y, at('x25519')), 'dev_dependencies');
  assert.equal(NS.parentKey(y, at('- a')), 'deps', 'a list item at the depth of its key');
  assert.equal(NS.parentKey(y, at('- c')), 'more', 'a deeper key, and an item, above an item are not its parent');
  assert.equal(NS.parentKey(y, at('top')), '');
  assert.equal(NS.parentKey(L('- x', '  - y'), 4), '', 'an item under an item has no key');
  // key paths
  for (const p of ['certs/server.key', './keys/signing.pem', 'priv/ssl/selfsigned_key.pem', 'config/jwt-private.pem', 'keys/id_ed25519', 'AuthKey_ABC.p8', 'ssl\\client.key', 'privkey.pem', 'server.key'])
    assert.equal(NS.keyPath(p), true, p);
  for (const p of ['/etc/ssl/private/server.key', '~/.ssh/id_rsa', 'C:\\keys\\a.key', 'https://x.test/a.key', '${DIR}/a.key', '$KEY_DIR/a.key', '#{dir}/a.key', '%APPDATA%/a.key', 'certs/server.crt', 'certs/cert.pem',
    'keys/public_key.pem', 'keys/pubkey.pem', 'keys/id_rsa.pub', 'api.keys', 'my key.pem', ''])
    assert.equal(NS.keyPath(p), false, p);
});

test('Perl: Digest::SHA and Digest::MD5 functions, imported or qualified, and OO digests', () => {
  eq('lib/Etag.pm', L(
    'use Digest::SHA qw(sha256_hex hmac_sha1_hex sha512_base64);',   // 1
    "use Digest::MD5 'md5_hex';",                                     // 2
    'my $a = sha256_hex($payload);',                                  // 3
    'my $b = md5_hex $body;',                                         // 4
    'my $c = hmac_sha1_hex($data, $secret);',                         // 5
    'my $d = Digest::SHA::sha1($raw);',                               // 6
    'my $e = Digest::SHA->new(256)->add($x)->hexdigest;',             // 7
    'my $f = Digest::SHA->new;',                                      // 8
    "my $g = Digest::SHA->new('sha384');",                            // 9
    'my $h = Digest::MD5->new;',                                      // 10
    'my $i = new Digest::SHA1;',                                      // 11
    "my $j = Digest->new('SHA-512');",                                // 12
    'my $k = Crypt::Digest::SHA256->new;',                            // 13
    "my $l = Crypt::Digest->new('SHA1');",                            // 14
    "my $m = Digest::SHA->new('whirl');",                             // 15
    'my $n = sha512_base64(@parts);',                                 // 16
    'my $o = Digest::SHA3->new;',                                     // 17
    'my $p = new Digest::MD5();',                                     // 18
    "my $q = Digest->new('Bogus');",                                  // 19
  ), ['1 hmac-sha1 integrity', '1 sha-256 integrity', '1 sha-512 integrity', '2 md5 integrity', '3 sha-256 integrity', '4 md5 integrity', '5 hmac-sha1 integrity',
    '6 sha1 integrity', '7 sha-256 integrity', '8 sha1 integrity', '9 sha-384 integrity', '10 md5 integrity', '11 sha1 integrity', '12 sha-512 integrity', '13 sha-256 integrity',
    '14 sha1 integrity', '15 unknown integrity', '16 sha-512 integrity', '17 sha3 integrity', '18 md5 integrity', '19 unknown integrity']);
  // bare function names need the module; a sub of that name, a hash key, a string, POD and a heredoc are not calls
  none('lib/Own.pm', L('sub md5_hex { return reverse shift }', 'my $x = md5_hex($y);', 'my %h = (sha1 => 1);'));
  none('lib/Doc.pm', L('use Digest::SHA;', 'sub sha1_hex ($) { 1 }', 'print "call sha256_hex($x) here";', 'my %h = (sha1_hex => 2);', '=pod', 'sha1_hex($x)', '=cut', 'my $t = <<EOT;', 'md5_hex($x)', 'EOT', 'my $sha1_hex = 1;'));
  eq('lib/Mojo.pm', L('use Mojo::Util qw(md5_sum hmac_sha1_sum);', 'my $s = md5_sum($b);', 'my $h = hmac_sha1_sum $m, $k;', 'my $v = Mojo::Util::sha1_bytes($x);'),
    ['1 hmac-sha1 integrity', '1 md5 integrity', '2 md5 integrity', '3 hmac-sha1 integrity', '4 sha1 integrity']);
  eq('lib/Const.pm', L('use Digest::SHA;', "use constant ALG => 'sha512';", 'my $d = Digest::SHA->new(ALG);'), ['3 sha-512 integrity']);
});

test('Perl: HMAC objects and functions', () => {
  eq('lib/Mac.pm', L(
    'use Digest::HMAC_SHA1;',                                         // 1
    'my $a = Digest::HMAC_SHA1->new($key);',                          // 2
    'my $b = Digest::HMAC_MD5->new($key);',                           // 3
    "my $c = Digest::HMAC->new($key, 'Digest::SHA256');",             // 4
    "my $d = Crypt::Mac::HMAC->new('SHA512', $key);",                 // 5
    "my $e = Digest::HMAC->new($key, 'Digest::Whirlpool');",          // 6
  ), ['1 hmac-sha1 integrity', '2 hmac-sha1 integrity', '3 hmac-md5 integrity', '4 hmac-sha256 integrity', '5 hmac-sha512 integrity', '6 unknown integrity']);
  eq('lib/Hm.pm', L('use Crypt::Mac::HMAC qw(hmac hmac_hex);', "my $a = hmac_hex('SHA256', $key, $data);", "my $b = hmac('MD5', $k, $d);", "my $c = hmac_b64u('Tiger', $k, $d);"),
    ['2 hmac-sha256 integrity', '3 hmac-md5 integrity', '4 unknown integrity']);
  eq('lib/Dh.pm', L('use Digest::HMAC qw(hmac hmac_hex);', 'use Digest::SHA qw(sha256);', 'my $a = hmac_hex($data, $key, \\&sha256);', 'my $b = hmac($data, $key);', 'my $c = Digest::HMAC::hmac($d, $k, \\&Digest::SHA::sha1);'),
    ['3 hmac-sha256 integrity', '4 hmac-md5 integrity', '5 hmac-sha1 integrity'], 'an imported hash used only inside an HMAC is that HMAC');
  none('lib/NoMac.pm', L('my $a = hmac($data, $key);', 'my $b = hmac_hex("x");'));
});

test('Perl: Crypt::CBC and direct ciphers', () => {
  eq('lib/Box.pm', L(
    'use Crypt::CBC;',                                                                                // 1
    "my $a = Crypt::CBC->new(-key => $pass, -cipher => 'Crypt::Rijndael', -keysize => 32, -pbkdf => 'pbkdf2');",  // 2
    "my $b = Crypt::CBC->new(-key => $k, -cipher => 'DES_EDE3');",                                   // 3
    "my $c = Crypt::CBC->new(-key => $k, -cipher => 'Crypt::OpenSSL::AES', -keysize => 16, -pbkdf => 'opensslv1');", // 4
    "my $d = Crypt::CBC->new($key, 'Crypt::DES');",                                                  // 5
    "my $e = Crypt::CBC->new(-pass => $k, -pbkdf => 'pbkdf2', -hasher => 'HMACSHA1', -keysize => 24);", // 6
    "my $f = new Crypt::CBC(-key => $k, -cipher => 'Blowfish', -pbkdf => 'opensslv2');",             // 7
    "my $g = Crypt::CBC->new(-key => $k, 'cipher' => 'Cipher::AES', -keysize => 20);",               // 8
    "my $h = Crypt::CBC->new($key);",                                                                // 9
  ), ['2 aes-256 confidentiality', '2 pbkdf2-sha256 confidentiality', '3 3des confidentiality', '4 aes-128 confidentiality', '4 md5 confidentiality', '5 des confidentiality',
    '6 aes-192 confidentiality', '6 pbkdf2-sha1 confidentiality', '7 sha-256 confidentiality', '8 aes-unknown confidentiality', '9 aes-unknown confidentiality']);
  eq('lib/Raw.pm', L(
    'use Crypt::Rijndael;',                                           // 1
    'my $key = Crypt::PRNG::random_bytes(32);',                       // 2
    'my $a = Crypt::Rijndael->new($key, Crypt::Rijndael::MODE_CBC);', // 3
    'my $b = Crypt::DES->new($k8);',                                  // 4
    'my $c = new Crypt::TripleDES;',                                  // 5
    'my $d = Crypt::RC4->new($k);',                                   // 6
    "my $e = Crypt::Mode::CBC->new('AES');",                          // 7
    "my $f = Crypt::AuthEnc::GCM->new('AES', $key, $iv);",            // 8
    "my $g = Crypt::Cipher->new('DES_EDE', $k);",                     // 9
    "my ($ct, $tag) = gcm_encrypt_authenticate('AES', $key, $iv, $aad, $pt);", // 10
    'my $h = chacha20poly1305_encrypt_authenticate($k, $n, $a, $p);', // 11
    'my $i = Crypt::AuthEnc::ChaCha20Poly1305->new($k, $n);',         // 12
    "my $j = Crypt::Cipher->new('Twofish', $k);",                     // 13
  ), ['3 aes-256 confidentiality', '4 des confidentiality', '5 3des confidentiality', '6 rc4 confidentiality', '7 aes-256 confidentiality', '8 aes-256 confidentiality',
    '9 3des confidentiality', '10 aes-256 confidentiality', '11 chacha20-poly1305 confidentiality', '12 chacha20-poly1305 confidentiality']);
  eq('lib/Rc4.pm', L('use Crypt::RC4;', 'my $x = RC4($key, $data);'), ['1 rc4 confidentiality', '2 rc4 confidentiality']);
  none('lib/NoRc4.pm', L('sub RC4 { 1 }', 'my $x = RC4($key, $data);'));
  eq('lib/Two.pm', L('my $k1 = random_bytes(16);', 'my $key2 = random_bytes(16);', 'my $key3 = random_bytes(32);', "my $c = Crypt::Mode::ECB->new('AES');"), ['4 aes-unknown confidentiality']);
});

test('Perl: RSA and the other key objects, their padding, hashes and methods', () => {
  eq('lib/Rsa.pm', L(
    'use Crypt::OpenSSL::RSA;',                                       // 1
    'my $rsa = Crypt::OpenSSL::RSA->generate_key(2048);',             // 2
    '$rsa->use_pkcs1_oaep_padding();',                                // 3
    'my $ct = $rsa->encrypt($plain);',                                // 4
    'my $signer = Crypt::OpenSSL::RSA->new_private_key($pem);',       // 5
    '$signer->use_sha1_hash;',                                        // 6
    'my $sig = $signer->sign($msg);',                                 // 7
    'my $raw = $rsa->private_encrypt($m);',                           // 8
    '$rsa->use_no_padding;',                                          // 9
    '$rsa->use_sslv23_padding;',                                      // 10
  ), ['1 rsa identity', '2 rsa identity', '3 rsa-oaep confidentiality', '4 rsa-oaep confidentiality', '5 rsa identity', '6 rsa-pkcs1 identity', '6 sha1 identity',
    '7 rsa-pkcs1 identity', '8 rsa-pkcs1 identity', '9 rsa confidentiality', '10 rsa-pkcs1 confidentiality']);
  eq('lib/Pss.pm', L('my $k = Crypt::OpenSSL::RSA->new_public_key($pub);', '$k->use_pkcs1_pss_padding;', '$k->use_sha256_hash;', '$k->verify($m, $s);', '$k->use_pkcs1_padding;', '$k->decrypt($c);'),
    ['1 rsa identity', '2 rsa-pss identity', '3 rsa-pss identity', '4 rsa-pss identity', '5 rsa-pkcs1 confidentiality', '6 rsa-pkcs1 confidentiality']);
  none('lib/NotRsa.pm', L('$x->use_pkcs1_padding;', '$x->use_sha256_hash;', '$cipher->encrypt($data);'));
  eq('lib/Pk.pm', L(
    "my $pk = Crypt::PK::RSA->new('keys/rsa_priv.pem');",            // 1
    "my $ct = $pk->encrypt($m, 'oaep', 'SHA256');",                   // 2
    "my $c1 = $pk->encrypt($m, 'v1.5');",                             // 3
    "my $c0 = $pk->decrypt($m, 'none');",                             // 4
    "my $s1 = $pk->sign_message($m, 'SHA256');",                      // 5
    "my $s2 = $pk->sign_hash($h, 'SHA1', 'v1.5');",                   // 6
    '$pk->generate_key(256, 65537);',                                 // 7
    'my $ec = Crypt::PK::ECC->new;',                                  // 8
    "$ec->generate_key('nistp384');",                                 // 9
    'my $s3 = $ec->sign_message($m);',                                // 10
    'my $ed = Crypt::PK::Ed25519->new;',                              // 11
    '$ed->generate_key;',                                             // 12
    'my $x = Crypt::PK::X25519->new->generate_key;',                  // 13
    'my $dh = Crypt::PK::DH->new;',                                   // 14
    'my $ds = Crypt::PK::DSA->new;',                                  // 15
    "my $ss = $ec->shared_secret($peer);",                            // 16
  ), ['1 private-key-file confidentiality', '1 rsa identity', '2 rsa-oaep confidentiality', '3 rsa-pkcs1 confidentiality', '4 rsa confidentiality', '5 rsa-pss identity', '6 rsa-pkcs1 identity',
    '7 rsa identity', '8 ecdsa identity', '9 p-384 confidentiality', '10 ecdsa identity', '11 ed25519 identity', '12 ed25519 identity', '13 x25519 confidentiality', '14 dh confidentiality', '15 dsa identity', '16 ecdh confidentiality']);
  eq('lib/Ecc.pm', L('my $ec = Crypt::PK::ECC->new();', "$ec->generate_key('secp256k1');", 'my $u = $ec->generate_key($curve);'), ['1 ecdsa identity', '2 secp256k1 identity', '3 ecdsa identity']);
  eq('lib/Fn.pm', L('use Crypt::PK::RSA qw(rsa_encrypt rsa_sign_message);', 'use Crypt::PK::ECC qw(ecc_sign_message ecc_shared_secret);', "my $a = rsa_encrypt($pub, $m, 'v1.5');", 'my $b = rsa_sign_message($priv, $m);',
    'my $c = ecc_sign_message($k, $m);', 'my $d = ecc_shared_secret($k, $p);', 'my $e = ed25519_sign_message($k, $m);', 'my $f = x25519_shared_secret($k, $p);', 'my $g = dsa_sign_hash($k, $h);', 'my $j = dh_shared_secret($k, $p);'),
    ['1 rsa identity', '2 ecdsa identity', '3 rsa-pkcs1 confidentiality', '4 rsa-pss identity', '5 ecdsa identity', '6 ecdh confidentiality', '7 ed25519 identity', '8 x25519 confidentiality', '9 dsa identity', '10 dh confidentiality']);
  none('lib/NoPk.pm', L('my $a = rsa_encrypt($pub, $m);', 'my $c = ecc_sign_message($k, $m);'));
  eq('lib/Misc.pm', L(
    'my $a = Crypt::RSA::ES::OAEP->new;',                             // 1
    'my $b = Crypt::RSA::SS::PSS->new;',                              // 2
    'my $c = Crypt::RSA::ES::PKCS1v15->new;',                         // 3
    'my $d = Crypt::RSA::SS::PKCS1v15->new;',                         // 4
    'my $e = Crypt::RSA->new;',                                       // 5
    "my $f = Crypt::OpenSSL::X509->new_from_file('certs/ca.pem');",   // 6
    'my $g = Crypt::X509->new(cert => $der);',                        // 7
    'my $h = Crypt::OpenSSL::DSA->generate_parameters(2048);',        // 8
    'my $i = Crypt::OpenPGP->new;',                                   // 9
    "my $j = $i->encrypt(Data => $d, Recipients => ['ops']);",        // 10
    'my $k = GnuPG::Interface->new();',                               // 11
    '$k->detach_sign(handles => $hd);',                               // 12
    'my $l = Crypt::Ed25519::sign($m, $pub, $priv);',                 // 13
    'my $n = curve25519_shared_secret($s, $p);',                      // 14
    'my $o = Authen::Passphrase::BlowfishCrypt->new(cost => 12, passphrase => $pw);', // 15
    'my $p = Authen::Passphrase::MD5Crypt->new(passphrase => $pw);',  // 16
    "my $q = Authen::Passphrase::SaltedDigest->new(algorithm => 'SHA-1', passphrase => $pw);", // 17
    'my $r = Crypt::PBKDF2->new(iterations => 1000);',               // 18
    "my $s = Crypt::PBKDF2->new(hash_class => 'HMACSHA2', iterations => 1000);", // 19
    'my $u = Bitcoin::Crypto::Key::Private->from_serialized($b);',   // 20
    'my $v = Crypt::Curve25519::curve25519_public_key($s);',          // 21
    "my $w = Authen::Passphrase::SaltedDigest->new(passphrase => $pw);", // 22
  ), ['1 rsa-oaep confidentiality', '2 rsa-pss identity', '3 rsa-pkcs1 confidentiality', '4 rsa-pkcs1 identity', '5 rsa identity', '6 x509-classic identity', '7 x509-classic identity', '8 dsa identity',
    '9 pgp identity', '10 pgp confidentiality', '11 pgp identity', '12 pgp identity', '13 ed25519 identity', '14 x25519 confidentiality', '15 bcrypt confidentiality', '16 md5 confidentiality',
    '17 sha1 confidentiality', '18 pbkdf2-sha1 confidentiality', '19 pbkdf2-sha256 confidentiality', '20 secp256k1 identity', '21 x25519 confidentiality', '22 unknown confidentiality']);
});

test('Perl: libsodium, password hashing, key derivation and crypt(3)', () => {
  eq('lib/Sodium.pm', L(
    'use Crypt::Sodium;',                                             // 1
    'my $ct = crypto_box($msg, $nonce, $pk, $sk);',                   // 2
    'my $pt = crypto_secretbox_open($ct, $nonce, $key);',             // 3
    'my $sm = crypto_sign($msg, $sk);',                               // 4
    'use Crypt::NaCl::Sodium;',                                       // 5
    'my $box = Crypt::NaCl::Sodium->box();',                          // 6
    'my $crypto = Crypt::NaCl::Sodium->new;',                         // 7
    'my $sb = $crypto->secretbox();',                                 // 8
    'my $aead = $crypto->aead;',                                      // 9
    'my $gh = Crypt::NaCl::Sodium->generichash();',                   // 10
    'my $pw = $crypto->pwhash();',                                    // 11
    'my $au = $crypto->auth();',                                      // 12
    'my $sm2 = $crypto->scalarmult();',                               // 13
    'my $sg = $crypto->sign;',                                        // 14
  ), ['2 nacl-box confidentiality', '3 xsalsa20-poly1305 confidentiality', '4 nacl-sign identity', '6 nacl-box confidentiality', '8 xsalsa20-poly1305 confidentiality', '9 chacha20-poly1305 confidentiality',
    '10 blake2 integrity', '11 scrypt confidentiality', '12 hmac-sha512 integrity', '13 x25519 confidentiality', '14 nacl-sign identity']);
  none('lib/NoNa.pm', L('my $b = $obj->box();', "print 'crypto_box($m)';"));
  eq('lib/Pw.pm', L(
    'use Crypt::Argon2 qw(argon2id_pass argon2_verify);',             // 1
    "my $h = argon2id_pass($pw, $salt, 3, '32M', 1, 16);",            // 2
    'my $ok = Crypt::Argon2::argon2_verify($h, $pw);',                // 3
    'use Crypt::Eksblowfish::Bcrypt qw(bcrypt en_base64);',           // 4
    "my $b = bcrypt($pw, '$2a$12$' . en_base64($salt));",             // 5
    'use Crypt::ScryptKDF qw(scrypt_hash);',                          // 6
    'my $s = scrypt_hash($pw, $salt, 16384, 8, 1, 32);',              // 7
    'use Crypt::KeyDerivation qw(pbkdf2 hkdf);',                      // 8
    "my $k = pbkdf2($pw, $salt, 100000, 'SHA1', 32);",                // 9
    'my $k2 = pbkdf2($pw, $salt);',                                   // 10
    "my $k3 = hkdf($ikm, $salt, 'SHA512', 32, $info);",               // 11
    "my $k4 = Crypt::KeyDerivation::hkdf_extract($ikm, $salt, 'MD5');", // 12
    'use Crypt::PasswdMD5;',                                          // 13
    'my $u = unix_md5_crypt($pw, $salt);',                            // 14
    'my $c = Crypt::Bcrypt::bcrypt_check($pw, $h);',                  // 15
    'my $sc = Crypt::ScryptKDF::scrypt_raw($pw, $salt);',             // 16
  ), ['1 argon2 confidentiality', '2 argon2 confidentiality', '3 argon2 confidentiality', '4 bcrypt confidentiality', '5 bcrypt confidentiality', '6 scrypt confidentiality', '7 scrypt confidentiality',
    '9 pbkdf2-sha1 confidentiality', '10 pbkdf2-sha256 confidentiality', '11 hkdf-sha256 confidentiality', '12 unknown confidentiality', '13 md5 confidentiality', '14 md5 confidentiality',
    '15 bcrypt confidentiality', '16 scrypt confidentiality']);
  none('lib/NoPw.pm', L('my $h = argon2id_pass($pw);', 'my $b = bcrypt($pw, $s);', 'my $s = scrypt_hash($pw);', 'my $k = pbkdf2($pw, $salt);', 'my $j = hkdf($a);', 'sub bcrypt { 1 }'));
  eq('lib/Crypt3.pm', L(
    "my $a = crypt($pw, '$6$' . $salt);",                             // 1
    'my $b = crypt($pw, "\\$5\\$rounds=5000\\$$salt");',              // 2
    "my $c = crypt($pw, '$1$abcdefgh');",                             // 3
    "my $salt = '$2b$12$' . $rand;",                                  // 4
    'my $d = crypt($pw, $salt);',                                     // 5
    "my $e = crypt($pw, 'ab');",                                      // 6
    'my $f = crypt($pw);',                                            // 7
  ), ['1 sha-512 confidentiality', '2 sha-256 confidentiality', '3 md5 confidentiality', '5 bcrypt confidentiality']);
});

test('Perl: JSON Web Tokens', () => {
  eq('lib/Jwt.pm', L(
    'use Crypt::JWT qw(encode_jwt decode_jwt);',                      // 1
    "my $t = encode_jwt(payload => $c, alg => 'RS256', key => \\$priv);", // 2
    "my $u = encode_jwt(payload => $c, alg => 'RSA-OAEP', enc => 'A256GCM', key => $pub);", // 3
    "my $v = decode_jwt(token => $t, key => $pub, accepted_alg => ['ES256', 'HS512']);", // 4
    "my $w = decode_jwt(token => $t, key => $k, accepted_alg => 'PS256');", // 5
    "my $x = Crypt::JWT::encode_jwt(payload => $c, alg => 'EdDSA', key => $ed);", // 6
    'my $y = decode_jwt(token => $t, key => $k);',                    // 7
  ), ['2 jwt-rs identity', '3 aes-256 confidentiality', '3 rsa-oaep confidentiality', '4 jwt-es identity', '4 jwt-hs identity', '5 jwt-ps identity', '6 jwt-eddsa identity']);
  eq('lib/Jw.pm', L('use JSON::WebToken;', "my $a = encode_jwt($claims, $secret, 'RS256');", 'my $b = encode_jwt($claims, $secret);', "my $c = JSON::WebToken->encode($claims, $secret, 'ES384');",
    'my $d = JSON::WebToken->encode($claims, $secret);', 'my $e = JSON::WebToken->decode($t, $secret);'),
    ['2 jwt-rs identity', '3 jwt-hs identity', '4 jwt-es identity', '5 jwt-hs identity']);
  eq('lib/Mj.pm', L('use Mojo::JWT;', "my $a = Mojo::JWT->new(claims => $c, secret => $s, algorithm => 'RS512')->encode;", 'my $b = Mojo::JWT->new(secret => $s)->encode;', 'my $c = Mojo::JWT->new->decode($t);'),
    ['2 jwt-rs identity', '3 jwt-hs identity', '4 jwt-hs identity']);
  none('lib/NoJwt.pm', L("my $t = encode_jwt(payload => $c, alg => 'RS256');", "print 'alg => HS256';"));
});

test('Perl: TLS settings, Net::SSLeay, Mojo, and prerequisites in Makefile.PL', () => {
  eq('lib/Tls.pm', L(
    'my $sock = IO::Socket::SSL->new(',                               // 1
    "    SSL_version     => 'TLSv1_2',",                              // 2
    "    SSL_cipher_list => 'ECDHE-RSA-AES256-GCM-SHA384',",          // 3
    "    SSL_ca_file     => 'certs/ca.pem',",                         // 4
    "    'SSL_cert_file' => 'certs/client.crt',",                     // 5
    "    SSL_key_file    => 'certs/client.key',",                     // 6
    '    SSL_cert        => undef,',                                  // 7
    ');',                                                             // 8
    "my $pq = IO::Socket::SSL->new(SSL_ecdh_curve => 'X25519MLKEM768:X25519', SSL_version => 'TLSv1_3');", // 9
    "my $cl = IO::Socket::SSL->new(SSL_ecdh_curve => 'prime256v1');", // 10
    "my $ua = LWP::UserAgent->new(ssl_opts => { SSL_ca_file => undef, verify_hostname => 1 });", // 11
    'print "set SSL_cipher_list => RC4 here\\n";',                    // 12
    "my $m = Mojo::Server::Daemon->new(listen => ['https://*:443'], tls_ciphers => 'AES256-SHA');", // 13
  ), ['2 tls-classic confidentiality', '3 tls-classic confidentiality', '4 x509-classic identity', '5 x509-classic identity', '6 private-key-file confidentiality',
    '9 tls-pq-hybrid confidentiality', '10 tls-classic confidentiality', '13 tls-classic confidentiality']);
  eq('lib/Ssleay.pm', L(
    'use Net::SSLeay;',                                               // 1
    'my $ctx = Net::SSLeay::CTX_tlsv1_2_new();',                      // 2
    "Net::SSLeay::CTX_set_cipher_list($ctx, 'ECDHE-ECDSA-AES128-GCM-SHA256');", // 3
    "Net::SSLeay::CTX_use_certificate_file($ctx, 'certs/server.crt', &Net::SSLeay::FILETYPE_PEM);", // 4
    "Net::SSLeay::CTX_use_PrivateKey_file($ctx, 'certs/server.key', &Net::SSLeay::FILETYPE_PEM);", // 5
    "Net::SSLeay::CTX_set1_groups_list($ctx, 'X25519:P-256');",       // 6
  ), ['2 tls-classic confidentiality', '3 tls-classic confidentiality', '4 x509-classic identity', '5 private-key-file confidentiality', '6 tls-classic confidentiality']);
  eq('lib/Ssleay2.pm', L('use Net::SSLeay;', 'my $ctx = Net::SSLeay::CTX_tlsv1_3_new();', "Net::SSLeay::CTX_set1_groups_list($ctx, 'X25519MLKEM768:X25519');"),
    ['2 tls-pq-hybrid confidentiality', '3 tls-pq-hybrid confidentiality']);
  none('lib/NoSsleay.pm', L("CTX_set_cipher_list($ctx, 'RC4');"));
  eq('lib/Ua.pm', L('use Mojo::UserAgent;', "my $ua = Mojo::UserAgent->new->cert('certs/client.crt')->key('certs/client.key')->ca('certs/ca.pem');"),
    ['2 private-key-file confidentiality', '2 x509-classic identity']);
  none('lib/NoUa.pm', L("my $x = $obj->cert('certs/client.crt');"));
  eq('Makefile.PL', L('use ExtUtils::MakeMaker;', 'WriteMakefile(', "  NAME => 'App',", "  PREREQ_PM => { 'Crypt::OpenSSL::RSA' => 0, 'JSON' => '2.0', 'Crypt::Argon2' => '0.019' },",
    "  TEST_REQUIRES => { 'Digest::SHA1' => 0 },", ');', "my %other = ('Crypt::DES' => 1);"),
    ['4 argon2 confidentiality', '4 rsa identity', '5 sha1 integrity']);
  eq('Build.PL', L("my $b = Module::Build->new(requires => {", "  'Crypt::Bcrypt' => '0.011',", '});'), ['2 bcrypt confidentiality']);
});

test('Perl decoys: a lint policy, labels, help text, POD, a data section', () => {
  none('lib/Acme/Policy/Crypto.pm', L(
    'package Acme::Policy::Crypto;',
    '# Perl::Critic policy: forbid Digest::MD5 and Crypt::DES',
    'use Readonly;',
    'Readonly my @BANNED => qw(Digest::MD5 Digest::SHA1 Crypt::DES Crypt::RC4);',
    "Readonly my %LABELS => (sha1 => 'SHA-1 (broken)', md5 => 'MD5 (broken)', aes256 => 'AES-256');",
    'my $sha256_hex_label = "sha256_hex";',
    'my $help = <<"EOT";',
    'Use Digest::SHA->new(256) instead of Digest::MD5->new.',
    "Crypt::CBC->new(-cipher => 'Crypt::DES') is forbidden.",
    "SSL_cipher_list => 'RC4-MD5' is rejected.",
    'EOT',
    'sub violates {',
    '    my ($self, $elem) = @_;',
    '    return $self->violation("Use of md5_hex( or sha1_hex( found", $elem) if $elem =~ /\\b(?:md5|sha1)_hex\\b/;',
    "    warn \"crypt(\\$pw, '\\$1\\$salt') uses MD5\";",
    '    return;',
    '}',
    '1;',
    '__END__',
    '=head1 NAME',
    'Acme::Policy::Crypto - flags Crypt::OpenSSL::RSA->generate_key(1024)',
  ));
  none('t/labels.t', L('use Test::More;', "is(label('sha1'), 'SHA-1', 'sha1_hex label');", "ok(!$cfg->{SSL_version}, 'no SSL_version => TLSv1');", 'done_testing;'));
});

test('Lua: resty hashes, ngx digests, resty.hmac, resty.aes and resty.rsa', () => {
  eq('lua/auth.lua', L(
    'local resty_sha256 = require "resty.sha256"',                    // 1
    'local str = require "resty.string"',                             // 2
    'local aes = require "resty.aes"',                                // 3
    'local hmac = require("resty.hmac")',                             // 4
    'local rsa = require "resty.rsa"',                                // 5
    '--[[ legacy: ngx.md5(body) and aes:new(key) were used here ]]',  // 6
    'local doc = [[',                                                 // 7
    '  call ngx.sha1_bin(x) to compute',                              // 8
    ']]',                                                             // 9
    'local etag = ngx.md5(body)',                                     // 10
    'local sha = resty_sha256:new()',                                 // 11
    'local SECRET_CIPHER = aes.cipher(256, "gcm")',                   // 12
    'local box = aes:new(key, nil, SECRET_CIPHER, aes.hash.sha512, 5)', // 13
    'local legacy = aes:new(key)',                                    // 14
    'local h = hmac:new(secret, hmac.ALGOS.SHA256)',                  // 15
    'local sig = ngx.hmac_sha1(secret, msg)',                         // 16
    'local pub = rsa:new({ public_key = pem, padding = rsa.PADDING.RSA_PKCS1_OAEP_PADDING, algorithm = "SHA256" })', // 17
    'local signer = rsa:new({ private_key = priv, algorithm = "SHA1" })', // 18
    'local rsapub, rsapriv = rsa:generate_rsa_keys(2048)',            // 19
    'ngx.log(ngx.ERR, "failed to ngx.md5(x) the body")',              // 20
    'local bin = ngx.sha1_bin(x) .. ngx.md5_bin(y)',                  // 21
    'local h2 = hmac:new(secret)',                                    // 22
    'local h3 = hmac:new(secret, hmac.ALGOS.RIPEMD)',                 // 23
    'local c2 = aes:new(key, salt, aes.cipher(192), { iv = iv })',    // 24
    'local c3 = aes:new(key, salt, custom_cipher())',                 // 25
    'local enc = rsa:new({ public_key = pem })',                      // 26
    'local signer2 = rsa:new({ private_key = priv, algorithm = "SHA256" })', // 27
    'local x = rsa:encrypt(m)',                                       // 28
    'local c4 = aes:new(key, nil, aes.cipher(128, "cbc"), aes.hash.sha1)', // 29
  ), ['1 sha-256 integrity', '5 rsa identity', '10 md5 integrity', '11 sha-256 integrity', '13 aes-256 confidentiality', '13 sha-512 confidentiality', '14 aes-128 confidentiality', '14 md5 confidentiality',
    '15 hmac-sha256 integrity', '16 hmac-sha1 integrity', '17 rsa-oaep confidentiality', '18 rsa-pkcs1 identity', '18 sha1 identity', '19 rsa identity', '21 md5 integrity', '21 sha1 integrity',
    '22 hmac-md5 integrity', '23 unknown integrity', '24 aes-192 confidentiality', '25 aes-unknown confidentiality', '25 md5 confidentiality', '26 rsa-pkcs1 confidentiality', '27 rsa-pkcs1 identity', '29 aes-128 confidentiality', '29 sha1 confidentiality']);
  eq('lua/md5.lua', L('local resty_md5 = require "resty.md5"', 'local m = resty_md5:new()', 'local ok = m:update(body)', 'local s5 = require("resty.sha512")', 'local d = s5:new()', 'local p = require "resty.sha1"', 'p:update(x)'),
    ['1 md5 integrity', '2 md5 integrity', '4 sha-512 integrity', '5 sha-512 integrity', '6 sha1 integrity']);
});

test('Lua: lua-resty-openssl, luaossl, luasec, ngx.ssl, JWT and the small pure-Lua libraries', () => {
  eq('lua/ossl.lua', L(
    'local pkey = require("resty.openssl.pkey")',                     // 1
    'local digest = require("resty.openssl.digest")',                 // 2
    'local cipher = require "resty.openssl.cipher"',                  // 3
    'local kdf = require "resty.openssl.kdf"',                        // 4
    'local ohmac = require "resty.openssl.hmac"',                     // 5
    'local mac = require "resty.openssl.mac"',                        // 6
    'local x509 = require "resty.openssl.x509"',                      // 7
    'local key = pkey.new({ type = "EC", curve = "prime256v1" })',    // 8
    'local k2 = pkey.new({ type = "RSA", bits = 2048 })',             // 9
    'local k3 = pkey.new()',                                          // 10
    'local k4 = pkey.new{ type = "X25519" }',                         // 11
    'local k5 = pkey.new(pem_text)',                                  // 12
    'local d = digest.new("sha1")',                                   // 13
    'local d2 = digest.new()',                                        // 14
    'local d3 = digest.new(algo)',                                    // 15
    'local c = cipher.new("aes-128-cbc")',                            // 16
    'local c2 = cipher.new(name_from_config)',                        // 17
    'local dk = kdf.derive({ type = kdf.PBKDF2, md = "sha256", pass = pw, salt = salt, pbkdf2_iter = 1000, outlen = 32 })', // 18
    'local dk2 = kdf.derive({ type = kdf.PBKDF2, pass = pw })',       // 19
    'local dk3 = kdf.derive({ type = kdf.HKDF, md = "sha256", key = k })', // 20
    'local dk4 = kdf.derive({ type = kdf.SCRYPT, pass = pw })',       // 21
    'local dk5 = kdf.derive({ type = kdf.HKDF, md = "md5", key = k })', // 22
    'local h = ohmac.new(secret, "sha512")',                          // 23
    'local h2 = ohmac.new(secret)',                                   // 24
    'local m = mac.new(secret, "HMAC", nil, "sha256")',               // 25
    'local m2 = mac.new(secret, "CMAC", "aes-128-cbc")',              // 26
    'local crt = x509.new(pem)',                                      // 27
    'local dk6 = kdf.derive({ type = kdf.TLS1_PRF })',                // 28
    'local k6 = pkey.new({ type = "ED25519" })',                      // 29
  ), ['8 p-256 identity', '9 rsa identity', '10 rsa identity', '11 x25519 confidentiality', '13 sha1 integrity', '14 sha1 integrity', '15 unknown integrity', '16 aes-128 confidentiality',
    '17 unknown confidentiality', '18 pbkdf2-sha256 confidentiality', '19 pbkdf2-sha1 confidentiality', '20 hkdf-sha256 confidentiality', '21 scrypt confidentiality', '22 unknown confidentiality',
    '23 hmac-sha512 integrity', '24 hmac-sha1 integrity', '25 hmac-sha256 integrity', '26 aes-128 integrity', '27 x509-classic identity', '29 ed25519 identity']);
  eq('lua/ecdh.lua', L('local pkey = require "resty.openssl.pkey"', 'local a = pkey.new({ type = "EC", curve = "secp384r1" })', 'local s = a:derive(peer)', 'local b = pkey.new({ type = "EC" })'),
    ['2 p-384 confidentiality', '4 ecdh confidentiality']);
  eq('lua/luaossl.lua', L(
    'local openssl = require "openssl"',                              // 1
    'local d = openssl.digest.new("md5")',                            // 2
    'local c = openssl.cipher.new("aes-256-gcm")',                    // 3
    'local k = openssl.pkey.new{ type = "RSA", bits = 2048 }',        // 4
    'local h = openssl.hmac.new(key, "sha256")',                      // 5
    'local x = require("openssl.x509").new()',                        // 6
    'local ctx = require("openssl.ssl.context").new("TLSv1_2", true)', // 7
    'local ctxm = require "openssl.ssl.context"',                     // 8
    'local s = ctxm.new("TLS", true)',                                // 9
    's:setCipherList("ECDHE-RSA-AES128-GCM-SHA256")',                 // 10
    's:setCertificate(crt)',                                          // 11
    'local lo = require "openssl"',                                   // 12
    "local k2 = lo.pkey.new('ec', 'prime256v1')",                     // 13
    'local s2 = ctxm.new("TLS", true):setGroups("X25519MLKEM768:X25519")', // 14
    "local k3 = lo.pkey.new('nonsense')",                             // 15
    'local bogus = require("resty.unknown").new()',                   // 16
  ), ['2 md5 integrity', '3 aes-256 confidentiality', '4 rsa identity', '5 hmac-sha256 integrity', '6 x509-classic identity', '7 tls-classic confidentiality', '9 tls-classic confidentiality',
    '10 tls-classic confidentiality', '11 x509-classic identity', '13 p-256 identity', '14 tls-pq-hybrid confidentiality'], 'a context whose groups offer ML-KEM is one hybrid entry');
  eq('lua/tls.lua', L(
    'local ssl = require "ngx.ssl"',                                  // 1
    'local ok, err = ssl.set_der_cert(der)',                          // 2
    'local ok2 = ssl.set_der_priv_key(dkey)',                         // 3
    'local luasec = require "ssl"',                                   // 4
    'local params = { mode = "client", protocol = "tlsv1_2", certificate = "certs/client.crt", key = "certs/client.key", curve = "prime256v1" }', // 5
    'local conn = luasec.wrap(sock, params)',                         // 6
    'local ctx = luasec.newcontext({ mode = "server", curves_list = "X25519MLKEM768:X25519" })', // 7
    'local plain = luasec.newcontext({ mode = "client" })',           // 8
    'local f = io.open("conf/ssl/server.key", "r")',                  // 9
    'local g = luasec.newcontext({ mode = "client", cafile = "certs/ca.pem" })', // 10
  ), ['2 x509-classic identity', '5 private-key-file confidentiality', '6 tls-classic confidentiality', '6 x509-classic identity', '7 tls-pq-hybrid confidentiality', '9 private-key-file confidentiality', '10 x509-classic identity']);
  eq('lua/jwt.lua', L(
    'local jwt = require "resty.jwt"',                                // 1
    'local token = jwt:sign(secret, { header = { typ = "JWT", alg = "HS256" }, payload = claims })', // 2
    'local hdr = { typ = "JWT", alg = "RS256" }',                     // 3
    'local t2 = jwt:sign(priv, { header = hdr, payload = claims })',  // 4
    'jwt:set_alg_whitelist({ ES256 = 1, HS512 = 1 })',                // 5
    'local obj = jwt:verify(secret, token)',                          // 6
  ), ['2 jwt-hs identity', '3 jwt-rs identity', '5 jwt-es identity', '5 jwt-hs identity']);
  eq('lua/luajwt.lua', L('local luajwt = require "luajwt"', 'local t = luajwt.encode(payload, key, "RS256")', 'local u = luajwt.encode(payload, key)', 'local v = luajwt.decode(t, key, true)'),
    ['2 jwt-rs identity', '3 jwt-hs identity']);
  none('lua/noalg.lua', L('local cfg = { alg = "HS256" }', 'local jwt = load_my_jwt()'));
  eq('lua/pure.lua', L(
    'local md5 = require "md5"',                                      // 1
    'local hex = md5.sumhexa(body)',                                  // 2
    'local sha1 = require "sha1"',                                    // 3
    'local s = sha1.sha1(msg)',                                       // 4
    'local hm = sha1.hmac(key, msg)',                                 // 5
    'local sha2 = require "sha2"',                                    // 6
    'local d = sha2.sha256(msg)',                                     // 7
    'local m = sha2.hmac(sha2.sha512, key, msg)',                     // 8
    'local bcrypt = require "bcrypt"',                                // 9
    'local digest = bcrypt.digest(pw, 12)',                           // 10
    'local argon2 = require "argon2"',                                // 11
    'local enc = argon2.hash_encoded(pw, salt, { t_cost = 4 })',      // 12
    'local crypto = require "crypto"',                                // 13
    'local c1 = crypto.digest("sha1", s)',                            // 14
    'local c2 = crypto.hmac.digest("sha256", s, key)',                // 15
    'local c3 = crypto.encrypt("des-ede3-cbc", data, key, iv)',       // 16
    'local u = sha1.other(x)',                                        // 17
    'local w = sha2.whirl(x)',                                        // 18
    'local y = crypto.rand(16)',                                      // 19
    'local z = bcrypt.other(x)',                                      // 20
    'local q = md5.other(x)',                                         // 21
  ), ['1 md5 integrity', '2 md5 integrity', '3 sha1 integrity', '4 sha1 integrity', '5 hmac-sha1 integrity', '7 sha-256 integrity', '8 hmac-sha512 integrity', '9 bcrypt confidentiality',
    '10 bcrypt confidentiality', '11 argon2 confidentiality', '12 argon2 confidentiality', '14 sha1 integrity', '15 hmac-sha256 integrity', '16 3des confidentiality']);
  eq('lua/sodium.lua', L('local sodium = require "luasodium"', 'local c = sodium.crypto_box(m, n, pk, sk)', 'local s = sodium.crypto_secretbox(m, n, k)'), ['2 nacl-box confidentiality', '3 xsalsa20-poly1305 confidentiality']);
});

test('Lua decoys: a lint rule, labels, log lines, long strings', () => {
  none('lua/lint.lua', L(
    '-- lint rule: forbid ngx.md5 and resty.sha1',
    'local banned = { "resty.md5", "resty.sha1", "ngx.md5", "aes-128-cbc" }',
    'local labels = { md5 = "MD5", sha256 = "SHA-256", alg = "HS256" }',
    'local function check(src)',
    '  if src:find("ngx.md5(", 1, true) then',
    '    ngx.log(ngx.WARN, "found ngx.md5( call; use resty.sha256:new() instead")',
    '  end',
    '  local msg = [[ digest.new("sha1") and cipher.new("des-cbc") are weak ]]',
    '  local digest = { new = function(x) return x end }',
    '  return digest.new("sha1"), msg',
    'end',
    'return { banned = banned, labels = labels, check = check }',
  ));
});

test('Elixir: :crypto hashes, MACs, ciphers, keys, signatures, agreement and PBKDF2', () => {
  eq('lib/vault/crypto.ex', L(
    'defmodule Vault.Crypto do',                                      // 1
    '  @moduledoc """',                                               // 2
    '  Wraps :crypto.hash(:md5, data). See also :crypto.crypto_one_time(:des_ede3_cbc, k, iv, d, true).', // 3
    '  """',                                                          // 4
    '  @hash_alg :sha256',                                            // 5
    '  @cipher :aes_256_gcm',                                         // 6
    '  def digest(data), do: :crypto.hash(@hash_alg, data)',          // 7
    '  def legacy(data), do: :crypto.hash(:sha, data) |> Base.encode16()', // 8
    '  def mac(key, data), do: :crypto.mac(:hmac, :sha256, key, data)', // 9
    '  def old_mac(key, data), do: :crypto.hmac(:sha, key, data)',    // 10
    '  def seal(k, iv, p), do: :crypto.crypto_one_time_aead(@cipher, k, iv, p, "aad", true)', // 11
    '  def cbc(k, iv, d), do: :crypto.crypto_one_time(:aes_128_cbc, k, iv, d, true)', // 12
    '  def kx, do: :crypto.generate_key(:ecdh, :x25519)',             // 13
    '  def ed, do: :crypto.generate_key(:eddsa, :ed25519)',           // 14
    '  def rsa, do: :crypto.generate_key(:rsa, {2048, 65537})',       // 15
    '  def sig(m, k), do: :crypto.sign(:ecdsa, :sha256, m, [k, :secp256r1])', // 16
    '  def pss(m, k), do: :crypto.sign(:rsa, :sha256, m, k, rsa_padding: :rsa_pkcs1_pss_padding)', // 17
    '  def v15(m, k), do: :crypto.verify(:rsa, :sha, m, s, k)',       // 18
    '  def eds(m, k), do: :crypto.sign(:eddsa, :none, m, [k, :ed448])', // 19
    '  def dss(m, k), do: :crypto.sign(:dss, :sha256, m, k)',         // 20
    '  def stretch(pw, s), do: :crypto.pbkdf2_hmac(:sha, pw, s, 1000, 32)', // 21
    '  def blake(d), do: :crypto.hash(:blake2b, d)',                  // 22
    '  def sha3(d), do: :crypto.hash_init(:sha3_256)',                // 23
    '  def cmac(k, d), do: :crypto.mac(:cmac, :aes_256_cbc, k, d)',   // 24
    '  def poly(k, d), do: :crypto.mac(:poly1305, k, d)',             // 25
    '  def rc4(k), do: :crypto.crypto_init(:rc4, k, true)',           // 26
    '  def chacha(k, iv, d), do: :crypto.crypto_one_time_aead(:chacha20_poly1305, k, iv, d, <<>>, true)', // 27
    '  def dh(p, g), do: :crypto.generate_key(:dh, [p, g])',          // 28
    '  def agree(o, m), do: :crypto.compute_key(:ecdh, o, m, :x25519)', // 29
    '  def agree2(o, m), do: :crypto.compute_key(:dh, o, m, [p, g])', // 30
    '  def enc(d, k), do: :crypto.public_encrypt(:rsa, d, k, :rsa_pkcs1_oaep_padding)', // 31
    '  def enc2(d, k), do: :crypto.public_encrypt(:rsa, d, k, :rsa_pkcs1_padding)', // 32
    '  def penc(d, k), do: :crypto.private_encrypt(:rsa, d, k, :rsa_pkcs1_padding)', // 33
    '  def rand, do: :crypto.strong_rand_bytes(16)',                  // 34
    '  def weird(d), do: :crypto.hash(:ripemd160, d)',                // 35
    '  def mystery(d), do: :crypto.crypto_one_time(:blowfish_cbc, k, iv, d, true)', // 36
    '  def odd, do: :crypto.generate_key(:srp, {:host, [v, g, p, :"6a"]})', // 37
    '  def oddsig(m, k), do: :crypto.sign(:sm2, :sm3, m, k)',         // 38
    '  def eddh(o, m), do: :crypto.compute_key(:eddh, o, m, :x25519)', // 39
    '  def agree3(o, m), do: :crypto.compute_key(:ecdh, o, m, :secp384r1)', // 40
    '  def agree4(o, m), do: :crypto.compute_key(:ecdh, o, m, curve)', // 41
    '  def other(o, m), do: :crypto.compute_key(:srp, o, m, x)',      // 42
    '  def bad_mac(k, d), do: :crypto.mac(:hmac, :whirl, k, d)',      // 43
    'end',                                                            // 44
  ), ['7 sha-256 integrity', '8 sha1 integrity', '9 hmac-sha256 integrity', '10 hmac-sha1 integrity', '11 aes-256 confidentiality', '12 aes-128 confidentiality', '13 x25519 confidentiality',
    '14 ed25519 identity', '15 rsa identity', '16 p-256 identity', '17 rsa-pss identity', '18 rsa-pkcs1 identity', '18 sha1 identity', '19 ed448 identity', '20 dsa identity', '21 pbkdf2-sha1 confidentiality',
    '22 blake2 integrity', '23 sha3 integrity', '24 aes-256 integrity', '26 rc4 confidentiality', '27 chacha20-poly1305 confidentiality', '28 dh confidentiality', '29 x25519 confidentiality',
    '30 dh confidentiality', '31 rsa-oaep confidentiality', '32 rsa-pkcs1 confidentiality', '33 rsa-pkcs1 identity', '35 unknown integrity', '39 x25519 confidentiality', '40 p-384 confidentiality',
    '41 ecdh confidentiality', '43 unknown integrity']);
  // an EC key made with :ecdh is read by what the file does with it: agreement, signing, or both
  eq('lib/sign.ex', L('def k, do: :crypto.generate_key(:ecdh, :secp256r1)', 'def s(m, k), do: :crypto.sign(:ecdsa, :sha256, m, k)'), ['1 p-256 identity', '2 ecdsa identity']);
  eq('lib/both.ex', L('def k, do: :crypto.generate_key(:ecdh, :prime256v1)', 'def s(m, k), do: :crypto.sign(:ecdsa, :sha256, m, k)', 'def a(o, k), do: :crypto.compute_key(:ecdh, o, k, :prime256v1)'),
    ['1 p-256 confidentiality', '1 p-256 identity', '2 ecdsa identity', '3 p-256 confidentiality']);
  eq('lib/agree.ex', L('def k, do: :crypto.generate_key(:ecdh, :brainpoolP256r1)', 'def k2, do: :crypto.generate_key(:ecdh, :secp256k1)'), ['1 ecdh confidentiality', '2 secp256k1 confidentiality']);
  eq('lib/sk.ex', L('def k, do: :crypto.generate_key(:ecdh, curve())', 'def s(m, k), do: :crypto.sign(:ecdsa, :sha256, m, k)'), ['1 ecdsa identity', '2 ecdsa identity']);
  eq('lib/xs.ex', L('def k, do: :crypto.generate_key(:ecdh, :x448)', 'def e, do: :crypto.generate_key(:eddsa, :other)'), ['1 x448 confidentiality', '2 ed25519 identity']);
  // AES whose atom has no size takes the size of its key
  eq('lib/aes.ex', L('key = :crypto.strong_rand_bytes(32)', 'iv = :crypto.strong_rand_bytes(16)', ':crypto.crypto_one_time(:aes_cbc, key, iv, data, true)', ':crypto.block_encrypt(:aes_gcm, "0123456789abcdef", iv, {"", d})',
    ':crypto.crypto_one_time(:aes_ctr, other_key, iv, d, true)'), ['3 aes-256 confidentiality', '4 aes-128 confidentiality', '5 aes-256 confidentiality']);
  eq('lib/aes2.ex', L(':crypto.crypto_one_time(:aes_ctr, k, iv, d, true)'), ['1 aes-unknown confidentiality']);
  eq('lib/defaults.ex', L('def digest(data, alg \\\\ :sha512), do: :crypto.hash(alg, data)', 'def mac(k, d), do: :crypto.mac(:hmac, Application.get_env(:app, :mac_hash, :md5), k, d)'),
    ['1 sha-512 integrity', '2 hmac-md5 integrity']);
});

test('Elixir: :public_key, Plug.Crypto, Phoenix.Token, sessions, passwords, JOSE and the X509 library', () => {
  eq('lib/pk.ex', L(
    'def enc(m, k), do: :public_key.encrypt_public(m, k, rsa_padding: :rsa_pkcs1_oaep_padding)', // 1
    'def enc2(m, k), do: :public_key.encrypt_public(m, k)',           // 2
    'def penc(m, k), do: :public_key.encrypt_private(m, k)',          // 3
    "def cert, do: :public_key.pkix_test_root_cert('Test CA', [])",  // 4
    'def rk, do: :public_key.generate_key({:rsa, 2048, 65537})',      // 5
    'def ek, do: :public_key.generate_key({:namedCurve, :secp384r1})', // 6
    'def xk, do: :public_key.generate_key({:namedCurve, :x25519})',   // 7
    'def dk, do: :public_key.generate_key(dh_params)',                // 8
    'def ck, do: :public_key.compute_key(point, priv)',               // 9
    'def d(c, k), do: :public_key.decrypt_public(c, k)',              // 10
    'def v(c), do: :public_key.pkix_decode_cert(c, :otp)',            // 11
    'def nothing(c), do: :public_key.pem_decode(c)',                  // 12
    "def dh2, do: :public_key.generate_key({:'DHParameter', p, g})",  // 13
  ), ['1 rsa-oaep confidentiality', '2 rsa-pkcs1 confidentiality', '3 rsa-pkcs1 identity', '4 x509-classic identity', '5 rsa identity', '6 p-384 identity', '7 x25519 confidentiality',
    '9 ecdh confidentiality', '10 rsa-pkcs1 identity', '11 x509-classic identity', '13 dh confidentiality']);
  // the key a :public_key.sign takes is told by what the file shows of it
  eq('lib/s1.ex', L('{:RSAPrivateKey, _, _} = key', 'def s(m), do: :public_key.sign(m, :sha256, key)'), ['2 rsa-pkcs1 identity']);
  eq('lib/s2.ex', L('def s(m, k), do: :public_key.sign(m, :sha256, k, rsa_padding: :rsa_pkcs1_pss_padding)', 'x = {:rsa, 1}'), ['1 rsa-pss identity']);
  eq('lib/s3.ex', L('k = :public_key.generate_key({:namedCurve, :secp256r1})', 'def s(m), do: :public_key.sign(m, :sha, k)'), ['1 p-256 identity', '2 ecdsa identity', '2 sha1 identity']);
  eq('lib/s4.ex', L('k = :public_key.generate_key({:namedCurve, :ed25519})', 'def s(m), do: :public_key.verify(m, :none, sig, k)'), ['1 ed25519 identity', '2 ed25519 identity']);
  eq('lib/s5.ex', L('def s(m, k), do: :public_key.sign(m, :md5, k)'), ['1 md5 identity', '1 rsa identity']);
  eq('lib/s6.ex', L('def s(m, k), do: :public_key.sign(m, :sha256, k, [])', 'def p, do: :rsa_pkcs1_pss_padding'), ['1 rsa-pss identity']);
  eq('lib/plug.ex', L(
    'alias Plug.Crypto.{KeyGenerator, MessageVerifier, MessageEncryptor}', // 1
    'def a(m, s), do: MessageVerifier.sign(m, s)',                    // 2
    'def b(m, s), do: Plug.Crypto.MessageVerifier.verify(m, s, :sha512)', // 3
    'def c(s, salt), do: KeyGenerator.generate(s, salt, iterations: 1000, length: 32)', // 4
    'def d(s, salt), do: KeyGenerator.generate(s, salt, digest: :sha)', // 5
    'def e(m, k, sk), do: MessageEncryptor.encrypt(m, k, sk)',        // 6
    'def f(kb, salt, d), do: Plug.Crypto.sign(kb, salt, d)',          // 7
    'def g(kb, salt, d), do: Plug.Crypto.encrypt(kb, salt, d)',       // 8
    'def h(c, id), do: Phoenix.Token.sign(c, "user salt", id)',       // 9
    'def i(c, t), do: Phoenix.Token.decrypt(c, "salt", t)',           // 10
    'def j, do: &MessageVerifier.sign/2',                             // 11
    'def k(m, s), do: MessageVerifier.sign(m, s, :whirl)',            // 12
  ), ['2 hmac-sha256 integrity', '3 hmac-sha512 integrity', '4 pbkdf2-sha256 confidentiality', '5 pbkdf2-sha1 confidentiality', '6 aes-256 confidentiality', '7 hmac-sha256 integrity',
    '7 pbkdf2-sha256 confidentiality', '8 aes-256 confidentiality', '8 pbkdf2-sha256 confidentiality', '9 hmac-sha256 integrity', '9 pbkdf2-sha256 confidentiality', '10 aes-256 confidentiality',
    '10 pbkdf2-sha256 confidentiality', '11 hmac-sha256 integrity', '12 unknown integrity']);
  none('lib/noplug.ex', L('def a(m, s), do: MessageVerifier.sign(m, s)'));
  eq('lib/endpoint.ex', L('@session_options [', '  store: :cookie,', '  key: "_app_key",', '  signing_salt: "abc",', '  encryption_salt: "def"', ']', 'plug Plug.Session, store: :cookie, key: "_k", signing_salt: "x"'),
    ['2 aes-256 confidentiality', '2 hmac-sha256 integrity', '2 pbkdf2-sha256 confidentiality', '7 hmac-sha256 integrity', '7 pbkdf2-sha256 confidentiality']);
  eq('lib/accounts.ex', L(
    'def hash(p), do: Bcrypt.hash_pwd_salt(p)',                       // 1
    'def check(u, p), do: Argon2.verify_pass(p, u.hash)',             // 2
    'def p2(p), do: Pbkdf2.hash_pwd_salt(p)',                         // 3
    'def p3(p), do: Pbkdf2.hash_pwd_salt(p, digest: :sha)',           // 4
    'def p4(p), do: Pbkdf2.hash_pwd_salt(p, digest: :sha256)',        // 5
    'def old(p), do: Comeonin.Bcrypt.hashpwsalt(p)',                  // 6
    'config :bcrypt_elixir, log_rounds: 12',                          // 7
    'config :argon2_elixir, t_cost: 3',                               // 8
    'password_hash_methods: {&Pbkdf2.hash_pwd_salt/1, &Pbkdf2.verify_pass/2}', // 9
    'def e(p), do: :bcrypt.hashpw(p, salt)',                          // 10
    'def f(p), do: :pbkdf2.pbkdf2(:sha256, p, salt, 4096)',           // 11
    'config :pbkdf2_elixir, rounds: 1',                               // 12
  ), ['1 bcrypt confidentiality', '2 argon2 confidentiality', '3 pbkdf2-sha256 confidentiality', '4 pbkdf2-sha1 confidentiality', '5 pbkdf2-sha256 confidentiality', '6 bcrypt confidentiality',
    '7 bcrypt confidentiality', '8 argon2 confidentiality', '9 pbkdf2-sha256 confidentiality', '10 bcrypt confidentiality', '11 pbkdf2-sha256 confidentiality', '12 pbkdf2-sha256 confidentiality']);
  eq('lib/token.ex', L(
    'def signer, do: Joken.Signer.create("RS256", %{"pem" => pem})',  // 1
    'def hs, do: Joken.Signer.create(@alg, "secret")',                // 2
    '@alg "HS512"',                                                   // 3
    'def jws(jwk, p), do: JOSE.JWS.sign(jwk, p, %{"alg" => "ES256"})', // 4
    'def jwe(jwk, p), do: JOSE.JWE.block_encrypt(jwk, p, %{"alg" => "RSA-OAEP", "enc" => "A128GCM"})', // 5
    'def v(jwk, t), do: JOSE.JWS.verify_strict(jwk, ["PS256", "EdDSA"], t)', // 6
    'def k1, do: JOSE.JWK.generate_key({:ec, "P-256"})',              // 7
    'def k2, do: JOSE.JWK.generate_key({:rsa, 2048})',                // 8
    'def k3, do: JOSE.JWK.generate_key({:okp, :Ed25519})',            // 9
    'def k4, do: JOSE.JWK.generate_key({:oct, 32})',                  // 10
    'config :joken, default_signer: "secret"',                       // 11
    'config :my_app, MyApp.Guardian, issuer: "app", allowed_algos: ["HS512", "RS256"]', // 12
    'config :joken, rs: [signer_alg: "RS384", key_pem: "..."]',      // 13
    'def k5, do: JOSE.JWK.generate_key(16)',                          // 14
    'def k6, do: JOSE.JWK.generate_key({:okp, :X25519})',             // 15
  ), ['1 jwt-rs identity', '2 jwt-hs identity', '4 jwt-es identity', '5 aes-128 confidentiality', '5 rsa-oaep confidentiality', '6 jwt-eddsa identity', '6 jwt-ps identity',
    '7 p-256 identity', '8 rsa identity', '9 ed25519 identity', '11 jwt-hs identity', '12 jwt-hs identity', '12 jwt-rs identity', '13 jwt-rs identity', '15 x25519 confidentiality']);
  none('lib/nojose.ex', L('def x, do: %{"alg" => "RS256"}', 'def y, do: [alg: "HS256"]', 'def z, do: [default_signer: "s"]'));
  eq('lib/guard.ex', L('defmodule MyApp.Guardian do', '  use Guardian, otp_app: :my_app', 'end'), ['2 jwt-hs identity']);
  none('lib/guard2.ex', L('defmodule MyApp.Guardian do', '  use Guardian, otp_app: :my_app, allowed_algos: []', 'end'));
  eq('lib/ca.ex', L(
    'def ca, do: X509.Certificate.self_signed(key, "/CN=Dev CA", template: :root_ca)', // 1
    'def k, do: X509.PrivateKey.new_ec(:secp256r1)',                  // 2
    'def r, do: X509.PrivateKey.new_rsa(2048)',                       // 3
    'def csr, do: X509.CSR.new(key, "/CN=svc")',                      // 4
    'def p, do: X509.PrivateKey.to_pem(k)',                           // 5
    'def k2, do: X509.PrivateKey.new_ec(curve)',                      // 6
    'def kf, do: X509.PrivateKey.from_pem!(File.read!("priv/ca/ca.key"))', // 7
  ), ['1 x509-classic identity', '2 p-256 identity', '3 rsa identity', '4 x509-classic identity', '6 ecdsa identity', '7 private-key-file confidentiality']);
  eq('lib/sodium.ex', L(
    'def a(m, n, pk, sk), do: :enacl.box(m, n, pk, sk)',              // 1
    'def b(m, n, k), do: :enacl.secretbox(m, n, k)',                  // 2
    'def c(m, sk), do: :enacl.sign_detached(m, sk)',                  // 3
    'def d(m, ad, n, k), do: :enacl.aead_chacha20poly1305_ietf_encrypt(m, ad, n, k)', // 4
    'def e(p), do: :enacl.pwhash_str(p)',                             // 5
    'def f(m), do: :enacl.generichash(32, m)',                        // 6
    'def g, do: :enacl.kx_keypair()',                                 // 7
    'def h, do: :enacl.crypto_sign_ed25519_keypair()',                // 8
    'def i, do: :enacl.randombytes(32)',                              // 9
    'def j(m, k), do: Kcl.secretbox(m, n, k)',                        // 10
    'def l(m), do: :enacl.box_seal(m, pk)',                           // 11
  ), ['1 nacl-box confidentiality', '2 xsalsa20-poly1305 confidentiality', '3 nacl-sign identity', '4 chacha20-poly1305 confidentiality', '5 argon2 confidentiality', '6 blake2 integrity',
    '7 x25519 confidentiality', '8 ed25519 identity', '10 xsalsa20-poly1305 confidentiality', '11 nacl-box confidentiality']);
  eq('lib/libs.ex', L('def a(m, sk), do: Ed25519.signature(m, sk)', 'def b, do: Curve25519.generate_key_pair()', 'def c(m, k), do: ExSecp256k1.sign(m, k)', 'def d(m), do: Blake3.hash(m)',
    'def e(m), do: :libsecp256k1.ecdsa_sign(m, k, :default, "")', 'def f(m), do: Blake2.hash2b(m)'),
    ['1 ed25519 identity', '2 x25519 confidentiality', '3 secp256k1 identity', '4 blake3 integrity', '5 secp256k1 identity', '6 blake2 integrity']);
  eq('config/vault.exs', L('config :app, App.Vault,', '  ciphers: [', '    default: {Cloak.Ciphers.AES.GCM, tag: "AES.GCM.V1", key: Base.decode64!("3Jnb0hZiHIzHTOih7t2cTEPEpY98Tu1wvQkPfq/XwqE=")},',
    '    legacy: {Cloak.Ciphers.AES.CTR, tag: "AES.CTR.V1", key: Base.decode64!(System.get_env("OLD_KEY"))}', '  ]', 'config :app, App.V2, ciphers: [default: {Cloak.Ciphers.AES.GCM, key: Base.decode64!("MTIzNDU2Nzg5MDEyMzQ1Ng==")}]'),
    ['3 aes-256 confidentiality', '4 aes-unknown confidentiality', '6 aes-128 confidentiality']);
});

test('Elixir and Erlang: TLS options wherever they are written', () => {
  eq('lib/client.ex', L(
    'def connect(host) do',                                           // 1
    '  IO.puts("connecting with :crypto.hash(:md5, x)")',             // 2
    '  :ssl.connect(host, 443, versions: [:"tlsv1.2", :"tlsv1.3"], eccs: [:x25519, :secp256r1], certfile: "priv/ssl/client.pem", keyfile: "priv/ssl/client_key.pem")', // 3
    'end',                                                            // 4
    'config :app, Web.Endpoint, https: [port: 443, cipher_suite: :strong, keyfile: System.get_env("SSL_KEY_PATH"), certfile: System.get_env("SSL_CERT_PATH")]', // 5
    'config :app, Repo, ssl: true, ssl_opts: [verify: :verify_peer, cacertfile: CAStore.file_path()]', // 6
    'opts = [transport_opts: [ciphers: :ssl.cipher_suites(:default, :"tlsv1.2")]]', // 7
    'opts2 = [versions: ["1.0", "2.0"], certfile: nil, ciphers: [], cipher_suite: :custom]', // 8
    'opts3 = [eccs: [:x25519mlkem768, :x25519], versions: [:"tlsv1.3"]]', // 9
    'opts4 = [supported_groups: [:mlkem768]]',                        // 10
    'opts5 = [eccs: [:other]]',                                       // 11
    'config :app, App.Vault, ciphers: [default: {Cloak.Ciphers.AES.GCM, key: k}]', // 12
    'opts6 = [cipher_suite: :compatible]',                            // 13
  ), ['3 private-key-file confidentiality', '3 tls-classic confidentiality', '3 x509-classic identity', '5 tls-classic confidentiality', '5 x509-classic identity', '6 x509-classic identity',
    '7 tls-classic confidentiality', '9 tls-pq-hybrid confidentiality', '10 tls-pq-hybrid confidentiality', '12 aes-unknown confidentiality', '13 tls-classic confidentiality']);
  eq('src/edge_tls.erl', L(
    '-module(edge_tls).',                                             // 1
    '-define(DIGEST, sha256).',                                       // 2
    '%% crypto:hash(md5, X) is banned here',                          // 3
    'start() ->',                                                     // 4
    '    Hash = crypto:hash(?DIGEST, <<"x">>),',                      // 5
    '    Mac = crypto:mac(hmac, sha, Key, Data),',                    // 6
    '    Ct = crypto:crypto_one_time(aes_256_cbc, Key, IV, Data, true),', // 7
    '    {Pub, Priv} = crypto:generate_key(ecdh, x25519),',           // 8
    '    {ok, S} = ssl:connect("db.internal", 5432, [{versions, [\'tlsv1.2\']},', // 9
    '                                                {eccs, [secp256r1]},', // 10
    "                                                {ciphers, ssl:cipher_suites(default, 'tlsv1.2')},", // 11
    '                                                {certfile, "priv/cert.pem"},', // 12
    '                                                {keyfile, "priv/key.pem"}]),', // 13
    '    io:format("using crypto:hash(sha, D)~n"),',                  // 14
    '    Sig = public_key:sign(Msg, sha256, PrivKey),',               // 15
    '    KeyFile = filename:join(code:priv_dir(my_app), "ssl/server.key"),', // 16
    '    {ok, _} = cowboy:start_tls(https, [{port, 8443}, {certfile, CertFile}, {keyfile, KeyFile}], #{}),', // 17
    '    H = bcrypt:hashpw(Pw, Salt),',                               // 18
    '    P = pbkdf2:pbkdf2({hmac, sha}, Pw, Salt, 4096),',            // 19
    '    D = jose_jwt:sign(JWK, #{<<"alg">> => <<"RS256">>}, Claims),', // 20
    '    ok.',                                                        // 21
  ), ['5 sha-256 integrity', '6 hmac-sha1 integrity', '7 aes-256 confidentiality', '8 x25519 confidentiality', '9 tls-classic confidentiality', '10 tls-classic confidentiality', '11 tls-classic confidentiality',
    '12 x509-classic identity', '13 private-key-file confidentiality', '15 rsa identity', '16 private-key-file confidentiality', '17 x509-classic identity', '18 bcrypt confidentiality',
    '19 pbkdf2-sha1 confidentiality', '20 jwt-rs identity']);
  eq('config/sys.config', L('[{my_app, [{listener, [{port, 8443},', '             {certfile, "/etc/ssl/certs/server.crt"},', '             {keyfile, "/etc/ssl/private/server.key"},',
    '             {supported_groups, [x25519mlkem768, x25519, secp256r1]},', "             {versions, ['tlsv1.3']}]}]}]."),
    ['2 x509-classic identity', '4 tls-pq-hybrid confidentiality', '5 tls-pq-hybrid confidentiality']);
  eq('src/ws.erl', L('-module(ws).', 'f() -> crypto:mac(hmac, ?ALG, K, D).', 'g() -> crypto:hash(Alg, D).', 'h() -> public_key:pkix_sign(TBS, Key).'),
    ['2 unknown integrity', '3 unknown integrity', '4 x509-classic identity']);
});

test('Elixir and Erlang decoys: a Credo check, labels, log lines, doc strings', () => {
  none('lib/credo/no_weak_crypto.ex', L(
    'defmodule MyApp.Credo.NoWeakCrypto do',
    '  @moduledoc """',
    '  Flags :crypto.hash(:md5, _) and :crypto.hmac(:sha, k, d).',
    '  Use Plug.Crypto.MessageVerifier.sign/2 instead.',
    '  """',
    '  @banned [:md5, :sha, :des_ede3_cbc, :rc4]',
    '  @labels %{sha256: "SHA-256", aes_256_gcm: "AES-256-GCM", versions: "TLS versions"}',
    '  def run(source) do',
    '    # :crypto.hash(:sha, x) is weak',
    '    Logger.warning("found :crypto.hash(:md5, data) in #{source}")',
    '    IO.puts("certfile: priv/cert.pem")',
    '    for atom <- @banned, do: {:crypto, :hash, [atom]}',
    '  end',
    '  def describe(:bcrypt), do: "Bcrypt.hash_pwd_salt/1 is fine"',
    'end',
  ));
  none('src/lint_crypto.erl', L(
    '-module(lint_crypto).',
    '-export([banned/0]).',
    "%% crypto:hash(md5, X) and ssl:connect(H, P, [{versions, ['tlsv1']}]) are flagged",
    'banned() -> [md5, sha, des_cbc, rc4, "crypto:hash(sha, D)"].',
    'label(sha256) -> "SHA-256";',
    'label(aes_256_gcm) -> <<"AES-256-GCM">>.',
    '-doc """',
    'Calls crypto:mac(hmac, sha, K, D).',
    '""".',
  ));
});

test('Haskell: cryptonite hashes, HMAC, AES, RSA, curves, KDFs, JOSE and TLS', () => {
  eq('src/Crypto/Store.hs', L(
    '{-# LANGUAGE OverloadedStrings #-}',                             // 1
    'module Crypto.Store where',                                      // 2
    'import Crypto.Hash (hashWith, SHA256(..), SHA1(..), Digest, MD5)', // 3
    'import qualified Crypto.MAC.HMAC as HMAC',                       // 4
    'import Crypto.Cipher.AES (AES256)',                              // 5
    'import qualified Crypto.PubKey.RSA as RSA',                      // 6
    'import qualified Crypto.PubKey.RSA.PSS as PSS',                  // 7
    'import qualified Crypto.PubKey.Ed25519 as Ed25519',              // 8
    'import Crypto.PubKey.ECC.Types (getCurveByName, CurveName(SEC_p256r1))', // 9
    'import qualified Crypto.PubKey.ECC.ECDSA as ECDSA',              // 10
    'import qualified Crypto.KDF.PBKDF2 as PBKDF2',                   // 11
    'import Crypto.KDF.BCrypt (hashPassword)',                        // 12
    'import Network.TLS',                                             // 13
    '-- | hashWith MD5 is never used: see docs',                      // 14
    'checksum :: ByteString -> Digest SHA256',                        // 15
    'checksum = hashWith SHA256',                                     // 16
    'legacyEtag :: ByteString -> Digest MD5',                         // 17
    'sign :: ByteString -> ByteString -> HMAC.HMAC SHA1',             // 18
    'encryptor :: ByteString -> CryptoFailable AES256',               // 19
    'pssSign k m = PSS.signSafer (PSS.defaultPSSParams SHA256) k m',  // 20
    'curve = getCurveByName SEC_p256r1',                              // 21
    'derive pw salt = PBKDF2.generate (PBKDF2.prfHMAC SHA1) (PBKDF2.Parameters 10000 32) pw salt', // 22
    'params = def { supportedGroups = [X25519, P256], supportedCiphers = ciphersuite_strong }', // 23
    'creds = credentialLoadX509 "certs/server.crt" "certs/server.key"', // 24
    'banner = "uses hashWith SHA1 for etags"',                        // 25
    'h3 = hash @SHA3_256 bs',                                         // 26
    'type Alg = SHA512',                                              // 27
    'h4 :: Digest Alg',                                               // 28
    'h5 :: Digest Keccak_256',                                        // 29
    'h6 = hashWith Whirlpool bs',                                     // 30
    'mac2 = hmac @SHA256 k m',                                        // 31
    'f2 = PBKDF2.fastPBKDF2_SHA512 params pw salt',                   // 32
    'oaep = OAEP.encrypt (OAEP.defaultOAEPParams SHA1) pub m',        // 33
    'c2 = getCurveByName SEC_p256k1',                                 // 34
  ), ['5 aes-256 confidentiality', '6 rsa identity', '7 rsa-pss identity', '8 ed25519 identity', '9 p-256 identity', '10 ecdsa identity', '12 bcrypt confidentiality', '15 sha-256 integrity',
    '16 sha-256 integrity', '17 md5 integrity', '18 hmac-sha1 integrity', '19 aes-256 confidentiality', '20 rsa-pss identity', '21 p-256 identity', '22 pbkdf2-sha1 confidentiality',
    '23 tls-classic confidentiality', '24 private-key-file confidentiality', '24 x509-classic identity', '26 sha3 integrity', '28 sha-512 integrity', '30 unknown integrity', '31 hmac-sha256 integrity',
    '32 pbkdf2-sha256 confidentiality', '33 rsa-oaep confidentiality', '34 secp256k1 identity']);
  none('src/Plain.hs', L('module Plain where', 'data H = SHA1 | AES128', 'x :: Digest SHA1', 'y = hashWith SHA256 bs', 'z = AES256'));
  eq('src/Dh.hs', L('import qualified Crypto.PubKey.ECC.DH as DH', 'import Crypto.ECC (Curve_P256R1, Curve_X25519)', 'k = getCurveByName SEC_p384r1', 'x = Proxy :: Proxy Curve_X25519'),
    ['1 ecdh confidentiality', '2 p-256 confidentiality', '2 x25519 confidentiality', '3 p-384 confidentiality', '4 x25519 confidentiality']);
  eq('src/Hk.hs', L('import qualified Crypto.KDF.HKDF as HKDF', 'prk :: HKDF.PRK SHA256', 'prk = HKDF.extract salt ikm', 'x = HKDF.extract @SHA1 s i', 'import Crypto.Hash'),
    ['2 hkdf-sha256 confidentiality', '4 unknown confidentiality']);
  eq('src/Des.hs', L('import Crypto.Cipher.TripleDES', 'c :: CryptoFailable DES_EDE3', 'import Crypto.Cipher.ChaChaPoly1305 as CP', 'import Crypto.Cipher.RC4'),
    ['1 3des confidentiality', '2 3des confidentiality', '3 chacha20-poly1305 confidentiality', '4 rc4 confidentiality']);
  eq('src/Cryptohash.hs', L('import qualified Crypto.Hash.SHA256 as H', 'import qualified Crypto.Hash.SHA1 as SHA1', 'mac = H.hmac key msg', 'sum1 = SHA1.hash bs', 'other = Data.Map.lookup k m', 'x = Y.hash z'),
    ['2 sha1 integrity', '3 hmac-sha256 integrity', '4 sha1 integrity'], 'a hash module used for its HMAC is that HMAC');
  eq('src/Pure.hs', L('import Data.Digest.Pure.SHA', 'import Data.Digest.Pure.MD5', 'd = sha256 lbs', 'm = hmacSha1 key msg', 'e = md5 lbs'), ['2 md5 integrity', '3 sha-256 integrity', '4 hmac-sha1 integrity']);
  none('src/NoPure.hs', L('d = sha256 lbs', 'm = hmacSha1 key msg'));
  eq('src/Jwt.hs', L(
    'import Crypto.JWT',                                              // 1
    'hdr = newJWSHeader ((), RS256)',                                 // 2
    'hdr2 = newJWSHeader ((), EdDSA)',                                // 3
    'k1 = genJWK (RSAGenParam (4096 `div` 8))',                       // 4
    'k2 = genJWK (ECGenParam P_256)',                                 // 5
    'k3 = genJWK (OKPGenParam Ed25519)',                              // 6
    'k4 = genJWK (OKPGenParam X25519)',                               // 7
    'k5 = genJWK (ECGenParam P_999)',                                 // 8
  ), ['2 jwt-rs identity', '3 jwt-eddsa identity', '4 rsa identity', '5 p-256 identity', '6 ed25519 identity', '7 x25519 confidentiality']);
  eq('src/Web.hs', L('import qualified Web.JWT as JWT', 'tok = JWT.encodeSigned (JWT.EncodeHMACSecret key) mempty claims', 'r = JWT.readRsaSecret pem'), ['2 jwt-hs identity', '3 jwt-rs identity']);
  none('src/NoJwt.hs', L('data Alg = HS256 | RS256', 'x = genJWK (RSAGenParam 512)'));
  eq('src/Tls.hs', L('import Network.Wai.Handler.WarpTLS', 'tls = tlsSettings "certs/cert.pem" "certs/key.pem"', 'import Network.TLS', 'p = def { supportedGroups = [X25519MLKEM768, X25519], supportedVersions = [TLS13] }',
    'store = readCertificateStore "certs/ca.pem"'),
    ['2 private-key-file confidentiality', '2 x509-classic identity', '4 tls-pq-hybrid confidentiality', '5 x509-classic identity']);
  none('src/NoTls.hs', L('p = def { supportedGroups = [X25519], supportedVersions = [TLS13] }', 'x = readSignedObject "a.pem"'));
  eq('src/X.hs', L('import Data.X509', 'import Crypto.PubKey.Curve25519', 'import Crypto.KDF.Argon2', 'import Crypto.KDF.Scrypt', 'import Crypto.PubKey.DSA', 'import Crypto.PubKey.DH', 'import Crypto.Secp256k1'),
    ['1 x509-classic identity', '2 x25519 confidentiality', '3 argon2 confidentiality', '4 scrypt confidentiality', '5 dsa identity', '6 dh confidentiality', '7 secp256k1 identity']);
});

test('Haskell decoy: an enum of algorithm names and doc comments', () => {
  none('src/Docs/Algorithms.hs', L(
    'module Docs.Algorithms where',
    '-- | hashWith SHA1 and HMAC SHA1 are deprecated',
    '{- AES128, Digest MD5, getCurveByName SEC_p256r1 -}',
    'data Algorithm = SHA1 | SHA256 | MD5 | AES128 | AES256 deriving (Show, Eq)',
    'label :: Algorithm -> String',
    'label SHA1 = "SHA-1 (broken)"',
    'label MD5 = "hashWith MD5"',
    'label AES128 = "AES-128"',
    'label _ = "ok"',
  ));
});

test('Dart: package:crypto, cryptography, pointycastle, encrypt, JWT, bcrypt and dart:io', () => {
  eq('lib/hasher.dart', L(
    "import 'dart:convert';",                                         // 1
    "import 'dart:io';",                                              // 2
    "import 'package:crypto/crypto.dart';",                           // 3
    "import 'package:cryptography/cryptography.dart';",               // 4
    "import 'package:pointycastle/export.dart';",                     // 5
    "import 'package:encrypt/encrypt.dart' as enc;",                  // 6
    "import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';",     // 7
    "import 'package:bcrypt/bcrypt.dart';",                           // 8
    '/// Computes sha1.convert(bytes) for legacy servers.',           // 9
    'class Hasher {',                                                 // 10
    "  static const label = 'SHA-256 (recommended)';",                // 11
    '  String etag(List<int> b) => md5.convert(b).toString();',       // 12
    '  String sig(List<int> k, List<int> m) => Hmac(sha256, k).convert(m).toString();', // 13
    '  final Hash legacy = sha1;',                                    // 14
    '  final algo = AesGcm.with256bits();',                           // 15
    '  final kdf = Pbkdf2(macAlgorithm: Hmac.sha256(), iterations: 100000, bits: 256);', // 16
    '  final signer = Ed25519();',                                    // 17
    '  final ecdsa = Ecdsa.p256(Sha256());',                          // 18
    '  final x = X25519();',                                          // 19
    '  final cbc = AesCbc.with128bits(macAlgorithm: Hmac.sha256());', // 20
    '  final h = Sha512();',                                          // 21
    "  final d = Digest('SHA-1');",                                   // 22
    '  final mac = HMac(SHA256Digest(), 64);',                        // 23
    '  final pb = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64));',       // 24
    '  final cipher = GCMBlockCipher(AESEngine())..init(true, AEADParameters(KeyParameter(Uint8List(32)), 128, iv, Uint8List(0)));', // 25
    '  final oaep = OAEPEncoding(RSAEngine());',                      // 26
    "  final s = Signer('SHA-256/RSA');",                             // 27
    "  final domain = ECDomainParameters('secp256k1');",              // 28
    "  final key = enc.Key.fromUtf8('my32lengthsupersecretnooneknows1');", // 29
    '  final e = enc.Encrypter(enc.AES(key, mode: enc.AESMode.cbc));', // 30
    "  final jwt = JWT({'id': 1}).sign(SecretKey('secret'), algorithm: JWTAlgorithm.RS256);", // 31
    "  final pw = BCrypt.hashpw('pw', BCrypt.gensalt());",            // 32
    '  final ctx = SecurityContext()',                                // 33
    "    ..useCertificateChain('certs/server.crt')",                  // 34
    "    ..usePrivateKey('certs/server.key');",                       // 35
    "  void log() => print('Using sha256.convert and AESEngine()');", // 36
    '}',                                                              // 37
  ), ['8 bcrypt confidentiality', '12 md5 integrity', '13 hmac-sha256 integrity', '14 sha1 integrity', '15 aes-256 confidentiality', '16 pbkdf2-sha256 confidentiality', '17 ed25519 identity',
    '18 p-256 identity', '19 x25519 confidentiality', '20 aes-128 confidentiality', '20 hmac-sha256 integrity', '21 sha-512 integrity', '22 sha1 integrity', '23 hmac-sha256 integrity',
    '24 pbkdf2-sha1 confidentiality', '25 aes-256 confidentiality', '26 rsa-oaep confidentiality', '27 rsa-pkcs1 identity', '28 secp256k1 identity', '30 aes-256 confidentiality', '31 jwt-rs identity',
    '32 bcrypt confidentiality', '34 x509-classic identity', '35 private-key-file confidentiality']);
  // without the package's import the same names are someone else's
  none('lib/plain.dart', L('final a = md5.convert(b);', 'final h = Hmac(sha256, k);', 'final x = Sha512();', 'final s = Signer("SHA-256/RSA");', 'final e = AES(key);', 'final j = JWTAlgorithm.HS256;',
    "final c = SecurityContext()..useCertificateChain('certs/server.crt');", "final s2 = sha256;"));
  eq('lib/more.dart', L(
    "import 'package:crypto/crypto.dart' as crypto;",                 // 1
    "import 'package:cryptography/cryptography.dart' as c;",          // 2
    'final a = crypto.Hmac(crypto.sha1, key);',                       // 3
    'final b = c.Hmac(c.Sha512());',                                  // 4
    'final s = useSha1 ? crypto.sha1 : crypto.sha256;',               // 5
    'final e = c.Ecdh.p384(length: 48);',                             // 6
    'final r = c.RsaPss(c.Sha256());',                                // 7
    'final v = c.RsaSsaPkcs1v15(c.Sha256());',                        // 8
    'final p = c.Pbkdf2.hmacSha256(iterations: 1000, bits: 256);',    // 9
    'final p1 = c.Pbkdf2(macAlgorithm: c.Hmac(c.Sha1()), iterations: 1000, bits: 128);', // 10
    'final hk = c.Hkdf(hmac: c.Hmac.sha256(), outputLength: 32);',    // 11
    'final ar = c.Argon2id(parallelism: 1, memory: 1000, iterations: 1, hashLength: 32);', // 12
    'final ch = c.Chacha20.poly1305Aead();',                          // 13
    'final xc = c.Xchacha20.poly1305Aead();',                         // 14
    'final ct = c.AesCtr.with192bits(macAlgorithm: c.MacAlgorithm.empty);', // 15
    'final b2 = c.Blake2b();',                                        // 16
    'final hk2 = c.Hkdf(hmac: c.Hmac(c.Sha1()), outputLength: 32);',  // 17
    'final p3 = c.Pbkdf2(iterations: 1000, bits: 128);',              // 18
  ), ['3 hmac-sha1 integrity', '4 hmac-sha512 integrity', '5 sha-256 integrity', '5 sha1 integrity', '6 p-384 confidentiality', '7 rsa-pss identity', '8 rsa-pkcs1 identity', '9 pbkdf2-sha256 confidentiality',
    '10 pbkdf2-sha1 confidentiality', '11 hkdf-sha256 confidentiality', '12 argon2 confidentiality', '13 chacha20-poly1305 confidentiality', '14 chacha20-poly1305 confidentiality', '15 aes-192 confidentiality',
    '16 blake2 integrity', '17 unknown confidentiality', '18 unknown confidentiality']);
  eq('lib/pc.dart', L(
    "import 'package:pointycastle/pointycastle.dart';",               // 1
    "final a = Digest('SHA3-256');",                                  // 2
    "final b = Mac('SHA-1/HMAC');",                                   // 3
    "final c = KeyDerivator('SHA-256/HMAC/PBKDF2');",                 // 4
    "final d = KeyDerivator('SHA-256/HKDF');",                        // 5
    "final e = KeyDerivator('scrypt');",                              // 6
    "final f = BlockCipher('DESede/CBC');",                           // 7
    "final g = PaddedBlockCipher('AES/CBC/PKCS7');",                  // 8
    "final h = Signer('SHA-256/PSS');",                               // 9
    "final i = Signer('SHA-256/ECDSA');",                             // 10
    "final j = Signer('SHA-1/RSA');",                                 // 11
    "final k = AsymmetricBlockCipher('RSA/OAEP');",                   // 12
    "final l = AsymmetricBlockCipher('RSA/PKCS1');",                  // 13
    'final m = RSAKeyGenerator()..init(ParametersWithRandom(RSAKeyGeneratorParameters(BigInt.parse("65537"), 2048, 64), rnd));', // 14
    "final n = RSASigner(SHA256Digest(), '0609608648016503040201');", // 15
    'final o = RSASigner(SHA1Digest(), "06052b0e03021a");',           // 16
    'final p = PSSSigner(RSAEngine(), SHA256Digest(), SHA256Digest());', // 17
    'final q = PKCS1Encoding(RSAEngine());',                          // 18
    'final r = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64));', // 19
    'final s = ECKeyGeneratorParameters(ECCurve_prime256v1());',      // 20
    'final t = SHA512Digest();',                                      // 21
    'final u = Scrypt();',                                            // 22
    'final v = Argon2BytesGenerator();',                              // 23
    'final w = DESedeEngine();',                                      // 24
    'final x = ChaCha20Poly1305(ChaCha7539Engine(), Poly1305());',    // 25
    'final y = HKDFKeyDerivator(SHA256Digest());',                    // 26
    "final z = Digest('Keccak/256');",                                // 27
    "final aa = Mac('SHA-256/CMAC');",                                // 28
    "final ab = KeyDerivator('argon2');",                             // 29
    "final ac = BlockCipher('Blowfish/CBC');",                        // 30
    "final ad = AsymmetricBlockCipher('ElGamal');",                   // 31
    "final ae = KeyDerivator('Other');",                              // 32
    "final af = AsymmetricBlockCipher('RSA');",                       // 33
    'final ag = RC4Engine();',                                        // 34
    'final ah = RSAEngine();',                                        // 35
    'final ai = MD5Digest();',                                        // 36
    "final aj = Signer('Ed25519');",                                  // 37
  ), ['2 sha3 integrity', '3 hmac-sha1 integrity', '4 pbkdf2-sha256 confidentiality', '5 hkdf-sha256 confidentiality', '6 scrypt confidentiality', '7 3des confidentiality', '8 aes-unknown confidentiality',
    '9 rsa-pss identity', '10 ecdsa identity', '11 rsa-pkcs1 identity', '11 sha1 identity', '12 rsa-oaep confidentiality', '13 rsa-pkcs1 confidentiality', '14 rsa identity', '15 rsa-pkcs1 identity',
    '16 rsa-pkcs1 identity', '16 sha1 identity', '17 rsa-pss identity', '18 rsa-pkcs1 confidentiality', '19 ecdsa identity', '20 p-256 identity', '21 sha-512 integrity', '22 scrypt confidentiality',
    '23 argon2 confidentiality', '24 3des confidentiality', '25 chacha20-poly1305 confidentiality', '26 hkdf-sha256 confidentiality', '29 argon2 confidentiality', '33 rsa confidentiality',
    '34 rc4 confidentiality', '36 md5 integrity']);
  eq('lib/pcaes.dart', L("import 'package:pointycastle/export.dart';", 'final key = Uint8List(16);', 'final c = CBCBlockCipher(AESEngine())..init(true, ParametersWithIV(KeyParameter(key), iv));', 'final ecdh = ECDHBasicAgreement();', "final dom = ECDomainParameters('prime256v1');", 'final r = RSAEngine();'),
    ['3 aes-128 confidentiality', '4 ecdh confidentiality', '5 p-256 confidentiality', '6 rsa confidentiality']);
  eq('lib/pc2.dart', L("import 'package:pointycastle/export.dart';", 'final a = KeyParameter(Uint8List(16));', 'final b = KeyParameter(Uint8List(32));', 'final c = AESEngine();', 'final d = KeyParameter(k);'),
    ['4 aes-unknown confidentiality']);
  eq('lib/enc.dart', L(
    "import 'package:encrypt/encrypt.dart';",                         // 1
    'final k1 = Key.fromLength(16);',                                 // 2
    'final e1 = Encrypter(AES(k1, mode: AESMode.gcm));',              // 3
    "final e2 = Encrypter(AES(Key.fromBase64('3Jnb0hZiHIzHTOih7t2cTEPEpY98Tu1wvQkPfq/XwqE=')));", // 4
    'final e3 = Encrypter(AES(Key.fromSecureRandom(24)));',           // 5
    'final e4 = Encrypter(AES(keyFromServer));',                      // 6
    'final r1 = Encrypter(RSA(publicKey: pub, privateKey: priv, encoding: RSAEncoding.OAEP));', // 7
    'final r2 = Encrypter(RSA(publicKey: pub));',                     // 8
    'final f = Encrypter(Fernet(key));',                              // 9
    'final s = Signer(RSASigner(RSASignDigest.SHA256, publicKey: pub, privateKey: priv));', // 10
    "final e5 = Encrypter(AES(Key.fromUtf8('0123456789')));",         // 11
  ), ['3 aes-128 confidentiality', '4 aes-256 confidentiality', '5 aes-192 confidentiality', '6 aes-unknown confidentiality', '7 rsa-oaep confidentiality', '8 rsa-pkcs1 confidentiality',
    '9 aes-128 confidentiality', '9 hmac-sha256 integrity', '10 rsa-pkcs1 identity', '11 aes-unknown confidentiality']);
  eq('lib/jwt.dart', L(
    "import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';",     // 1
    "final a = JWT(p).sign(SecretKey('s'));",                         // 2
    'final b = JWT(p).sign(RSAPrivateKey(pem));',                     // 3
    'final c = JWT(p).sign(ECPrivateKey(pem), algorithm: JWTAlgorithm.ES256K);', // 4
    "final d = JWT.verify(token, SecretKey('s'));",                   // 5
    'final e = JWT.verify(token, EdDSAPublicKey(bytes));',            // 6
    'final f = JWT(p).sign(EdDSAPrivateKey(bytes));',                 // 7
    'final g = JWTAlgorithm.PS384;',                                  // 8
  ), ['2 jwt-hs identity', '3 jwt-rs identity', '4 jwt-es identity', '5 jwt-hs identity', '6 jwt-eddsa identity', '7 jwt-eddsa identity', '8 jwt-ps identity']);
  eq('lib/jose.dart', L("import 'package:jose/jose.dart';", "final k = JsonWebKey.generate('ES384');", "builder.addRecipient(key, algorithm: 'RS256');", "builder2.addRecipient(key, algorithm: 'RSA-OAEP');"),
    ['2 jwt-es identity', '3 jwt-rs identity', '4 rsa-oaep confidentiality']);
  none('lib/nojose.dart', L("final m = {'algorithm': 'RS256'};", 'final x = f(algorithm: "HS256");'));
  eq('lib/pw.dart', L(
    "import 'package:dargon2_flutter/dargon2_flutter.dart';",         // 1
    "import 'package:dbcrypt/dbcrypt.dart';",                         // 2
    'final h = await argon2.hashPasswordString(pw, salt: s);',        // 3
    'final b = DBCrypt().hashpw(pw, DBCrypt().gensalt());',           // 4
    'final c = await FlutterBcrypt.hashPw(password: pw, salt: s);',   // 5
    'final ok = await DArgon2Flutter.verifyHashString(pw, h);',       // 6
  ), ['1 argon2 confidentiality', '2 bcrypt confidentiality', '3 argon2 confidentiality', '4 bcrypt confidentiality', '5 bcrypt confidentiality', '6 argon2 confidentiality']);
  eq('lib/io.dart', L("import 'dart:io';", 'final c = SecurityContext()', "  ..setTrustedCertificates('certs/ca.pem')", '  ..useCertificateChainBytes(chain);',
    "final key = await rootBundle.loadString('assets/certs/client.key');", 'c.usePrivateKeyBytes(utf8.encode(key));', "final e = Platform.environment['KEY'] ?? 'certs/dev.key';"),
    ['3 x509-classic identity', '4 x509-classic identity', '5 private-key-file confidentiality']);
  eq('lib/bu.dart', L(
    "import 'package:basic_utils/basic_utils.dart';",                 // 1
    'final kp = CryptoUtils.generateRSAKeyPair(keySize: 2048);',      // 2
    'final s = CryptoUtils.rsaSign(priv, bytes);',                    // 3
    'final e = CryptoUtils.generateEcKeyPair();',                     // 4
    'final t = CryptoUtils.getSha1ThumbprintFromBytes(der);',         // 5
    'final csr = X509Utils.generateRsaCsrPem(attrs, priv, pub);',     // 6
    'final x = CryptoUtils.getBytesFromPEMString(pem);',              // 7
    'final y = CryptoUtils.getSha256ThumbprintFromBytes(der);',       // 8
  ), ['2 rsa identity', '3 rsa-pkcs1 identity', '4 ecdsa identity', '5 sha1 integrity', '6 x509-classic identity', '8 sha-256 integrity']);
  none('lib/nobu.dart', L('final kp = CryptoUtils.generateRSAKeyPair();'));
  eq('lib/wc.dart', L(
    "import 'package:webcrypto/webcrypto.dart';",                     // 1
    'final d = await Hash.sha256.digestBytes(data);',                 // 2
    'final h = await HmacSecretKey.importRawKey(key, Hash.sha1);',    // 3
    'final p = await Pbkdf2SecretKey.importRawKey(pw); final b = await p.deriveBits(256, Hash.sha256, salt, 1000);', // 4
    'final a = await AesGcmSecretKey.generateKey(256);',              // 5
    'final e = await EcdsaPrivateKey.generateKey(EllipticCurve.p384);', // 6
    'final x = await EcdhPrivateKey.generateKey(EllipticCurve.p256);', // 7
    'final r = await RsaOaepPrivateKey.generateKey(2048, BigInt.from(65537), Hash.sha256);', // 8
    'final s = await RsassaPkcs1V15PrivateKey.generateKey(2048, BigInt.from(65537), Hash.sha256);', // 9
    'final hk = await HkdfSecretKey.importRawKey(ikm); final o = await hk.deriveBits(256, Hash.sha256, salt, info);', // 10
    'final q = await RsaPssPrivateKey.generateKey(2048, BigInt.from(65537), Hash.sha256);', // 11
    'final c = await AesCbcSecretKey.generateKey(128);',              // 12
  ), ['2 sha-256 integrity', '3 hmac-sha1 integrity', '4 pbkdf2-sha256 confidentiality', '5 aes-256 confidentiality', '6 p-384 identity', '7 p-256 confidentiality', '8 rsa-oaep confidentiality',
    '9 rsa-pkcs1 identity', '10 hkdf-sha256 confidentiality', '11 rsa-pss identity', '12 aes-128 confidentiality']);
  none('lib/nowc.dart', L('final d = await Hash.sha256.digestBytes(data);', 'final a = await AesGcmSecretKey.generateKey(256);'));
});

test('Dart decoy: a dropdown of algorithm names', () => {
  none('lib/widgets/algorithm_picker.dart', L(
    "import 'package:flutter/material.dart';",
    '/// Shows a dropdown of algorithms: sha256.convert, Hmac(sha1, key), AesGcm.with128bits()',
    'class AlgorithmPicker extends StatelessWidget {',
    "  static const options = ['SHA-1', 'SHA-256', 'MD5', 'AES-128', 'RS256'];",
    "  final String sha256 = 'SHA-256';",
    "  final md5Label = 'MD5 (legacy)';",
    '  @override',
    '  Widget build(BuildContext context) {',
    '    final hint = \'Digest("SHA-1") and Signer("SHA-256/RSA") are deprecated\';',
    '    final doc = """',
    '    Hmac(sha256, key).convert(bytes) and AesGcm.with256bits()',
    '    """;',
    '    return DropdownButton<String>(items: options.map((o) => DropdownMenuItem(value: o, child: Text(o))).toList(), onChanged: (_) {});',
    '  }',
    '}',
  ));
});

test('manifests: cpanfile, rockspec, mix.exs, rebar.config, .app.src, .cabal, hpack, pubspec', () => {
  eq('cpanfile', L("requires 'perl', '5.026';", "requires 'Mojolicious', '9.0';", "requires 'Crypt::Eksblowfish::Bcrypt';", "requires 'Digest::SHA';", "on 'test' => sub {", "    requires 'Digest::MD5', '2.55';",
    '};', 'recommends "Crypt::PasswdMD5";', "# requires 'Crypt::DES';"),
    ['3 bcrypt confidentiality', '6 md5 integrity', '8 md5 confidentiality']);
  eq('app-1.0-1.rockspec', L('package = "app"', 'version = "1.0-1"', 'description = { summary = "uses bcrypt" }', 'dependencies = {', '   "lua >= 5.1",', '   "lua-resty-jwt >= 0.2.0",', '   "bcrypt >= 2.1",', '   "lua-resty-rsa",', '}'),
    ['4 bcrypt confidentiality', '4 rsa identity']);
  eq('mix.exs', L('defmodule Api.MixProject do', '  defp deps do', '    [{:phoenix, "~> 1.7"}, {:bcrypt_elixir, "~> 3.0"}, {:ex_secp256k1, "~> 0.7"}, {:jose, "~> 1.11"},', '     {:argon2_elixir, "~> 4.0"}, {:blake3, "~> 1.0"}]', '  end', 'end'),
    ['3 bcrypt confidentiality', '3 secp256k1 identity', '4 argon2 confidentiality', '4 blake3 integrity']);
  none('mix.exs', L('defmodule Shop.MixProject do', '  defp deps, do: [{:phoenix, "~> 1.7"}, {:plug_crypto, "~> 2.0"}, {:x509, "~> 0.8"}, {:comeonin, "~> 5.0"}]', 'end'));
  eq('rebar.config', L('{erl_opts, [debug_info]}.', '{deps, [', '    {cowboy, "2.10.0"},', '    {bcrypt, "1.2.2"},', '    pbkdf2,', '    jsx', ']}.', '{plugins, [bcrypt]}.'),
    ['2 bcrypt confidentiality', '2 pbkdf2-sha1 confidentiality']);
  eq('src/gate.app.src', L('{application, gate, [{vsn, "1.0.0"},', '  {applications, [kernel, stdlib, crypto, ssl, bcrypt]}]}.'), ['2 bcrypt confidentiality']);
  eq('svc.cabal', L('cabal-version: 2.4', 'name:          svc', 'library', '  exposed-modules: Svc', '  Build-Depends:   base >=4.14 && <5', '                 , bytestring', '                 , cryptonite >= 0.29',
    '                 , bcrypt', '                 , ed25519', '  default-language: Haskell2010', 'executable svc', '  build-depends: base, argon2', 'test-suite t', '  other-modules: Ed25519Spec, cryptohash-md5'),
    ['5 bcrypt confidentiality', '5 ed25519 identity', '12 argon2 confidentiality']);
  eq('package.yaml', L('name: svc', 'version: 0.1.0', 'dependencies:', '- base >= 4.7 && < 5', '- argon2', '- cryptohash-sha256', 'library:', '  source-dirs: src', '  dependencies:', '  - ed25519', 'extra-source-files:', '- bcrypt.md'),
    ['5 argon2 confidentiality', '6 sha-256 integrity', '10 ed25519 identity']);
  none('package.yaml', L('name: web', 'dependencies:', '- bcrypt'));
  none('config/package.yaml', L('dependencies:', '- bcrypt', 'scripts: {}'));
  eq('pubspec.yaml', L('name: wallet', 'environment:', '  sdk: ">=3.0.0 <4.0.0"', 'dependencies:', '  flutter:', '    sdk: flutter', '  crypto: ^3.0.3', '  dargon2_flutter: ^3.3.0', '  bcrypt: ^1.1.3',
    'dev_dependencies:', '  x25519: ^0.1.1', 'dependency_overrides:', '  ed25519_edwards: any', 'flutter:', '  bcrypt: no'),
    ['8 argon2 confidentiality', '9 bcrypt confidentiality', '11 x25519 confidentiality', '13 ed25519 identity']);
  none('pubspec.yaml', L('name: picker', 'description: shows bcrypt and argon2 labels', 'dependencies:', '  flutter:', '    sdk: flutter', '  intl: ^0.18.0', 'flutter:', '  assets:', '    - assets/bcrypt.png'));
});

test('private key files: loaded from the repository, never from an absolute path or the environment', () => {
  eq('lib/Keys.pm', L("open(my $fh, '<', 'keys/signing.pem') or die;", "my $k = read_file('/etc/ssl/private/server.key');", "my $p = $ENV{KEY} // 'certs/dev.key';",
    "print 'certs/server.key';", "my $name = 'server.key';", "my $s = slurp 'keys/private.pem';"),
    ['1 private-key-file confidentiality', '6 private-key-file confidentiality']);
  eq('lib/keys.ex', L('def k, do: File.read!(Path.join(:code.priv_dir(:app), "keys/server.key"))', 'def e, do: System.get_env("KEY_PATH", "priv/keys/server.key")', 'def l, do: Logger.info("key at priv/keys/a.key")',
    "def c, do: File.read!('priv/certs/server.pem')"), ['1 private-key-file confidentiality']);
  eq('lib/k.dart', L("final k = File('keys/private.pem').readAsStringSync();", "final c = File('keys/cert.pem').readAsStringSync();", "final p = 'keys/x.key';"), ['1 private-key-file confidentiality']);
  none('src/K.hs', L('main = putStrLn "keys/private.pem"'));
  none('lua/k.lua', L('local path = "/etc/nginx/ssl/server.key"', 'local f = io.open(path)', 'ngx.say("certs/server.key")'));
  assert.ok(vias('lib/k.dart', "final k = File('keys/private.pem').readAsStringSync();").every((v) => !/\(|private\.pem/.test(v)), 'the via names no path');
});

test('edges: Perl q{} strings, Lua table and string calls, bound JWT headers, sized keys, unimported names', () => {
  // Perl q{} / qq|| strings are words; qw() import lists stay code
  eq('lib/Help.pm', L(
    'use Digest::SHA qw(sha1_hex);',                                  // 1
    'my $help = q{Digest::MD5->new and md5_hex($x) {nested} sha1_hex($y)};', // 2
    'my $more = qq|sha1_hex($y)|;',                                   // 3
    'my $tpl = q(Crypt::CBC->new(-cipher => "DES"));',                // 4
    'my $real = Digest::SHA->new(256);',                              // 5
    'my $h = $q{sha1_hex}; my $uniq = uniq(sha1_hex($z));',           // 6
  ), ['1 sha1 integrity', '5 sha-256 integrity', '6 sha1 integrity']);
  none('lib/Open.pm', L('use Digest::SHA;', 'my $t = q{ never closed', 'sha1_hex($x);', 'Digest::MD5->new;'));
  assert.equal(NS.keyPath('keys/deploy_id_rsa'), true);
  assert.equal(NS.keyPath('keys/deploy_id_rsa.pub'), false);
  // Lua: a table call reads its own table only; a string call reads its string
  eq('lua/pk.lua', L('local pkey = require "resty.openssl.pkey"', 'local digest = require "resty.openssl.digest"', 'local a = pkey.new{ bits = 4096 }', 'local b = pkey.new{ type = "ED448" }',
    'local c = pkey.new{ type = "EC", curve = "prime256v1" }', 'local d = digest.new"md5"', 'local e = digest.new"sha512"'),
    ['3 rsa identity', '4 ed448 identity', '5 p-256 identity', '6 md5 integrity', '7 sha-512 integrity']);
  eq('lua/jwtb.lua', L('local jwt = require "resty.jwt"', 'local ALG = "RS512"', 'local t = jwt:sign(key, { header = { typ = "JWT", alg = ALG }, payload = p })'), ['3 jwt-rs identity']);
  eq('kong/plugins/auth/handler.lua', L('local jwt_decoder = require "kong.plugins.jwt.jwt_parser"', 'local credential = { key = k, algorithm = "HS256" }', 'local jwt, err = jwt_decoder:new(token)'), ['2 jwt-hs identity']);
  none('lua/nojwt.lua', L('local cfg = require "config"', 'local credential = { algorithm = "HS256" }'));
  eq('lua/q.lua', L("require 'crypto'", 'local d = crypto.digest("md5", s)', 'local e = other.digest("md5", s)'), ['2 md5 integrity']);
  // Elixir: a key bound to a literal of no AES size leaves the file's key size to decide
  eq('lib/k20.ex', L('key = :crypto.strong_rand_bytes(32)', 'k20 = "01234567890123456789"', ':crypto.crypto_one_time(:aes_gcm, k20, iv, d, true)'), ['3 aes-256 confidentiality']);
  eq('lib/cas.ex', L('opts = [cacerts: :public_key.cacerts_get()]'), ['1 x509-classic identity']);
  // Haskell and Dart names without the library that gives them meaning
  none('src/Bare.hs', L('module Bare where', 'm :: HMAC SHA1', 'c = SEC_p256r1'));
  none('lib/bare.dart', L('final s = RSASigner(SHA256Digest(), "x");', "final d = ECDomainParameters('prime256v1');"));
  none('lib/enc_only.dart', L("import 'package:encrypt/encrypt.dart';", 'final x = OAEPEncoding(e);'));
  eq('lib/wc2.dart', L("import 'package:webcrypto/webcrypto.dart';", 'final hk = await HkdfSecretKey.importRawKey(ikm);', 'final o = await hk.deriveBits(256, Hash.sha1, salt, info);',
    'final hm = await HmacSecretKey.importRawKey(key, mystery);'), ['2 unknown confidentiality', '4 unknown integrity']);
  eq('lib/wc3.dart', L("import 'package:webcrypto/webcrypto.dart';", 'final p = await Pbkdf2SecretKey.importRawKey(pw);'), ['2 unknown confidentiality']);
});

test('edges: the ssl application protocol_version, and Net::SSH2 key files', () => {
  eq('config/sys.config', L("[{ssl, [{protocol_version, ['tlsv1.2', 'tlsv1.3']}]},", ' {app, [{protocol_version, 3}]}].'), ['1 tls-classic confidentiality']);
  eq('lib/Ssh.pm', L('my $ssh = Net::SSH2->new;', "$ssh->auth_publickey('deploy', 'keys/deploy_id_ed25519.pub', 'keys/deploy_id_ed25519');"), ['2 private-key-file confidentiality']);
});

// ── constants read through their bindings, in every language this module reads ──────────────────────────────────────

test('reading helpers: table fields, hash elements, attribute keys, macros with parameters, enum fields, calls kept whole', () => {
  const lua = L('local conf = { key_bits = 128, aes = { mode = "gcm" } }', 'M.cfg = { alg = "sha256" }', 'local mode = "cbc"');
  assert.equal(NS.val(lua, 'lua', 'conf.key_bits'), '128');
  assert.equal(NS.val(lua, 'lua', 'conf["key_bits"]'), '128');
  assert.equal(NS.val(lua, 'lua', "conf['aes']['mode']"), 'gcm', 'a field of a table inside the table');
  assert.equal(NS.val(lua, 'lua', 'M.cfg.alg'), 'sha256', 'a table set on a module field');
  assert.equal(NS.val(lua, 'lua', 'aes.cipher(conf.key_bits, mode)'), 'aes.cipher(conf.key_bits, mode)', 'a call with arguments is not its last argument');
  assert.equal(NS.val(L('local cfg = {}', 'cfg.alg = "md5"'), 'lua', 'cfg.alg'), 'md5', 'a field the table does not hold is read where it is assigned');
  const pl = L("our %CFG = (cipher => 'AES', keysize => 32);", "my $conf = { alg => 'HS512' };", "use constant REF => { digest => 'MD5' };", "my %cipher = (cipher => 'DES');");
  assert.equal(NS.val(pl, 'perl', '$CFG{keysize}'), '32');
  assert.equal(NS.val(pl, 'perl', '$CFG{"cipher"}'), 'AES');
  assert.equal(NS.val(pl, 'perl', '$conf->{alg}'), 'HS512');
  assert.equal(NS.val(pl, 'perl', 'REF->{digest}'), 'MD5');
  assert.equal(NS.val(pl, 'perl', '$cipher{cipher}'), 'DES', 'the hash the element names, not the first key of that name');
  const ex = L('@opts [digest: :sha384, rounds: 3]', '@cfg %{cipher: :aes_256_gcm}', '@alg Application.compile_env(:app, :alg, :sha512)', '@pin Application.fetch_env!(:app, :pin)');
  assert.equal(NS.val(ex, 'elixir', '@opts[:digest]'), 'sha384');
  assert.equal(NS.val(ex, 'elixir', '@cfg.cipher'), 'aes_256_gcm');
  assert.equal(NS.val(ex, 'elixir', '@alg'), 'sha512', 'an attribute set from compile_env reads its default');
  assert.equal(NS.val(ex, 'elixir', '@pin'), 'Application.fetch_env!(:app, :pin)', 'no default, no value');
  const erl = L('-define(ALG(), sha512).', '-define(PICK(A, B), B).', '-define(KIND(X), md5).', '-define(PLAIN, sha224).');
  assert.equal(NS.val(erl, 'erlang', '?ALG()'), 'sha512');
  assert.equal(NS.val(erl, 'erlang', '?PICK(sha1, sha256)'), 'sha256', 'a body that is a parameter is the argument given for it');
  assert.equal(NS.val(erl, 'erlang', '?KIND(foo)'), 'md5');
  assert.equal(NS.val(erl, 'erlang', '?PLAIN'), 'sha224');
  assert.equal(NS.val(erl, 'erlang', '?NONE(x)'), '?NONE(x)');
  const dart = L("enum KeyCurve { device('secp256k1'), server('secp384r1', 2); const KeyCurve(this.id, [this.rank = 0]); final String id; final int rank; }",
    'enum Plain { secp256k1, prime256v1 }', "enum Named { a(id: 'secp521r1'); const Named({required this.id}); final String id; }", 'final curve = KeyCurve.server;');
  assert.equal(NS.val(dart, 'dart', 'KeyCurve.server.id'), 'secp384r1');
  assert.equal(NS.val(dart, 'dart', 'KeyCurve.device.id'), 'secp256k1');
  assert.equal(NS.val(dart, 'dart', 'Plain.prime256v1.name'), 'prime256v1', 'an enum value is named by its name');
  assert.equal(NS.val(dart, 'dart', 'Named.a.id'), 'secp521r1');
  assert.equal(NS.val(dart, 'dart', 'curve.id'), 'secp384r1', 'a field of a name bound to an enum value');
  assert.equal(NS.val(dart, 'dart', 'KeyCurve.other.label'), 'KeyCurve.other.label');
});

test('Elixir: a value piped into a call is its first argument, and module attributes hold the algorithm', () => {
  eq('lib/ferry/webhooks/signer.ex', L(
    'defmodule Ferry.Webhooks.Signer do',                                     // 1
    '  @moduledoc """',                                                       // 2
    '  :hmac |> :crypto.mac(:md5, k, d) is how the old docs spelled it',      // 3
    '  """',                                                                  // 4
    '  @mac_digest :sha256',                                                  // 5
    '  def sign(k, d) do',                                                    // 6
    '    :hmac',                                                              // 7
    '    |> :crypto.mac(@mac_digest, k, d)',                                  // 8
    '    |> Base.encode16(case: :lower)',                                     // 9
    '  end',                                                                  // 10
    '  def h(d), do: :sha512 |> :crypto.hash(d)',                             // 11
    '  def m(d), do: d |> then(&:crypto.hash(:md5, &1))',                     // 12
    '  def v(m, s), do: m |> Plug.Crypto.MessageVerifier.sign(s, :sha384)',   // 13
    '  def j(s), do: "HS512" |> Joken.Signer.create(s)',                      // 14
    '  def e, do: @curve |> X509.PrivateKey.new_ec()',                        // 15
    '  @curve :secp384r1',                                                    // 16
    '  def g, do: :ecdh |> :crypto.generate_key(@curve)',                     // 17
    '  def p(m, k), do: m |> :public_key.sign(:sha, k)',                      // 18
    '  def x(k, d), do: Logger.info("piped :hmac |> :crypto.mac(:md5, k, d)")', // 19
    '  # :hmac |> :crypto.mac(:md5, k, d)',                                   // 20
    '  def u(a, d), do: alg(a) |> :crypto.hash(d)',                           // 21
    '  def w(k, d), do: :crypto.mac(:hmac, @mac_digest, k, d)',               // 22
    'end',                                                                    // 23
  ), ['8 hmac-sha256 integrity', '11 sha-512 integrity', '12 md5 integrity', '13 hmac-sha384 integrity', '14 jwt-hs identity', '15 p-384 identity', '17 p-384 confidentiality',
    '18 rsa identity', '18 sha1 identity', '21 unknown integrity', '22 hmac-sha256 integrity']);
  // attributes hold lists, keyword lists, maps and the defaults compile_env gives
  eq('lib/edge/tls.ex', L(
    'defmodule Edge.TLS do',                                                  // 1
    '  @groups [:x25519mlkem768, :x25519, :secp256r1]',                       // 2
    '  @classic ~w(x25519 secp256r1)a',                                       // 3
    '  @versions [:"tlsv1.3"]',                                               // 4
    '  def opts, do: [versions: @versions, supported_groups: @groups]',       // 5
    '  def old, do: [eccs: @classic]',                                        // 6
    '  def v, do: [versions: @versions]',                                     // 7
    '  @digest Application.compile_env(:edge, :digest, :sha512)',             // 8
    '  def h(x), do: :crypto.hash(@digest, x)',                               // 9
    '  @kdf [digest: :sha384, rounds: 3]',                                    // 10
    '  def k(x), do: :crypto.hash(@kdf[:digest], x)',                         // 11
    '  @curve :secp256r1',                                                    // 12
    '  def s(m, k), do: :crypto.sign(:ecdsa, :sha256, m, [k, @curve])',       // 13
    '  @padding [rsa_padding: :rsa_pkcs1_pss_padding]',                           // 14
    '  def r(m, k), do: :crypto.sign(:rsa, :sha256, m, k, @padding)',             // 15
    '  @jwt_algs ["RS256", "ES384"]',                                         // 16
    '  def j, do: Joken.Config.default_claims(allowed_algos: @jwt_algs)',     // 17
    '  @jwk_curve "P-521"',                                                   // 18
    '  def g, do: JOSE.JWK.generate_key({:ec, @jwk_curve})',                  // 19
    'end',                                                                    // 20
  ), ['5 tls-pq-hybrid confidentiality', '6 tls-classic confidentiality', '7 tls-classic confidentiality', '9 sha-512 integrity', '11 sha-384 integrity', '13 p-256 identity',
    '15 rsa-pss identity', '17 jwt-es identity', '17 jwt-rs identity', '19 p-521 identity']);
  // the names alone: a pipe into another call, attributes never given to a crypto call, a doc string
  none('lib/pipeline.ex', L('defmodule Pipeline do', '  @digest :sha256', '  @groups [:x25519mlkem768]', '  def run(x), do: :hmac |> Map.get(x)', '  def s(x), do: x |> String.upcase()',
    '  @doc "pipe :hmac |> :crypto.mac(@digest, k, d)"', '  def t, do: [label: @groups]', 'end'));
});

test('Erlang: -define macros, with parameters and without, wherever an algorithm, a group list or a cipher list is taken', () => {
  eq('src/relay_tls.erl', L(
    '-module(relay_tls).',                                                    // 1
    '%% -define(OLD, [x25519mlkem768]) was the list before',                  // 2
    '-define(GROUPS, [x25519mlkem768, x25519, secp256r1]).',                  // 3
    '-define(CLASSIC(), [x25519, secp256r1]).',                               // 4
    '-define(CIPHERS, ["TLS_AES_256_GCM_SHA384"]).',                          // 5
    '-define(DIGEST(), sha512).',                                             // 6
    '-define(PICK(Kind), Kind).',                                             // 7
    '-define(MAC(Alg, K, D), crypto:mac(hmac, Alg, K, D)).',                  // 8
    "listen() -> [{versions, ['tlsv1.3']}, {supported_groups, ?GROUPS}, {certfile, \"priv/cert.pem\"}].", // 9
    'legacy() -> [{supported_groups, ?CLASSIC()}].',                          // 10
    'ciphers() -> [{ciphers, ?CIPHERS}].',                                    // 11
    'h(X) -> crypto:hash(?DIGEST(), X).',                                     // 12
    'p(X) -> crypto:hash(?PICK(md5), X).',                                    // 13
    'm(K, D) -> ?MAC(sha384, K, D).',                                         // 14
    'n(Alg, K, D) -> crypto:mac(hmac, Alg, K, D).',                           // 15
    'g() -> Groups = [x25519mlkem768], [{eccs, Groups}].',                    // 16
    'f() -> [{eccs, groups()}].',                                             // 17
    'groups() -> [secp384r1].',                                               // 18
    "v() -> [{versions, ['tlsv1.2']}, {ciphers, ?CIPHERS}].",                 // 19
  ), ['8 hmac-sha384 integrity', '9 tls-pq-hybrid confidentiality', '9 x509-classic identity', '10 tls-classic confidentiality', '11 tls-classic confidentiality', '12 sha-512 integrity',
    '13 md5 integrity', '15 unknown integrity', '16 tls-pq-hybrid confidentiality', '17 tls-classic confidentiality', '19 tls-classic confidentiality']);
  // the practice shape: one list offering the hybrid is one tls-pq-hybrid, and no tls-classic for its fallbacks
  eq('src/front.erl', L('-module(front).', '-define(GROUPS, [x25519mlkem768, x25519, secp256r1]).', 'opts() ->', "    [{versions, ['tlsv1.3']},", '     {supported_groups, ?GROUPS},',
    '     {cacertfile, "/etc/relay/ca.pem"}].'), ['4 tls-pq-hybrid confidentiality', '5 tls-pq-hybrid confidentiality', '6 x509-classic identity']);
  // a macro's parameter is read only inside that macro; a macro naming groups outside a TLS setting is not a use
  eq('src/sig.erl', L('-module(sig).', '-define(H(Alg, D), crypto:hash(Alg, D)).', 'a(D) -> ?H(sha256, D).', 'b(Alg, D) -> crypto:hash(Alg, D).', '-define(CURVE, secp256r1).',
    'c(M, K) -> crypto:sign(ecdsa, sha256, M, [K, ?CURVE]).', 'd() -> public_key:generate_key({namedCurve, ?CURVE}).'),
    ['2 sha-256 integrity', '4 unknown integrity', '6 p-256 identity', '7 p-256 identity']);
  eq('src/kdf.erl', L('-module(kdf).', 'k(Pw, S) -> pbkdf2:pbkdf2(?PRF, Pw, S, 4096).', '-define(PRF, {hmac, sha256}).'), ['2 pbkdf2-sha256 confidentiality']);
  none('src/labels.erl', L('-module(labels).', '-define(GROUPS, [x25519mlkem768, x25519]).', '-define(LABEL, "sha256 x25519mlkem768").', 'show() -> io:format("~p ~s~n", [?GROUPS, ?LABEL]).'));
});

test('Dart: const, final, static const, top-level and class-level, and enum values, wherever a curve or algorithm is taken', () => {
  eq('lib/sync/note_signer.dart', L(
    "import 'package:pointycastle/export.dart';",                             // 1
    '/// Uses ECDomainParameters(curveName) with secp256k1.',                 // 2
    'class NoteSigner {',                                                     // 3
    '  static ECDomainParameters get domain => ECDomainParameters(curveName);', // 4
    "  static const curveName = 'secp256k1';",                                // 5
    "  final label = 'ECDomainParameters(curveName)';",                       // 6
    '}',                                                                      // 7
    "const kCurve = 'prime256v1';",                                           // 8
    "enum KeyCurve { device('secp256k1'), server('secp521r1'); const KeyCurve(this.id); final String id; }", // 9
    'enum Plain { secp256k1, prime256v1 }',                                   // 10
    "enum Named { a(id: 'secp384r1'); const Named({required this.id}); final String id; }", // 11
    'final a = ECDomainParameters(kCurve);',                                  // 12
    'final b = ECDomainParameters(KeyCurve.server.id);',                      // 13
    'final c = ECDomainParameters(Plain.prime256v1.name);',                   // 14
    'final d = ECDomainParameters(Named.a.id);',                              // 15
    'final curve = KeyCurve.device;',                                         // 16
    'final e = ECDomainParameters(curve.id);',                                // 17
    "class Cfg { static const digestName = 'SHA-512'; static const signer = 'SHA-256/ECDSA'; }", // 18
    'final f = Digest(Cfg.digestName);',                                      // 19
    'final g = Signer(Cfg.signer);',                                          // 20
    'final h = ECDomainParameters(unknownName);',                             // 21
    'final i = Digest(bytes);',                                               // 22
    "final j = ECDomainParameters('secp384r1');",                             // 23
  ), ['4 secp256k1 identity', '12 p-256 identity', '13 p-521 identity', '14 p-256 identity', '15 p-384 identity', '17 secp256k1 identity', '19 sha-512 integrity', '20 ecdsa identity',
    '23 p-384 identity']);
  eq('lib/auth/token.dart', L("import 'package:jose/jose.dart';", "const kAlg = 'ES256';", 'void sign(JsonWebSignatureBuilder b, JsonWebKey key) { b.addRecipient(key, algorithm: kAlg); }',
    'final k = JsonWebKey.generate(kAlg);', 'final u = JsonWebKey.generate(other);', "final l = JsonWebKey.generate('RS256');"), ['3 jwt-es identity', '4 jwt-es identity', '6 jwt-rs identity']);
  eq('lib/webhook.dart', L("import 'package:crypto/crypto.dart';", 'final hashAlg = sha512;', 'final digest = sha1.convert(body);',
    'String sign(List<int> key, List<int> b) => Hmac(hashAlg, key).convert(b).toString();', 'String other(List<int> key, List<int> b) => Hmac(keyed, key).convert(b).toString();',
    'final mac = Hmac(sha256, key);'), ['3 sha1 integrity', '4 hmac-sha512 integrity', '6 hmac-sha256 integrity']);
  // the names alone: a constant shown in a label, a file without pointycastle
  none('lib/settings/curve_picker.dart', L("import 'package:flutter/material.dart';", "const curveName = 'secp256k1';", 'enum Curve { secp256k1, prime256v1 }',
    'Widget build(BuildContext c) => Text(curveName + Curve.prime256v1.name);', 'final p = ECDomainParameters(curveName);'));
});

test('Lua: locals and table fields set in the same file, wherever resty and luaossl modules take a size or a name', () => {
  eq('lib/edge_auth/session.lua', L(
    'local aes = require "resty.aes"',                                        // 1
    'local hmac = require "resty.hmac"',                                      // 2
    'local KEY_BITS = 256',                                                   // 3
    'local _M = {}',                                                          // 4
    '_M.config = { key_bits = 192, mode = "gcm" }',                           // 5
    'local conf = {',                                                         // 6
    '  key_bits = 128,',                                                      // 7
    '  mode     = "cbc",',                                                    // 8
    '  upstream_mac = hmac.ALGOS.MD5,',                                       // 9
    '}',                                                                      // 10
    'local a = aes:new(k, nil, aes.cipher(conf.key_bits, conf.mode), { iv = iv })', // 11
    'local b = aes:new(k, nil, aes.cipher(KEY_BITS, "gcm"), aes.hash.sha256)', // 12
    'local c = aes:new(k, nil, aes.cipher(_M.config.key_bits))',              // 13
    'local cipher = aes.cipher(conf["key_bits"])',                            // 14
    'local d = aes:new(k, nil, cipher, { iv = iv })',                         // 15
    'local e = aes:new(k, nil, aes.cipher(bits), { iv = iv })',               // 16
    'local f = aes:new(k, nil, aes.cipher(), { iv = iv })',                   // 17
    'local h = hmac:new(secret, conf.upstream_mac)',                          // 18
    'ngx.log(ngx.ERR, "aes:new(k, nil, aes.cipher(256))")',                   // 19
    'local g = aes:new(k, nil, aes.cipher(nil, "cbc"), { iv = iv })',         // 20
  ), ['11 aes-128 confidentiality', '12 aes-256 confidentiality', '12 sha-256 confidentiality', '13 aes-192 confidentiality', '13 md5 confidentiality', '15 aes-128 confidentiality', '16 aes-unknown confidentiality',
    '17 aes-128 confidentiality', '18 hmac-md5 integrity', '20 aes-128 confidentiality']);
  eq('lib/crypto/box.lua', L(
    'local cipher = require "resty.openssl.cipher"',                          // 1
    'local digest = require("openssl.digest")',                               // 2
    'local rsa = require "resty.rsa"',                                        // 3
    'local CONF = { cipher = "aes-256-gcm", digest = "sha384", rsa = { algorithm = "SHA1" } }', // 4
    'local c = cipher.new(CONF.cipher)',                                      // 5
    'local d = digest.new(CONF.digest)',                                      // 6
    'local r = rsa:new(CONF.rsa)',                                            // 7
    'local ssl = require "ssl"',                                              // 8
    'local GROUPS = "X25519MLKEM768:X25519"',                                 // 9
    'local params = { mode = "client", protocol = "tlsv1_3", curves_list = GROUPS }', // 10
    'local conn = ssl.wrap(sock, params)',                                    // 11
    'local context = require "openssl.ssl.context"',                          // 12
    'local ctx = context.new("TLS", false)',                                  // 13
    'ctx:setGroups(GROUPS)',                                                  // 14
  ), ['3 rsa identity', '5 aes-256 confidentiality', '6 sha-384 integrity', '7 rsa-pkcs1 identity', '7 sha1 identity', '11 tls-pq-hybrid confidentiality', '13 tls-pq-hybrid confidentiality',
    '14 tls-pq-hybrid confidentiality']);
  // a context made on the first line, its groups set later on the name it is bound to; another context keeps its own
  eq('lib/ctx.lua', L('local ctx = require("openssl.ssl.context").new("TLS", true)', 'local GROUPS = "X25519MLKEM768:X25519"', 'ctx:setGroups(GROUPS)',
    'local other = require("openssl.ssl.context").new("TLS", true)', 'other:setCipherList("HIGH")'),
    ['1 tls-pq-hybrid confidentiality', '4 tls-classic confidentiality']);
  // the names alone: a settings table read only by a log line, a long string
  none('lib/report.lua', L('local conf = { key_bits = 128, cipher = "aes-256-gcm" }', 'ngx.log(ngx.INFO, "cipher ", conf.cipher, " bits ", conf.key_bits)', 'local s = [[ aes:new(k, nil, aes.cipher(conf.key_bits)) ]]'));
});

test('Perl and Haskell: use constant, my and our, hash elements, top-level bindings', () => {
  eq('lib/Vault/Box.pm', L(
    'package Vault::Box;',                                                    // 1
    'use Crypt::CBC;',                                                        // 2
    "our %CFG = (cipher => 'Rijndael', keysize => 32);",                      // 3
    'my $c = Crypt::CBC->new(-key => $k, -cipher => $CFG{cipher}, -keysize => $CFG{keysize}, -pbkdf => "pbkdf2");', // 4
    'use Crypt::JWT qw(encode_jwt);',                                         // 5
    "my $conf = { alg => 'HS512' };",                                         // 6
    'my $t = encode_jwt(payload => $p, key => $k, alg => $conf->{alg});',     // 7
    'use Digest;',                                                            // 8
    "use constant DIGEST => 'SHA-384';",                                      // 9
    "use constant CFGREF => { digest => 'MD5' };",                            // 10
    'my $d = Digest->new(DIGEST);',                                           // 11
    'my $e = Digest->new(CFGREF->{digest});',                                 // 12
    'use Net::SSLeay;',                                                       // 13
    "use constant GROUPS => 'X25519MLKEM768:X25519';",                        // 14
    'Net::SSLeay::CTX_set1_groups_list($ctx, GROUPS);',                       // 15
    'print "Crypt::CBC->new(-cipher => $CFG{cipher})\\n";',                   // 16
    'Net::SSLeay::CTX_set_cipher_list($ctx, "ECDHE-ECDSA-AES256-GCM-SHA384");', // 17
  ), ['4 aes-256 confidentiality', '4 pbkdf2-sha256 confidentiality', '7 jwt-hs identity', '11 sha-384 integrity', '12 md5 integrity', '15 tls-pq-hybrid confidentiality',
    '17 tls-pq-hybrid confidentiality']);
  eq('lib/Edge.pm', L('use Net::SSLeay;', "use constant CURVES => 'X25519:P-256';", 'Net::SSLeay::CTX_set1_curves_list($ctx, CURVES);', 'Net::SSLeay::set_cipher_list($ssl, "HIGH");'),
    ['3 tls-classic confidentiality', '4 tls-classic confidentiality']);
  eq('src/Store/Digest.hs', L(
    'module Store.Digest where',                                              // 1
    'import Crypto.Hash',                                                     // 2
    'import Crypto.KDF.PBKDF2',                                               // 3
    'digestAlg :: SHA256',                                                    // 4
    'digestAlg = SHA256',                                                     // 5
    'kdfHash = SHA1',                                                         // 6
    'contentHash bs = hashWith digestAlg bs',                                 // 7
    'derive pw salt = generate (prfHMAC kdfHash) (Parameters 4096 32) pw salt', // 8
    'other alg bs = hashWith alg bs',                                         // 9
    '-- hashWith digestAlg in a comment',                                     // 10
    'legacy bs = hashWith SHA1 bs',                                           // 11
    'strong pw salt = generate (prfHMAC SHA512) (Parameters 4096 64) pw salt', // 12
  ), ['7 sha-256 integrity', '8 pbkdf2-sha1 confidentiality', '11 sha1 integrity', '12 pbkdf2-sha256 confidentiality']);
  none('src/Plain.hs', L('module Plain where', 'digestAlg = SHA256', 'h bs = hashWith digestAlg bs', 'l bs = hashWith SHA1 bs', 'k = prfHMAC SHA256', 'j = prfHMAC digestAlg'));
});
