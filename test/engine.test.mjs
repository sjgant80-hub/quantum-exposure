// The engine's own parts, each read on its own: where the strings are (src/lexicon.mjs), how a file is read
// (src/reader.mjs), and round 1's rules alone (src/rules-base.mjs), which the other rule modules would otherwise
// cover for in a full scan, so that a fault in them could hide.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import L from '../src/lexicon.mjs';
import R from '../src/reader.mjs';
import BASE from '../src/rules-base.mjs';
import NATIVE from '../src/rules-native.mjs';
import D from '../src/detect.mjs';

const S = (t) => L.spans(t).map(([a, b]) => t.slice(a, b));
const base = (p, t) => R.scanWith([BASE], p, t).map((h) => `${h.line} ${h.primitive} ${h.axis}`);

test('spans: every string form, its end, and the code around it', () => {
  assert.deepEqual(S("a = 'x'; b = \"y\""), ["'x'", '"y"']);
  assert.deepEqual(S("'it\\'s' + 'z'"), ["'it\\'s'", "'z'"], 'an escaped quote does not end the string');
  assert.deepEqual(S("'open\nx = 'k'"), ["'open", "'k'"], 'a single-quoted string ends at its line');
  assert.deepEqual(S('"""doc\n"x"\n""" + "k"'), ['"""doc\n"x"\n"""', '"k"'], 'a triple-quoted string runs on to its close');
  assert.deepEqual(S("`a ${f({ k: 'v' })} b` + 'c'"), ['`a ', "'v'", '} b`', "'c'"], 'the ${} of a template is code, braces and strings in it too');
  assert.deepEqual(S("`x\\` y` 'z'"), ['`x\\` y`', "'z'"], 'an escaped backtick does not end the template');
  assert.deepEqual(S('`a${b'), ['`a', 'b'], 'an unclosed ${ runs to the end');
  assert.deepEqual(S("f() { return 'a' } g('b')"), ["'a'", "'b'"], 'braces in plain code are code');
  assert.deepEqual(S("`${ {a: 1} } x` 'q'"), ['`', '} x`', "'q'"], 'nested braces inside ${} close in turn');
  assert.deepEqual(S("`cost $5 {not code}` 'd'"), ["`cost $5 {not code}`", "'d'"], 'a $ without { and a { without $ are text in a template');
  assert.deepEqual(S("} 'a' { 'b' } } 'c'"), ["'a'", "'b'", "'c'"], 'stray braces in plain code never end it');
  assert.deepEqual(S("fn f<'a>(x: &'a str) -> &'static str { \"s\" }"), ['"s"'], 'a Rust lifetime is not a quote');
  assert.deepEqual(S("impl<'a, 'b> X { 'c' }"), ["'c'"]);
  assert.deepEqual(S("type T = Array<'x' | 'y'>"), ["'x'", "'y'"], 'a quoted type is a string');
  assert.deepEqual(S("'end\\"), ["'end\\"], 'an escape as the last character ends the string at the end');
  assert.deepEqual(S(''), []);
  const t = "'a' 'b'";
  assert.equal(L.spans(t), L.spans(t), 'worked out once per text');
  assert.notEqual(L.spans(t), L.spans(t + ' '), 'and afresh for another');
});

test('inString and spanAt: inside a string after its opening quote, and nowhere else', () => {
  const t = "x 'ab' y";
  assert.deepEqual([0, 2, 3, 5, 6, 7].map((i) => L.inString(t, i)), [false, false, true, true, false, false]);
  const many = "'a' 'b' 'c' 'd' 'e'";
  assert.deepEqual([1, 5, 9, 13, 17].map((i) => L.inString(many, i)), [true, true, true, true, true]);
  assert.deepEqual([0, 3, 4, 7, 11, 15, 16, 19].map((i) => L.inString(many, i)), [false, false, false, false, false, false, false, false]);
  assert.deepEqual(L.spanAt(many, 9), [8, 11]);
  assert.equal(L.spanAt(many, 3), null);
  assert.deepEqual(L.spanAt("'only'", 2), [0, 6], 'one string alone is found');
  assert.equal(L.inString('no strings here', 3), false);
});

test('kindOf: every way a file is read, and the files never read', () => {
  const k = (p) => R.kindOf(p);
  assert.deepEqual(['go.mod', 'ci/Jenkinsfile', 'a.kts'].map(k), ['js', 'js', 'js']);
  assert.deepEqual(['Caddyfile', 'requirements-dev.txt', 'constraints.txt', 'Dockerfile.prod', 'api.dockerfile', 'home/u/.ssh/config', 'Cargo.lock', 'x.ini', 'sshd_config'].map(k), Array(9).fill('hash'));
  assert.deepEqual(['notes.txt', 'app/config', '.env.local', 'logo.png', 'README.md'].map(k), Array(5).fill('skip'));
  assert.deepEqual(['pom.xml', 'a.csproj', 'main.tf', 'composer.lock', 'etc/ssh/ssh_host_ed25519_key', 'k.pem', 'i.html'].map(k), ['xml', 'xml', 'hcl', 'json', 'key', 'key', 'html']);
  assert.equal(k('C:\\repo\\.ssh\\config'), 'hash', 'a Windows path reads the same');
});

test('strip: comments blanked by kind, every newline and length kept', () => {
  assert.equal(R.strip('<a><!-- md5 --></a>', 'xml'), '<a>            </a>');
  assert.equal(R.strip('{"a": "<!-- c -->"}', 'json'), '{"a": "<!-- c -->"}', 'a JSON file has no comments to blank');
  assert.equal(R.strip('; a = md5\nb = 1 # c', 'hash'), '         \nb = 1    ', 'a line that starts with ; is a comment');
  assert.equal(R.strip('x // c\n#y', 'hcl'), 'x     \n  ', 'HCL: both comment forms');
  assert.equal(R.strip(42, 'js'), '');
  for (const bad of [42, null, undefined, {}, ['x']]) assert.deepEqual(R.scanWith(D.MODULES, 'a.js', bad), [], String(bad));
});

test('round 1\'s rules on their own: Node calls only in JS that uses Node crypto, unknown names kept unknown', () => {
  assert.deepEqual(base('a.rb', "crypto.createHash('md5')"), [], 'a Ruby file is not Node');
  assert.deepEqual(base('a.js', "h.createHash('md5')"), [], 'a JS file with no Node crypto is not Node');
  assert.deepEqual(base('a.js', "crypto.createHash('whirlpool')"), ['1 unknown integrity']);
  assert.deepEqual(base('a.js', "crypto.createHmac('whirlpool', k)"), ['1 unknown integrity']);
  assert.deepEqual(base('a.js', 'crypto.createSign();'), ['1 unknown identity']);
  assert.deepEqual(base('a.js', "crypto.createSign('RSA-SHA256');"), ['1 rsa identity']);
  assert.deepEqual(base('p.py', "hashlib.new('whirlpool')"), ['1 unknown integrity']);
  assert.deepEqual(base('p.rb', "hashlib.new('md5')"), [], 'the Python rules read Python');
});

test('rustls: a group named alone takes the list it sits in', () => {
  const nat = (t) => R.scanWith([NATIVE], 'a.rs', t).map((h) => `${h.line} ${h.primitive}`);
  assert.deepEqual(nat('let g = rustls::crypto::aws_lc_rs::kx_group::X25519;'), ['1 tls-classic']);
  assert.deepEqual(nat('let pq = [kx_group::X25519MLKEM768, kx_group::X25519];'), ['1 tls-pq-hybrid']);
  assert.deepEqual(nat('let pq = kx_group::X25519MLKEM768;\nlet c = CryptoProvider { kx_groups: vec![X25519, SECP256R1], ..p };'), ['1 tls-pq-hybrid', '2 tls-classic'], 'a classic list beside a hybrid elsewhere stays classic');
});
