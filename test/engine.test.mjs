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

test('readAs: a template or example as the file it makes, a page template as a page, a notebook as Python', () => {
  const a = (p) => R.readAs(p);
  assert.equal(a(42), '');
  assert.equal(a(''), '');
  for (const s of ['j2', 'jinja', 'jinja2', 'tpl', 'tmpl', 'template', 'erb', 'example', 'sample', 'dist', 'default', 'defaults', 'local', 'in', 'orig']) assert.equal(a('etc/nginx.conf.' + s), 'etc/nginx.conf', s);
  assert.equal(a('etc/NGINX.CONF.J2'), 'etc/NGINX.CONF', 'any case');
  assert.equal(a('etc/settings.py.j2x'), 'etc/settings.py.j2x', 'the suffix ends the name');
  for (const n of ['Makefile', 'Dockerfile', 'Containerfile', 'Caddyfile', 'Jenkinsfile', 'Vagrantfile', 'Gemfile', 'Podfile']) assert.equal(a(n + '.in'), n, n);
  assert.equal(a('x.example'), 'x.example', 'an example of nothing with a kind stays as it is');
  assert.equal(a('.bashrc.j2'), '.bashrc.j2', 'a dot name is not an inner kind');
  assert.equal(a('a/.env.example'), 'a/env-example.ini');
  for (const s of ['sample', 'template', 'dist', 'EXAMPLE']) assert.equal(a('.env.' + s), 'env-example.ini', s);
  assert.equal(a('.env.local'), '.env.local', 'local settings may hold secrets: not a template');
  assert.equal(a('.env.examples'), '.env.examples');
  assert.equal(a('nb/Analysis.IPYNB'), 'nb/Analysis.IPYNB.py');
  for (const s of ['hbs', 'handlebars', 'mustache', 'njk', 'twig', 'liquid', 'ejs', 'cshtml', 'razor', 'jsp', 'aspx', 'vm', 'ftl', 'gohtml']) assert.equal(a('views/page.' + s), 'views/page.html', s);
  assert.equal(a('views/page.html.hbs'), 'views/page.html.html');
  for (const s of ['tpl', 'tmpl']) assert.equal(a('show.' + s), 'show.html', s);
  assert.equal(a('show.erb'), 'show.erb', 'an ERB view keeps its name, so the Ruby inside it is read');
  assert.equal(a('v/_sig.html.erb'), 'v/_sig.html.erb');
  assert.equal(a('v/_sig.HTM.erb'), 'v/_sig.HTM.erb');
  assert.equal(a('config/app.yml.erb'), 'config/app.yml', 'an ERB template of another file is that file');
  assert.equal(a('notes.erb.txt'), 'notes.erb.txt');
  for (const n of ['ssh_config', 'sshd_config', 'authorized_keys', 'go.mod']) assert.equal(a('t/' + n + '.j2'), 't/' + n, 'a template of a file read by its name: ' + n);
  assert.equal(a('home/.ssh/config.tpl'), 'home/.ssh/config', 'a template of a file read by its folder');
  assert.equal(a('x.mystery.j2'), 'x.mystery', 'an inner name with a kind of its own is kept, read or not');
  assert.equal(a('etc/named.conf.keys'), 'etc/named.conf', 'an include named after its configuration');
  for (const c of ['cfg', 'cnf', 'ini']) assert.equal(a('a.' + c + '.prod'), 'a.' + c, c);
  assert.equal(a('a.conf.json'), 'a.conf.json', 'a file read as it is stays as it is');
  assert.equal(a('conf.keys'), 'conf.keys', 'the configuration needs a name before .conf');
  assert.equal(a('show.template'), 'show.template', 'a bare .template names no page');
  assert.equal(a('C:\\r\\named.conf.local'), 'C:/r/named.conf', 'a Windows path');
});

test('kindOf: the kinds round 3 reads', () => {
  const k = (p) => R.kindOf(p);
  for (const p of ['db/a.sql', 'b.psql', 'c.pgsql', 'd.plsql', 'e.lua', 'x.rockspec', 'M.hs', 'L.lhs', 'Main.elm', 'p.cabal']) assert.equal(k(p), 'dash', p);
  for (const p of ['src/a.erl', 'include/a.hrl', 'run.escript', 'rebar.config', 'config/sys.config', 'relx.config', 'elvis.config', 'src/app.app.src']) assert.equal(k(p), 'pct', p);
  for (const p of ['lib/A.pm', 't/a.t', 'x.psd1', 'a.mk', 'BUILD', 'WORKSPACE', 'x.bzl', 'x.star', 'flake.nix', 'x.cmake', '.htaccess', 'ipsec.secrets', 'GNUmakefile', 'Podfile', 'Fastfile', 'Rakefile', 'Berksfile', 'justfile', 'cpanfile', 'uv.lock', 'mix.lock', 'pubspec.lock', 'Podfile.lock', 'Gopkg.lock', 'go.sum', 'a.timer', 'SHA1SUMS', 'SHA256SUMS', 'SHA384SUMS', 'SHA512SUMS', 'MD5SUMS', 'B2SUMS', 'CHECKSUMS', 'f.sha1', 'f.sha256', 'f.sha384', 'f.sha512', 'f.md5', 'checksums.txt', 'checksum.txt', 'sha256sums.txt', 'sums.txt', 'md5sum.txt', 'b2sums.txt', 'nb/x.ipynb', 'nginx.conf.j2', '.env.example']) assert.equal(k(p), 'hash', p);
  for (const p of ['Pipfile.lock', 'flake.lock', 'deno.lock', 'composer.lock']) assert.equal(k(p), 'json', p);
  for (const p of ['page.hbs', 'index.html.erb']) assert.equal(k(p), 'html', p);
  for (const p of ['.env', '.env.local', 'notes.txt', 'sha256.txt.bak']) assert.equal(k(p), 'skip', p);
});

test('strip: -- and % comments, and the strings they leave alone', () => {
  assert.equal(R.strip("SELECT md5(x) -- sha1\nFROM t", 'dash'), 'SELECT md5(x)        \nFROM t');
  assert.equal(R.strip("SELECT '--md5', \"a\\\"--\" -- c", 'dash'), "SELECT '--md5', \"a\\\"--\"     ", 'quotes keep --; a double quote may be escaped');
  assert.equal(R.strip("'it''s' -- x", 'dash'), "'it''s'     ", "SQL doubles a quote to escape it");
  assert.equal(R.strip("'a\\'--b", 'dash'), "'a\\'   ", 'a backslash does not escape a single quote');
  assert.equal(R.strip("'open\n-- c", 'dash'), "'open\n    ", 'a quote ends at its line');
  assert.equal(R.strip('--[[ md5\nsha1 ]] x', 'dash'), '        \n        x', 'a Lua long comment');
  assert.equal(R.strip('--[==[ a ]] b ]==] y', 'dash'), '                   y', 'a Lua long comment with its level');
  assert.equal(R.strip('--[[ open\nmd5', 'dash'), '         \n   ', 'an open long comment runs to the end');
  assert.equal(R.strip('a /* md5 */ b {- sha1 -} c', 'dash'), 'a           b            c');
  assert.equal(R.strip('a /* open\nmd5', 'dash'), 'a        \n   ');
  assert.equal(R.strip('x - -y', 'dash'), 'x - -y', 'two dashes apart are code');
  assert.equal(R.strip('2*3 {x} a-b /x -[[ y', 'dash'), '2*3 {x} a-b /x -[[ y', 'a star, a dash or a bracket after other code opens nothing');
  assert.equal(R.strip('"a\\', 'dash'), '"a\\', 'a backslash that ends the text');
  assert.equal(R.strip('x--[[', 'dash'), 'x    ', 'a long comment opened at the very end');
  assert.equal(R.strip('x = crypto:hash(md5, D). % sha1\n"50%" % y', 'pct'), 'x = crypto:hash(md5, D).       \n"50%"    ');
  assert.equal(R.strip('"a\\"%" %c', 'pct'), '"a\\"%"   ', 'an escaped quote does not end the string');
  assert.equal(R.strip('"open % x', 'pct'), '"open % x', 'an open string runs to its line end');
});

test('round 4 kinds: sbt builds, package build scripts, and OCaml with its nesting comments', () => {
  for (const p of ['build.sbt', 'project/plugins.sbt']) assert.equal(R.kindOf(p), 'js', p);
  for (const p of ['arch/PKGBUILD', 'alpine/APKBUILD']) assert.equal(R.kindOf(p), 'hash', p);
  for (const p of ['lib/feed.ml', 'lib/feed.mli', 'lex.mll', 'parse.mly']) assert.equal(R.kindOf(p), 'ml', p);
  assert.equal(R.strip('a (* md5 (* sha1 *) x *) b', 'ml'), 'a' + ' '.repeat(24) + 'b', 'a comment nests');
  assert.equal(R.strip('"(* s *)" (* c\nd *) e', 'ml'), '"(* s *)"     \n     e', 'a string holds no comment; newlines stay');
  assert.equal(R.strip('"a\\"(*" (*x*)', 'ml'), '"a\\"(*"      ', 'an escaped quote does not end the string');
  assert.equal(R.strip('(* open\nmd5', 'ml'), '       \n   ', 'an open comment runs to the end');
  assert.equal(R.strip('x *) y ( * z', 'ml'), 'x *) y ( * z', 'a close with no open, and a parenthesis apart from a star, are code');
  assert.equal(R.strip('"a\\', 'ml'), '"a\\', 'a backslash that ends the text');
});

test('codeOf: a notebook\'s code cells on their own lines, and nothing else', () => {
  const nb = ['{', ' "cells": [', '  {', '   "cell_type": "markdown",', '   "metadata": {},', '   "source": [', '    "We hash with md5 here\\n"', '   ]', '  },', '  {',
    '   "cell_type": "code",', '   "outputs": [ "md5" ],', '   "source": [', '    "import hashlib\\n",', '    "h = hashlib.sha1(b\\"x\\\\\\"y\\")\\n",', '    "a\\nb",', '    "\\u00e9\\x",', '    7,', '    "k"', '   ]', '  }', ' ]', '}'].join('\n');
  const out = R.codeOf(nb).split('\n');
  assert.equal(out.length, 23, 'every line kept');
  assert.equal(out.filter((l) => l).length, 4);
  assert.equal(out[13], 'import hashlib');
  assert.equal(out[14], 'h = hashlib.sha1(b"x\\"y")');
  assert.equal(out[15], 'a b', 'a newline inside a source string does not move the lines below');
  assert.equal(out[16], '', 'a string that is not JSON is left out');
  assert.equal(out[17], '', 'a line in the source that is not a string is left out');
  assert.equal(out[18], 'k');
  assert.equal(out[6], '', 'markdown is not code');
  assert.equal(R.codeOf(42), '');
  assert.equal(R.codeOf('"source": [\n "x"\n]'), '\n\n', 'a source list outside a code cell is not code');
});

test('scanWith: a module is given the path the file is read as; the hit keeps the real path', () => {
  const seen = [];
  const SPY = { NAME: 'spy', applies: (kind, p) => { seen.push(kind + ' ' + p); return /\.py$/.test(p); }, RULES: [[/sha1/g, (m, t, i, p) => [['sha1', 'integrity', 'via ' + p]]]] };
  const nb = '{\n "cells": [\n  {\n   "cell_type": "code",\n   "source": [\n    "sha1()"\n   ]\n  }\n ]\n}';
  const hits = R.scanWith([SPY], 'nb/a.ipynb', nb);
  assert.deepEqual(seen, ['hash nb/a.ipynb.py']);
  assert.deepEqual(hits.map((h) => [h.path, h.line, h.via]), [['nb/a.ipynb', 6, 'via nb/a.ipynb.py']]);
  assert.deepEqual(R.scanWith([SPY], 'x.py', nb).map((h) => h.line), [6], 'a .py file is read as it is, JSON or not');
  seen.length = 0;
  R.scanWith([SPY], 'etc/named.conf.local', 'sha1');
  assert.deepEqual(seen, ['hash etc/named.conf']);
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
