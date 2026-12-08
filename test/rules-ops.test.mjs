// The ops rule module: commands (shell, PowerShell, Dockerfile, Makefile, CI steps, Jenkins sh steps) and the
// configuration of SSH, VPNs and Kerberos. Every rule has a use it must find and the same names where nothing runs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scanWith } from '../src/reader.mjs';
import MOD, * as OPS from '../src/rules-ops.mjs';

const hits = (path, text) => scanWith([MOD], path, text).map((h) => h.line + ' ' + h.primitive + ' ' + h.axis);
const vias = (path, text) => scanWith([MOD], path, text).map((h) => h.via);
// eq(path, text, 'line primitive axis, ...') — the exact hits, in the engine's order
const eq = (path, text, want, msg) => assert.deepEqual(hits(path, text), want ? want.split(/\s*,\s*/) : [], msg || path + ': ' + text);
const none = (path, text, msg) => eq(path, text, '', msg);
const HEX64 = 'ab'.repeat(32), HEX40 = '0123456789abcdef0123456789abcdef01234567';

test('the module: its name, what it reads, and its own source shows nothing', () => {
  assert.equal(MOD.NAME, 'ops'); assert.equal(OPS.NAME, 'ops'); assert.ok(Object.isFrozen(MOD));
  for (const k of ['hash', 'key', 'json', 'hcl']) assert.equal(MOD.applies(k, 'x'), true, k);
  for (const k of ['html', 'xml', 'skip']) assert.equal(MOD.applies(k, 'x.html'), false, k);
  assert.equal(MOD.applies('js', 'ci/Jenkinsfile'), true); assert.equal(MOD.applies('js', 'Jenkinsfile'), true);
  assert.equal(MOD.applies('js', 'vars/release.groovy'), true); assert.equal(MOD.applies('js', 'src/app.ts'), false);
  assert.equal(MOD.applies('js', 'myJenkinsfile.js'), false);
  for (const [re] of MOD.RULES) { assert.ok(re.global, re.source); assert.equal(re.test(''), false); re.lastIndex = 0; }
  assert.deepEqual(scanWith([MOD], 'src/rules-ops.mjs', readFileSync('src/rules-ops.mjs', 'utf8')), []);
});

test('hostile input: arrays always, never a throw, a 2 MB file read in time', () => {
  for (const bad of [null, undefined, 7, NaN, {}, [], () => 1, true]) { assert.deepEqual(scanWith([MOD], 'a.sh', bad), []); assert.deepEqual(scanWith([MOD], bad, 'openssl genrsa 2048'), []); }
  assert.ok(Array.isArray(scanWith([MOD], 'a.sh', '\u0000\u0001openssl\u0000genrsa￿\n'.repeat(50))));
  const unit = ['echo "building the release" && make dist -j4 --silent && cat <<EOF', 'x="' + '\\"'.repeat(40), 'sha256: ' + 'a'.repeat(63) + 'g', ''].join('\n');
  const big = unit.repeat(Math.ceil(2 * 1024 * 1024 / unit.length)).slice(0, 2 * 1024 * 1024 - 40) + '\nEOF\nopenssl genrsa 2048\n';
  for (const p of ['big.sh', 'big.yml', 'big.ps1', 'big.json']) { const t0 = Date.now(), h = scanWith([MOD], p, big); assert.ok(Array.isArray(h)); assert.ok(Date.now() - t0 < 20000, p); }
  assert.deepEqual(hits('big.sh', big).slice(-1), [big.split('\n').length - 1 + ' rsa identity']);
  const deep = 'a'.repeat(5000) + ' "' + '\\"'.repeat(5000) + ' sha256sum f';
  assert.ok(Array.isArray(scanWith([MOD], 'deep.sh', deep)));
  for (const f of [OPS.cmdAt, OPS.heredoc, OPS.psHelp, OPS.yamlKey]) assert.doesNotThrow(() => f('', 0, 'a.sh'));
  assert.equal(OPS.openQuote(''), 0); assert.equal(OPS.keyIn(''), 'unknown'); assert.equal(OPS.sshKeyIn('x'), 'unknown');
});

test('where a command runs: line starts, pipes, &&, subshells, wrappers, assignments', () => {
  const at = (path, text, word) => OPS.cmdAt(text, text.indexOf(word), path);
  assert.equal(at('a.sh', 'openssl genrsa 2048', 'openssl'), 'cmd');
  assert.equal(at('a.sh', 'cat f | sha256sum', 'sha256sum'), 'pipe');
  assert.equal(at('a.sh', 'a || sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', 'make && sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', 'sudo -E env A=1 LC_ALL=C nice sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', 'X="$(sha256sum f)"', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', 'X=`sha256sum f`', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', "echo 'a $(sha256sum f)'", 'sha256sum'), '');
  assert.equal(at('a.sh', 'echo "Use sha256sum f"', 'sha256sum'), '');
  assert.equal(at('a.sh', 'echo "sha256sum f"', 'sha256sum'), '');
  assert.equal(at('a.sh', 'if ! sha256sum -c x; then', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', 'x() { sha256sum f; }', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', 'find . -type f -exec sha256sum {} +', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', 'bash -c "sha256sum f"', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', 'ssh host "sha256sum /f"', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', 'rsync -a -e "ssh -i k" a b', 'ssh -i'), 'cmd');
  assert.equal(at('a.sh', 'GIT_SSH_COMMAND="ssh -i k" git pull', 'ssh -i'), 'cmd');
  assert.equal(at('a.sh', 'MSG="ssh -i k"', 'ssh -i'), '');
  assert.equal(at('a.sh', 'docs: sha256sum f', 'sha256sum'), '');
  assert.equal(at('a.sh', 'tool sha256sum f', 'sha256sum'), '');
  assert.equal(at('a.sh', '"sha256sum" f', 'sha256sum'), 'cmd');
  assert.equal(at('a.sh', '  - "sha256sum f"', 'sha256sum'), 'cmd');
  assert.equal(at('Makefile', 'x:\n\t@sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('Makefile', 'SUM := sha256sum f', 'sha256sum'), '', 'a Makefile variable holds words');
  assert.equal(at('Makefile', 'SUM := $(shell sha256sum f)', 'sha256sum'), 'cmd', '$(shell …) runs when make reads the line');
  assert.equal(at('Makefile', 'SUM := $(shell cat f | sha256sum)', 'sha256sum'), 'pipe');
  assert.equal(at('Makefile', 'all:\n\t@echo $(shell sha256sum f)', 'sha256sum'), 'cmd');
  assert.equal(at('Makefile', 'all:\n\tH=sha256sum f', 'sha256sum'), '', 'a shell assignment in a recipe holds words too');
  assert.equal(at('a.sh', 'LC_ALL=C sha256sum f', 'sha256sum'), 'cmd', 'an environment prefix is not a Makefile assignment');
  assert.equal(at('a.sh', 'X := $(shell sha256sum f)', 'sha256sum'), '', '$(shell is a Makefile word');
  assert.equal(at('Dockerfile', 'RUN --mount=type=cache,target=/x sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('Dockerfile', 'RUN set -e; \\\n    sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('Dockerfile', 'LABEL x=1 \\\n    sha256sum f', 'sha256sum'), '');
  assert.equal(at('a.py', 'subprocess.run("sha256sum f", shell=True)', 'sha256sum'), 'cmd');
  assert.equal(at('a.py', 'os.system("sha256sum f")', 'sha256sum'), 'cmd');
  assert.equal(at('a.py', 'print("sha256sum f")', 'sha256sum'), '');
  assert.equal(at('a.py', 'HELP = "sha256sum f"', 'sha256sum'), '');
  assert.equal(at('main.tf', 'command = "sha256sum f"', 'sha256sum'), 'cmd');
  assert.equal(at('main.tf', 'description = "sha256sum f"', 'sha256sum'), '');
});

test('where a command runs: Jenkins steps, JSON scripts, PowerShell', () => {
  const at = (path, text, word) => OPS.cmdAt(text, text.indexOf(word), path);
  assert.equal(at('Jenkinsfile', "sh 'sha256sum x'", 'sha256sum'), 'cmd');
  assert.equal(at('Jenkinsfile', 'sh(script: "sha256sum x", returnStdout: true)', 'sha256sum'), 'cmd');
  assert.equal(at('Jenkinsfile', "sh label: 'sum', script: 'sha256sum x'", 'sha256sum'), 'cmd');
  assert.equal(at('Jenkinsfile', "bat 'certutil -hashfile x SHA256'", 'certutil'), 'cmd');
  assert.equal(at('Jenkinsfile', "echo 'sha256sum x'", 'sha256sum'), '');
  assert.equal(at('Jenkinsfile', "stage('sha256sum x')", 'sha256sum'), '');
  assert.equal(at('package.json', '{"scripts": {"sum": "sha256sum dist/*"}}', 'sha256sum'), 'cmd');
  assert.equal(at('package.json', '{"scripts": {"a": "x"}, "label": "sha256sum x"}', 'sha256sum'), '');
  assert.equal(at('i18n/en.json', '{"hint": "sha256sum x"}', 'sha256sum'), '');
  assert.equal(at('i18n/en.json', '["sha256sum x"]', 'sha256sum'), '');
  assert.equal(at('.devcontainer.json', '{"postCreateCommand": "sha256sum x"}', 'sha256sum'), 'cmd');
  assert.equal(at('a.json', '{"cmd": ["sh", "-c", "sha256sum x"]}', 'sha256sum'), 'cmd');
  assert.equal(at('a.ps1', '$h = Get-FileHash x', 'Get-FileHash'), 'cmd');
  assert.equal(at('a.ps1', '[string]$h = Get-FileHash x', 'Get-FileHash'), 'cmd');
  assert.equal(at('a.ps1', 'Get-ChildItem | Get-FileHash', 'Get-FileHash'), 'pipe');
  assert.equal(at('a.ps1', 'Write-Host "Get-FileHash x"', 'Get-FileHash'), '');
  assert.equal(at('a.ps1', '& Get-FileHash x', 'Get-FileHash'), 'cmd');
  assert.equal(at('a.ps1', '<#\n.SYNOPSIS\n Hash it\n.EXAMPLE\n  Get-FileHash x\n#>', 'Get-FileHash'), '');
  assert.equal(at('a.ps1', '<#\n.SYNOPSIS\n Hash it\n#>\nparam($a)\nGet-FileHash x', 'Get-FileHash'), 'cmd');
  assert.equal(at('a.ps1', '<#\n.SYNOPSIS\n Hash it\n  \nGet-FileHash x', 'Get-FileHash'), 'cmd', 'a blanked #> line closes the block');
  assert.equal(at('a.ps1', '$x = 1\nGet-FileHash x', 'Get-FileHash'), 'cmd');
  assert.equal(at('a.ps1', 'Get-FileHash x', 'Get-FileHash'), 'cmd');
  assert.equal(at('a.ps1', 'cat <<EOF\nGet-FileHash x', 'Get-FileHash'), 'cmd', 'no heredocs in PowerShell');
});

test('where a command runs: YAML keys, block scalars and list items', () => {
  const at = (text, word, path = 'ci.yml') => OPS.cmdAt(text, text.indexOf(word), path);
  assert.equal(at('steps:\n  - run: sha256sum x', 'sha256sum'), 'cmd');
  assert.equal(at('steps:\n  - name: sha256sum x', 'sha256sum'), '');
  assert.equal(at('run: |\n  if x; then\n    sha256sum f\n  fi', 'sha256sum'), 'cmd');
  assert.equal(at('run: |\n  make\n\n  sha256sum f', 'sha256sum'), 'cmd', 'a blank line in a block scalar');
  assert.equal(at('script:\n- make\n- sha256sum f', 'sha256sum'), 'cmd', 'a list at the indentation of its key');
  assert.equal(at('job:\n  script:\n    - make\n    - sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('labels:\n  - sha256sum f', 'sha256sum'), '');
  assert.equal(at('description: |\n  sha256sum f', 'sha256sum'), '');
  assert.equal(at('- name: v\n  run: |\n    sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('- bash: |\n    sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('tasks:\n  - ansible.builtin.shell: sha256sum f', 'sha256sum'), 'cmd');
  assert.equal(at('run: "sha256sum x"', 'sha256sum'), 'cmd');
  assert.equal(at('run: >\n  sha256sum x', 'sha256sum'), 'cmd');
  assert.equal(at('sha256sum x', 'sha256sum'), '', 'a bare line with no key above it in YAML');
  assert.equal(at('steps:\n  - run: sha256sum x', 'sha256sum', 'a.sh'), 'cmd');
  assert.equal(OPS.yamlKey('a:\n  b: |\n    x', 'a:\n  b: |\n    x'.length), 'b');
  assert.equal(OPS.yamlKey('x', 1), '');
});

test('where a command runs: heredocs print help, or write files and feed shells', () => {
  const at = (text) => OPS.cmdAt(text, text.indexOf('sha256sum'), 'a.sh');
  assert.equal(at('usage() {\n  cat <<EOF\n  sha256sum f\nEOF\n}'), '');
  assert.equal(at('read -r -d "" HELP <<\'EOF\'\nsha256sum f\nEOF'), '');
  assert.equal(at('cat <<-EOF\n\tsha256sum f\n\tEOF'), '');
  assert.equal(at('cat <<EOF\nx\nEOF\nsha256sum f'), 'cmd', 'a closed heredoc');
  assert.equal(at('cat > run.sh <<EOF\nsha256sum f\nEOF'), 'cmd');
  assert.equal(at('cat <<EOF > run.sh\nsha256sum f\nEOF'), 'cmd');
  assert.equal(at('cat <<EOF | sudo tee run.sh\nsha256sum f\nEOF'), 'cmd');
  assert.equal(at('bash <<EOF\nsha256sum f\nEOF'), 'cmd');
  assert.equal(at('ssh host <<\'EOF\'\nsha256sum f\nEOF'), 'cmd');
  assert.equal(OPS.heredoc('x', 1), false);
});

test('openssl: keys, requests and certificates', () => {
  eq('gen.sh', 'openssl genrsa -aes256 -out k.pem 4096', '1 aes-256 confidentiality, 1 rsa identity');
  eq('gen.sh', '/usr/local/opt/openssl@3/bin/openssl genrsa 2048', '1 rsa identity');
  eq('gen.sh', 'openssl rsa -in k.pem -des3 -out k2.pem', '1 3des confidentiality, 1 private-key-file confidentiality, 1 rsa identity');
  eq('gen.sh', 'openssl ec -in ec.pem -pubout', '1 ecdsa identity, 1 private-key-file confidentiality');
  eq('gen.sh', 'openssl gendsa dsa.params\nopenssl dsaparam 2048\nopenssl dhparam -out dh.pem 2048', '1 dsa identity, 2 dsa identity, 3 dh confidentiality');
  eq('gen.sh', 'openssl ecparam -name prime256v1 -genkey -noout -out k.pem', '1 p-256 identity');
  eq('gen.sh', 'openssl ecparam -name secp256k1 -genkey\nopenssl ecparam -name brainpoolP512r1 -genkey\nopenssl ecparam -list_curves', '1 secp256k1 identity, 2 ecdsa identity');
  eq('gen.sh', 'openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out k', '1 p-384 identity');
  eq('gen.sh', 'openssl genpkey -algorithm ED25519 -out a\nopenssl genpkey -algorithm X25519\nopenssl genpkey -algorithm ML-DSA-65\nopenssl genpkey -algorithm ML-KEM-768\nopenssl genpkey -algorithm RSA -aes-256-cbc\nopenssl genpkey -paramfile p.pem',
    '1 ed25519 identity, 2 x25519 confidentiality, 3 ml-dsa identity, 4 ml-kem confidentiality, 5 aes-256 confidentiality, 5 rsa identity, 6 unknown identity');
  eq('gen.sh', 'openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \\\n  -keyout k -out c -subj "/CN=x"', '1 rsa identity, 1 x509-classic identity');
  eq('gen.sh', 'openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha1 -keyout k -out r.csr', '1 p-384 identity, 1 sha1 identity, 1 x509-classic identity');
  eq('gen.sh', 'openssl req -new -key k.pem -out r.csr\nopenssl req -x509 -newkey ml-dsa-65 -keyout k -out c', '1 private-key-file confidentiality, 1 x509-classic identity, 2 ml-dsa identity');
  eq('gen.sh', 'openssl x509 -req -in r.csr -CA ca.crt -CAkey ca.key -md5 -out c.crt\nopenssl x509 -in c.pem -noout -fingerprint -sha1', '1 md5 identity, 1 private-key-file confidentiality, 1 x509-classic identity, 2 sha1 identity, 2 x509-classic identity');
  eq('gen.sh', 'openssl ca -config ca.cnf -in r.csr\nopenssl verify -CAfile ca.crt c.crt\nopenssl crl -in x\nopenssl ocsp -issuer a\nopenssl ts -reply', '1 x509-classic identity, 2 x509-classic identity, 3 x509-classic identity, 4 x509-classic identity, 5 x509-classic identity');
  eq('gen.sh', 'openssl cms -sign -in f -signer c.pem\nopenssl smime -encrypt -aes256 -in f cert.pem', '1 x509-classic identity, 2 aes-256 confidentiality, 2 x509-classic confidentiality');
  eq('gen.sh', 'openssl pkcs12 -export -in c -inkey k -out b.p12\nopenssl pkcs12 -export -legacy -in c -out b.p12\nopenssl pkcs12 -export -keypbe PBE-SHA1-3DES -certpbe AES-256-CBC -macalg sha1 -in c',
    '1 private-key-file confidentiality, 1 x509-classic identity, 2 3des confidentiality, 2 x509-classic identity, 3 3des confidentiality, 3 aes-256 confidentiality, 3 hmac-sha1 integrity, 3 x509-classic identity');
  eq('gen.sh', 'openssl pkcs12 -export -macalg sha3-256 -in c', '1 unknown integrity, 1 x509-classic identity');
  eq('gen.sh', 'openssl pkcs8 -topk8 -v2 aes-128-cbc -in k\nopenssl pkcs8 -topk8 -v1 PBE-MD5-DES -in k\nopenssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA1 -in k\nopenssl pkcs8 -topk8 -nocrypt -in k',
    '1 aes-128 confidentiality, 1 private-key-file confidentiality, 2 des confidentiality, 2 private-key-file confidentiality, 3 aes-256 confidentiality, 3 pbkdf2-sha1 confidentiality, 3 private-key-file confidentiality, 4 private-key-file confidentiality');
});

test('openssl: encryption, digests, MACs, signatures, KDFs, TLS clients', () => {
  eq('enc.sh', 'openssl enc -aes-256-cbc -salt -pbkdf2 -iter 600000 -md sha256 -in f -out f.enc', '1 aes-256 confidentiality, 1 pbkdf2-sha256 confidentiality');
  eq('enc.sh', 'openssl enc -d -aes-128-gcm -iter 10000 -md sha1 -in f', '1 aes-128 confidentiality, 1 pbkdf2-sha1 confidentiality');
  eq('enc.sh', 'openssl enc -des3 -pbkdf2 -in f\nopenssl enc -des -in f\nopenssl enc -rc4 -in f\nopenssl enc -chacha20 -pbkdf2 -in f', '1 3des confidentiality, 1 pbkdf2-sha256 confidentiality, 2 des confidentiality, 3 rc4 confidentiality, 4 chacha20-poly1305 confidentiality, 4 pbkdf2-sha256 confidentiality');
  eq('enc.sh', 'openssl enc -aes-256-cbc -md md5 -k pw -in f\nopenssl enc -aes-192-cbc -md sha1 -in f\nopenssl enc -aes-256-ctr -md sha256 -in f', '1 aes-256 confidentiality, 1 md5 confidentiality, 2 aes-192 confidentiality, 2 sha1 confidentiality, 3 aes-256 confidentiality');
  eq('enc.sh', 'openssl enc "-${BACKUP_CIPHER}" -K "$K" -iv "$IV"\nopenssl enc -base64 -d -in f\nopenssl base64 -in f', '1 unknown confidentiality');
  eq('enc.sh', 'openssl aes-256-cbc -in f -out g\nopenssl des-ede3-cbc -in f\nopenssl camellia-256-cbc -in f', '1 aes-256 confidentiality, 2 3des confidentiality, 3 unknown confidentiality');
  eq('dgst.sh', 'openssl dgst -sha256 f\nopenssl dgst -md5 f\nopenssl dgst f\nopenssl dgst -sha512-256 f\nopenssl sha1 f\nopenssl md5 f', '1 sha-256 integrity, 2 md5 integrity, 3 sha-256 integrity, 4 unknown integrity, 5 sha1 integrity, 6 md5 integrity');
  eq('dgst.sh', 'openssl dgst -sha1 -hmac "$K" f\nopenssl dgst -sha256 -mac HMAC -macopt key:k f\nopenssl dgst -sha3-256 -hmac k f', '1 hmac-sha1 integrity, 2 hmac-sha256 integrity, 3 unknown integrity');
  eq('dgst.sh', 'openssl dgst -sha256 -sign rsa_private.pem -out s f\nopenssl dgst -sha1 -verify ec_pub.pem -signature s f\nopenssl dgst -sha256 -sign private.pem -sigopt rsa_padding_mode:pss f\nopenssl dgst -sign key.pem f',
    '1 private-key-file confidentiality, 1 rsa-pkcs1 identity, 1 sha-256 integrity, 2 ecdsa identity, 2 sha1 integrity, 3 private-key-file confidentiality, 3 rsa-pss identity, 3 sha-256 integrity, 4 private-key-file confidentiality, 4 rsa-pkcs1 identity');
  eq('tls.sh', 'openssl s_client -connect h:443 -groups X25519MLKEM768:X25519\nopenssl s_client -connect h:443 -groups X25519MLKEM768\nopenssl s_server -cert c.pem -key k.pem -curves prime256v1\nopenssl s_client -connect h:443 -tls1_2\nopenssl s_client -connect h:443',
    '1 tls-pq-hybrid confidentiality, 2 tls-pq-hybrid confidentiality, 3 private-key-file confidentiality, 3 tls-classic confidentiality, 3 x509-classic identity, 4 tls-classic confidentiality');
  eq('tls.sh', 'openssl s_time -connect h:443 -groups ffdhe2048\nopenssl s_client -groups foo', '1 tls-classic confidentiality');
  eq('pk.sh', 'openssl rsautl -encrypt -oaep -pubin -inkey p.pem\nopenssl rsautl -sign -inkey k.pem\nopenssl rsautl -encrypt -raw -inkey k\nopenssl rsautl -decrypt -inkey k', '1 rsa-oaep confidentiality, 2 private-key-file confidentiality, 2 rsa-pkcs1 identity, 3 private-key-file confidentiality, 3 rsa confidentiality, 4 private-key-file confidentiality, 4 rsa-pkcs1 confidentiality');
  eq('pk.sh', 'openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:oaep -pubin -inkey p.pem\nopenssl pkeyutl -derive -inkey ec_key.pem -peerkey peer.pem\nopenssl pkeyutl -sign -inkey ed25519.pem -rawin\nopenssl pkeyutl -sign -inkey k.pem',
    '1 rsa-oaep confidentiality, 2 ecdh confidentiality, 2 private-key-file confidentiality, 3 ed25519 identity, 3 private-key-file confidentiality, 4 private-key-file confidentiality, 4 rsa-pkcs1 identity');
  eq('pw.sh', 'openssl passwd -1 pw\nopenssl passwd -6 pw\nopenssl passwd -apr1 pw\nopenssl passwd -5 pw\nopenssl passwd -crypt pw\nopenssl passwd pw', '1 md5 confidentiality, 2 sha-512 confidentiality, 3 md5 confidentiality, 4 sha-256 confidentiality, 5 des confidentiality, 6 unknown confidentiality');
  eq('kdf.sh', 'openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt key:k HKDF\nopenssl kdf -kdfopt digest:SHA512 HKDF\nopenssl kdf -kdfopt digest:SHA1 -kdfopt iter:2 PBKDF2\nopenssl kdf -kdfopt digest:SHA256 PBKDF2\nopenssl kdf -kdfopt n:1024 SCRYPT\nopenssl kdf -kdfopt pass:x ARGON2ID\nopenssl kdf -kdfopt digest:SHA256 TLS1-PRF\nopenssl kdf -keylen 32',
    '1 hkdf-sha256 confidentiality, 2 unknown confidentiality, 3 pbkdf2-sha1 confidentiality, 4 pbkdf2-sha256 confidentiality, 5 scrypt confidentiality, 6 argon2 confidentiality, 7 unknown confidentiality, 8 unknown confidentiality');
  eq('mac.sh', 'openssl mac -digest SHA256 -macopt hexkey:00 HMAC\nopenssl mac -macopt digest:SHA1 HMAC\nopenssl mac -cipher AES-128-CBC -macopt hexkey:00 CMAC\nopenssl mac -macopt x GMAC\nopenssl mac HMAC', '1 hmac-sha256 integrity, 2 hmac-sha1 integrity, 3 aes-128 integrity, 5 unknown integrity');
  none('x.sh', 'openssl rand -hex 32\nopenssl version\nopenssl speed rsa2048\nopenssl list -digest-algorithms\nopenssl\nopenssl -help');
  assert.equal(OPS.clean('$(cat x)'), 'catx');
  for (const s of ['openssl genpkey -algorithm "$(cat a)"', 'ssh-keygen -t "$(x)" -f k', 'mkpasswd -m "$(m)"']) assert.ok(vias('v.sh', s).every((v) => !v.includes('(')), s);
});

test('ssh-keygen, ssh-keyscan, ssh, ssh-add', () => {
  eq('k.sh', 'ssh-keygen -t ed25519 -C ci -f ~/.ssh/deploy -N ""\nssh-keygen -t rsa -b 4096\nssh-keygen -t dsa\nssh-keygen -t ed25519-sk\nssh-keygen -t ecdsa-sk', '1 ssh-ed25519 identity, 2 ssh-rsa identity, 3 dsa identity, 4 ssh-ed25519 identity, 5 p-256 identity, 5 ssh-ecdsa identity');
  eq('k.sh', 'ssh-keygen -t ecdsa -b 384 -f k\nssh-keygen -t ecdsa -b 521\nssh-keygen -t mystery', '1 p-384 identity, 1 ssh-ecdsa identity, 2 p-521 identity, 2 ssh-ecdsa identity, 3 unknown identity');
  eq('k.sh', 'ssh-keygen -A\nssh-keygen -lf ~/.ssh/id_rsa.pub -E md5\nssh-keygen -y -f ~/.ssh/id_ecdsa\nssh-keygen -s ca_ed25519 -I id user.pub\nssh-keygen -f deploy_key -N ""',
    '1 ssh-ecdsa identity, 1 ssh-ed25519 identity, 1 ssh-rsa identity, 2 md5 integrity, 2 ssh-rsa identity, 3 ssh-ecdsa identity, 4 private-key-file confidentiality, 4 ssh-ed25519 identity, 5 unknown identity');
  none('k.sh', 'ssh-keygen -R github.com\nssh-keygen -F host\nssh-keygen -H -f known_hosts\nssh-keygen -L -f c.pub');
  eq('k.sh', 'ssh-keyscan -t rsa,ed25519 github.com >> ~/.ssh/known_hosts\nssh-keyscan github.com', '1 ssh-ed25519 identity, 1 ssh-rsa identity, 2 ssh-ecdsa identity, 2 ssh-ed25519 identity, 2 ssh-rsa identity');
  eq('k.sh', 'ssh-keyscan -t ecdsa h\nssh-keyscan -t foo h', '1 ssh-ecdsa identity, 2 unknown identity');
  eq('k.sh', 'ssh -i ~/.ssh/id_ed25519 u@h\nscp -c aes128-ctr -i k f h:\nssh -m hmac-md5 h\nsftp -o IdentityFile=~/.ssh/id_rsa h\nssh u@h uptime', '1 ssh-ed25519 identity, 2 aes-128 confidentiality, 2 private-key-file confidentiality, 2 unknown identity, 3 hmac-md5 integrity, 4 ssh-rsa identity');
  eq('k.sh', 'ssh-add ~/.ssh/id_rsa\nssh-copy-id -i ~/.ssh/id_ed25519.pub u@h\nssh-add -l\nssh-copy-id u@h', '1 ssh-rsa identity, 2 ssh-ed25519 identity');
});

test('gpg, gpgv and the package signing tools', () => {
  eq('g.sh', 'gpg --batch --yes --detach-sign --armor dist/SHA256SUMS\ngpg -sb f\ngpg --verify f.sig f\necho "$K" | gpg --batch --import\ngpg --keyserver k --recv-keys ABCD', '1 pgp identity, 2 pgp identity, 3 pgp identity, 4 pgp identity, 5 pgp identity');
  eq('g.sh', 'gpg -e -r ops@x f\ngpg --encrypt --recipient a f\ngpg -d f.gpg', '1 pgp confidentiality, 2 pgp confidentiality, 3 pgp confidentiality');
  eq('g.sh', 'gpg -se -r a f', '1 pgp confidentiality, 1 pgp identity');
  eq('g.sh', 'gpg --batch -c --cipher-algo AES256 f\ngpg --symmetric f\ngpg --symmetric --cipher-algo CAST5 f\ngpg -e -r a --cipher-algo 3DES f', '1 aes-256 confidentiality, 2 aes-unknown confidentiality, 3 unknown confidentiality, 4 3des confidentiality, 4 pgp confidentiality');
  eq('g.sh', 'gpg --sign --cipher-algo TWOFISH f\ngpg --sign --cipher-algo FOO f', '1 pgp identity, 1 unknown confidentiality, 2 pgp identity, 2 unknown confidentiality');
  eq('g.sh', 'gpg --digest-algo SHA1 --clearsign f\ngpg --digest-algo SHA256 --clear-sign f\ngpg --s2k-digest-algo RIPEMD160 -c f', '1 pgp identity, 1 sha1 identity, 2 pgp identity, 2 sha-256 identity, 3 aes-unknown confidentiality, 3 unknown identity');
  eq('g.sh', 'gpg --quick-gen-key "CI <ci@x>" rsa4096 sign 1y\ngpg --quick-gen-key x ed25519 sign\ngpg --quick-add-key FPR cv25519 encr\ngpg --quick-gen-key x nistp384\ngpg --quick-gen-key x brainpoolP256r1\ngpg --default-new-key-algo "ed25519/cv25519" --quick-gen-key x future-default\ngpg --quick-gen-key x dsa2048 elg2048',
    '1 pgp identity, 1 rsa identity, 2 ed25519 identity, 2 pgp identity, 3 pgp identity, 3 x25519 confidentiality, 4 p-384 identity, 4 pgp identity, 5 ecdsa identity, 5 pgp identity, 6 ed25519 identity, 6 pgp identity, 6 x25519 confidentiality, 7 dh confidentiality, 7 dsa identity, 7 pgp identity');
  eq('g.sh', 'gpg --import keys/rsa.asc', '1 pgp identity');
  eq('g.sh', 'gpgv --keyring k.gpg f.sig f\ngpg2 --verify f.sig\ncurl -fsSL https://x/k.asc | gpg --dearmor -o /usr/share/keyrings/x.gpg', '1 pgp identity, 2 pgp identity, 3 pgp identity');
  none('g.sh', 'gpg --list-keys\ngpg --version\ngpgv\ngpg --batch --yes');
  eq('g.sh', 'sudo apt-key add k.asc\napt-key adv --recv-keys ABCD\nrpm --import https://x/RPM-GPG-KEY\nrpm -Kv x.rpm\nrpmkeys --checksig x.rpm\nrpm -qa\napt-key list', '1 pgp identity, 2 pgp identity, 3 pgp identity, 4 pgp identity, 5 pgp identity');
});

test('checksum tools: sha*sum, shasum, cksum, b2sum, Get-FileHash, certutil; a checksum of nothing is not a use', () => {
  eq('c.sh', 'sha256sum *.tar.gz > SHA256SUMS\nsha1sum f\nmd5sum --check --status f\nsha512sum -c -\nsha384sum f\nb2sum f\nb3sum f\ngsha256sum f\nsha224sum f',
    '1 sha-256 integrity, 2 sha1 integrity, 3 md5 integrity, 4 sha-512 integrity, 5 sha-384 integrity, 6 blake2 integrity, 7 blake3 integrity, 8 sha-256 integrity, 9 unknown integrity');
  eq('c.sh', 'echo "$X  f" | sha512sum -c -\ncat f | md5sum\nmd5 -q f\nsha256 f\nsha3sum -a 256 f', '1 sha-512 integrity, 2 md5 integrity, 3 md5 integrity, 4 sha-256 integrity, 5 sha3 integrity');
  none('c.sh', 'sha256sum\nsha256sum --version\ncat f | sha256sum --help\nmd5sum --help\nsha256: x\nmd5=1');
  eq('c.sh', 'shasum -a 256 -c SUMS\nshasum f\nshasum -a 512 f\nshasum --algorithm=384 f\nshasum -a 224 f\nshasum -a "$A" f\nshasum', '1 sha-256 integrity, 2 sha1 integrity, 3 sha-512 integrity, 4 sha-384 integrity, 5 unknown integrity, 6 unknown integrity');
  eq('c.sh', 'cksum -a sha256 f\ncksum -a blake2b f\ncksum f\ncksum --algorithm=md5 f', '1 sha-256 integrity, 2 blake2 integrity, 4 md5 integrity');
  eq('c.ps1', 'Get-FileHash .\\x.zip -Algorithm MD5\n(Get-FileHash $f).Hash\nGet-FileHash x -Algorithm SHA384\nget-filehash x -a sha1\nGet-FileHash x -Algorithm $algo\nGet-FileHash x -Algorithm MACTripleDES',
    '1 md5 integrity, 2 sha-256 integrity, 3 sha-384 integrity, 4 sha1 integrity, 5 unknown integrity, 6 3des integrity');
  eq('c.ps1', 'certutil -hashfile setup.exe SHA256\ncertutil -hashfile "my setup.exe"\ncertutil -hashfile x MD4\ncertutil -addstore Root ca.crt\ncertutil -encode a b', '1 sha-256 integrity, 2 sha1 integrity, 3 unknown integrity, 4 x509-classic identity');
});

test('signing and sealing tools: minisign, signify, age, cosign, notation, docker trust', () => {
  eq('s.sh', 'minisign -Vm f -P RWQ\nminisign -S -s k -m f\nsignify -V -p k.pub -m f\nsignify-openbsd -C -p k -x SHA256.sig', '1 ed25519 identity, 2 ed25519 identity, 2 private-key-file confidentiality, 3 ed25519 identity, 4 ed25519 identity');
  none('s.sh', 'minisign\nsignify --version');
  eq('s.sh', 'age -r age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs -o f.age f\nage -p -o f.age f\nage -d -i key.txt f.age\nage -R ~/.ssh/id_ed25519.pub f\nage -r "ssh-rsa AAAAB3" f\nage -r age1pq1abc f\nrage --encrypt -r age1x f',
    '1 chacha20-poly1305 confidentiality, 1 x25519 confidentiality, 2 chacha20-poly1305 confidentiality, 2 scrypt confidentiality, 3 chacha20-poly1305 confidentiality, 3 private-key-file confidentiality, 3 x25519 confidentiality, 4 chacha20-poly1305 confidentiality, 4 x25519 confidentiality, 5 chacha20-poly1305 confidentiality, 5 rsa-oaep confidentiality, 6 chacha20-poly1305 confidentiality, 6 ml-kem confidentiality, 7 chacha20-poly1305 confidentiality, 7 x25519 confidentiality');
  none('s.sh', 'age --version\nage=30\nage f');
  eq('s.sh', 'age-keygen -o key.txt\nage-keygen -pq', '1 x25519 confidentiality, 2 ml-kem confidentiality');
  eq('s.sh', 'cosign sign --key cosign.key img\ncosign verify-blob --key k f\ncosign generate-key-pair\ncosign version', '1 p-256 identity, 1 private-key-file confidentiality, 2 p-256 identity, 3 p-256 identity');
  eq('s.sh', 'notation sign img\nnotation version\ndocker trust sign img:1\ndocker build .\nDOCKER_CONTENT_TRUST=1 docker pull x', '1 x509-classic identity, 3 p-256 identity, 5 p-256 identity');
});

test('certificate tools: certbot, acme.sh, lego, mkcert, step, keytool, code signers', () => {
  eq('t.sh', 'certbot certonly --standalone -d x --key-type ecdsa --elliptic-curve secp384r1\ncertbot certonly --rsa-key-size 4096 -d x\ncertbot renew\ncertbot --key-type rsa -d x\ncertbot certificates\ncertbot',
    '1 p-384 identity, 1 x509-classic identity, 2 rsa identity, 2 x509-classic identity, 3 p-256 identity, 3 x509-classic identity, 4 rsa identity, 4 x509-classic identity');
  eq('t.sh', 'acme.sh --issue -d x --keylength ec-384\nacme.sh --issue -d x -k 4096\nacme.sh --upgrade\nlego --email a -d x run\nlego --key-type rsa2048 renew', '1 p-384 identity, 1 x509-classic identity, 2 rsa identity, 2 x509-classic identity, 4 p-256 identity, 4 x509-classic identity, 5 rsa identity, 5 x509-classic identity');
  eq('t.sh', 'mkcert -install\nmkcert -ecdsa localhost\nmkcert\nmkcert -CAROOT', '1 rsa identity, 1 x509-classic identity, 2 p-256 identity, 2 x509-classic identity');
  eq('t.sh', 'step certificate create root ca.crt ca.key --profile root-ca --kty OKP --curve Ed25519\nstep certificate create x x.crt x.key\nstep crypto keypair p k --kty RSA --size 3072\nstep ca certificate x c k --kty EC --curve P-521\nstep certificate inspect c.crt\nstep crypto keypair p k --kty OKP\nstep "Building"',
    '1 ed25519 identity, 1 x509-classic identity, 2 p-256 identity, 2 x509-classic identity, 3 rsa identity, 4 p-521 identity, 4 x509-classic identity, 5 x509-classic identity, 6 ed25519 identity');
  eq('t.sh', 'keytool -genkeypair -alias a -keyalg RSA -keysize 2048 -sigalg SHA256withRSA -keystore k.jks\nkeytool -genkeypair -keyalg EC -groupname secp384r1 -sigalg SHA1withECDSA\nkeytool -genkey -keyalg EC -keysize 521\nkeytool -genkeypair -keyalg EC\nkeytool -genkeypair -alias x',
    '1 rsa identity, 1 x509-classic identity, 2 p-384 identity, 2 sha1 identity, 2 x509-classic identity, 3 p-521 identity, 3 x509-classic identity, 4 ecdsa identity, 4 x509-classic identity, 5 x509-classic identity');
  eq('t.sh', 'keytool -genseckey -keyalg AES -keysize 128 -keystore k\nkeytool -genseckey -keyalg HmacSHA256\nkeytool -genseckey -keyalg DESede\nkeytool -genseckey -keyalg Blowfish\nkeytool -importcert -file c.crt -sigalg MD5withRSA\nkeytool -certreq -sigalg RSASSA-PSS\nkeytool -list -v',
    '1 aes-128 confidentiality, 2 hmac-sha256 integrity, 3 3des confidentiality, 4 unknown identity, 5 md5 identity, 5 x509-classic identity, 6 rsa-pss identity, 6 x509-classic identity');
  eq('t.sh', 'jarsigner -sigalg SHA1withRSA -digestalg SHA1 app.jar k\nsigntool sign /fd sha1 /f c.pfx x.exe\nsigntool sign /fd SHA256 /f c.pfx x.exe\napksigner sign --ks k.jks a.apk\ncodesign -s "Dev" App.app\njarsigner -sigalg SHA256withECDSA a.jar k\nsigntool',
    '1 rsa identity, 1 sha1 identity, 1 x509-classic identity, 2 private-key-file confidentiality, 2 sha1 identity, 2 x509-classic identity, 3 private-key-file confidentiality, 3 x509-classic identity, 4 private-key-file confidentiality, 4 x509-classic identity, 5 x509-classic identity, 6 ecdsa identity, 6 x509-classic identity');
});

test('password hashing, WireGuard, curl and wget, cloud key services', () => {
  eq('p.sh', 'htpasswd -cbB .htpasswd u p\nhtpasswd -c .htpasswd u\nhtpasswd -bs f u p\nhtpasswd -bd f u p\nhtpasswd -2 f u\nhtpasswd -5 f u\nhtpasswd -bp f u p\nhtpasswd -m f u',
    '1 bcrypt confidentiality, 2 md5 confidentiality, 3 sha1 confidentiality, 4 des confidentiality, 5 sha-256 confidentiality, 6 sha-512 confidentiality, 8 md5 confidentiality');
  eq('p.sh', 'mkpasswd -m sha-512 pw\nmkpasswd --method=yescrypt pw\nmkpasswd -m bcrypt pw\nmkpasswd pw\nmkpasswd -m nt pw', '1 sha-512 confidentiality, 2 scrypt confidentiality, 3 bcrypt confidentiality, 4 unknown confidentiality, 5 unknown confidentiality');
  eq('w.sh', 'wg genkey | tee priv | wg pubkey > pub\nwg-quick up wg0\nwg show\nwg-quick\nwg set wg0 private-key ./k', '1 x25519 confidentiality, 2 blake2 integrity, 2 chacha20-poly1305 confidentiality, 2 x25519 confidentiality, 5 private-key-file confidentiality, 5 x25519 confidentiality');
  eq('u.sh', 'curl --curves X25519MLKEM768 https://x\ncurl --tlsv1.2 --cert c.pem https://x\ncurl --tls-max 1.2 https://x\ncurl --pinnedpubkey sha256//abc= https://x\ncurl https://x\nwget --secure-protocol=TLSv1_2 --ca-certificate=ca.pem https://x\ncurl --curves X25519:P-256 https://x',
    '1 tls-pq-hybrid confidentiality, 2 tls-classic confidentiality, 2 x509-classic identity, 3 tls-classic confidentiality, 4 sha-256 integrity, 6 tls-classic confidentiality, 6 x509-classic identity, 7 tls-classic confidentiality');
  eq('k.sh', 'aws kms create-key --key-spec RSA_4096 --key-usage ENCRYPT_DECRYPT\naws kms create-key\naws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY\naws kms create-key --key-spec HMAC_256 --key-usage GENERATE_VERIFY_MAC\naws kms sign --key-id k --signing-algorithm RSASSA_PSS_SHA_256 --message m\naws kms encrypt --key-id k --encryption-algorithm RSAES_OAEP_SHA_256\naws kms list-keys\naws s3 cp a b',
    '1 rsa confidentiality, 2 aes-256 confidentiality, 3 p-256 identity, 4 hmac-sha256 integrity, 5 rsa-pss identity, 6 rsa-oaep confidentiality');
  eq('k.sh', 'aws acm request-certificate --domain-name x --key-algorithm EC_prime256v1\naws acm import-certificate --certificate c\naws kms create-key --key-spec ECC_SECG_P256K1\naws kms generate-data-key --key-id k --key-spec AES_128\naws kms create-key --key-spec ML_DSA_65\naws kms create-key --key-spec SM2',
    '1 p-256 identity, 1 x509-classic identity, 2 rsa identity, 2 x509-classic identity, 3 secp256k1 identity, 4 aes-128 confidentiality, 5 ml-dsa identity, 6 unknown identity');
  eq('k.sh', 'az keyvault key create --vault-name v -n k --kty EC --curve P-384\naz keyvault key create -n k --kty RSA\naz keyvault key create -n k --kty oct-HSM\naz keyvault certificate create -n c\naz keyvault key sign --algorithm ES256K\naz keyvault key sign --algorithm PS256\naz keyvault key sign --algorithm RS256\naz keyvault key sign --algorithm ES384\naz vm list',
    '1 p-384 identity, 2 rsa identity, 3 aes-unknown confidentiality, 4 rsa identity, 4 x509-classic identity, 5 secp256k1 identity, 6 rsa-pss identity, 7 rsa-pkcs1 identity, 8 ecdsa identity');
  eq('k.sh', 'gcloud kms keys create k --purpose asymmetric-signing --default-algorithm ec-sign-p256-sha256\ngcloud kms keys create k --purpose encryption\ngcloud kms keys create k --default-algorithm rsa-decrypt-oaep-3072-sha256\ngcloud kms keys create k --default-algorithm pq-sign-slh-dsa-sha2-128s\ngcloud kms keys create k --default-algorithm hmac-sha384\ngcloud kms keyrings list',
    '1 p-256 identity, 2 aes-256 confidentiality, 3 rsa-oaep confidentiality, 4 slh-dsa identity, 5 hmac-sha384 integrity');
  eq('k.sh', 'gcloud kms keys create k --default-algorithm kem-ml-kem-768\ngcloud kms keys create k --default-algorithm rsa-sign-pkcs1-4096-sha512\ngcloud kms keys create k --default-algorithm hmac-sha512\ngcloud kms keys create k --default-algorithm pq-sign-ml-dsa-65\ngcloud kms keys create k --default-algorithm ec-sign-p384-sha384\ngcloud kms keys create k --default-algorithm ec-sign-p521\ngcloud kms keys create k --default-algorithm external-symmetric-encryption-aes-128',
    '1 ml-kem confidentiality, 2 rsa-pkcs1 identity, 3 hmac-sha512 integrity, 4 ml-dsa identity, 5 p-384 identity, 6 p-521 identity, 7 aes-256 confidentiality');
  eq('k.sh', 'gcloud kms keys create k --default-algorithm a256gcm\ngcloud kms keys create k --default-algorithm a128gcm\ngcloud kms keys create k --default-algorithm ecdsa\ngcloud kms keys create k --default-algorithm zz', '1 aes-256 confidentiality, 2 aes-128 confidentiality, 3 ecdsa identity, 4 unknown identity');
});

test('git, cryptsetup, vault, Kubernetes, DNSSEC and TSIG, sops', () => {
  eq('g.sh', 'git tag -s v1.0 -m x\ngit tag -u KEY v1\ngit commit -S -m x\ngit commit -s -m x\ngit tag v1\ngit verify-commit HEAD\ngit config --global commit.gpgsign true\ngit -c x=y merge --gpg-sign b',
    '1 pgp identity, 2 pgp identity, 3 pgp identity, 6 pgp identity, 7 pgp identity, 8 pgp identity');
  eq('g.sh', 'git config --global gpg.format ssh\ngit config gpg.format ssh && git config user.signingkey ~/.ssh/id_ed25519.pub\ngit config gpg.format x509\ngit config gpg.format openpgp', '1 unknown identity, 2 ssh-ed25519 identity, 3 x509-classic identity, 4 pgp identity');
  eq('g.sh', 'git checkout ' + HEX40 + '\ngit reset --hard ' + HEX40 + '\ngit log ' + HEX40 + '\ngit checkout main\ngit init --object-format=sha256', '1 git-sha1 integrity, 2 git-sha1 integrity, 5 sha-256 integrity');
  eq('c.sh', 'cryptsetup luksFormat /dev/sdb\ncryptsetup luksFormat --type luks1 -c aes-xts-plain64 -s 256 --hash sha1 /dev/sdb\ncryptsetup luksFormat --pbkdf pbkdf2 --cipher aes-cbc-essiv:sha256 --key-size 128 d\ncryptsetup luksFormat --cipher serpent-xts-plain64 --pbkdf argon2id d\ncryptsetup open /dev/sdb x\ncryptsetup luksFormat --type luks1 d',
    '1 aes-256 confidentiality, 1 argon2 confidentiality, 2 aes-128 confidentiality, 2 pbkdf2-sha1 confidentiality, 3 aes-128 confidentiality, 3 pbkdf2-sha256 confidentiality, 4 argon2 confidentiality, 6 aes-256 confidentiality, 6 pbkdf2-sha256 confidentiality');
  eq('c.sh', 'cryptsetup luksFormat --cipher aes-cbc-plain d', '1 aes-256 confidentiality, 1 argon2 confidentiality');
  eq('v.sh', 'vault write -f transit/keys/app\nvault write transit/keys/s type=ecdsa-p384\nvault write pki/root/generate/internal common_name=x key_type=ec key_bits=384\nvault write pki/issue/web common_name=x\nvault write pki/roles/r key_type=ec\nvault write transit/keys/t type=ed25519\nvault write transit/keys/u type=hmac\nvault kv put secret/x a=1\nvault write pki/roles/q key_type=ec key_bits=999',
    '1 aes-256 confidentiality, 2 p-384 identity, 3 p-384 identity, 3 x509-classic identity, 4 rsa identity, 4 x509-classic identity, 5 p-256 identity, 5 x509-classic identity, 6 ed25519 identity, 7 unknown identity, 9 ecdsa identity, 9 x509-classic identity');
  eq('k.sh', 'kubectl create secret tls web --cert=c.crt --key=k.key\nkubectl get pods\nkubeadm init --config c.yaml\nkubeadm certs renew all\nkubeadm join x', '1 private-key-file confidentiality, 1 x509-classic identity, 3 x509-classic identity, 4 x509-classic identity');
  eq('d.sh', 'dnssec-keygen -a ECDSAP256SHA256 example.com\ndnssec-keygen -a RSASHA1 -b 2048 z\ndnssec-keygen -a 15 z\ntsig-keygen key1\ntsig-keygen -a hmac-md5 k\nldns-keygen -a ED448 z\ndnssec-keygen -a FOO z\ndnssec-keygen z',
    '1 p-256 identity, 2 rsa identity, 2 sha1 integrity, 3 ed25519 identity, 4 hmac-sha256 integrity, 5 hmac-md5 integrity, 6 ed448 identity, 7 unknown identity');
  eq('s.sh', 'sops -e -i secrets.yaml\nsops --encrypt --age age1x f\nsops --decrypt --pgp FP f\nsops --version', '1 aes-256 confidentiality, 2 aes-256 confidentiality, 2 x25519 confidentiality, 3 aes-256 confidentiality, 3 pgp confidentiality');
});

test('PowerShell: certificates, PFX, CMS, Authenticode, VPN, TLS cmdlets and .NET classes', () => {
  eq('p.ps1', 'New-SelfSignedCertificate -DnsName x -KeyAlgorithm ECDSA_nistP384 -HashAlgorithm SHA1\nNew-SelfSignedCertificate -DnsName x -CertStoreLocation Cert:\\LocalMachine\\My\nNew-SelfSignedCertificate -KeyAlgorithm ECDH_nistP256 -DnsName x',
    '1 p-384 identity, 1 sha1 identity, 1 x509-classic identity, 2 rsa identity, 2 x509-classic identity, 3 ecdh identity, 3 x509-classic identity');
  eq('p.ps1', 'Export-PfxCertificate -Cert $c -FilePath x.pfx -CryptoAlgorithmOption TripleDES_SHA1\nExport-PfxCertificate -Cert $c -FilePath x.pfx -CryptoAlgorithmOption AES256_SHA256\nSet-AuthenticodeSignature -FilePath s.ps1 -Certificate $c -HashAlgorithm SHA1\nProtect-CmsMessage -To $c -Content x\nImport-PfxCertificate -FilePath x.pfx',
    '1 3des confidentiality, 1 x509-classic identity, 2 x509-classic identity, 3 sha1 identity, 3 x509-classic identity, 4 x509-classic confidentiality, 5 private-key-file confidentiality, 5 x509-classic identity');
  eq('p.ps1', 'Set-VpnConnectionIPsecConfiguration -ConnectionName v -EncryptionMethod AES256 -IntegrityCheckMethod SHA1 -DHGroup Group14 -PfsGroup ECP384 -CipherTransformConstants GCMAES128 -AuthenticationTransformConstants SHA256128\nAdd-VpnConnection -Name v -ServerAddress s\nSet-VpnServerConfiguration -EncryptionMethod DES3 -DHGroup None',
    '1 aes-128 confidentiality, 1 aes-256 confidentiality, 1 dh confidentiality, 1 hmac-sha1 integrity, 1 hmac-sha256 integrity, 1 p-384 confidentiality, 3 3des confidentiality');
  eq('p.ps1', 'Enable-TlsCipherSuite -Name TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384\nEnable-TlsEccCurve -Name X25519MLKEM768', '1 tls-classic confidentiality, 2 tls-pq-hybrid confidentiality');
  eq('p.ps1', '$sha = [System.Security.Cryptography.SHA1]::Create()\n$h = New-Object System.Security.Cryptography.HMACSHA256\n$a = [Security.Cryptography.Aes]::Create(); $a.KeySize = 256\n$k = New-Object -TypeName "System.Security.Cryptography.Rfc2898DeriveBytes" -ArgumentList $p, $s, 1000\n$k = [Security.Cryptography.Rfc2898DeriveBytes]::new($p, $s, 600000, [Security.Cryptography.HashAlgorithmName]::SHA256)\n$r = [Security.Cryptography.RSA]::Create(2048)\n$x = [Security.Cryptography.HashAlgorithmName]::SHA256',
    '1 sha1 integrity, 2 hmac-sha256 integrity, 3 aes-256 confidentiality, 4 pbkdf2-sha1 confidentiality, 5 pbkdf2-sha256 confidentiality, 6 rsa identity');
  none('p.ps1', 'Write-Host "System.Security.Cryptography.MD5 is retired"\n$label = "Security.Cryptography.TripleDES"');
  none('p.sh', 'x = [System.Security.Cryptography.SHA1]::Create()');
  eq('p.ps1', '$a = [Security.Cryptography.AesManaged]::new()', '1 aes-unknown confidentiality');
});

test('SSH configuration: sshd_config, ssh_config, ~/.ssh/config, -o and scripted lines', () => {
  eq('etc/ssh/sshd_config', 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384,diffie-hellman-group14-sha1\nCiphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,3des-cbc,arcfour\nMACs hmac-sha2-512-etm@openssh.com,hmac-sha1,hmac-md5-96,umac-128@openssh.com\nMACs umac-64@openssh.com\nCiphers blowfish-cbc\nKexAlgorithms gss-gex-sha1-',
    '1 tls-pq-hybrid confidentiality, 2 3des confidentiality, 2 aes-128 confidentiality, 2 aes-256 confidentiality, 2 chacha20-poly1305 confidentiality, 2 rc4 confidentiality, 3 hmac-md5 integrity, 3 hmac-sha1 integrity, 3 hmac-sha512 integrity, 4 unknown integrity, 5 unknown confidentiality');
  eq('sshd_config', 'HostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_rsa_key\nHostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,ecdsa-sha2-nistp256,ssh-dss\nPubkeyAcceptedAlgorithms +ssh-rsa\nCASignatureAlgorithms sk-ssh-ed25519@openssh.com\nFingerprintHash md5\nHostCertificate /etc/ssh/ssh_host_ecdsa_key-cert.pub',
    '1 ssh-ed25519 identity, 2 ssh-rsa identity, 3 dsa identity, 3 ssh-ecdsa identity, 3 ssh-ed25519 identity, 3 ssh-rsa identity, 4 ssh-rsa identity, 5 ssh-ed25519 identity, 6 md5 integrity, 7 ssh-ecdsa identity');
  eq('home/.ssh/config', 'Host old\n  IdentityFile ~/.ssh/id_rsa\n  KexAlgorithms +diffie-hellman-group1-sha1\n  Ciphers -3des-cbc\n  HostKeyAlgorithms ^ssh-ed25519\n  IdentityFile ~/.ssh/work\n  FingerprintHash whirlpool', '2 ssh-rsa identity, 3 dh confidentiality, 3 sha1 confidentiality, 5 ssh-ed25519 identity, 6 unknown identity, 7 unknown integrity');
  eq('a.sh', 'ssh -o KexAlgorithms=+diffie-hellman-group1-sha1 -o "HostKeyAlgorithms=+ssh-rsa" old@host\necho "Ciphers aes256-ctr" >> /etc/ssh/sshd_config', '1 dh confidentiality, 1 sha1 confidentiality, 1 ssh-rsa identity, 2 aes-256 confidentiality');
  none('b.sh', 'echo "Ciphers aes256-ctr"\nprintf "%s" ready');
  none('b.sh', 'note "Ciphers aes256-ctr" for the ssh server');
  eq('site.yml', '- lineinfile:\n    path: /etc/ssh/sshd_config\n    line: "MACs hmac-sha2-256-etm@openssh.com"', '3 hmac-sha256 integrity');
  none('vars.yml', 'description: "KexAlgorithms curve25519-sha256 hardens ssh"\nnotes: Ciphers aes256-ctr');
  none('a.py', 'CIPHERS = "aes256-ctr,chacha20-poly1305@openssh.com"\nkex = "KexAlgorithms curve25519-sha256"');
  none('sshd_config', 'Ciphers foo,bar\nKexAlgorithms');
});

test('SSH keys: certificates and security keys in authorized_keys, known_hosts and YAML', () => {
  eq('authorized_keys', 'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFAKE= yubikey\nrestrict,command="x" sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNh x\nssh-rsa-cert-v01@openssh.com AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20 c\n@cert-authority *.x ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQ c',
    '1 ssh-ed25519 identity, 2 ssh-ecdsa identity, 3 ssh-rsa identity, 4 ssh-ed25519 identity');
  eq('cloud-init.yml', 'users:\n  - ssh_authorized_keys:\n      - sk-ssh-ed25519@openssh.com AAAAGnNr x', '3 ssh-ed25519 identity');
  none('authorized_keys', 'sk-ssh-ed25519@openssh.com is a key type');
});

test('OpenVPN: ciphers, auth digests, TLS settings, DH and ECDH, static keys, certificates, only in OpenVPN files', () => {
  eq('client.ovpn', 'client\ndev tun\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\nauth SHA1\ntls-version-min 1.2\nca ca.crt\ncert c.crt\nkey c.key\ntls-auth ta.key 1\ncipher none\nauth none\ndata-ciphers-fallback BF-CBC',
    '3 aes-256 confidentiality, 4 aes-128 confidentiality, 4 aes-256 confidentiality, 4 chacha20-poly1305 confidentiality, 5 hmac-sha1 integrity, 6 tls-classic confidentiality, 7 x509-classic identity, 8 x509-classic identity, 9 private-key-file confidentiality, 10 hmac-sha1 integrity, 13 unknown confidentiality');
  eq('server.conf', 'port 1194\nproto udp\ndev tun\ndh dh2048.pem\necdh-curve secp384r1\ntls-crypt tc.key\nauth SHA512\ntls-auth ta.key 0\ntls-groups X25519MLKEM768:secp384r1\ndh none\nsecret static.key\npkcs12 c.p12\ntls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384\nauth RSA-SHA256',
    '4 dh confidentiality, 5 p-384 confidentiality, 6 aes-256 confidentiality, 6 hmac-sha256 integrity, 7 hmac-sha512 integrity, 8 hmac-sha512 integrity, 9 tls-pq-hybrid confidentiality, 11 private-key-file confidentiality, 12 x509-classic identity, 13 tls-classic confidentiality, 14 unknown integrity');
  eq('tun.conf', 'remote vpn.example.net 1194 udp\ntls-crypt-v2 k\n<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\nabc\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n<tls-auth>',
    '2 aes-256 confidentiality, 2 hmac-sha256 integrity, 3 aes-256 confidentiality, 3 hmac-sha256 integrity, 4 private-key-file confidentiality, 8 hmac-sha1 integrity');
  eq('ta.key', '-----BEGIN OpenVPN Static key V1-----\n0f1e\n-----END OpenVPN Static key V1-----', '1 private-key-file confidentiality');
  none('app.conf', 'cipher AES-256-GCM\nauth SHA1\nkey value\ncert x');
  eq('x.ovpn', 'cipher AES-128-CBC', '1 aes-128 confidentiality');
});

test('WireGuard and IPsec', () => {
  const key = 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=';
  eq('wg0.conf', '[Interface]\nPrivateKey = ' + key + '\nAddress = 10.0.0.1/24\n[Peer]\nPublicKey = ' + key + '\nPresharedKey = ${PSK}\n',
    '2 blake2 integrity, 2 chacha20-poly1305 confidentiality, 2 private-key-file confidentiality, 2 x25519 confidentiality, 5 blake2 integrity, 5 chacha20-poly1305 confidentiality, 5 x25519 confidentiality, 6 blake2 integrity, 6 chacha20-poly1305 confidentiality, 6 x25519 confidentiality');
  eq('wg1.conf', '[Interface]\nPrivateKey = <paste the private key>\nPrivateKeyFile = /etc/wg/k', '2 blake2 integrity, 2 chacha20-poly1305 confidentiality, 2 x25519 confidentiality, 3 blake2 integrity, 3 chacha20-poly1305 confidentiality, 3 x25519 confidentiality');
  none('app.ini', '[server]\nPrivateKey = abc\nPublicKey = def');
  eq('netplan.yaml', 'network:\n  tunnels:\n    wg0:\n      mode: wireguard', '4 blake2 integrity, 4 chacha20-poly1305 confidentiality, 4 x25519 confidentiality');
  eq('ipsec.conf', 'conn x\n  ike=aes256-sha256-modp2048!\n  esp=aes128gcm16-ecp256\n  authby=rsasig\n  leftcert=s.crt\n  rightrsasigkey=0sAQ\n  ike=aes-sha1-modp1024,3des-md5\n  esp=chacha20poly1305-curve448\n  phase2alg=aes_gcm256-null;dh19\n  ah=sha512\n  authby=secret\n  esp=aescmac',
    '2 aes-256 confidentiality, 2 dh confidentiality, 2 hmac-sha256 integrity, 3 aes-128 confidentiality, 3 p-256 confidentiality, 4 rsa identity, 4 x509-classic identity, 5 x509-classic identity, 6 rsa identity, 7 3des confidentiality, 7 aes-128 confidentiality, 7 dh confidentiality, 7 hmac-md5 integrity, 7 hmac-sha1 integrity, 8 chacha20-poly1305 confidentiality, 8 x448 confidentiality, 9 aes-256 confidentiality, 9 p-256 confidentiality, 10 hmac-sha512 integrity');
  eq('swanctl.conf', 'proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768\nauth = psk\nauth = pubkey\nesp_proposals = aes192-sha2_384-ecp521\nleftauth=ecdsa-256\ncerts = s.pem\nauth = true',
    '1 aes-256 confidentiality, 1 hmac-sha384 integrity, 1 ml-kem confidentiality, 1 x25519 confidentiality, 3 x509-classic identity, 4 aes-192 confidentiality, 4 hmac-sha384 integrity, 4 p-521 confidentiality, 5 ecdsa identity, 5 x509-classic identity, 6 x509-classic identity');
});

test('Kerberos encryption types', () => {
  eq('krb5.conf', '[libdefaults]\n  permitted_enctypes = aes256-cts-hmac-sha1-96 rc4-hmac des3-cbc-sha1 des-cbc-md5\n  default_tkt_enctypes = aes128-cts-hmac-sha256-128:normal, camellia256-cts-cmac\n  default_tgs_enctypes = DEFAULT\n  master_key_type = aes256-cts-hmac-sha384-192',
    '2 3des confidentiality, 2 aes-256 confidentiality, 2 des confidentiality, 2 hmac-md5 integrity, 2 hmac-sha1 integrity, 2 md5 integrity, 2 rc4 confidentiality, 3 aes-128 confidentiality, 3 hmac-sha256 integrity, 5 aes-256 confidentiality, 5 hmac-sha384 integrity');
  eq('kdc.conf', '[realms]\n EX = {\n  supported_enctypes = aes:normal arcfour-hmac:normal des:normal\n }', '3 aes-128 confidentiality, 3 aes-256 confidentiality, 3 des confidentiality, 3 hmac-md5 integrity, 3 hmac-sha1 integrity, 3 rc4 confidentiality');
  eq('kt.sh', 'kadmin.local -q "addprinc -e aes256-cts:normal user"\nktutil addent -password -p u -k 1 -e rc4-hmac\nktpass -out x.keytab -crypto AES128-SHA1 -princ u\nkinit user', '1 aes-256 confidentiality, 1 hmac-sha1 integrity, 2 hmac-md5 integrity, 2 rc4 confidentiality, 3 aes-128 confidentiality, 3 hmac-sha1 integrity');
});

test('content pinned by its hash, and git commit pins', () => {
  eq('Dockerfile', 'FROM node:20@sha256:' + HEX64 + ' AS b\nADD --checksum=sha256:' + HEX64 + ' https://x/y.tgz /y\nCOPY --from=alpine@sha256:' + HEX64 + ' /a /a\nFROM node:20', '1 sha-256 integrity, 2 sha-256 integrity, 3 sha-256 integrity');
  eq('tools.yaml', 'sha256: ' + HEX64 + '\nchecksum: "sha512:' + 'c'.repeat(128) + '"\nmd5: ' + 'd'.repeat(32) + '\ndigest: ' + 'e'.repeat(40) + '\nhash = "' + 'f'.repeat(96) + '"\nsha256: ' + HEX64.slice(1),
    '1 sha-256 integrity, 2 sha-512 integrity, 3 md5 integrity, 4 sha1 integrity, 5 sha-384 integrity');
  eq('Cargo.lock', 'checksum = "' + HEX64 + '"', '1 sha-256 integrity');
  eq('requirements.txt', 'flask==3.0 --hash=sha256:' + HEX64, '1 sha-256 integrity');
  eq('pkg.rb', 'sha256 "' + HEX64 + '"', '1 sha-256 integrity');
  eq('.pre-commit-config.yaml', 'repos:\n- repo: https://github.com/x/y\n  rev: ' + HEX40, '3 git-sha1 integrity');
  eq('main.tf', 'source = "git::https://x/m.git?ref=' + HEX40 + '"\ncommit = "' + HEX40 + '"', '1 git-sha1 integrity, 2 git-sha1 integrity');
  none('build.json', '{"commit": "' + HEX40 + '"}');
  none('notes.yaml', 'version: ' + HEX64.slice(0, 20) + '\nlabel: "sha256 checksums"\nsha256: none');
});

test('CI actions, Jenkins credentials, package signing, gpg key parameters, age keys, Docker content trust', () => {
  eq('ci.yml', 'steps:\n  - uses: crazy-max/ghaction-import-gpg@v6\n  - uses: actions/attest-build-provenance@v1\n  - uses: sigstore/cosign-installer@v3\n  - uses: sigstore/gh-action-sigstore-python@v3\n  - uses: webfactory/ssh-agent@v0.9.0\n  - uses: actions/cache@v4\n    with:\n      key: ${{ hashFiles(\'**/lock\') }}',
    '2 pgp identity, 3 p-256 identity, 3 x509-classic identity, 5 p-256 identity, 5 x509-classic identity, 6 unknown identity');
  eq('Jenkinsfile', "sshagent(['deploy']) { sh 'git push' }\nwithCredentials([sshUserPrivateKey(credentialsId: 'k', keyFileVariable: 'K')]) {}", '1 unknown identity, 2 unknown identity');
  eq('setup.sh', 'echo "deb [arch=amd64 signed-by=/usr/share/keyrings/d.gpg] https://x stable main" | sudo tee /etc/apt/sources.list.d/d.list\ncat > x.sources <<EOF\nSigned-By: /usr/share/keyrings/x.gpg\nEOF\ncat > /etc/yum.repos.d/x.repo <<EOF\ngpgcheck=1\nrepo_gpgcheck=0\nEOF',
    '1 pgp identity, 3 pgp identity, 6 pgp identity');
  eq('gen.sh', 'gpg --batch --gen-key <<EOF\nKey-Type: RSA\nKey-Length: 4096\nSubkey-Type: ELG-E\nKey-Type: EDDSA\nKey-Curve: Ed25519\nSubkey-Curve: cv25519\nKey-Type: default\nEOF',
    '1 pgp identity, 2 pgp identity, 2 rsa identity, 4 dh confidentiality, 4 pgp identity, 5 ed25519 identity, 5 pgp identity, 6 ed25519 identity, 6 pgp identity, 7 pgp identity, 7 x25519 confidentiality, 8 pgp identity');
  eq('.sops.yaml', 'creation_rules:\n  - path_regex: .*\n    age: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n    pq: age1pq1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8pq',
    '3 chacha20-poly1305 confidentiality, 3 x25519 confidentiality, 4 chacha20-poly1305 confidentiality, 4 ml-kem confidentiality');
  eq('ci.yml', 'env:\n  DOCKER_CONTENT_TRUST: 1\n  OTHER: 1', '2 p-256 identity');
});

test('databases and services: PostgreSQL, MySQL, BIND, OpenSSL config, rclone', () => {
  eq('postgresql.conf', "password_encryption = 'scram-sha-256'\npassword_encryption = md5\npassword_encryption = on", '1 pbkdf2-sha256 confidentiality, 2 md5 integrity, 3 md5 integrity');
  eq('pg_hba.conf', 'local all all peer\nhost all all 0.0.0.0/0 md5\nhostssl all all ::/0 scram-sha-256\nhostssl all all 10.0.0.0 255.0.0.0 cert\nlocal all all md5', '2 md5 integrity, 3 pbkdf2-sha256 confidentiality, 4 x509-classic identity, 5 md5 integrity');
  eq('my.cnf', '[mysqld]\ndefault_authentication_plugin=mysql_native_password\nauthentication_policy = *,caching_sha2_password', '2 sha1 confidentiality, 3 sha-256 confidentiality');
  eq('named.conf', 'key "k" {\n algorithm hmac-md5;\n secret "x";\n};\ndnssec-policy p { keys { csk lifetime unlimited algorithm ecdsap256sha256; }; };\noptions { algorithm foo; };', '2 hmac-md5 integrity, 5 p-256 identity');
  eq('openssl.cnf', '[ req ]\ndefault_bits = 2048\ndefault_md = sha1\n[ v3 ]\n', '2 rsa identity, 2 x509-classic identity, 3 sha1 identity');
  eq('openssl.cnf', '[ CA_default ]\ndefault_md = sha256', '');
  none('app.cnf', '[ other ]\ndefault_bits = 2048\ndefault_md = sha1');
  eq('rclone.conf', '[secret]\ntype = crypt\nremote = s3:b', '2 scrypt confidentiality, 2 xsalsa20-poly1305 confidentiality');
});

test('every tool name the rule reads resolves to a handler', () => {
  const names = 'openssl ssh-keygen ssh-keyscan ssh-add ssh-copy-id autossh ssh scp sftp gpg gpg2 gpgv gpgv2 sha1sum sha224sum sha256sum sha384sum sha512sum gsha256sum md5sum gmd5sum b2sum b3sum sha3sum shasum cksum md5 sha1 sha256 sha512 Get-FileHash certutil minisign signify signify-openbsd age rage age-keygen rage-keygen cosign notation docker certbot acme.sh lego mkcert step step-cli keytool jarsigner apksigner signtool osslsigncode codesign productsign htpasswd mkpasswd wg wg-quick curl wget aws az gcloud git apt-key rpm rpmkeys cryptsetup vault kubectl kubeadm dnssec-keygen ldns-keygen tsig-keygen ddns-confgen sops New-SelfSignedCertificate Set-AuthenticodeSignature Export-PfxCertificate Import-PfxCertificate Protect-CmsMessage Unprotect-CmsMessage Set-VpnConnectionIPsecConfiguration Add-VpnConnection Set-VpnServerConfiguration Enable-TlsCipherSuite Enable-TlsEccCurve podman openvpn chpasswd update-crypto-policies ansible-vault Set-ADUser New-ADUser Set-ADComputer New-ADComputer Set-ADServiceAccount New-ADServiceAccount'.split(' ');
  for (const n of names) {
    OPS.TOOLRE.lastIndex = 0; const m = OPS.TOOLRE.exec(n + ' x'); assert.equal(m && m[1], n, n);
    const k = n.toLowerCase().replace(/^g(?=sha|md5)/, '').replace(/[^a-z0-9]/g, ''); assert.equal(typeof OPS.TOOLS[OPS.ALIAS[k] || k], 'function', n);
  }
  for (const n of ['opensslx', 'xopenssl', 'openssl.cnf', 'sha256sum.txt', 'docker-compose', '.git', '$openssl', 'steps', 'ssh_config']) { OPS.TOOLRE.lastIndex = 0; assert.equal(OPS.TOOLRE.exec(n + ' x'), null, n); }
  OPS.TOOLRE.lastIndex = 0; assert.equal(OPS.TOOLRE.exec('C:\\OpenSSL\\bin\\openssl.exe req')[1], 'openssl');
  eq('w.ps1', 'C:\\OpenSSL\\bin\\openssl.exe genrsa 2048\n./bin/openssl genrsa 2048', '1 rsa identity, 2 rsa identity');
});

test('real files: a GitHub workflow, GitLab CI, Azure Pipelines, a Jenkinsfile, a Dockerfile, a Makefile, a shell script', () => {
  const gh = ['name: release', 'on: { push: { tags: ["v*"] } }', 'permissions: { contents: write, id-token: write }', 'jobs:', '  build:', '    runs-on: ubuntu-latest', '    steps:',
    '      - uses: actions/checkout@v4', '      - name: Checksums (sha256sum and md5sum)', '        run: |', '          cd dist', '          sha256sum *.tar.gz > SHA256SUMS', '          echo "verify with: sha256sum -c SHA256SUMS"',
    '      - name: Sign', '        env: { GPG_PRIVATE_KEY: "${{ secrets.GPG }}" }', '        run: >-', '          gpg --batch --yes', '          --detach-sign --armor dist/SHA256SUMS',
    '      - run: cosign sign-blob --yes --key env://COSIGN_KEY dist/app.tgz', '      - uses: actions/cache@v4', '        with:', "          key: deps-${{ hashFiles('**/package-lock.json') }}"].join('\n');
  eq('.github/workflows/release.yml', gh, '12 sha-256 integrity, 17 pgp identity, 19 p-256 identity');
  const gl = ['stages: [build]', 'variables:', '  CIPHER: aes-256-cbc', 'build:', '  image: alpine@sha256:' + HEX64, '  before_script:', '    - apk add openssl gnupg', '  script:',
    '    - openssl enc -$CIPHER -pbkdf2 -in a -out a.enc', '    - openssl req -new -newkey rsa:2048 -nodes -keyout k -out r.csr -subj "/CN=x"', '    - "ssh-keygen -t ed25519 -f id -N \'\'"', '  artifacts:', '    paths: [a.enc]'].join('\n');
  eq('.gitlab-ci.yml', gl, '5 sha-256 integrity, 9 aes-256 confidentiality, 9 pbkdf2-sha256 confidentiality, 10 rsa identity, 10 x509-classic identity, 11 ssh-ed25519 identity');
  const az = ['steps:', '- script: |', '    openssl dgst -sha1 -sign key.pem -out s.bin app.zip', '  displayName: openssl dgst sign with sha256', '- task: AzureCLI@2', '  inputs:', '    inlineScript: |', '      az keyvault key create --vault-name v -n k --kty RSA', '- pwsh: Get-FileHash app.zip -Algorithm SHA256'].join('\n');
  eq('azure-pipelines.yml', az, '3 private-key-file confidentiality, 3 rsa-pkcs1 identity, 3 sha1 integrity, 8 rsa identity, 9 sha-256 integrity');
  const jf = ['pipeline {', '  agent any', '  stages {', "    stage('Sign with gpg and sha256sum') {", '      steps {', "        sh 'sha256sum dist/*.tgz > SHA256SUMS'", '        sh """', '          gpg --batch --detach-sign SHA256SUMS', '        """',
    "        echo 'Signed with openssl dgst -sha256'", '      }', '    }', '  }', '}'].join('\n');
  eq('Jenkinsfile', jf, '6 sha-256 integrity, 8 pgp identity');
  const df = ['FROM golang:1.22@sha256:' + HEX64 + ' AS build', 'ARG MINISIGN_KEY', 'LABEL description="verified with sha256sum and minisign"', 'RUN curl -fsSLo t.tgz https://x/t.tgz \\', ' && echo "${T_SHA256}  t.tgz" | sha256sum -c - \\', ' && minisign -Vm t.tgz -P "$MINISIGN_KEY"', 'RUN ssh-keygen -A', 'HEALTHCHECK CMD curl -f http://localhost/ || exit 1'].join('\n');
  eq('Dockerfile', df, '1 sha-256 integrity, 5 sha-256 integrity, 6 ed25519 identity, 7 ssh-ecdsa identity, 7 ssh-ed25519 identity, 7 ssh-rsa identity');
  const mk = ['.PHONY: sign certs help', 'sign: dist', '\tgpg --armor --detach-sign $(DIST)', '\t@sha512sum $(DIST) > $(DIST).sha512', 'certs:', '\topenssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout k -out c -days 30 -nodes', 'help:', '\t@echo "make sign  - gpg --detach-sign and sha512sum"'].join('\n');
  eq('Makefile', mk, '3 pgp identity, 4 sha-512 integrity, 6 p-256 identity, 6 x509-classic identity');
  const sh = ['#!/usr/bin/env bash', 'set -euo pipefail', 'usage() {', '  cat <<EOF', 'Usage: $0 [--algo sha256|md5]', '  openssl genrsa -out key.pem 2048   generate a key', 'EOF', '}', 'log() { printf "[%s] %s\\n" "$(date)" "$*"; }', 'log "hashing with sha256sum"',
    'HASH=$(sha256sum "$1" | cut -d" " -f1)', 'if ! echo "$HASH  $1" | sha256sum -c --status -; then exit 1; fi', 'openssl enc -aes-256-gcm -pbkdf2 -md sha1 -in "$1" -out "$1.enc" -pass env:PW'].join('\n');
  eq('scripts/hash.sh', sh, '11 sha-256 integrity, 12 sha-256 integrity, 13 aes-256 confidentiality, 13 pbkdf2-sha1 confidentiality');
});

test('decoys: algorithm names in comments, strings, labels, help text and variable names show nothing', () => {
  none('scripts/decoy.sh', ['#!/bin/sh', '# openssl genrsa -out key.pem 2048', '# sha256sum and md5sum are both supported', 'ALGO=sha256', 'MD5_ENABLED=false', 'SSH_KEY_TYPE="ed25519"', 'echo "Use openssl enc -aes-256-cbc to encrypt"',
    'printf "%s\\n" "gpg --detach-sign is required"', 'msg="ssh-keygen -t rsa -b 4096 makes a key"', 'echo \'cosign sign happens in CI\'', 'cat <<EOF', '  sha256sum -c SHA256SUMS', '  gpg --verify file.sig', '  certbot certonly -d example.com', 'EOF', 'echo done # Ciphers aes256-ctr'].join('\n'));
  none('ci/decoy.yml', ['name: Verify SHA-256 checksums with gpg', 'on: push', '# run: openssl genrsa 2048', 'env:', '  HASH_ALGO: sha256', '  CIPHER: AES-256-GCM', '  KEX: "curve25519-sha256"', 'jobs:', '  test:', '    name: openssl dgst -sha256 check', '    steps:',
    '      - name: sha256sum dist', '        run: make test', '      - uses: actions/cache@v4', '        with:', "          key: ${{ runner.os }}-${{ hashFiles('**/go.sum') }}", '      - name: "ssh-keygen -t ed25519"', '        run: echo "ssh-keygen -t ed25519 runs elsewhere"', '    description: |', '      gpg --sign and openssl req -x509 are done by the release job'].join('\n'));
  none('Dockerfile', ['# FROM node@sha256:' + HEX64, 'FROM node:20', 'LABEL org.opencontainers.image.description="gpg --verify and sha256sum checked upstream"', 'ENV HASH=sha256 CIPHER=aes-256-gcm', 'RUN echo "openssl genrsa 2048" > /notes.txt', 'CMD ["node", "server.js"]'].join('\n'));
  none('etc/ssh/sshd_config', ['# KexAlgorithms curve25519-sha256', '# Ciphers aes256-gcm@openssh.com', '#HostKey /etc/ssh/ssh_host_rsa_key', 'Port 22', 'PermitRootLogin no', 'PasswordAuthentication no'].join('\n'));
  none('vpn/client.ovpn', ['# cipher AES-256-GCM', '; auth SHA1', 'client', 'dev tun', 'remote vpn.example.com 1194', 'verb 3'].join('\n'));
  none('i18n/en.json', '{"hint": "Run sha256sum to verify", "steps": ["openssl genrsa 2048", "gpg --detach-sign"], "label": "ssh-keygen -t ed25519"}');
  none('help.ps1', ['<#', '.SYNOPSIS', '  Hashes a release.', '.EXAMPLE', '  Get-FileHash .\\app.zip -Algorithm MD5', '.EXAMPLE', '  New-SelfSignedCertificate -DnsName x', '#>', 'Write-Host "Get-FileHash -Algorithm SHA1 is retired"', '$label = "certutil -hashfile x MD5"'].join('\n'));
  none('Makefile', ['# sign: gpg --detach-sign', 'HELP = "openssl genrsa 2048 makes a key"', 'help:', '\t@echo "sha256sum checks the files"', '\t@printf "%s\\n" "gpg --verify"'].join('\n'));
  none('krb5.conf', ['[libdefaults]', '# permitted_enctypes = rc4-hmac des-cbc-md5', '  default_realm = EXAMPLE.COM'].join('\n'));
  none('Jenkinsfile', ["// sh 'gpg --detach-sign x'", "echo 'openssl genrsa runs in the image'", "def algo = 'sha256'", "stage('sha256sum') { steps { echo 'ok' } }"].join('\n'));
});

const L = (...lines) => lines.join('\n');

test('where a command runs: a YAML line runs only under its own command key; values, arrays, case patterns and lookups run nothing', () => {
  eq('ci.yml', L('steps:', '  - name: Checksums (sha256sum and md5sum)', '    run: echo hi', '  - run: sha256sum x'), '4 sha-256 integrity');
  eq('ci.yml', L('tasks:', '  - ansible.builtin.command: sha1sum f', '  - debug.msg: sha1sum f'), '2 sha1 integrity');
  eq('Dockerfile', L('ENV HASH=sha256 CIPHER=aes-256-gcm', 'RUN env ALGO=md5 ./x', 'RUN LC_ALL=C sha256sum f'), '3 sha-256 integrity');
  none('a.sh', L('ALGOS=(sha256 sha512 md5)', 'local -a more=(md5 sha1)', 'X+=sha1 y', 'alias s=sha256sum', 'export DIGEST=md5'));
  eq('app.service', L('[Service]', 'ExecStart=/usr/bin/openssl s_server -accept 4433 -cert c.pem -groups X25519MLKEM768'), '2 tls-pq-hybrid confidentiality, 2 x509-classic identity');
  eq('Makefile', L('SUM=sha256sum f', 'all:', '\t$(Q)sha512sum f'), '3 sha-512 integrity');
  none('build/Makefile', 'SUM=md5sum f', 'a variable holds words');
  eq('build/Makefile', L('SUM=md5sum f', 'all:', '\t$(SUM)'), '3 md5 integrity', 'until a recipe runs it');
  none('build/Makefile.txt', 'SUM=md5sum f');
  none('a.sh', 'SUM=md5sum f');
  eq('a.ps1', '$h=Get-FileHash x -Algorithm MD5', '1 md5 integrity');
  eq('case.sh', L('case "$ALGO" in', '  sha256|sha512) echo ok ;;', '  md5) echo old ;;', '  "sha1") echo older ;;', '  (sha384) echo x ;;', '  sha256) sha256sum "$f" ;;', '  sha1|md5) sha1sum "$f" ;;', 'esac', 'x=$(cat f | sha256sum)'),
    '6 sha-256 integrity, 7 sha1 integrity, 9 sha-256 integrity');
  eq('look.sh', L('if command -v sha256sum >/dev/null; then :; fi', 'command sha512sum f', 'command -V md5sum'), '2 sha-512 integrity');
  const at = (path, text, word) => OPS.cmdAt(text, text.indexOf(word), path);
  assert.equal(at('a.sh', 'x=$(cat f | sha256sum)', 'sha256sum'), 'pipe');
  assert.equal(at('a.sh', 'x=$(cat f|sha256sum)', 'sha256sum'), '', 'written like a case pattern, read as one');
  assert.equal(at('a.sh', '  md5|sha1) x', 'sha1'), '');
  assert.equal(at('a.sh', "  'md5') x", 'md5'), '');
  assert.equal(at('a.sh', 'run sha256) x', 'sha256'), 'cmd', 'a case pattern starts its line');
  assert.equal(at('a.sh', 'f && sha256sum) x', 'sha256sum'), 'cmd');
  assert.equal(at('ExecStart.conf', 'command=sha256sum f', 'sha256sum'), 'cmd');
});

test('where a command runs: argument lists, string prefixes, the line above, Program Files, and program sources', () => {
  eq('Dockerfile', L('RUN ["openssl", "genpkey", "-algorithm", "ED448", "-out", "/k"]', 'CMD ["sha256sum", "/k"]', 'RUN ["openssl"]'), '1 ed448 identity, 2 sha-256 integrity');
  eq('job.yaml', L('command: [sha512sum, /certs/ec.key]', 'args: ["ssh-keygen", "-t", "ed25519", "-f", "k"]', 'labels: [sha256sum, md5sum]'), '1 sha-512 integrity, 2 ssh-ed25519 identity');
  eq('keys.py', L('subprocess.run(', '    ["ssh-keygen", "-t", "ecdsa", "-b", "384", "-f", str(path)],', '    check=True,', ')', 'subprocess.check_call([', '    "openssl", "req", "-x509", "-newkey", "rsa:3072",', '    "-keyout", "k",', '])',
    'cmd = ["gpg", "--batch", "--verify", sig, data]', 'os.system(f"openssl genrsa -out {key} 2048")', 'asyncio.create_subprocess_exec("sha1sum", path)', 'EXAMPLES = [', '    "openssl dgst -md5 file",', ']'),
    '2 p-384 identity, 2 ssh-ecdsa identity, 6 rsa identity, 6 x509-classic identity, 9 pgp identity, 10 rsa identity, 11 sha1 integrity');
  eq('a.py', 'subprocess.run(["sh", "-c", "md5sum f"])\nos.system(rb"sha1sum f")\nprint("a", "sha1sum f")', '1 md5 integrity, 2 sha1 integrity');
  none('doc.py', L('"""Make a key.', '', '    openssl genrsa -out key.pem 4096', '    sha256sum release.tar.gz', '"""', 'print("run: openssl dgst -sha256 file")'));
  none('app.ini', L('[testenv]', 'commands =', '    openssl genrsa 2048'));
  eq('Gem.rb', L('system("sha1sum", path)', 'out = `openssl dgst -sha256 #{f}`'), '1 sha1 integrity, 2 sha-256 integrity');
  eq('tf.tf', L('provisioner "remote-exec" {', '  inline = ["openssl genrsa -out /k 2048", "sha1sum /k"]', '}', 'tags = ["x", "sha1sum f"]'), '2 rsa identity, 2 sha1 integrity');
  eq('ps.ps1', L('& "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe" req -x509 -newkey rsa:2048 -keyout k -out c', "& 'C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe' --verify f.sig", 'Write-Host "C:\\Program Files\\OpenSSL\\bin\\openssl.exe genrsa 2048"'),
    '1 rsa identity, 1 x509-classic identity, 2 pgp identity');
  eq('Vagrantfile', L('config.vm.provision "shell", inline: <<-SHELL', '  ssh-keygen -t rsa -f /k', 'SHELL'), '2 ssh-rsa identity');
  eq('j/Containerfile', 'RUN sha1sum f', '1 sha1 integrity');
  eq('vars/sign.groovy', 'sh """\nsha1sum f\n"""', '2 sha1 integrity');
  assert.equal(OPS.argv('", "genrsa", "-out", k, "2048"]) and more'), ' genrsa -out k 2048');
  assert.equal(OPS.argv(', req, -x509'), ' req -x509');
  assert.equal(OPS.prevLine('a\nb\nc', 4), 'b');
  assert.equal(OPS.prevLine('abc', 2), '');
  assert.equal(OPS.tail('"openssl", "genrsa"]\nnext', 9), ' genrsa');
  assert.equal(OPS.tail('" genrsa 2048\nnext', 0), ' genrsa 2048');
});

test('a tool held in a variable: $OPENSSL, ${SSH_KEYGEN}, $(GPG), and the names that are not tools', () => {
  eq('var.sh', L('"$OPENSSL_BIN" ecparam -name secp521r1 -genkey -noout -out k', "${SSH_KEYGEN} -t ed25519 -f ./host_key -N ''", '$OPENSSL genrsa 2048 | $SHA256SUM', 'echo "$OPENSSL genrsa"', 'export OPENSSL_CONF=/etc/ssl/openssl.cnf', '$GPG_CMD --verify f.sig f', 'X=$OPENSSL', '$OPENSSLX genrsa', '$OPENSSL_CONF genrsa', '$openssl(x) genrsa'),
    '1 p-521 identity, 2 ssh-ed25519 identity, 3 rsa identity, 3 sha-256 integrity, 6 pgp identity');
  eq('Makefile', L('release.asc: release.tgz', '\t$(GPG) --armor --detach-sign $<', '\t${COSIGN} sign-blob --key k $<', '\t$(KEYTOOL_EXE) -genkeypair -keyalg EC', '\t$(MINISIGN) -Sm f', '\t$(CERTBOT) renew', '\t$(GPG2_PATH) --verify s', '\t$(SHA1SUM) f', '\t$(MD5SUM) f', '\t$(SHASUM) -a 512 f', '\t$(B2SUM) f', '\t$(SHA512SUM) f', '\t$(SHA384SUM) f'),
    '2 pgp identity, 3 p-256 identity, 3 private-key-file confidentiality, 4 ecdsa identity, 4 x509-classic identity, 5 ed25519 identity, 6 p-256 identity, 6 x509-classic identity, 7 pgp identity, 8 sha1 integrity, 9 md5 integrity, 10 sha-512 integrity, 11 blake2 integrity, 12 sha-512 integrity, 13 sha-384 integrity');
});

test('openssl: digests named as the subcommand, pkey, and an unknown cipher beside its key derivation', () => {
  eq('h.sh', L('sig=$(printf x | openssl sha1 -hmac "$K" -binary)', 'openssl sha256 -r f', 'openssl sha512 -sign rsa.pem f', 'openssl md5', 'openssl sha3-256 f', 'openssl blake2b512 f', 'openssl sha f'),
    '1 hmac-sha1 integrity, 2 sha-256 integrity, 3 private-key-file confidentiality, 3 rsa-pkcs1 identity, 3 sha-512 integrity, 4 md5 integrity, 5 sha3 integrity, 6 blake2 integrity');
  eq('enc.sh', L('openssl enc -$CIPHER -pbkdf2 -in a -out b', 'openssl enc -camellia-256-cbc -md md5 -in a', 'openssl enc -aes-256-cbc -pbkdf2 -in a', 'openssl enc -aes-128-cbc -md sha1 -in a'),
    '1 pbkdf2-sha256 integrity, 1 unknown confidentiality, 2 md5 integrity, 2 unknown confidentiality, 3 aes-256 confidentiality, 3 pbkdf2-sha256 confidentiality, 4 aes-128 confidentiality, 4 sha1 confidentiality');
  eq('pkey.sh', L('openssl pkey -in ed25519.pem -pubout', 'openssl pkey -in key.pem -aes256 -out enc.pem', 'openssl pkey -in k.pem -pubout', 'openssl pkey -in rsa_key.pem -des3'), '1 ed25519 identity, 1 private-key-file confidentiality, 2 aes-256 confidentiality, 2 private-key-file confidentiality, 3 private-key-file confidentiality, 4 3des confidentiality, 4 private-key-file confidentiality, 4 rsa identity');
});

test('configuration: OpenVPN only in OpenVPN files, ssh -o glued to its option', () => {
  eq('swanctl.conf', L('connections {', '  gw {', '    remote {', '      auth = pubkey', '    }', '  }', '}'), '4 x509-classic identity');
  eq('vpn.conf', L('remote vpn.example.com 1194', 'auth = SHA1', 'auth SHA1'), '3 hmac-sha1 integrity');
  eq('legacy.sh', L('ssh -oKexAlgorithms=+diffie-hellman-group1-sha1 -oHostKeyAlgorithms=+ssh-dss -c 3des-cbc admin@10.0.0.2', 'ssh -o Ciphers=aes256-ctr h', 'ssh -xoCiphers=aes128-ctr h', 'echo x-oCiphers=aes128-ctr'),
    '1 3des confidentiality, 1 dh confidentiality, 1 dsa identity, 1 sha1 confidentiality, 2 aes-256 confidentiality');
});

test('Cisco IOS and ASA, Juniper: IKE policies and proposals, transform sets, device keys', () => {
  const ios = L('crypto key generate rsa modulus 2048', 'crypto key generate ec keysize 384 label k', 'crypto key generate ec label k2', 'crypto isakmp policy 10', ' encr aes 256', ' hash sha', ' authentication pre-share', ' group 14',
    'crypto isakmp policy 20', ' encryption 3des', ' hash md5', ' authentication rsa-sig', ' group 2 5', 'crypto ikev2 proposal P1', ' encryption aes-cbc-256 aes-gcm-128', ' integrity sha512 sha256', ' prf sha384', ' group 21 19 20',
    'crypto ipsec ikev2 ipsec-proposal P2', ' protocol esp encryption aes-256 aes-192 des', ' protocol esp integrity sha-256 sha-1', 'crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac', 'crypto ipsec transform-set TS2 esp-3des esp-md5-hmac',
    'crypto ipsec ikev1 transform-set TS3 esp-aes esp-sha-hmac', 'crypto ipsec transform-set TS4 esp-gcm 256', 'interface Gi0/1', ' description encryption aes 256 hash sha group 14', ' encryption 3des', 'crypto ikev1 policy 5', ' encryption aes-192', ' hash sha512');
  eq('router.cfg', ios, '1 rsa identity, 2 p-384 identity, 3 ecdsa identity, 5 aes-256 confidentiality, 6 hmac-sha1 integrity, 8 dh confidentiality, 10 3des confidentiality, 11 hmac-md5 integrity, 12 rsa identity, 12 x509-classic identity, 13 dh confidentiality, '
    + '15 aes-128 confidentiality, 15 aes-256 confidentiality, 16 hmac-sha256 integrity, 16 hmac-sha512 integrity, 17 hmac-sha384 integrity, 18 p-256 confidentiality, 18 p-384 confidentiality, 18 p-521 confidentiality, 20 aes-192 confidentiality, 20 aes-256 confidentiality, 20 des confidentiality, '
    + '21 hmac-sha1 integrity, 21 hmac-sha256 integrity, 22 aes-256 confidentiality, 22 hmac-sha256 integrity, 23 3des confidentiality, 23 hmac-md5 integrity, 24 aes-128 confidentiality, 24 hmac-sha1 integrity, 25 aes-256 confidentiality, 30 aes-192 confidentiality, 31 hmac-sha512 integrity');
  none('router.py', 'crypto key generate rsa modulus 2048\ncrypto ipsec transform-set TS esp-3des esp-md5-hmac');
  none('notes.cfg', L('[network]', 'description = ipsec notes', ' group 14', ' hash sha', ' encryption aes 256'));
  eq('srx.conf', L('security {', '    ike {', '        proposal p {', '            authentication-method rsa-signatures;', '            dh-group group20;', '            authentication-algorithm sha-384;', '            encryption-algorithm aes-256-cbc;', '        }', '    }', '}'),
    '4 rsa identity, 4 x509-classic identity, 5 p-384 confidentiality, 6 hmac-sha384 integrity, 7 aes-256 confidentiality');
  eq('set.conf', L('set security ike proposal P1 authentication-method ecdsa-signatures-256', 'set security ike proposal P1 dh-group group14', 'set security ipsec proposal P2 authentication-algorithm hmac-md5-96', 'set security ipsec proposal P2 encryption-algorithm 3des-cbc', 'set security ike proposal P1 authentication-method pre-shared-keys', 'encryption-algorithm aes-256-cbc; # x'),
    '1 p-256 identity, 1 x509-classic identity, 2 dh confidentiality, 3 hmac-md5 integrity, 4 3des confidentiality, 6 aes-256 confidentiality');
  assert.deepEqual(OPS.vpn('AES 256 esp-gcm 128 nonsense', 'v'), [['aes-256', 'confidentiality', 'v aes-256'], ['aes-128', 'confidentiality', 'v esp-gcm-128']]);
  assert.equal(OPS.ciscoBlock('crypto isakmp policy 1\n x', 24), true);
  assert.equal(OPS.ciscoBlock(' x', 1), false);
});

test('Kerberos from Active Directory cmdlets and ktutil, guarded like every command', () => {
  eq('ad.ps1', L('Set-ADUser -Identity svc -KerberosEncryptionType AES256,AES128', 'Set-ADComputer -Identity APP01 -KerberosEncryptionType RC4 -PassThru', 'New-ADServiceAccount -Name gmsa -KerberosEncryptionType DES', 'Set-ADUser -Identity svc -Description x', 'Write-Host "Set-ADUser -KerberosEncryptionType DES is blocked"', 'new-adcomputer -Name x -KerberosEncryptionType:AES256'),
    '1 aes-128 confidentiality, 1 aes-256 confidentiality, 1 hmac-sha1 integrity, 2 hmac-md5 integrity, 2 rc4 confidentiality, 3 des confidentiality, 3 md5 integrity, 6 aes-256 confidentiality, 6 hmac-sha1 integrity');
  eq('kt.sh', L('echo "ktutil addent -e rc4-hmac is legacy"', 'ktutil <<EOF', 'addent -password -p u@R -k 1 -e aes256-cts-hmac-sha1-96', 'EOF'), '3 aes-256 confidentiality, 3 hmac-sha1 integrity');
});

test('configuration rules read nothing in program sources or in the prose of a YAML file', () => {
  none('gen.py', L('CONFIG = """', 'Ciphers aes256-ctr', 'permitted_enctypes = rc4-hmac', 'ike=aes256-sha1-modp1024', 'password_encryption = md5', '"""'));
  for (const p of ['gen.rb', 'gen.pl', 'gen.pyi', 'gen.r', 'gen.ex', 'gen.exs']) none(p, 'Ciphers aes256-ctr', p);
  eq('gen.conf', 'Ciphers aes256-ctr', '1 aes-256 confidentiality');
  eq('notes.yml', L('description: |', '  Ciphers aes256-ctr is what we recommend', '  permitted_enctypes = rc4-hmac', '  ike=aes256-sha1-modp1024', 'tasks:', '  - blockinfile:', '      path: /etc/ssh/sshd_config', '      block: |', '        Ciphers aes256-ctr'), '9 aes-256 confidentiality');
  for (const k of ['summary', 'notes', 'help', 'Description', 'labels', 'examples', 'docs', 'tooltip']) none('n.yaml', k + ': |\n  Ciphers aes256-ctr', k);
  eq('wf.yml', L('jobs:', '  a:', '    description: "uses: crazy-max/ghaction-import-gpg@v6 and sigstore/cosign@v1 and webfactory/ssh-agent@v1"', '    steps:', '      - uses: crazy-max/ghaction-import-gpg@v6', '      - uses: actions/attest-build-provenance@v2', '      - uses: appleboy/ssh-action@v1'),
    '5 pgp identity, 6 p-256 identity, 6 x509-classic identity, 7 unknown identity');
  eq('rclone.py', '[secret]\ntype = crypt', '');
});

test('a via names what the command chose, or the default it fell back to', () => {
  assert.deepEqual(vias('v.sh', 'openssl enc -aes-256-cbc -pbkdf2 -in a\nopenssl enc -aes-256-cbc -pbkdf2 -md sha512 -in a'), ['cipher aes-256-cbc', 'openssl enc pbkdf2 sha256', 'cipher aes-256-cbc', 'openssl enc pbkdf2 sha512']);
  assert.deepEqual(vias('v.sh', 'openssl dgst f\nopenssl dgst -sha384 f'), ['openssl dgst sha256', 'openssl dgst sha384']);
  assert.deepEqual(vias('v.sh', 'gpg --symmetric f\ngpg --symmetric --cipher-algo AES192 f'), ['gpg symmetric default cipher', 'gpg symmetric aes192']);
  assert.deepEqual(vias('v.sh', 'ssh-keygen -f deploy_key\nssh-keygen -t ed25519'), ['ssh-keygen key file', 'ssh-keygen ed25519']);
  assert.deepEqual(vias('v.ps1', 'Get-FileHash f\nGet-FileHash f -Algorithm SHA384'), ['Get-FileHash sha256', 'Get-FileHash sha384']);
  assert.deepEqual(vias('v.sh', 'mkpasswd pw\nmkpasswd -m sha-256 pw'), ['mkpasswd default', 'mkpasswd sha-256']);
  assert.deepEqual(vias('v.sh', 'vault write -f transit/keys/app\nvault write transit/keys/s type=ecdsa-p384'), ['vault key default', 'vault key ecdsa-p384']);
  assert.deepEqual(vias('v.yaml', 'checksum: "sha512:' + 'c'.repeat(128) + '"\nmd5: ' + 'd'.repeat(32)), ['content pinned by checksum', 'content pinned by md5']);
  eq('v.yaml', 'md5: ' + HEX64 + '\nsha256: ' + 'd'.repeat(32), '1 sha-256 integrity, 2 md5 integrity', 'the length of a pinned value decides its digest');
});

test('commands run inside containers and behind wrappers that take values', () => {
  eq('d.sh', L('docker run --rm -v "$PWD":/w -w /w alpine/openssl genrsa -out k 2048', 'docker run --rm -e HASH=sha256 app', 'docker exec -it web sha256sum /etc/app.tgz', 'docker compose run --rm certbot certonly --webroot -w /var/www -d x',
    'podman run --rm quay.io/x/tools sh -c "sha1sum /f"', 'docker run --rm app', 'docker build -t x .', 'kubectl exec -it pod-0 -- openssl x509 -in /tls/tls.crt -noout -enddate', 'docker container run --rm "alpine/openssl" sha256 -r f', "podman exec x 'md5sum' f"),
    '1 rsa identity, 3 sha-256 integrity, 4 p-256 identity, 4 x509-classic identity, 5 sha1 integrity, 8 x509-classic identity, 9 sha-256 integrity, 10 md5 integrity');
  eq('w.sh', L('sudo -u www-data openssl genrsa -out /k 2048', 'timeout 30 openssl s_client -connect h:443 -tls1_2', 'xargs -n 1 sha512sum < list', 'nice -n 10 ionice -c2 -n7 md5sum f', 'sudo -E env X=1 sha1sum f', 'echo -n hello sha256sum', 'timeout 5m stdbuf -oL runuser -u app -- sha384sum f', 'git checkout -- sha1 f'),
    '1 rsa identity, 2 tls-classic confidentiality, 3 sha-512 integrity, 4 md5 integrity, 5 sha1 integrity, 7 sha-384 integrity');
  eq('i.ps1', L('Invoke-Expression "openssl genrsa 2048"', 'iex "certutil -hashfile x SHA1"', 'Write-Output "iex certutil -hashfile x MD5"'), '1 rsa identity, 2 sha1 integrity');
});

test('Kerberos on Windows and in Samba, and OpenVPN on the command line', () => {
  eq('k.ps1', L('reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters" /v SupportedEncryptionTypes /t REG_DWORD /d 0x18 /f', "Set-ItemProperty -Path $p -Name 'SupportedEncryptionTypes' -Value 2147483647 -Type DWord",
    'New-ItemProperty -Path $p -Name SupportedEncryptionTypes -Value 4 -PropertyType DWord', 'Write-Host "reg add ... /v SupportedEncryptionTypes /d 0x7"', "Set-ADUser svc -Replace @{'msDS-SupportedEncryptionTypes'=24}", 'Set-ADComputer app -Replace @{"msDS-SupportedEncryptionTypes" = 0x4}', 'Set-ItemProperty -Path $p -Name SupportedEncryptionTypes -Value 0x20', 'reg.exe add K /v SupportedEncryptionTypes /t REG_DWORD /d 1'),
    '1 aes-128 confidentiality, 1 aes-256 confidentiality, 1 hmac-sha1 integrity, 2 aes-128 confidentiality, 2 aes-256 confidentiality, 2 des confidentiality, 2 hmac-md5 integrity, 2 hmac-sha1 integrity, 2 md5 integrity, 2 rc4 confidentiality, 3 hmac-md5 integrity, 3 rc4 confidentiality, '
    + '5 aes-128 confidentiality, 5 aes-256 confidentiality, 5 hmac-sha1 integrity, 6 hmac-md5 integrity, 6 rc4 confidentiality, 8 des confidentiality');
  assert.equal(OPS.encBits('0x1f'), 'des-cbc-crc des-cbc-md5 rc4-hmac aes128-cts aes256-cts');
  assert.equal(OPS.encBits('16'), 'aes256-cts');
  assert.equal(OPS.encBits(''), '');
  eq('smb.conf', '[global]\n   kerberos encryption types = legacy', '2 hmac-md5 integrity, 2 rc4 confidentiality');
  eq('smb.conf', '[global]\n   kerberos encryption types = strong', '2 aes-128 confidentiality, 2 aes-256 confidentiality, 2 hmac-sha1 integrity');
  eq('smb.conf', '[global]\n   Kerberos Encryption Types = ALL', '2 aes-128 confidentiality, 2 aes-256 confidentiality, 2 hmac-md5 integrity, 2 hmac-sha1 integrity, 2 rc4 confidentiality');
  none('smb.py', 'kerberos encryption types = all');
  eq('v.sh', L('openvpn --config client.ovpn --cipher AES-128-CBC --auth SHA1', 'openvpn --genkey --secret ta.key', 'sudo openvpn --client --remote vpn.x 1194 --data-ciphers AES-256-GCM:CHACHA20-POLY1305 --tls-version-min 1.2 --dh dh.pem --ecdh-curve secp384r1', 'openvpn --version', 'openvpn --tls-auth ta.key 0 --auth SHA512'),
    '1 aes-128 confidentiality, 1 hmac-sha1 integrity, 2 private-key-file confidentiality, 3 aes-256 confidentiality, 3 chacha20-poly1305 confidentiality, 3 dh confidentiality, 3 p-384 confidentiality, 3 tls-classic confidentiality, 5 hmac-sha1 integrity, 5 hmac-sha512 integrity');
});

test('the command a pod or a remote host runs: kubectl exec, kubectl run, ssh host cmd', () => {
  eq('k.sh', L('kubectl exec -it pod-0 -- openssl x509 -in /tls/tls.crt -noout -enddate', 'kubectl exec pod-0 sha256sum /f', 'kubectl run tmp --rm -i --image=alpine/openssl -- md5sum /f', 'kubectl get pods', 'kubectl exec sha1sum -c box -- openssl genrsa 2048'),
    '1 x509-classic identity, 2 sha-256 integrity, 3 md5 integrity, 5 rsa identity');
  eq('s.sh', L('ssh deploy@host sha256sum /srv/app.tgz', 'ssh -i ~/.ssh/id_rsa -p 2222 user@host "openssl genrsa 2048"', 'scp md5 host:/tmp/', 'ssh host uptime', 'sftp host'), '1 sha-256 integrity, 2 rsa identity, 2 ssh-rsa identity');
});

test('usage text held in strings over several lines, heredocs written to documents, and function names run nothing', () => {
  eq('u.sh', L('HELP="', 'Usage: tool [options]', '  openssl genrsa -out key.pem 2048', '  sha256sum -c SHA256SUMS', '"', 'echo "$HELP"', 'sha1sum f'), '7 sha1 integrity');
  eq('u2.sh', L("read -r -d '' USAGE <<'EOF'", "Don't forget: gpg --verify file.sig", 'EOF', 'md5sum f'), '4 md5 integrity');
  eq('u2b.sh', L("cat > /tmp/x.sh <<'EOF'", "echo don't", 'sha1sum f', 'EOF'), '3 sha1 integrity', 'quotes in an open heredoc body are words');
  eq('u3.sh', L('cat > /etc/motd <<EOF', 'Welcome. Keys rotate with ssh-keygen -t ed25519 monthly.', 'EOF', "cat > README.md <<'EOF'", '  openssl genrsa -out key.pem 2048', 'EOF', "cat > run.sh <<'EOF'", 'sha512sum f', 'EOF', 'sudo tee /etc/issue <<EOF', '  sha256sum f', 'EOF', 'tee -a docs/help.txt <<EOF', 'md5sum f', 'EOF'),
    '8 sha-512 integrity');
  eq('u4.sh', L("MSG='", '  openssl genrsa 2048', "'", 'X="$(', '  sha1sum f', ')"', 'echo -e "', '  sha256sum x', '"', 'bash -c "', '  md5sum f', '"', 'printf "', '  sha384sum f', '"', 'Y="${A}', '  sha512sum f', '"', 'Z="$X', '  b2sum f', '"'),
    '5 sha1 integrity, 11 md5 integrity');
  eq('u5.ps1', L('$usage = @"', 'Usage:', '  openssl genrsa 2048', '"@', 'Write-Host $usage', "$also = @'", '  certutil -hashfile x MD5', "'@", 'Get-FileHash x -Algorithm SHA384', 'Write-Output "', '  Get-FileHash y', '"'), '9 sha-384 integrity');
  eq('u6.yml', L('run: |', '  X="', '  sha1sum f'), '3 sha1 integrity', 'YAML keeps its own guard');
  eq('f.sh', L('md5() { md5sum "$@"; }', 'sha256 () {', '  shasum -a 256 "$@"', '}'), '1 md5 integrity, 3 sha-256 integrity');
  assert.equal(OPS.bodyEnd('x'), 0);
  assert.equal(OPS.bodyEnd('cat <<E\nab\nE\nzz'), 12);
  assert.equal(OPS.bodyEnd('cat <<E\nab'), 8);
});

test('system password hashing, crypto policies, ansible-vault, sops values, and more openssl key commands', () => {
  eq('h.sh', L('echo "app:$PW" | chpasswd -c SHA512', 'echo "app:$PW" | chpasswd --crypt-method=MD5', 'chpasswd < list', 'sudo update-crypto-policies --set LEGACY', 'update-crypto-policies --set DEFAULT:PQ', 'update-crypto-policies --show', 'ansible-vault encrypt group_vars/all/vault.yml', 'ansible-vault --version',
    "sed -i 's/^ENCRYPT_METHOD.*/ENCRYPT_METHOD SHA512/' /etc/login.defs", "sed -i 's/pam_unix.so obscure/pam_unix.so obscure yescrypt rounds=8/' /etc/pam.d/common-password", 'openssl dsa -in dsa.pem -aes256 -out d2.pem', 'openssl dh -in dh.pem -text', 'openssl genpkey -algorithm X25519MLKEM768 -out k', 'openssl genpkey -algorithm mlkem768 -out k', 'chpasswd -c NONE'),
    '1 sha-512 confidentiality, 2 md5 confidentiality, 4 sha1 identity, 4 tls-classic confidentiality, 5 tls-pq-hybrid confidentiality, 7 aes-256 confidentiality, 7 hmac-sha256 integrity, 7 pbkdf2-sha256 confidentiality, 9 sha-512 confidentiality, 10 scrypt confidentiality, '
    + '11 aes-256 confidentiality, 11 dsa identity, 11 private-key-file confidentiality, 12 dh confidentiality, 13 ml-kem confidentiality, 14 ml-kem confidentiality, 15 unknown confidentiality');
  eq('login.cfg', 'ENCRYPT_METHOD MD5\nENCRYPT_METHOD "yescrypt"', '1 md5 confidentiality, 2 scrypt confidentiality');
  eq('pam.yml', L('- pamd:', '    module_path: pam_unix.so', '    module_arguments: "obscure sha512"', '- lineinfile:', '    line: password [success=1] pam_unix.so obscure blowfish', '- line: password pam_unix.so obscure md5 bigcrypt'), '5 bcrypt confidentiality, 6 md5 confidentiality');
  eq('secrets.enc.yaml', L('db_password: ENC[AES256_GCM,data:abc=,iv:x=,tag:y=,type:str]', 'sops:', '    age:', '        - recipient: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p'), '1 aes-256 confidentiality, 4 chacha20-poly1305 confidentiality, 4 x25519 confidentiality');
  none('hardening.py', 'LOGIN_DEFS = "ENCRYPT_METHOD SHA512"\nPAM = "pam_unix.so sha512"');
  none('notes.yaml', 'description: |\n  ENCRYPT_METHOD SHA512 is set by the image');
});

test('keys and certificates in PEM: the algorithm the DER inside names (throwaway keys, every secret byte zero)', () => {
  eq("keys/rsa.crt", "-----BEGIN CERTIFICATE-----\r\nMIIC+TCCAeGgAwIBAgIUWJrwnbThZFhfm+5pRURXs1UFJeIwDQYJKoZIhvcNAQEF\r\nBQAwDDEKMAgGA1UEAwwBdDAeFw0yNjEyMDUxOTAxMTJaFw0yNjEyMDYxOTAxMTJa\r\nMAwxCjAIBgNVBAMMAXQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCI\r\nAqmyG6b1z6PsbXSjaVfEO2uLjkh/J6YlW4kGrGzodNxp7VVXNvtWLUfHWXwU9TsM\r\nrahGHgDEDWwm3upGNG4oBvV0hPUxwe2GP9GOcZ/JURGmj63G4xLISSObLrSU+bM2\r\nEVXizHNYKZgmPKg2eZu45B3hrwt3ZKLJvLSqc25qmk7tZI7SPUbclLwrEvo0i6gW\r\nC9/UaPFsw81AEVSa8VM6TzQbe/l6/UCfxc9ogjQ0mDbaH0qGHbgeE92YhzvPjf4s\r\nnScTDtynjBCXvcKpj2qjwzO9PEI2lUFrpQkJjNXy7lT4KM8vvId+Zm5/VWlWa+WP\r\nzODwcCws7+nm6UwRoXm/AgMBAAGjUzBRMB0GA1UdDgQWBBRYE2j7JCDKnQHK/UH4\r\nY0sh0KiO6zAfBgNVHSMEGDAWgBRYE2j7JCDKnQHK/UH4Y0sh0KiO6zAPBgNVHRMB\r\nAf8EBTADAQH/MA0GCSqGSIb3DQEBBQUAA4IBAQBRUX50Vo0Zkdp/FQU2a1FDlkNc\r\np/h9F+hUjgtoY3kvXMqIGVP+V4p/q/Ehjd5z0bmT9YMgcyinbyQvYxnMYlp6fsPK\r\ntuUXk/bI4cSMvnFtTnkZY2d3+wfkbIZ3/H67MW9yVc7USuzrpC/GY+h424c5TumO\r\nvWoNJ/26Fem0QfE3i7IwZMhvWqPbGg07fiArUHMotw1ruwHjVreWX87+i69aX/v4\r\neALlmgCTSHbNPr/hnNDKe5vHCPn5scAW3rXPxjX6jzIXEHFdYfl3T/8sA1YG0tMt\r\nGIpZfOm5HAqaCstj0B5XXpVtFuBNm8X7+B1zCL061tHrMamPC9hKcwDRubLi\r\n-----END CERTIFICATE-----", "1 rsa identity, 1 rsa-pkcs1 identity, 1 sha1 identity");
  eq("keys/ec.crt", "-----BEGIN CERTIFICATE-----\r\nMIIBqjCCATCgAwIBAgIUfm3sifHPHA/uDiyorTpi9IwMbmgwCgYIKoZIzj0EAwIw\r\nDDEKMAgGA1UEAwwBdDAeFw0yNjEyMDUxOTAxMjBaFw0yNjEyMDYxOTAxMjBaMAwx\r\nCjAIBgNVBAMMAXQwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQ/EdWne9MIuj02//qw\r\nrHR1bc3coiTF6i6uSbYed9nQgDGW7tXhbi4Lrf0gOq+e57f52WEOnUvez7LsQFci\r\noLgseda7/hDxgX8W+9EyehJYU81E9H+FVWIO7YhvXXBgpyCjUzBRMB0GA1UdDgQW\r\nBBQo55rrwv+Ay01+Xn2s+RuAgibvuDAfBgNVHSMEGDAWgBQo55rrwv+Ay01+Xn2s\r\n+RuAgibvuDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA2gAMGUCMQDxWNlM\r\n/aQUlqVoOi360nh/SOM4ONLvCfHrDxW6XV26gULUOCOpnBMhp5Ept9Zgow8CMCpB\r\npK1JaT6RzGqU8o50EP9RN7tTQICGtGsPdTnhnrU+/qDOy7m15CTK4yEKGU+raQ==\r\n-----END CERTIFICATE-----", "1 p-384 identity");
  eq("keys/ed.pub", "-----BEGIN PUBLIC KEY-----\r\nMCowBQYDK2VwAyEA0a0CdKFrPACIX9nNUbc1W7mr3bYlUb8SYnrQMBd/hY4=\r\n-----END PUBLIC KEY-----", "1 ed25519 identity");
  eq("keys/mldsa.pub", "-----BEGIN PUBLIC KEY-----\nMIIFMjALBglghkgBZQMEAxEDggUhAONgDrzzo+MbcQrcxBfIv/WnYYMXKFHyVIrB\r\n-----END PUBLIC KEY-----", "1 ml-dsa identity");
  eq("keys/rsa.key", "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PRIVATE KEY-----", "1 rsa identity");
  eq("keys/x.key", "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VuBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----", "1 x25519 confidentiality");
  eq("keys/ec.key", "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAoAoGCCqGSM49AwEHoUQDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END EC PRIVATE KEY-----", "1 p-256 identity");
  eq("keys/enc.key", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFNTBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQlERVqt7FLYzaG9ro\r\nk4KSUQICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEJFUYWGHdZt6jquf\r\n-----END ENCRYPTED PRIVATE KEY-----", "1 aes-256 confidentiality, 1 pbkdf2-sha256 confidentiality");
  eq("deploy/id_ecdsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS\n1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRn8RL2be31jL91AIT93pr1Ai5G6y58\n-----END OPENSSH PRIVATE KEY-----", "1 ssh-ecdsa identity");
  eq("deploy/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACC2KGJRPEihNmn9hbhjuKD6dPNocGuvmzKZeIwhDykuXQAAAJALScVLC0nF\n-----END OPENSSH PRIVATE KEY-----", "1 ssh-ed25519 identity");
  eq("k8s/secret.yaml", "stringData:\n  tls.crt: |\n    -----BEGIN CERTIFICATE-----\r\n    MIIBqjCCATCgAwIBAgIUfm3sifHPHA/uDiyorTpi9IwMbmgwCgYIKoZIzj0EAwIw\r\n    DDEKMAgGA1UEAwwBdDAeFw0yNjEyMDUxOTAxMjBaFw0yNjEyMDYxOTAxMjBaMAwx\r\n    CjAIBgNVBAMMAXQwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQ/EdWne9MIuj02//qw\r\n    rHR1bc3coiTF6i6uSbYed9nQgDGW7tXhbi4Lrf0gOq+e57f52WEOnUvez7LsQFci\r\n    oLgseda7/hDxgX8W+9EyehJYU81E9H+FVWIO7YhvXXBgpyCjUzBRMB0GA1UdDgQW\r\n    BBQo55rrwv+Ay01+Xn2s+RuAgibvuDAfBgNVHSMEGDAWgBQo55rrwv+Ay01+Xn2s\r\n    +RuAgibvuDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA2gAMGUCMQDxWNlM\r\n    /aQUlqVoOi360nh/SOM4ONLvCfHrDxW6XV26gULUOCOpnBMhp5Ept9Zgow8CMCpB\r\n    pK1JaT6RzGqU8o50EP9RN7tTQICGtGsPdTnhnrU+/qDOy7m15CTK4yEKGU+raQ==\r\n    -----END CERTIFICATE-----", "3 p-384 identity");
  eq("keys/fake.pem", "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQexample\n-----END CERTIFICATE-----", "");
  eq("keys/sig.asc", "-----BEGIN PGP SIGNATURE-----\nMCowBQYDK2VwAyEA0a0CdKFrPACIX9nNUbc1W7mr3bYlUb8SYnrQMBd/hY4=\r\n-----END PGP SIGNATURE-----", "");
  assert.equal(OPS.hexOf('AAEC/w=='), '000102ff');
  assert.equal(OPS.hexOf('A A\nE C'), '000102', 'whitespace between the characters is skipped');
  assert.equal(OPS.hexOf(''), '');
  assert.deepEqual(OPS.pemTypes('MCowBQYDK2VwAyEA', 'PUBLIC KEY'), [['ed25519', 'identity', 'pem public key ed25519']]);
  eq('keys/cosign.key', '-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\nabc\n-----END ENCRYPTED SIGSTORE PRIVATE KEY-----', '1 p-256 identity, 1 private-key-file confidentiality');
  eq('keys/old-cosign.key', '-----BEGIN ENCRYPTED COSIGN PRIVATE KEY-----', '1 p-256 identity, 1 private-key-file confidentiality');
  eq('keys/minisign.pub', 'untrusted comment: minisign public key 7B3C1B6A\nRWRqGxt8', '1 ed25519 identity');
  eq('keys/minisign.key', 'untrusted comment: minisign encrypted secret key\nRWRTY0Iy', '1 ed25519 identity, 1 private-key-file confidentiality');
  eq('keys/signify.sec', 'x', '');
  eq('ops/age.yaml', 'identity: AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\npq: AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQ', '1 private-key-file confidentiality, 1 x25519 confidentiality, 2 ml-kem confidentiality, 2 private-key-file confidentiality');
  none('ops/notes.yaml', 'note: "untrusted comment: minisign public key goes first"\nkey: AGE-SECRET-KEY-1SHORT');
});

test('PEM held in JSON with escaped line breaks, and blocks that name no algorithm', () => {
  eq('keys/jwks.json', '{"cert": "-----BEGIN PUBLIC KEY-----\\nMCowBQYDK2VwAyEA0a0CdKFrPACIX9nNUbc1W7mr3bYlUb8SYnrQMBd/hY4=\\n-----END PUBLIC KEY-----\\n"}', '1 ed25519 identity');
  eq('keys/x.json', '{"k": "-----BEGIN PUBLIC KEY-----\\r\\nMCowBQYDK2VuAyEA0a0CdKFrPACIX9nNUbc1W7mr3bYlUb8SYnrQMBd/hY4=\\r\\n-----END PUBLIC KEY-----"}', '1 x25519 confidentiality');
  none('keys/msg.asc', '-----BEGIN PGP MESSAGE-----\nMCowBQYDK2VwAyEA0a0CdKFrPACIX9nNUbc1W7mr3bYlUb8SYnrQ\n-----END PGP MESSAGE-----');
  none('keys/sig.pem', '-----BEGIN SIGNATURE-----\nMCowBQYDK2VwAyEA0a0CdKFrPACIX9nNUbc1W7mr3bYlUb8SYnrQ\n-----END SIGNATURE-----');
});

test('program sources: help text in a triple-quoted string is text, a command they run is still a command', () => {
  none('svc/help_text.py', L('KEYS_HELP = """', 'Never use md5 fingerprints; run `ssh-keygen -lf key.pub -E sha256` instead.', '    ssh-keygen -t rsa -b 4096', '"""'), 'help text');
  none('svc/help.rb', L("USAGE = '''", 'openssl genrsa -out k 2048', "'''"));
  eq('svc/keys.py', L('import subprocess', 'subprocess.run(["ssh-keygen", "-t", "ed25519", "-f", "k"], check=True)'), '2 ssh-ed25519 identity');
});

// ── round 3: variables, Makefile values, keys loaded from the repository, key exchange lists, checksum files ─────────

test('shell variables: every way a script sets a name, put into the command that uses it', () => {
  eq('a.sh', L('CIPHER=aes-128-cbc', 'openssl enc -$CIPHER -in a'), '2 aes-128 confidentiality');
  eq('a.sh', L('CIPHER="aes-256-cbc"', 'openssl enc "-${CIPHER}" -in a'), '2 aes-256 confidentiality');
  eq('a.sh', L("CIPHER='des3'", 'openssl enc -"$CIPHER" -in a'), '2 3des confidentiality', 'a resolved value in quotes after the dash');
  eq('a.sh', L('export KEY_TYPE=ed25519', 'readonly BITS=4096', 'ssh-keygen -t "$KEY_TYPE" -f k\nssh-keygen -t rsa -b "$BITS"'), '3 ssh-ed25519 identity, 4 ssh-rsa identity');
  eq('a.sh', L('f() {', '  local kt="ecdsa" kb=384', '  declare -r X=1', '  ssh-keygen -t "$kt" -b "$kb" -f k', '}'), '4 p-384 identity, 4 ssh-ecdsa identity', 'local and declare, two on a line');
  eq('a.sh', L('KEY_TYPE="${KEY_TYPE:-ecdsa}"', 'KEY_BITS="${KEY_BITS:-521}"', 'ssh-keygen -t "$KEY_TYPE" -b "$KEY_BITS"'), '3 p-521 identity, 3 ssh-ecdsa identity', 'a name defaulting to itself is its default');
  eq('a.sh', L(': "${DIGEST:=md5}"', 'openssl dgst -$DIGEST f'), '2 md5 integrity');
  eq('a.sh', 'openssl dgst -${DIGEST:-sha1} f', '1 sha1 integrity', 'the default at the use site when the file does not set the name');
  eq('a.sh', L('DIGEST=sha512', 'openssl dgst -${DIGEST:-sha1} f'), '2 sha-512 integrity', 'the value the file sets beats the default');
  eq('a.sh', 'openssl dgst -${DIGEST} f\nopenssl enc -${CIPHER_X} -in f', '1 unknown integrity, 2 unknown confidentiality', 'a name the file never sets stays as written');
  eq('a.sh', L('A=aes', 'B="${A}-256"', 'C="$B-cbc"', 'openssl enc -$C -in f'), '4 aes-256 confidentiality', 'values built from values, three levels');
  eq('a.sh', L('A=256', 'B="aes-$A"', 'C="$B-cbc"', 'D="$C"', 'openssl enc -$D -in f'), '5 aes-unknown confidentiality', 'a fourth level stays unresolved');
  eq('a.sh', L('A="$B"', 'B="$A"', 'openssl genrsa $A 2048'), '3 rsa identity', 'names that point at each other end');
  eq('a.sh', L('CIPHER=aes-256-cbc', 'CIPHER=des3', 'openssl enc -$CIPHER -in f'), '3 unknown confidentiality', 'a name set to two values is unresolved');
  eq('a.sh', L('CIPHER=aes-256-cbc', 'CIPHER=aes-256-cbc', 'openssl enc -$CIPHER -in f'), '3 aes-256 confidentiality', 'set twice to one value is that value');
  eq('a.sh', L('OPTS=-aes-256-cbc', 'OPTS+=" -pbkdf2"', 'openssl enc $OPTS -in f'), '', 'an appended value is unresolved');
  eq('a.sh', L('CIPHER="$(cat cipher.txt)"', 'openssl enc -$CIPHER -in f'), '2 unknown confidentiality', 'command output is never run');
  eq('a.sh', L('SIGN_OPTS=(-sigopt rsa_padding_mode:pss)', 'openssl req -x509 -key "$K" "${SIGN_OPTS[@]}" -out c'), '2 rsa-pss identity, 2 x509-classic identity', 'an array');
});

test('variables in Dockerfiles, CI env blocks, Jenkins, PowerShell and Makefiles', () => {
  eq('Dockerfile', L('ARG DIGEST=sha1', 'ENV CIPHER aes-128-cbc', 'ENV A=1 BITS=384', 'RUN openssl dgst -$DIGEST f && openssl enc -${CIPHER} -in f', 'RUN ssh-keygen -t ecdsa -b $BITS -f k'),
    '4 aes-128 confidentiality, 4 sha1 integrity, 5 p-384 identity, 5 ssh-ecdsa identity');
  eq('.github/workflows/ci.yml', L('env:', '  KEY_ALG: ED25519', '  DIGEST: "sha384"', 'jobs:', '  b:', '    steps:', '      - run: openssl genpkey -algorithm ${{ env.KEY_ALG }} -out k', '      - run: openssl dgst -$DIGEST f'),
    '7 ed25519 identity, 8 sha-384 integrity');
  eq('.gitlab-ci.yml', L('variables:', "  CIPHER: 'des3'", 'job:', '  script:', '    - openssl enc -${CIPHER} -in f'), '5 3des confidentiality');
  eq('.gitlab-ci.yml', L('variables:', '  DIGEST:', '    value: md5', '    description: the digest', 'job:', '  script:', '    - openssl dgst -$DIGEST f'), '7 md5 integrity', 'a variable with a value key');
  eq('azure-pipelines.yml', L('variables:', '- name: hashAlg', '  value: SHA1', 'steps:', '- pwsh: Get-FileHash -Algorithm $(hashAlg) app.zip', '- script: openssl dgst -$(missing) f'), '5 sha1 integrity, 6 unknown integrity');
  eq('k8s/job.yaml', L('env:', '- name: CURVE', '  value: "secp384r1"', 'command: ["sh", "-c", "openssl ecparam -name $CURVE -genkey"]'), '4 p-384 identity');
  eq('roles/x/tasks/main.yml', L('vars:', '  key_size: 4096', '  key_alg: RSA', 'tasks:', '  - command: openssl genpkey -algorithm {{ key_alg }} -out k'), '5 rsa identity', 'Ansible {{ name }}');
  eq('Jenkinsfile', L('pipeline {', '  environment {', "    SIGN_ALG = 'sha1'", '    KT = "ed25519"', '  }', '  stages { stage("s") { steps {', '    sh "openssl dgst -${SIGN_ALG} f"', "    sh 'ssh-keygen -t $KT -f k'", '    sh "openssl dgst -${env.SIGN_ALG} g"', '  } } }', '}'),
    '7 sha1 integrity, 8 ssh-ed25519 identity, 9 sha1 integrity');
  eq('tools/hash.ps1', L("$Alg = 'MD5'", '[int]$Len = 4096', 'Get-FileHash -Path a.zip -Algorithm $alg', "$script:H = 'SHA1'", 'Get-FileHash a -Algorithm $script:h', '$env:DIG = "SHA384"', 'Get-FileHash a -Algorithm $env:DIG'),
    '3 md5 integrity, 5 sha1 integrity, 7 sha-384 integrity', 'PowerShell names are not case sensitive');
  eq('tools/cert.ps1', L('$params = @{', "  DnsName = 'dev.example.test'", "  KeyAlgorithm = 'ECDSA_nistP384'", '  HashAlgorithm = "SHA1"', '  KeyLength = 384', '}', 'New-SelfSignedCertificate @params'),
    '7 p-384 identity, 7 sha1 identity, 7 x509-classic identity', 'a splatted hashtable (ECDSA on a line naming its curve is the curve)');
  eq('tools/x.ps1', L("$label = 'Get-FileHash -Algorithm MD5'", 'Write-Host $label', "$cmd = 'certutil -hashfile x MD5'", 'Invoke-Expression $cmd'), '4 md5 integrity', 'a command held in a string runs only when invoked');
  eq('Makefile', L('DIGEST := sha1', 'KEY ?= keys/release.pem', 'BITS = 384', 'X += y', 'all:', '\topenssl dgst -$(DIGEST) -sign $(KEY) f', '\tssh-keygen -t ecdsa -b ${BITS} -f out/k'),
    '6 private-key-file confidentiality, 6 rsa-pkcs1 identity, 6 sha1 integrity, 7 p-384 identity, 7 ssh-ecdsa identity');
  eq('Makefile', L('CIPHER=aes-256-cbc -pbkdf2', 'all:', '\topenssl enc -$(CIPHER) -in f'), '3 aes-256 confidentiality, 3 pbkdf2-sha256 confidentiality', 'a Makefile NAME=value holds the rest of its line');
  eq('a.sh', L('CIPHER=aes-256-cbc -pbkdf2', 'openssl enc -$CIPHER -in f'), '2 aes-256 confidentiality', 'a shell NAME=value holds one word');
  eq('a.sh', L('NAME=openssl', 'echo $(NAME)', 'X=$(NAME) genrsa 2048'), '', '$(NAME) in a script runs the command NAME, it is not the variable');
});

test('a command held in a variable and run through it', () => {
  eq('Makefile', L('SUM := sha256sum', 'SIGN = openssl dgst -sha1 -sign', 'BANNED_RE := md5sum|sha1sum|openssl des', 'check:', '\t$(SUM) -c SHA256SUMS', '\t@$(SIGN) keys/k.pem f', '\tcd x && ${SUM} -c y', '\t@echo "banned: $(BANNED_RE)"', "\tgrep -E '$(BANNED_RE)' -r src", '\tgrep -E $(BANNED_RE) -r src'),
    '5 sha-256 integrity, 6 private-key-file confidentiality, 6 rsa-pkcs1 identity, 6 sha1 integrity, 7 sha-256 integrity');
  none('Makefile', L('BANNED_CRYPTO_RE := md5sum|sha1sum|des-ede3|3des|rc4|ssh-dss|hmac-md5', 'TOOLS = openssl genrsa sha256sum', 'export LEGACY != md5sum f', 'lint:', '\t@grep -rnE \'$(BANNED_CRYPTO_RE)\' scripts || true'), 'a ban list');
  eq('a.sh', L('SIGN="openssl dgst -sha256 -sign"', 'HASH=/usr/bin/sha512sum', '$SIGN ./keys/k.pem f', '"$HASH" dist/*', 'echo "$HASH"', 'X=$HASH'), '3 private-key-file confidentiality, 3 rsa-pkcs1 identity, 3 sha-256 integrity, 4 sha-512 integrity');
  eq('a.sh', L('OPENSSL="${OPENSSL:-openssl}"', '"${OPENSSL:-openssl}" genrsa 2048', '$OPENSSL ecparam -name prime256v1 -genkey'), '2 rsa identity, 3 p-256 identity');
  eq('a.sh', L('T=ssh-keygen', '$T -t ed25519 -f k', 'U=nothing', '$U -t rsa'), '2 ssh-ed25519 identity');
  assert.equal(OPS.TOOLAT('sha256sum f')[1], 'sha256sum'); assert.equal(OPS.TOOLAT(' sha256sum'), null); assert.equal(OPS.TOOLAT('make'), null);
});

test('Makefile: an assignment line is a value, a recipe runs, $(shell …) runs when make reads it', () => {
  eq('Makefile', L('SUM := sha256sum f', 'HASH = $(shell sha256sum go.sum | cut -c1-64)', 'LEGACY ::= md5sum x', 'all: X = sha1sum y', 'build:', '\tsha512sum f'), '2 sha-256 integrity, 6 sha-512 integrity');
  eq('build/rules.mk', L('SUM := md5sum f', 'all:', '\tmd5sum g'), '3 md5 integrity', 'a .mk file is a Makefile');
  eq('GNUmakefile', L('SUM := md5sum f'), '');
  eq('Makefile', L('FILES = a \\', '  sha256sum', 'sign: ; openssl genrsa 2048'), '3 rsa identity', 'a continued value; a recipe after ;');
});

test('private keys loaded from a path inside the repository', () => {
  eq('s.sh', L('openssl dgst -sha256 -sign keys/release.pem -out s f', 'openssl dgst -sha256 -sign /etc/pki/release.pem -out s f', 'openssl dgst -sha256 -sign ~/keys/k.pem f', 'openssl dgst -sha256 -sign $HOME/k.pem f', 'openssl dgst -sha256 -sign "$KEY" f', 'openssl dgst -sha256 -sign - f'),
    '1 private-key-file confidentiality, 1 rsa-pkcs1 identity, 1 sha-256 integrity, 2 rsa-pkcs1 identity, 2 sha-256 integrity, 3 rsa-pkcs1 identity, 3 sha-256 integrity, 4 rsa-pkcs1 identity, 4 sha-256 integrity, 5 rsa-pkcs1 identity, 5 sha-256 integrity, 6 rsa-pkcs1 identity, 6 sha-256 integrity');
  eq('s.sh', L('REPO_ROOT="$(git rev-parse --show-toplevel)"', 'K="${K:-${REPO_ROOT}/keys/ota.pem}"', 'openssl dgst -sign "$K" -sigopt "rsa_padding_mode:pkcs1" -out s f'), '3 private-key-file confidentiality, 3 rsa-pkcs1 identity', 'anchored at the repository root, through two variables');
  for (const anchor of ['$SCRIPT_DIR/../keys', '${ROOT}/keys', '$(dirname "$0")/keys', '"$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"/keys', '$PWD/keys', '$(pwd)/keys', '$GITHUB_WORKSPACE/keys', '${{ github.workspace }}/keys', '$CI_PROJECT_DIR/keys', '${WORKSPACE}/keys', './keys', '../secrets', 'keys'])
    eq('s.sh', 'openssl pkeyutl -sign -inkey ' + anchor + '/k.pem -in f', '1 private-key-file confidentiality, 1 rsa-pkcs1 identity', anchor);
  for (const outside of ['/run/secrets/k.pem', '$RUNNER_TEMP/k.pem', '${{ runner.temp }}/k.pem', '$TMPDIR/k.pem', '/tmp/k.pem', '$(mktemp -d)/k.pem', 'pkcs11:token=ci;object=k', 'awskms:///alias/k', 'env://SIGNING_KEY', '$UNSET/k.pem', 'C:\\keys\\k.pem', '%USERPROFILE%\\k.pem'])
    eq('s.sh', 'openssl pkeyutl -sign -inkey ' + outside + ' -in f', '1 rsa-pkcs1 identity', outside);
  eq('s.sh', L('WORK="$(mktemp -d)"', 'K="$WORK/k.pem"', 'openssl dgst -sign "$K" f'), '3 rsa-pkcs1 identity', 'a temporary file, through a variable');
  eq('s.sh', L('echo "$SIGNING_KEY" | base64 -d > signing.pem', 'openssl dgst -sign signing.pem -out s f', 'openssl genrsa -out ./made.pem 2048', 'openssl rsa -in made.pem -pubout', 'curl -fsSo dl.key https://x/k', 'openssl pkey -in dl.key'),
    '2 rsa-pkcs1 identity, 3 rsa identity, 4 rsa identity', 'a key the file writes itself (from a secret, made, downloaded) is not one it holds');
  eq('s.sh', L('openssl req -new -key certs/srv.key -out srv.csr', 'openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca/ca.key -out srv.crt', 'openssl x509 -req -in r -signkey k.pem', 'openssl ca -keyfile ca/k.pem -in r', 'openssl ocsp -index i -rsigner r.crt -rkey r.key -CA ca.crt', 'openssl smime -sign -in m -signer c.pem -inkey k.pem', 'openssl s_client -connect h:443 -cert c.pem -key client.key', 'openssl pkcs8 -topk8 -in keys/k.pem -nocrypt'),
    '1 private-key-file confidentiality, 1 x509-classic identity, 2 private-key-file confidentiality, 2 x509-classic identity, 3 private-key-file confidentiality, 3 x509-classic identity, 4 private-key-file confidentiality, 4 x509-classic identity, 5 private-key-file confidentiality, 5 x509-classic identity, 6 private-key-file confidentiality, 6 x509-classic identity, 7 private-key-file confidentiality, 7 x509-classic identity, 8 private-key-file confidentiality');
  eq('s.sh', L('openssl pkeyutl -encrypt -pubin -inkey keys/pub.pem -in f', 'openssl rsautl -verify -certin -inkey c.pem -in s', 'openssl rsa -pubin -in pub.pem -text', 'openssl x509 -in certs/c.pem -noout', 'openssl dgst -sha256 -verify keys/pub.pem -signature s f'),
    '1 rsa-pkcs1 confidentiality, 2 rsa-pkcs1 identity, 3 rsa identity, 4 x509-classic identity, 5 rsa-pkcs1 identity, 5 sha-256 integrity', 'a public key or a certificate is not a private key');
  eq('s.sh', L('ssh -i deploy/id_ed25519 deploy@h uptime', 'scp -i ./ci_key f h:', 'sftp -o IdentityFile=keys/sftp_rsa h', 'ssh -i ~/.ssh/id_rsa h', 'GIT_SSH_COMMAND="ssh -i .ci/deploy_key" git fetch'),
    '1 private-key-file confidentiality, 1 ssh-ed25519 identity, 2 private-key-file confidentiality, 2 unknown identity, 3 private-key-file confidentiality, 3 ssh-rsa identity, 4 ssh-rsa identity, 5 private-key-file confidentiality, 5 unknown identity');
  eq('s.sh', L('ssh-add keys/deploy_rsa', 'ssh-add -t 3600 keys/k', 'ssh-add -d keys/deploy_rsa', 'ssh-add -', 'ssh-add ~/.ssh/id_ed25519', 'ssh-copy-id -i keys/id.pub host', 'ssh-add'),
    '1 private-key-file confidentiality, 1 ssh-rsa identity, 2 private-key-file confidentiality, 3 ssh-rsa identity, 5 ssh-ed25519 identity');
  eq('s.sh', L('ssh-keygen -Y sign -f keys/signing_ed25519 -n file a.tgz', 'ssh-keygen -y -f keys/deploy > deploy.pub', 'ssh-keygen -yf keys/d2', 'ssh-keygen -s keys/ca -I id -n u u.pub', 'ssh-keygen -Y verify -f allowed -I i -n file -s a.sig', 'ssh-keygen -t ed25519 -f keys/new -N ""'),
    '1 private-key-file confidentiality, 1 ssh-ed25519 identity, 2 private-key-file confidentiality, 2 unknown identity, 3 private-key-file confidentiality, 3 unknown identity, 4 private-key-file confidentiality, 4 unknown identity, 5 unknown identity, 6 ssh-ed25519 identity');
  eq('s.sh', L('cosign sign --key cosign.key img', 'cosign sign-blob --key=keys/c.key f', 'cosign sign --key awskms:///alias/k img', 'cosign sign --key k8s://ns/k img', 'cosign verify --key cosign.pub img', 'cosign sign img'),
    '1 p-256 identity, 1 private-key-file confidentiality, 2 p-256 identity, 2 private-key-file confidentiality, 3 p-256 identity, 4 p-256 identity, 5 p-256 identity, 6 p-256 identity, 6 x509-classic identity');
  eq('s.sh', L('age -d -i keys/age.key s.age', 'age --decrypt --identity=k.txt s.age', 'age -d -i ~/.age/k s.age', 'age -r age1' + 'q'.repeat(58) + ' f'),
    '1 chacha20-poly1305 confidentiality, 1 private-key-file confidentiality, 1 x25519 confidentiality, 2 chacha20-poly1305 confidentiality, 2 private-key-file confidentiality, 2 x25519 confidentiality, 3 chacha20-poly1305 confidentiality, 3 x25519 confidentiality, 4 chacha20-poly1305 confidentiality, 4 x25519 confidentiality');
  eq('s.sh', L('minisign -Sm f -s keys/minisign.key', 'minisign -G -s keys/new.key', 'signify -S -s keys/s.sec -m f', 'signify-openbsd -V -p k.pub -m f'),
    '1 ed25519 identity, 1 private-key-file confidentiality, 2 ed25519 identity, 3 ed25519 identity, 3 private-key-file confidentiality, 4 ed25519 identity');
  assert.deepEqual(vias('s.sh', 'signify-openbsd -V -p k.pub -m f\nminisign -Vm f'), ['signify', 'minisign']);
  eq('s.sh', L('gpg --batch --import keys/release-secret.asc', 'gpg --batch --pinentry-mode loopback --passphrase "$P" --import keys/release.asc', 'gpg --import keys/maintainer.pub.asc', 'gpg --allow-secret-key-import --import ci/k.asc', 'gpg --import ~/secret.asc', 'echo "$K" | gpg --batch --passphrase x --import'),
    '1 pgp identity, 1 private-key-file confidentiality, 2 pgp identity, 2 private-key-file confidentiality, 3 pgp identity, 4 pgp identity, 4 private-key-file confidentiality, 5 pgp identity, 6 pgp identity');
  eq('s.sh', L('curl --cert c.pem --key certs/client.key https://x', 'wget --private-key=keys/c.key --certificate=c.pem https://x', 'curl --key /etc/ssl/c.key https://x'),
    '1 private-key-file confidentiality, 1 x509-classic identity, 2 private-key-file confidentiality, 2 x509-classic identity');
  eq('s.sh', L('kubectl create secret generic deploy --from-file=ssh-privatekey=keys/id_rsa --from-file=config=app.yaml', 'kubectl create secret generic t --from-file=certs/tls.key', 'kubectl create secret tls t --cert=c.crt --key /etc/k.key'),
    '1 private-key-file confidentiality, 2 private-key-file confidentiality, 3 x509-classic identity');
  eq('s.sh', L('jarsigner -keystore keys/release.jks app.jar alias', 'jarsigner -keystore NONE -storetype PKCS11 app.jar a', 'osslsigncode sign -pkcs12 certs/c.pfx -in a.exe -out b.exe', 'signtool sign /f C:\\certs\\c.pfx a.exe'),
    '1 private-key-file confidentiality, 1 x509-classic identity, 2 x509-classic identity, 3 private-key-file confidentiality, 3 x509-classic identity, 4 x509-classic identity');
  eq('s.sh', L('wg set wg0 private-key ./keys/wg.key', 'wg pubkey < keys/wg.key > pub', 'wg set wg0 private-key /etc/wireguard/k'), '1 private-key-file confidentiality, 1 x25519 confidentiality, 2 private-key-file confidentiality, 2 x25519 confidentiality, 3 x25519 confidentiality');
  eq('p.ps1', L('Import-PfxCertificate -FilePath "$PSScriptRoot\\certs\\signing.pfx" -CertStoreLocation Cert:\\CurrentUser\\My', '$c = Get-PfxCertificate -FilePath .\\certs\\code.p12', 'Import-PfxCertificate -FilePath C:\\certs\\x.pfx', 'Export-PfxCertificate -Cert $c -FilePath out.pfx'),
    '1 private-key-file confidentiality, 1 x509-classic identity, 2 private-key-file confidentiality, 2 x509-classic identity, 3 x509-classic identity, 4 x509-classic identity');
  eq('Dockerfile', L('FROM alpine', 'COPY certs/server.key /etc/ssl/private/', 'COPY --chown=app:app ["keys/id_ed25519", "/home/app/.ssh/"]', 'COPY --from=build /out/server.key /x/', 'ADD app.tgz /srv/', 'COPY server.crt keys/ /etc/x/'),
    '2 private-key-file confidentiality, 3 private-key-file confidentiality');
  none('build.sh', 'COPY certs/server.key /etc/ssl/private/', 'COPY only in a Dockerfile');
  eq('deploy/.ssh/config', L('Host deploy', '  IdentityFile keys/deploy_ed25519', '  IdentityFile ~/.ssh/id_rsa', '  IdentityFile %d/.ssh/id_ecdsa'), '2 private-key-file confidentiality, 2 ssh-ed25519 identity, 3 ssh-rsa identity, 4 ssh-ecdsa identity');
  eq('etc/ssh/sshd_config', 'HostKey keys/ssh_host_ed25519_key', '1 ssh-ed25519 identity', 'a host key a server loads is configuration, not an identity file');
  eq('client.ovpn', L('client', 'key keys/client.key', 'key /etc/openvpn/k.key', 'key [inline]'), '2 private-key-file confidentiality');
  for (const [v, want] of [['keys/a.pem', true], ['./a', true], ['"keys/a.pem"', true], ['$REPO_ROOT/a', true], ['$PSScriptRoot\\a.pfx', true], ['$(dirname "$0")/a', true], ['', false], ['-', false], ['NONE', false], ['$X/a', false], ['/etc/a', false], ['%i', false]]) assert.equal(OPS.repoPath(v), want, v);
  assert.equal(OPS.written('k.pem', 'openssl genrsa -out ./k.pem 2048', 'a.sh'), true); assert.equal(OPS.written('k.pem', 'openssl genrsa -out j.pem 2048', 'a.sh'), false);
});

test('openssl dgst and pkeyutl: the key type the file shows, else RSA PKCS#1 v1.5', () => {
  eq('s.sh', L('openssl ecparam -name prime256v1 -genkey -noout -out keys/ec.pem', 'openssl dgst -sha256 -sign keys/ec.pem -out s f'), '1 p-256 identity, 2 ecdsa identity, 2 sha-256 integrity', 'a key the file makes with ecparam');
  eq('s.sh', L('openssl genpkey -algorithm ED25519 -out signing.key', 'openssl pkeyutl -sign -inkey signing.key -rawin -in f'), '1 ed25519 identity, 2 ed25519 identity');
  eq('s.sh', L('openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \\', '  -out k.pem', 'openssl pkeyutl -derive -inkey k.pem -peerkey p.pem'), '1 p-384 identity, 3 ecdh confidentiality', 'a continued command');
  eq('s.sh', L('openssl req -x509 -newkey rsa:2048 -keyout tls.key -out tls.crt', 'openssl dgst -sha1 -sign tls.key f'), '1 rsa identity, 1 x509-classic identity, 2 rsa-pkcs1 identity, 2 sha1 integrity');
  eq('s.sh', L('openssl req -new -newkey ec -keyout e.key -out e.csr', 'openssl dgst -sign e.key f'), '1 ecdsa identity, 1 x509-classic identity, 2 ecdsa identity');
  eq('s.sh', L('openssl dgst -sha256 -sign rsa.key -sigopt rsa_padding_mode:pss f', 'openssl dgst -sign keys/signing.pem f', 'openssl dgst -prverify keys/k.pem -signature s f'),
    '1 private-key-file confidentiality, 1 rsa-pss identity, 1 sha-256 integrity, 2 private-key-file confidentiality, 2 rsa-pkcs1 identity, 3 private-key-file confidentiality, 3 rsa-pkcs1 identity');
  eq('s.sh', L('openssl pkeyutl -sign -inkey /etc/k.pem -in f', 'openssl pkeyutl -encrypt -pubin -inkey /etc/p.pem -in f', 'openssl pkeyutl -derive -inkey /etc/k.pem -peerkey /etc/p.pem', 'openssl pkeyutl -encap -inkey /etc/k.pem', 'openssl pkeyutl -sign -inkey /etc/rsa.pem -pkeyopt rsa_padding_mode:pss'),
    '1 rsa-pkcs1 identity, 2 rsa-pkcs1 confidentiality, 3 unknown confidentiality, 4 unknown confidentiality, 5 rsa-pss identity');
  assert.equal(OPS.keyTypeOf('k.pem', 'openssl genrsa -out k.pem 2048'), 'rsa'); assert.equal(OPS.keyTypeOf('x/k.pem', 'openssl genpkey -algorithm x25519 -out "$D/k.pem"'), 'x25519'); assert.equal(OPS.keyTypeOf('k.pem', 'openssl genrsa -out kk.pem.bak'), '');
  assert.equal(OPS.sigKey('', 'ed25519.pem', ''), 'ed25519'); assert.equal(OPS.sigKey('-sigopt rsa_padding_mode:pss', 'ec.pem', ''), 'rsa-pss');
});

test('SSH key exchange: a list that offers an ML-KEM hybrid is one tls-pq-hybrid; one with none is what it names', () => {
  eq('etc/ssh/sshd_config', L('KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256', 'KexAlgorithms +mlkem768nistp256-sha256', 'KexAlgorithms ^mlkem1024nistp384-sha384,curve25519-sha256@libssh.org', 'KexAlgorithms -mlkem768x25519-sha256'),
    '1 tls-pq-hybrid confidentiality, 2 tls-pq-hybrid confidentiality, 3 tls-pq-hybrid confidentiality');
  eq('etc/ssh/sshd_config', L('KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org', 'KexAlgorithms ecdh-sha2-nistp256', 'KexAlgorithms diffie-hellman-group16-sha512,diffie-hellman-group-exchange-sha256', 'KexAlgorithms curve448-sha512'),
    '1 x25519 confidentiality, 2 p-256 confidentiality, 3 dh confidentiality, 4 x448 confidentiality');
  eq('a.sh', 'ssh -o KexAlgorithms=mlkem768x25519-sha256,curve25519-sha256 h\nssh -oKexAlgorithms=curve25519-sha256 h', '1 tls-pq-hybrid confidentiality, 2 x25519 confidentiality');
  eq('etc/ssh/sshd_config', 'Ciphers aes256-ctr\nMACs hmac-sha2-256', '1 aes-256 confidentiality, 2 hmac-sha256 integrity', 'only a key exchange list can be a hybrid');
  eq('t.sh', L('openssl s_client -groups X25519MLKEM768:X25519:secp256r1 -connect h:443', 'curl --curves SecP256r1MLKEM768:P-256 https://x', 'update-crypto-policies --set DEFAULT:PQ'), '1 tls-pq-hybrid confidentiality, 2 tls-pq-hybrid confidentiality, 3 tls-pq-hybrid confidentiality', 'TLS lists follow the same rule');
});

test('WireGuard: a private key under [Interface], even a placeholder; not a template, a path or another section', () => {
  const W = (k, sec = 'Interface') => hits('wg0.conf', L('[' + sec + ']', 'PrivateKey = ' + k)).filter((h) => / private-key-file /.test(h));
  for (const k of ['FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK=', 'NOTAREALKEYNOTAREALKEYNOTAREALKEYNOTAREALK', 'A'.repeat(40), 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=', 'a/b+' + 'c'.repeat(40)]) assert.deepEqual(W(k), ['2 private-key-file confidentiality'], k);
  for (const k of ['', '${WG_PRIVATE_KEY}', '{{ wg_private_key }}', '<private key>', '/etc/wireguard/keys/serverprivatekeyabcdefghij', 'A'.repeat(39), 'A'.repeat(45), 'abc']) assert.deepEqual(W(k), [], k);
  assert.deepEqual(W('A'.repeat(44), 'Peer'), [], 'a [Peer] holds the other side\'s public key');
  eq('wg0.conf', L('[Interface]', 'PrivateKey = ' + 'B'.repeat(43) + '=', 'PostUp = wg set %i private-key /etc/wireguard/private.key', '', '[Peer]', 'PublicKey = ' + 'C'.repeat(43) + '='),
    '2 blake2 integrity, 2 chacha20-poly1305 confidentiality, 2 private-key-file confidentiality, 2 x25519 confidentiality, 3 x25519 confidentiality, 6 blake2 integrity, 6 chacha20-poly1305 confidentiality, 6 x25519 confidentiality');
  none('app.ini', L('[Interface]', '[server]', 'PrivateKey = ' + 'D'.repeat(44)), 'the nearest section is not WireGuard\'s');
  assert.equal(OPS.section('[a]\nx\n[b]\ny', 13), 'b'); assert.equal(OPS.section('x', 1), '');
});

test('checksum files: each line pins a file, by the file\'s name, the BSD tag, or the length of the hex', () => {
  const H = (n) => 'a'.repeat(n);
  eq('dist/SHA256SUMS', L(H(64) + '  app.tar.gz', H(64) + ' *app.zip', '', 'not a checksum line'), '1 sha-256 integrity, 2 sha-256 integrity');
  eq('dist/SHA512SUMS', H(128) + '  app', '1 sha-512 integrity');
  eq('dist/SHA1SUMS', H(40) + '  app', '1 sha1 integrity');
  eq('dist/MD5SUMS', H(32) + '  app', '1 md5 integrity');
  eq('dist/B2SUMS', H(128) + '  app', '1 blake2 integrity', 'BLAKE2b, not SHA-512');
  eq('dist/checksums.txt', L(H(64) + '  a', H(96) + '  b', H(128) + '  c', H(40) + '  d', H(32) + '  e'), '1 sha-256 integrity, 2 sha-384 integrity, 3 sha-512 integrity, 4 sha1 integrity, 5 md5 integrity', 'the length decides when the name does not');
  eq('dist/CHECKSUMS', L('SHA256 (app.tgz) = ' + H(64), 'MD5 (app.tgz) = ' + H(32), 'SHA512 (a) = ' + H(128), 'BLAKE2b (a) = ' + H(128), 'SHA3-256 (a) = ' + H(64), 'SHA224 (a) = ' + H(56) + 'aaaaaaaa'), '1 sha-256 integrity, 2 md5 integrity, 3 sha-512 integrity, 4 blake2 integrity, 5 sha3 integrity, 6 unknown integrity');
  eq('dist/app.tgz.sha256', H(64), '1 sha-256 integrity');
  eq('dist/app.tgz.sha512', H(128) + '  app.tgz', '1 sha-512 integrity');
  eq('dist/app.md5', H(32), '1 md5 integrity');
  eq('dist/sha256sums.txt', H(64) + '  a', '1 sha-256 integrity');
  none('notes/hashes.yaml', H(64) + '  app.tgz', 'a hex line outside a checksum file');
  none('dist/SHA256SUMS', H(63) + '  app\n' + H(65) + '  b', 'not a digest length');
  eq('go.sum', L('golang.org/x/crypto v0.17.0 h1:' + 'A'.repeat(43) + '=', 'golang.org/x/crypto v0.17.0/go.mod h1:' + 'B'.repeat(43) + '='), '1 sha-256 integrity, 2 sha-256 integrity');
  none('deps.txt', 'golang.org/x/crypto v0.17.0 h1:' + 'A'.repeat(43) + '=');
  eq('v.sh', L('shasum -c SHA256SUMS', 'shasum --check x.sha512', 'shasum -c list.txt', 'sha256sum --check --ignore-missing SHA256SUMS'), '1 sha-256 integrity, 2 sha-512 integrity, 3 unknown integrity, 4 sha-256 integrity');
  assert.equal(OPS.sumName('B2SUMS'), 'blake2'); assert.equal(OPS.sumName('b3sums'), 'blake3'); assert.equal(OPS.sumName('notes.txt'), '');
});

test('content pinned by a named hash: prefixed names, checksum by algorithm', () => {
  eq('Dockerfile', L('ARG TERRAFORM_SHA256=' + 'a'.repeat(64), 'ENV NODE_CHECKSUM=' + 'b'.repeat(128), 'ARG checksum_md5="' + 'c'.repeat(32) + '"', 'ADD --checksum=sha256:' + 'd'.repeat(64) + ' https://x/a.tgz /a.tgz'),
    '1 sha-256 integrity, 2 sha-512 integrity, 3 md5 integrity, 4 sha-256 integrity');
  eq('tasks.yml', L('- get_url:', '    url: https://x/a.tgz', '    checksum: "sha256:{{ a_sha }}"', '- get_url:', '    checksum: sha512:https://x/SHA512SUMS'), '3 sha-256 integrity, 5 sha-512 integrity');
  none('app.py', 'EXPECTED_SHA256 = "' + 'e'.repeat(64) + '"', 'a prefixed name in a program source is the program\'s');
  none('cfg.yaml', 'APP_SHA256_LABEL: "SHA-256"', 'a name with no hex value');
});

test('BIND, Kerberos and the DNS tools', () => {
  eq('named.conf', L('key "ddns" {', '  algorithm hmac-sha256;', '};', 'dnssec-policy "p" {', '  keys { ksk lifetime unlimited algorithm rsasha256 2048; zsk lifetime 30d algorithm 13; };', '};', 'trust-anchors {', '  . initial-key 257 3 8 "AwEAAa==";', '  . initial-ds 20326 8 2 "E06D";', '  example. static-ds 1 13 4 "AB";', '  old. initial-ds 1 5 1 "CD";', '};'),
    '2 hmac-sha256 integrity, 5 p-256 identity, 5 rsa identity, 8 rsa identity, 9 rsa identity, 9 sha-256 integrity, 10 p-256 identity, 10 sha-384 integrity, 11 rsa identity, 11 sha1 integrity');
  eq('named.conf', L('tls local {', '  key-file "/etc/bind/tls.key";', '  cert-file "/etc/bind/tls.crt";', '  ca-file "ca.pem";', '};', 'tls dev { key-file "certs/dev.key"; };'), '3 x509-classic identity, 4 x509-classic identity, 6 private-key-file confidentiality');
  none('dns/zones.py', 'CONF = """\n  . initial-key 257 3 8 "AwEAA";\n"""', 'BIND words in a program source');
  eq('d.sh', L('rndc-confgen -a -A hmac-sha512', 'rndc-confgen -a', 'nsupdate -y hmac-sha512:ddns:FAKE= u.txt', 'nsupdate -y ddns:FAKE= u.txt', 'nsupdate -k K.key u.txt', 'dnssec-keygen -a NSEC3RSASHA1 -b 2048 -n ZONE example.test', 'tsig-keygen xfer'),
    '1 hmac-sha512 integrity, 2 hmac-sha256 integrity, 3 hmac-sha512 integrity, 4 hmac-md5 integrity, 6 rsa identity, 6 sha1 integrity, 7 hmac-sha256 integrity');
  assert.ok(vias('d.sh', 'nsupdate -y hmac-sha512:ddns:SECRETVALUE= u.txt').every((v) => !v.includes('SECRET')), 'a via never carries the secret');
  eq('krb5.conf', L('[libdefaults]', '  pkinit_anchors = FILE:/etc/krb5/ca.pem', '[kdcdefaults]', '  kdc_supported_enctypes = aes256-cts:normal rc4-hmac:normal'), '2 x509-classic identity, 4 aes-256 confidentiality, 4 hmac-md5 integrity, 4 hmac-sha1 integrity, 4 rc4 confidentiality');
});

test('keytool, pkcs12 and the other certificate tools, as the brief lists them', () => {
  eq('k.sh', L('keytool -genkeypair -alias a -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA -keystore keys/a.p12', 'keytool -importkeystore -srckeystore a.jks -destkeystore a.p12 -deststoretype PKCS12 -srckeypass x -destkeypass x', 'keytool -genkeypair -keyalg RSA -keysize 2048 -sigalg SHA1withRSA', 'keytool -genkey -keyalg EC -keysize 256'),
    '1 p-384 identity, 1 x509-classic identity, 3 rsa identity, 3 sha1 identity, 3 x509-classic identity, 4 p-256 identity, 4 x509-classic identity');
  eq('k.sh', 'openssl pkcs12 -export -in certs/s.crt -inkey certs/s.key -out s.p12 -keypbe AES-256-CBC -certpbe PBE-SHA1-3DES -macalg sha256', '1 3des confidentiality, 1 aes-256 confidentiality, 1 hmac-sha256 integrity, 1 private-key-file confidentiality, 1 x509-classic identity');
  eq('k.ps1', L('New-SelfSignedCertificate -DnsName x -KeyAlgorithm RSA -KeyLength 4096 -HashAlgorithm SHA1', 'New-SelfSignedCertificate -DnsName x -KeyAlgorithm ECDSA_nistP256', 'Get-FileHash a -Algorithm SHA512', 'certutil -hashfile a.zip MD5'),
    '1 rsa identity, 1 sha1 identity, 1 x509-classic identity, 2 p-256 identity, 2 x509-classic identity, 3 sha-512 integrity, 4 md5 integrity');
});

test('more of the ops domain: escaped pipes, sed-written SSH lines, helm, ocserv, unbound, Vagrant, certutil', () => {
  none('lint.sh', 'grep -rE md5sum\\|sha1sum scripts', 'an escaped pipe in a pattern is not a pipe');
  eq('lint.sh', 'cat f | sha1sum', '1 sha1 integrity');
  eq('harden.sh', L("sed -i 's/^#*KexAlgorithms.*/KexAlgorithms curve25519-sha256/' /etc/ssh/sshd_config"), '1 x25519 confidentiality', 'sed writes sshd_config');
  none('notes.sh', "sed -i 's/^Ciphers.*/Ciphers aes128-ctr/' notes.txt", 'sed far from any SSH file');
  eq('k.sh', L('ssh-keygen -p -f keys/deploy -N new', 'ssh-keygen -p -f ~/.ssh/id_rsa'), '1 private-key-file confidentiality, 1 unknown identity, 2 ssh-rsa identity');
  eq('etc/ssh/sshd_config', 'TrustedUserCAKeys /etc/ssh/user_ca_ed25519.pub', '1 ssh-ed25519 identity');
  eq('w.ps1', L('certutil -f -p x -importpfx certs\\signing.pfx', 'certutil -importpfx C:\\certs\\x.pfx', 'certutil -addstore root ca.cer'), '1 private-key-file confidentiality, 1 x509-classic identity, 2 x509-classic identity, 3 x509-classic identity');
  eq('h.sh', L('helm package --sign --key "Release" --keyring keys/secring.gpg charts/app', 'helm package --sign --key R --keyring ~/.gnupg/secring.gpg c', 'helm verify app-1.0.tgz', 'helm install app ./app --verify', 'helm install app ./app'),
    '1 pgp identity, 1 private-key-file confidentiality, 2 pgp identity, 3 pgp identity, 4 pgp identity');
  eq('ocserv.conf', L('server-cert = /etc/ocserv/server-cert.pem', 'server-key = /etc/ocserv/server-key.pem', 'ca-cert = certs/ca.pem', 'server-key = certs/server.key'), '1 x509-classic identity, 3 x509-classic identity, 4 private-key-file confidentiality');
  eq('unbound.conf', L('server:', '  tls-service-key: "keys/unbound.key"', '  tls-service-pem: "/etc/unbound/unbound.pem"', 'remote-control:', '  control-key-file: "/etc/unbound/control.key"'), '2 private-key-file confidentiality, 3 x509-classic identity');
  eq('Vagrantfile', L('Vagrant.configure("2") do |config|', '  config.ssh.private_key_path = ["keys/vagrant_ed25519"]', '  config.ssh.private_key_path = "~/.vagrant.d/insecure_private_key"', 'end'), '2 private-key-file confidentiality');
  none('lib/vagrant.rb', 'config.ssh.private_key_path = "keys/k"', 'a program source');
});

test('the variable helpers: values, defaults, conflicts and the one file they remember', () => {
  const t = L('A=1', 'A=1', 'B=2', 'B=3', 'C="${C:-x}"');
  assert.equal(OPS.varsOf(t, false).exact.get('A'), '1'); assert.equal(OPS.varsOf(t, false).exact.get('B'), null); assert.equal(OPS.varsOf(t, false).exact.get('C'), 'x');
  assert.equal(OPS.varsOf(t, false), OPS.varsOf(t, false), 'one file, read once');
  assert.equal(OPS.varsOf('X=a b', true).exact.get('X'), 'a b'); assert.equal(OPS.varsOf('X=a b', false).exact.get('X'), 'a');
  assert.equal(OPS.varsOf('$Foo = "v"', false).lower.get('foo'), 'v');
  assert.equal(OPS.expand('${Q:-d} ${Q} $Q', 'Q=', 'a.sh'), '  ', 'an empty value');
  assert.equal(OPS.expand('$(N) {{ n }}', 'N = v\nn: w', 'a.sh'), '$(N) {{ n }}');
  assert.equal(OPS.expand('$(N)', 'N = v', 'Makefile'), 'v');
  assert.equal(OPS.expand('-x ${Y}', 'X=1', 'a.sh'), '-x ${Y}');
  assert.equal(OPS.expand('$(cd "$(dirname "$0")" && pwd)/k $(mktemp -d)/k $(date)', '', 'a.sh'), '$REPO_ROOT/k $TMPDIR/k $(date)');
  assert.equal(OPS.expand('$V', 'V="' + 'x'.repeat(2000) + '"', 'a.sh'), '$V', 'a quoted value past its bound is not read');
  assert.equal(OPS.expand('$(V)', 'V := ' + 'x'.repeat(2000), 'Makefile').length, 1000, 'a value is held to 1000 characters');
  assert.ok(OPS.expand('$A $A $A $A', 'A="$A $A $A $A $A $A $A $A $A $A"', 'a.sh').length <= 4000, 'expansion stays bounded');
  assert.equal(OPS.unq(' "a b" '), 'a b'); assert.equal(OPS.unq("(x 'y')"), 'x y');
});
