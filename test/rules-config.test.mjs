// The config rules: TLS settings of servers and proxies, certificates and keys declared as resources, and the
// single-purpose crypto libraries manifests declare. Each rule: what it reads, the same words where they are not a use,
// and every edge its code tests. These are the author's fixtures; the blind corpus is scored only in the sealed run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { scanWith, kindOf, readAs } from '../src/reader.mjs';
import MOD from '../src/rules-config.mjs';
import BASE from '../src/rules-base.mjs';
import * as NS from '../src/rules-config.mjs';

// "line primitive axis" for each hit, in order, with this module alone
const hits = (path, text) => scanWith([MOD], path, text).map((h) => h.line + ' ' + h.primitive + ' ' + h.axis);
const vias = (path, text) => scanWith([MOD], path, text).map((h) => h.via);
const lines = (...ls) => ls.join('\n');
const C = 'confidentiality', I = 'integrity', ID = 'identity';

test('shape: the name, the exports, and rules that are global and never match nothing', () => {
  assert.equal(MOD.NAME, 'config');
  assert.equal(NS.NAME, 'config');
  assert.equal(NS.default, MOD);
  assert.ok(Object.isFrozen(MOD));
  assert.deepEqual(Object.keys(MOD).sort(), ['NAME', 'RULES', 'applies']);
  assert.ok(MOD.RULES.length > 30);
  for (const [re, fn] of MOD.RULES) {
    assert.ok(re instanceof RegExp && re.flags.includes('g'), String(re));
    assert.equal(typeof fn, 'function');
    re.lastIndex = 0;
    assert.equal(re.exec(''), null, 'matches the empty string: ' + re);
  }
});

test('applies: configuration, resource and manifest files, and nothing else', () => {
  const yes = ['main.tf', 'vars.tfvars', 'job.nomad', 'pom.xml', 'App.csproj', 'server.xml', 'package.json', 'composer.lock',
    'k8s/ingress.yaml', 'a.yml', 'Cargo.toml', 'nginx.conf', 'haproxy.cfg', 'php.ini', 'my.cnf', 'kafka/server.properties', 'site.nginx',
    'Caddyfile', 'Gemfile', 'Gemfile.lock', 'Pipfile', 'setup.py', 'yarn.lock', 'Cargo.lock', 'poetry.lock', 'requirements.txt',
    'requirements-dev.txt', 'constraints.txt', 'go.mod', 'build.gradle', 'app/build.gradle.kts', 'C:\\repo\\deploy\\values.YAML',
    'server.pem', 'id_rsa', 'keys/jwt.pub', 'req.csr'];
  for (const p of yes) assert.equal(MOD.applies(kindOf(p), p), true, p);
  const no = ['app.py', 'run.sh', 'lib/x.rb', 'Dockerfile', 'sshd_config', 'Makefile', 'main.go', 'app.js', 'Main.kt', 'index.html',
    'README.md', 'notes.txt', '.env', 'Vagrantfile'];
  for (const p of no) assert.equal(MOD.applies(kindOf(p), p), false, p);
  assert.equal(MOD.applies('constructor', 'a.json'), false, 'a kind the reader never gives');
  assert.equal(MOD.applies('hash', null), false);
  assert.equal(MOD.applies(undefined, 7), false);
});

test('hostile input: arrays, never a throw, a 2 MB file in reasonable time', () => {
  for (const bad of [null, undefined, 7, NaN, {}, [], true]) {
    assert.deepEqual(scanWith([MOD], 'a.yaml', bad), []);
    assert.deepEqual(scanWith([MOD], bad, 'ssl_protocols TLSv1.2;'), []);
  }
  for (const [re, fn] of MOD.RULES) for (const t of ['', 'x', '\u0000\uffff', '{{{{', ']]]]']) { re.lastIndex = 0; const m = re.exec(t); if (m) assert.ok(Array.isArray(fn(m, t, m.index, 'a.yaml'))); }
  const binary = Array.from({ length: 5000 }, (_, i) => String.fromCharCode(i % 256)).join('');
  assert.ok(Array.isArray(scanWith([MOD], 'blob.json', binary)));
  // a 2 MB configuration file of ordinary settings with a few real ones at the end
  const filler = lines('  name: web', '  replicas: 3', '  image: "nginx:1.27"', '  labels: { app: web, tier: "front" }', '');
  const big = filler.repeat(Math.floor((2 * 1024 * 1024 - 200) / filler.length)) + lines('ssl_protocols TLSv1.2;', 'tls:', '  minVersion: VersionTLS13');
  const t0 = Date.now(), out = scanWith([MOD], 'big.yaml', big);
  assert.deepEqual(out.map((h) => h.primitive), ['tls-classic', 'tls-classic']);
  assert.ok(Date.now() - t0 < 20000, 'a 2 MB file is read in under 20 seconds');
  assert.deepEqual(scanWith([MOD], 'one-line.yaml', 'x'.repeat(2 * 1024 * 1024 - 10)), []);
  assert.deepEqual(scanWith([MOD], 'too-big.yaml', 'ssl_protocols TLSv1.2;\n' + 'x'.repeat(2 * 1024 * 1024)), [], 'past the reader limit');
});

test('performance: every rule over a 2 MB text dense with matches stays fast (the engine stops each rule at 5000)', () => {
  const unit = lines('ssl_protocols TLSv1.2;', 'ssl_ecdh_curve X25519;', '  - aescbc:', '"bcrypt": "5",', 'algorithm: RSA', 'resource "aws_kms_key" "k" {', 'enabled: false', '- openssl_privatekey:', 'a = 1', "'x'",
    '-----BEGIN PUBLIC KEY-----', 'MCowBQYDK2VwAyEA', 'x: "$2b$12$' + 'a'.repeat(53) + '"', '{"kty": "RSA", "n": "' + 'A'.repeat(30) + '"', 'GODEBUG=tlsmlkem=0', '$ANSIBLE_VAULT;1.1;AES256', '');
  const big = unit.repeat(Math.floor((2 * 1024 * 1024 - 100) / unit.length));
  for (const path of ['big.yaml', 'Cargo.toml', 'package.json', 'main.tf']) {
    const t0 = Date.now();
    for (const [re, fn] of MOD.RULES) { re.lastIndex = 0; let m, n = 0; while ((m = re.exec(big)) !== null && n++ < 5000) assert.ok(Array.isArray(fn(m, big, m.index, path))); }
    assert.ok(Date.now() - t0 < 30000, path);
  }
});

test('its own source shows nothing', () => {
  const src = readFileSync(new URL('../src/rules-config.mjs', import.meta.url), 'utf8');
  assert.deepEqual(scanWith([MOD], 'src/rules-config.mjs', src), []);
  assert.deepEqual(scanWith([BASE, MOD], 'src/rules-config.mjs', src), [], 'nor with the first rules beside it');
});

test('TLS groups: hybrid and classic group lists in every spelling; a list that is not all group names is a label', () => {
  const nginx = lines(
    'http {',
    '  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;',          // 2 hybrid, with classic fallbacks: a post-quantum offer
    '  ssl_conf_command Groups X25519MLKEM768;',                    // 3 hybrid only
    '  proxy_ssl_conf_command Groups secp384r1:ffdhe2048;',         // 4 classic only
    '}');
  assert.deepEqual(hits('nginx.conf', nginx), ['2 tls-pq-hybrid ' + C, '3 tls-pq-hybrid ' + C, '4 tls-classic ' + C]);
  assert.ok(vias('nginx.conf', nginx).includes('TLS groups ssl_ecdh_curve'));
  const apache = lines('SSLOpenSSLConfCmd Curves X25519:secp521r1', 'SSLOpenSSLConfCmd Groups x25519mlkem768');
  assert.deepEqual(hits('ssl.conf', apache), ['1 tls-classic ' + C, '2 tls-pq-hybrid ' + C]);
  const envoy = lines('tls_params:', '  ecdh_curves:', '    - X25519MLKEM768', '    - P-256', '  other: 1');
  assert.deepEqual(hits('envoy.yaml', envoy), ['2 tls-pq-hybrid ' + C]);
  const json = '{"tls_params": {"ecdh_curves": [\n  "X25519",\n  "P-384"\n]}}';
  assert.deepEqual(hits('envoy.json', json), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('Caddyfile', lines('a.example {', '  tls {', '    curves x25519mlkem768 x25519 secp256r1', '  }', '}')), ['2 x509-classic ' + ID, '3 tls-pq-hybrid ' + C]);
  assert.deepEqual(hits('dynamic.toml', 'curvePreferences = ["CurveP521", "CurveP384"]'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('mesh.yaml', lines('meshConfig:', '  tlsDefaults:', '    ecdhCurves: [X25519MLKEM768]')), ['3 tls-pq-hybrid ' + C]);
  assert.deepEqual(hits('java.properties', 'jdk.tls.namedGroups=x25519, secp256r1, ffdhe3072'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('deploy.yaml', 'env:\n  JAVA_OPTS: "-Djdk.tls.namedGroups=X25519MLKEM768,x25519"'), ['2 tls-pq-hybrid ' + C]);
  assert.deepEqual(hits('cm.yaml', 'data:\n  ssl-ecdh-curve: "X25519MLKEM768:X25519"'), ['2 tls-pq-hybrid ' + C]);
  assert.deepEqual(hits('postgresql.conf', "ssl_ecdh_curve = 'prime256v1'\nssl_groups = 'X25519MLKEM768:X25519'"), ['1 tls-classic ' + C, '2 tls-pq-hybrid ' + C]);
  // HAProxy: the option takes one word, the rest of the bind line is other options
  assert.deepEqual(hits('haproxy.cfg', lines('global', '  ssl-default-bind-curves X25519:P-256', 'frontend f', '  bind :443 ssl crt /etc/haproxy/site.pem curves X25519MLKEM768:X25519 ssl-min-ver TLSv1.3', '  bind :8443 ssl crt /etc/haproxy/b.pem ecdhe prime256v1')),
    ['2 tls-classic ' + C, '4 tls-pq-hybrid ' + C, '4 x509-classic ' + ID, '5 tls-classic ' + C, '5 x509-classic ' + ID]);
  // not a list of groups: the default, a label, an empty value, words that are not groups
  for (const v of ['ssl_ecdh_curve auto;', 'ssl_ecdh_curve "";', 'curves: "X25519 support"', 'groups: [admins, devs]', 'ecdhCurve: ""'])
    assert.deepEqual(hits('a.conf', v), [], v);
  assert.deepEqual(hits('rbac.yaml', 'subjects:\n  groups:\n    - system:masters'), []);
});

test('TLS pins: protocols, ciphers and policies are tls-classic in a file that names no groups; broken ciphers offered', () => {
  const nginx = lines(
    'server {',
    '    ssl_protocols TLSv1.2 TLSv1.3;',                                                             // 2
    "    ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA:RC4-SHA';",   // 3 3des dh rc4
    '    ssl_ciphers HIGH:!aNULL:!RC4:-3DES:!DES-CBC-SHA;',                                            // 4 taken away
    '    proxy_ssl_ciphers EDH-RSA-DES-CBC-SHA:+3DES;',                                                // 5 des dh 3des
    '}');
  assert.deepEqual(hits('site.conf', nginx), [
    '2 tls-classic ' + C, '3 3des ' + C, '3 dh ' + C, '3 rc4 ' + C, '3 tls-classic ' + C, '4 tls-classic ' + C,
    '5 3des ' + C, '5 des ' + C, '5 dh ' + C, '5 tls-classic ' + C]);
  // once the file names its groups, a pin says nothing more about the key exchange (broken ciphers still count)
  assert.deepEqual(hits('site.conf', nginx + '\nssl_ecdh_curve X25519MLKEM768;'), ['3 3des ' + C, '3 dh ' + C, '3 rc4 ' + C, '5 3des ' + C, '5 des ' + C, '5 dh ' + C, '7 tls-pq-hybrid ' + C]);
  assert.deepEqual(hits('httpd.conf', lines('SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1', 'SSLCipherSuite HIGH:!aNULL:!MD5', 'SSLProxyProtocol TLSv1.2')), ['1 tls-classic ' + C, '2 tls-classic ' + C, '3 tls-classic ' + C]);
  assert.deepEqual(hits('haproxy.cfg', lines('global', '  ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256', '  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets', '  ssl-default-server-options no-sslv3 no-tlsv10')), ['2 tls-classic ' + C, '3 tls-classic ' + C, '4 tls-classic ' + C]);
  assert.deepEqual(hits('envoy.yaml', lines('tls_params:', '  tls_minimum_protocol_version: TLSv1_2', '  cipher_suites:', '    - ECDHE-ECDSA-AES128-GCM-SHA256')), ['2 tls-classic ' + C, '3 tls-classic ' + C]);
  assert.deepEqual(hits('traefik.yaml', lines('tls:', '  options:', '    default:', '      minVersion: VersionTLS12', '      cipherSuites:', '        - TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA')), ['4 tls-classic ' + C, '5 3des ' + C, '5 tls-classic ' + C]);
  assert.deepEqual(hits('Caddyfile', 'a.example {\n  tls {\n    protocols tls1.2 tls1.3\n  }\n}'), ['2 tls-classic ' + C, '2 x509-classic ' + ID, '3 tls-classic ' + C]);
  assert.deepEqual(hits('istio.yaml', 'tls:\n  minProtocolVersion: TLSV1_2'), ['2 tls-classic ' + C]);
  assert.deepEqual(hits('my.cnf', '[mysqld]\ntls_version = TLSv1.2,TLSv1.3\nssl_cipher = ECDHE-RSA-AES128-GCM-SHA256'), ['2 tls-classic ' + C, '3 tls-classic ' + C]);
  assert.deepEqual(hits('redis.conf', 'tls-protocols "TLSv1.2 TLSv1.3"\ntls-ciphers DEFAULT:!MEDIUM'), ['1 tls-classic ' + C, '2 tls-classic ' + C]);
  assert.deepEqual(hits('server.properties', 'ssl.enabled.protocols=TLSv1.2,TLSv1.3\nssl.cipher.suites=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\nlistener.name.int.ssl.protocol=TLSv1.3'), ['1 tls-classic ' + C, '2 tls-classic ' + C, '3 tls-classic ' + C]);
  assert.deepEqual(hits('application.properties', 'server.ssl.enabled-protocols=TLSv1.3\nserver.ssl.ciphers=TLS_AES_256_GCM_SHA384'), ['1 tls-classic ' + C, '2 tls-classic ' + C]);
  assert.deepEqual(hits('appsettings.json', '{ "Kestrel": { "EndpointDefaults": { "SslProtocols": ["Tls12", "Tls13"] } } }'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('server.xml', '<Connector port="8443"\n           sslEnabledProtocols="TLSv1.2,TLSv1.3" />'), ['2 tls-classic ' + C]);
  assert.deepEqual(hits('openssl.cnf', '[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = DEFAULT@SECLEVEL=2'), ['2 tls-classic ' + C, '3 tls-classic ' + C]);
  // cloud policies: classic unless the policy is post-quantum; a bare version counts only as the whole value
  const tf = lines(
    'resource "aws_lb_listener" "a" {',
    '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"',     // 2
    '}',
    'resource "aws_lb_listener" "b" {',
    '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"',  // 5
    '}',
    'resource "azurerm_storage_account" "s" {',
    '  min_tls_version = "TLS1_2"',                             // 8
    '}',
    'resource "cloudflare_zone_settings_override" "z" {',
    '  settings { min_tls_version = "1.2" }',                   // 11
    '}',
    'resource "azurerm_application_gateway" "g" {',
    '  ssl_policy {',
    '    policy_name = "AppGwSslPolicy20220101S"',              // 15
    '  }',
    '}');
  assert.deepEqual(hits('lb.tf', tf), ['2 tls-classic ' + C, '5 tls-pq-hybrid ' + C, '8 tls-classic ' + C, '11 tls-classic ' + C, '15 tls-classic ' + C]);
  assert.deepEqual(hits('cdn.yaml', 'ViewerCertificate:\n  MinimumProtocolVersion: TLSv1.2_2021'), ['2 tls-classic ' + C]);
  assert.deepEqual(hits('api.tf', 'security_policy = "TLS_1_2"\ntls_security_policy = "Policy-Min-TLS-1-2-2019-07"'), ['1 tls-classic ' + C, '2 tls-classic ' + C]);
  // only the protocol words, or only the cipher words, are enough
  assert.deepEqual(hits('a.yaml', 'minVersion: "VersionTLS13"'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('a.yaml', 'ciphers: ECDHE-ECDSA-CHACHA20-POLY1305'), ['1 tls-classic ' + C]);
  // not a pin: labels, other protocols, a security policy that is not TLS, a bare version inside a sentence
  for (const v of ['ssl_protocols: "SSL protocols"', 'tls_version: "TLS version (1.2 or 1.3)"', 'ciphers: "Allowed ciphers: AES-256-GCM, ChaCha20"',
    'protocols: [http, grpc]', 'security_policy = google_compute_security_policy.armor.id', 'minVersion: "1.2 is the floor"', 'min_version: 1.25', 'protocols: v1.2'])
    assert.deepEqual(hits('a.yaml', v), [], v);
});

test('where a key may stand: a line, after { , ; inside a tag, after -D, or among HAProxy options; never mid-sentence or after a ; comment', () => {
  assert.deepEqual(hits('a.conf', 'server { listen 80; ssl_protocols TLSv1.3; }'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('a.json', '{"ssl_protocols": "TLSv1.2"}'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('a.json', '{"a": 1, "ssl_protocols": "TLSv1.2"}'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('a.yaml', '- "--tls-min-version=VersionTLS12"'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('ing.yaml', 'metadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES256-GCM-SHA384"'), ['3 tls-classic ' + C]);
  assert.deepEqual(hits('a.ini', 'hint = use ssl_protocols TLSv1.2'), [], 'inside a sentence');
  assert.deepEqual(hits('a.conf', 'foo  ssl_protocols TLSv1.2;'), [], 'after a word on the first line');
  assert.deepEqual(hits('my.cnf', '[mysqld]\n;ssl_cipher = DES-CBC3-SHA\n  ;tls_version = TLSv1.2'), [], 'an INI comment');
  assert.deepEqual(hits('a.ini', 'label_ssl_ciphers = ECDHE-RSA-AES256-GCM-SHA384\nssl_ciphers_note = HIGH'), [], 'a longer key');
  assert.deepEqual(hits('nginx.conf', "log_format tls '$ssl_protocol $ssl_cipher \"$request\"';"), [], 'an nginx variable');
  assert.deepEqual(hits('a.yaml', '# ssl_protocols TLSv1.2\nnote: "ssl_protocols TLSv1.2"'), [], 'a comment, a string');
});

test('a block switched off is not in force: enabled: false beside the setting, even across a blank line', () => {
  assert.deepEqual(hits('a.yaml', 'tls:\n  enabled: false\n  minVersion: VersionTLS12'), []);
  assert.deepEqual(hits('a.yaml', 'tls:\n  minVersion: VersionTLS12\n\n  enabled: "no"'), []);
  assert.deepEqual(hits('a.json', '{"tls": {"enable": false, "minVersion": "VersionTLS12"}}'), []);
  // a switch at a shallower depth belongs to another block
  assert.deepEqual(hits('a.yaml', 'feature:\n  enabled: false\n  tls:\n    minVersion: VersionTLS12'), ['4 tls-classic ' + C]);
  assert.deepEqual(hits('a.yaml', 'tls:\n  enabled: true\n  minVersion: VersionTLS12'), ['2 tls-classic ' + C, '3 tls-classic ' + C]);
});

test('certificates, keys and key stores loaded: x509-classic, a private key in the repository, and the TLS endpoint they make', () => {
  const nginx = lines(
    'server {',
    '  ssl_certificate /etc/nginx/certs/site.crt;',      // 2 x509 + tls
    '  ssl_certificate_key /etc/nginx/private/site.key;', // 3 tls only: the key is outside the repository
    '  proxy_ssl_certificate_key certs/upstream.key;',    // 4 private-key-file + tls
    '  ssl_trusted_certificate ca/chain.pem;',            // 5
    '}');
  assert.deepEqual(hits('site.conf', nginx), ['2 tls-classic ' + C, '2 x509-classic ' + ID, '3 tls-classic ' + C, '4 private-key-file ' + C, '4 tls-classic ' + C, '5 tls-classic ' + C, '5 x509-classic ' + ID]);
  assert.deepEqual(hits('httpd.conf', 'SSLCertificateFile /etc/pki/www.crt\nSSLCertificateKeyFile conf/www.key'), ['1 tls-classic ' + C, '1 x509-classic ' + ID, '2 private-key-file ' + C, '2 tls-classic ' + C]);
  assert.deepEqual(hits('envoy.yaml', lines('tls_certificates:', '  - certificate_chain: { filename: /etc/envoy/chain.pem }', '    private_key: { filename: tls/key.pem }')), ['2 tls-classic ' + C, '2 x509-classic ' + ID, '3 private-key-file ' + C, '3 tls-classic ' + C]);
  assert.deepEqual(hits('traefik.yaml', 'tls:\n  certificates:\n    - certFile: /certs/a.crt\n      keyFile: /certs/a.key\n  options:\n    default:\n      clientAuth:\n        caFiles:\n          - /certs/ca.crt'),
    ['3 tls-classic ' + C, '3 x509-classic ' + ID, '4 tls-classic ' + C, '7 x509-classic ' + ID, '8 tls-classic ' + C, '8 x509-classic ' + ID]);
  assert.deepEqual(hits('redis.conf', 'tls-cert-file /etc/redis/r.crt\ntls-key-file ./tls/redis.key'), ['1 tls-classic ' + C, '1 x509-classic ' + ID, '2 private-key-file ' + C, '2 tls-classic ' + C]);
  // stores hold a key and a certificate; classpath: and file:./ are inside the repository, absolute and home paths are not
  assert.deepEqual(hits('application.yml', 'server:\n  ssl:\n    key-store: classpath:keystore.p12\n    trust-store: file:/etc/ssl/trust.jks'), ['3 private-key-file ' + C, '3 tls-classic ' + C, '3 x509-classic ' + ID, '4 tls-classic ' + C, '4 x509-classic ' + ID]);
  assert.deepEqual(hits('server.properties', 'ssl.keystore.location=/var/private/kafka.keystore.jks'), ['1 tls-classic ' + C, '1 x509-classic ' + ID]);
  assert.deepEqual(hits('a.yaml', 'keyFile: file:./certs/k.pem'), ['1 private-key-file ' + C, '1 tls-classic ' + C]);
  for (const p of ['~/.ssh/k.pem', '$HOME/k.pem', 'C:/certs/k.pem', '{{ .Values.key }}/k.pem', '%APPDATA%/k.pem', 'file:/etc/k.pem'])
    assert.deepEqual(hits('a.yaml', 'keyFile: "' + p + '"'), ['1 tls-classic ' + C], p);
  assert.deepEqual(hits('a.yaml', 'keyFile: certs/server'), ['1 tls-classic ' + C], 'a path that is not a key file');
  const tf = 'resource "aws_iam_server_certificate" "c" {\n  certificate_body = file("certs/cert.pem")\n  private_key      = file("${path.module}/certs/key.pem")\n}';
  assert.deepEqual(hits('iam.tf', tf), ['1 x509-classic ' + ID, '2 tls-classic ' + C, '2 x509-classic ' + ID, '3 private-key-file ' + C, '3 tls-classic ' + C]);
  // not a load: no path, a label, a reference to another resource
  for (const v of ['certificate: "Upload your certificate"', 'ssl_certificate yes;', 'keystore: "Keystore path, e.g. /etc/ssl/ks.jks"', 'private_key = tls_private_key.k.private_key_pem', 'cert: true'])
    assert.deepEqual(hits('a.yaml', v), [], v);
});

test('Diffie-Hellman parameters, client certificates, TLS switched on, listeners, Caddy, database TLS modes, Kafka', () => {
  assert.deepEqual(hits('n.conf', 'ssl_dhparam /etc/nginx/dhparam.pem;\nssl_dhparam off;'), ['1 dh ' + C]);
  assert.deepEqual(hits('haproxy.cfg', 'global\n  tune.ssl.default-dh-param 2048\n  ssl-dh-param-file /etc/haproxy/dh.pem'), ['2 dh ' + C, '3 dh ' + C]);
  assert.deepEqual(hits('httpd.conf', 'SSLOpenSSLConfCmd DHParameters "/etc/ssl/dh.pem"'), ['1 dh ' + C]);
  assert.deepEqual(hits('n.conf', 'ssl_verify_client on;\nssl_verify_client off;'), ['1 x509-classic ' + ID]);
  assert.deepEqual(hits('httpd.conf', 'SSLVerifyClient require'), ['1 x509-classic ' + ID]);
  assert.deepEqual(hits('server.properties', 'ssl.client.auth=required\nssl.client.auth=none'), ['1 x509-classic ' + ID]);
  assert.deepEqual(hits('application.yml', 'server:\n  ssl:\n    client-auth: need'), ['3 x509-classic ' + ID]);
  assert.deepEqual(hits('server.xml', '<SSLHostConfig certificateVerification="required" />\n<SSLHostConfig certificateVerification="none" />'), ['1 x509-classic ' + ID]);
  // switched on: ssl = on, SSLEngine on, tls: true, a TLS port; not when off or a word
  assert.deepEqual(hits('postgresql.conf', 'ssl = on\nssl = off'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('httpd.conf', 'SSLEngine on'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('router.yaml', 'routers:\n  web:\n    tls: true'), ['3 tls-classic ' + C]);
  assert.deepEqual(hits('compose.yaml', 'labels:\n  - "traefik.http.routers.web.tls=true"'), ['2 tls-classic ' + C]);
  assert.deepEqual(hits('redis.conf', 'port 0\ntls-port 6379'), ['2 tls-classic ' + C]);
  assert.deepEqual(hits('my.cnf', '[mysqld]\nrequire_secure_transport = ON'), ['2 tls-classic ' + C]);
  for (const v of ['ssl: "Use SSL"', 'tls: false', 'ssl = 0', 'tls:'])
    assert.deepEqual(hits('a.yaml', v), [], v);
  // enabled counts only under ssl or tls
  assert.deepEqual(hits('application.yml', 'server:\n  ssl:\n    enabled: true\ncache:\n  enabled: true'), ['3 tls-classic ' + C]);
  // nginx listen with ssl or quic
  assert.deepEqual(hits('n.conf', 'listen 443 ssl http2;\nlisten [::]:443 quic reuseport;\nlisten 80;\nlisten 8443 default_server; # ssl later'), ['1 tls-classic ' + C, '2 tls-classic ' + C]);
  // Caddy: tls internal, an ACME email, a certificate and key; only in a Caddyfile
  const caddy = 'a.example {\n  tls internal\n}\nb.example {\n  tls ops@example.com\n}\nc.example {\n  tls cert.pem key.pem\n}';
  assert.deepEqual(hits('Caddyfile', caddy), ['2 tls-classic ' + C, '2 x509-classic ' + ID, '5 tls-classic ' + C, '5 x509-classic ' + ID, '8 tls-classic ' + C, '8 x509-classic ' + ID]);
  assert.deepEqual(hits('site.conf', 'tls internal'), []);
  // database clients and Kafka
  assert.deepEqual(hits('database.yml', 'production:\n  sslmode: verify-full\n  url: "postgres://db/app?sslmode=require"\nmysql:\n  ssl-mode: REQUIRED\ndev:\n  sslmode: disable'),
    ['2 tls-classic ' + C, '2 x509-classic ' + ID, '3 tls-classic ' + C, '5 tls-classic ' + C]);
  assert.deepEqual(hits('client.properties', 'security.protocol=SASL_SSL\nsecurity.protocol=PLAINTEXT'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('server.properties', 'listeners=PLAINTEXT://:9092,SSL://:9093\nadvertised.listeners=PLAINTEXT://h:9092'), ['1 tls-classic ' + C]);
});

test('the groups check is made per file: a pin in a file without groups after a file with groups', () => {
  const withGroups = 'ssl_ecdh_curve X25519;\nssl_protocols TLSv1.3;', without = 'ssl_protocols TLSv1.3;';
  assert.deepEqual(hits('a.conf', withGroups), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('b.conf', without), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('a.conf', withGroups), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('c.conf', 'ssl_ecdh_curve auto;\nssl_protocols TLSv1.3;'), ['2 tls-classic ' + C], 'auto names no group');
  assert.deepEqual(hits('d.conf', 'ssl_ecdh_curve "";\nssl_protocols TLSv1.3;'), ['2 tls-classic ' + C], 'an empty list names no group');
});

test('password hashing: PostgreSQL, pg_hba, SCRAM mechanisms, MySQL authentication plugins', () => {
  assert.deepEqual(hits('postgresql.conf', "password_encryption = md5\npassword_encryption = 'scram-sha-256'"), ['1 md5 ' + C, '2 pbkdf2-sha256 ' + C]);
  assert.deepEqual(hits('client.properties', 'sasl.mechanism=SCRAM-SHA-512\nsasl.enabled.mechanisms=SCRAM-SHA-1,PLAIN'), ['1 pbkdf2-sha256 ' + C, '2 pbkdf2-sha1 ' + C]);
  assert.deepEqual(hits('mongod.yaml', 'setParameter:\n  authenticationMechanisms: SCRAM-SHA-256'), ['2 pbkdf2-sha256 ' + C]);
  assert.deepEqual(hits('my.cnf', '[mysqld]\ndefault_authentication_plugin = mysql_native_password\nauthentication_policy = caching_sha2_password'), ['2 sha1 ' + C, '3 sha-256 ' + C]);
  assert.deepEqual(hits('a.properties', 'sasl.mechanism=PLAIN\npassword_encryption = on\nauth_mechanism = no-md5-here'), []);
  const hba = lines('local   all  all                 peer', 'host    all  all  0.0.0.0/0     md5', 'hostssl all  all  ::/0          scram-sha-256', 'hostssl all  all  10.0.0.0/8    cert', 'host    all  all  10.1.0.0/16   trust clientcert=verify-full', 'host    md5stuff all 1.2.3.4/32 trust');
  assert.deepEqual(hits('pg_hba.conf', hba), ['2 md5 ' + C, '3 pbkdf2-sha256 ' + C, '4 x509-classic ' + ID, '5 x509-classic ' + ID], 'hostssl asks for TLS and pins nothing');
  assert.deepEqual(hits('other.conf', hba), [], 'pg_hba lines only in pg_hba.conf');
});

test('Kubernetes and mesh TLS: Istio modes, PeerAuthentication, Ingress and Gateway certificates, enabled under tls', () => {
  const gw = lines('spec:', '  servers:', '    - port: {number: 443}', '      tls:', '        mode: SIMPLE', '        credentialName: gw-cert', '    - tls:', '        mode: MUTUAL');
  assert.deepEqual(hits('gw.yaml', gw), ['5 tls-classic ' + C, '6 tls-classic ' + C, '6 x509-classic ' + ID, '8 tls-classic ' + C, '8 x509-classic ' + ID]);
  assert.deepEqual(hits('dr.yaml', 'trafficPolicy:\n  tls:\n    mode: ISTIO_MUTUAL'), ['3 tls-classic ' + C, '3 x509-classic ' + ID]);
  assert.deepEqual(hits('pa.yaml', 'spec:\n  mtls:\n    mode: STRICT'), ['3 tls-classic ' + C, '3 x509-classic ' + ID]);
  assert.deepEqual(hits('gwapi.yaml', 'listeners:\n  - name: https\n    tls:\n      mode: Terminate\n      certificateRefs:\n        - name: gw-cert'), ['4 tls-classic ' + C, '5 tls-classic ' + C, '5 x509-classic ' + ID]);
  assert.deepEqual(hits('ing.yaml', 'spec:\n  tls:\n    - hosts:\n        - api.example.com\n      secretName: api-tls'), ['5 tls-classic ' + C, '5 x509-classic ' + ID]);
  assert.deepEqual(hits('mongod.conf', 'net:\n  tls:\n    mode: requireTLS'), ['3 tls-classic ' + C]);
  // the wrong parent, the wrong value, a sibling named tls
  assert.deepEqual(hits('a.yaml', 'tls:\n  mode: STRICT'), [], 'STRICT belongs under mtls');
  assert.deepEqual(hits('a.yaml', 'mtls:\n  mode: SIMPLE'), [], 'SIMPLE belongs under tls');
  assert.deepEqual(hits('a.yaml', 'deploy:\n  mode: SIMPLE\n  strategy: rolling'), []);
  assert.deepEqual(hits('a.yaml', 'spec:\n  tls: {}\n  secretName: x'), [], 'tls beside it is not its parent');
  assert.deepEqual(hits('a.yaml', 'volumes:\n  - secret:\n      secretName: db-password'), []);
  assert.deepEqual(hits('a.yaml', 'spec:\n  tls:\n    - secretName: ""'), []);
});

test('key types, KMS specs and algorithms: by name, size and curve, with the axis of what the key is for', () => {
  // KMS specs: usage decides the axis, and an elliptic-curve key used for agreement is ECDH
  const kms = lines(
    'resource "aws_kms_key" "a" {',
    '  customer_master_key_spec = "ECC_NIST_P256"', '  key_usage = "SIGN_VERIFY"', '}',                 // 2
    'resource "aws_kms_key" "b" {',
    '  customer_master_key_spec = "ECC_NIST_P384"', '  key_usage = "KEY_AGREEMENT"', '}',               // 6
    'resource "aws_kms_key" "c" {',
    '  customer_master_key_spec = "RSA_4096"', '  key_usage = "ENCRYPT_DECRYPT"', '}',                  // 10
    'resource "aws_kms_key" "d" {',
    '  customer_master_key_spec = "HMAC_512"', '  key_usage = "GENERATE_VERIFY_MAC"', '}',              // 14
    'resource "aws_kms_key" "e" {',
    '  customer_master_key_spec = "ECC_SECG_P256K1"', '}',                                              // 18
    'resource "aws_kms_key" "f" {',
    '  customer_master_key_spec = "ML_DSA_65"', '}',                                                    // 21
    'resource "aws_kms_key" "g" {',
    '  customer_master_key_spec = "SYMMETRIC_DEFAULT"', '  key_usage = "ENCRYPT_DECRYPT"', '}',         // 24
    'resource "aws_kms_key" "h" {',
    '  customer_master_key_spec = "SM2"', '}');                                                         // 28
  assert.deepEqual(hits('kms.tf', kms), ['2 p-256 ' + ID, '6 p-384 ' + C, '10 rsa ' + C, '14 hmac-sha512 ' + I, '18 secp256k1 ' + ID, '21 ml-dsa ' + ID, '24 aes-256 ' + C, '28 unknown ' + ID]);
  assert.deepEqual(hits('k.yaml', 'KeySpec: ECC\nKeyUsage: KEY_AGREEMENT'), ['1 ecdh ' + C]);
  assert.deepEqual(hits('k.yaml', 'KeySpec: ECC\nKeyUsage: SIGN_VERIFY'), ['1 ecdsa ' + ID]);
  assert.deepEqual(hits('k.json', '{"KeySpec": "HMAC_224", "KeyUsage": "GENERATE_VERIFY_MAC"}'), ['1 unknown ' + I]);
  assert.deepEqual(hits('k.yaml', 'KeySpec: HMAC_256'), ['1 hmac-sha256 ' + I]);
  // key types: Traefik, Caddy, Vault, Azure; an unknown word is not a key type
  assert.deepEqual(hits('traefik.yaml', 'acme:\n  keyType: EC384\n  keyType: RSA4096'), ['2 p-384 ' + ID, '3 rsa ' + ID]);
  assert.deepEqual(hits('Caddyfile', '{\n  key_type ed25519\n}'), ['2 ed25519 ' + ID]);
  assert.deepEqual(hits('az.tf', 'resource "azurerm_key_vault_key" "k" {\n  key_type = "EC"\n  curve    = "P-521"\n}\nresource "azurerm_key_vault_key" "o" {\n  key_type = "oct-HSM"\n  key_size = 256\n}'), ['2 p-521 ' + ID, '6 aes-256 ' + C]);
  assert.deepEqual(hits('az.tf', 'key_type = "RSA-HSM"\nkey_type = "oct"\nkey_type = "EC-HSM"'), ['1 rsa ' + ID, '2 aes-unknown ' + C, '3 ecdsa ' + ID]);
  assert.deepEqual(hits('a.yaml', 'key_type: api\nkeyType: "Key type (RSA, ECDSA or Ed25519)"'), []);
  // JWT algorithms in configuration
  assert.deepEqual(hits('jwt.yaml', 'jwt:\n  algorithm: RS256\n  algorithms: [ES384, PS512, HS256, EdDSA]'), ['2 jwt-rs ' + ID, '3 jwt-eddsa ' + ID, '3 jwt-es ' + ID, '3 jwt-hs ' + ID, '3 jwt-ps ' + ID]);
  assert.deepEqual(hits('app.properties', 'spring.security.oauth2.resourceserver.jwt.jws-algorithms=RS512'), ['1 jwt-rs ' + ID]);
  assert.deepEqual(hits('realm.json', '{"defaultSignatureAlgorithm": "ES256"}'), ['1 jwt-es ' + ID]);
  // key algorithms: Terraform tls, Cloud KMS and ACM; CloudFormation ACM and Private CA; cert-manager private keys
  const tf = lines(
    'resource "tls_private_key" "a" {', '  algorithm   = "ECDSA"', '  ecdsa_curve = "P384"', '}',       // 2
    'resource "tls_private_key" "b" {', '  algorithm = "RSA"', '  rsa_bits  = 4096', '}',               // 6
    'resource "tls_private_key" "c" {', '  algorithm = "ED25519"', '}',                                 // 10
    'resource "google_kms_crypto_key" "d" {', '  purpose = "ASYMMETRIC_DECRYPT"', '  version_template {', '    algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"', '  }', '}', // 15
    'resource "google_kms_crypto_key" "e" {', '  purpose = "ASYMMETRIC_SIGN"', '  version_template {', '    algorithm = "RSA_SIGN_PSS_2048_SHA256"', '  }', '}',     // 21
    'resource "google_kms_crypto_key" "f" {', '  version_template {', '    algorithm = "EC_SIGN_SECP256K1_SHA256"', '  }', '}',                             // 26
    'resource "google_kms_crypto_key" "g" {', '  purpose = "MAC"', '  version_template {', '    algorithm = "HMAC_SHA256"', '  }', '}',                    // 32
    'resource "google_privateca_certificate_authority" "h" {', '  key_spec {', '    algorithm = "RSA_PKCS1_4096_SHA256"', '  }', '}',                      // 37
    'variable "algorithm" {', '  default = "RSA"', '}',
    'locals {', '  algorithm = "ECDSA"', '}');                                                          // 44: outside a resource
  assert.deepEqual(hits('keys.tf', tf), ['2 p-384 ' + ID, '6 rsa ' + ID, '10 ed25519 ' + ID, '15 rsa-oaep ' + C, '21 rsa-pss ' + ID, '26 secp256k1 ' + ID, '32 hmac-sha256 ' + I, '35 x509-classic ' + ID, '37 rsa-pkcs1 ' + ID]);
  assert.deepEqual(hits('pq.tf', 'resource "google_kms_crypto_key" "p" {\n  version_template {\n    algorithm = "PQ_SIGN_SLH_DSA_SHA2_128S"\n  }\n}\nresource "google_kms_crypto_key" "k" {\n  version_template {\n    algorithm = "ML_KEM_768"\n  }\n}'), ['3 slh-dsa ' + ID, '8 ml-kem ' + C]);
  const cfn = lines('Resources:', '  Cert:', '    Type: AWS::CertificateManager::Certificate', '    Properties:', '      KeyAlgorithm: EC_secp384r1', '  CA:', '    Type: AWS::ACMPCA::CertificateAuthority', '    Properties:', '      KeyAlgorithm: RSA_2048', '      SigningAlgorithm: SHA256WITHRSA');
  assert.deepEqual(hits('stack.yaml', cfn), ['3 x509-classic ' + ID, '5 p-384 ' + ID, '7 x509-classic ' + ID, '9 rsa ' + ID, '10 rsa-pkcs1 ' + ID]);
  assert.deepEqual(hits('a.yaml', 'KeyAlgorithm: RSA_2048\nalgorithm: ECDSA'), ['1 rsa ' + ID], 'a key algorithm by its name; a bare algorithm with no key, ACM, Private CA or private key around it is not');
  const cm = lines('apiVersion: cert-manager.io/v1', 'kind: Certificate', 'spec:', '  privateKey:', '    algorithm: ECDSA', '    size: 384', '---', 'apiVersion: cert-manager.io/v1', 'kind: Certificate', 'spec:', '  privateKey:', '    algorithm: ECDSA', '---', 'apiVersion: cert-manager.io/v1', 'kind: Certificate', 'spec:', '  privateKey:', '    algorithm: Ed25519');
  assert.deepEqual(hits('certs.yaml', cm), ['2 x509-classic ' + ID, '5 p-384 ' + ID, '9 x509-classic ' + ID, '12 p-256 ' + ID, '15 x509-classic ' + ID, '18 ed25519 ' + ID]);
});

test('certificate authority settings, Kerberos encryption types, Tomcat certificate keys', () => {
  assert.deepEqual(hits('openssl.cnf', lines('[ req ]', 'default_bits = 4096', 'default_md = sha1', 'distinguished_name = req_dn', 'x509_extensions = v3_ca', '[ ca ]', 'default_md = sha256', 'default_md = whirlpool', 'default_bits = big')),
    ['2 rsa ' + ID, '3 sha1 ' + I, '4 x509-classic ' + ID, '5 x509-classic ' + ID, '7 sha-256 ' + I]);
  assert.deepEqual(hits('krb5.conf', lines('[libdefaults]', '  default_tkt_enctypes = aes256-cts-hmac-sha1-96 rc4-hmac', '  permitted_enctypes = aes128-cts-hmac-sha256-128 des3-cbc-sha1 des-cbc-crc arcfour-hmac-md5', '  supported_enctypes = aes camellia256-cts-cmac')),
    ['2 aes-256 ' + C, '2 hmac-sha1 ' + I, '2 rc4 ' + C, '3 3des ' + C, '3 aes-128 ' + C, '3 des ' + C, '3 rc4 ' + C, '4 aes-unknown ' + C]);
  assert.deepEqual(hits('server.xml', '<SSLHostConfig>\n  <Certificate certificateKeystoreFile="conf/rsa.jks" type="RSA" />\n  <Certificate certificateKeyFile="/etc/ec.key" type="EC" />\n</SSLHostConfig>'),
    ['2 private-key-file ' + C, '2 rsa ' + ID, '2 tls-classic ' + C, '2 x509-classic ' + ID, '3 ecdsa ' + ID, '3 tls-classic ' + C, '3 x509-classic ' + ID]);
});

test('Kubernetes resources: cert-manager kinds, TLS Secrets, base64 PEM blocks, encryption of Secrets at rest', () => {
  const cm = lines('apiVersion: cert-manager.io/v1', 'kind: ClusterIssuer', 'spec:', '  selfSigned: {}', '---', 'apiVersion: cert-manager.io/v1', 'kind: Certificate', 'spec:', '  secretName: a', '---', 'apiVersion: cert-manager.io/v1', 'kind: CertificateRequest', '---', 'apiVersion: example.io/v1', 'kind: Certificate');
  assert.deepEqual(hits('cm.yaml', cm), ['2 x509-classic ' + ID, '7 rsa ' + ID, '7 x509-classic ' + ID, '12 x509-classic ' + ID]);
  assert.ok(vias('cm.yaml', cm).includes('cert-manager default key, RSA 2048'));
  assert.deepEqual(hits('secret.yaml', 'apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls'), ['3 x509-classic ' + ID]);
  assert.deepEqual(hits('secret.json', '{"kind": "Secret", "type": "kubernetes.io/tls"}'), ['1 x509-classic ' + ID]);
  const b64 = (s) => btoa(s + '\n' + 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ'.repeat(2));
  const data = lines('data:', '  tls.crt: ' + b64('-----BEGIN CERTIFICATE-----'), '  tls.key: ' + b64('-----BEGIN RSA PRIVATE KEY-----'), '  ec.key: ' + b64('-----BEGIN EC PRIVATE KEY-----'),
    '  dsa.key: ' + b64('-----BEGIN DSA PRIVATE KEY-----'), '  pgp.key: ' + b64('-----BEGIN PGP PRIVATE KEY BLOCK-----'), '  p8.key: ' + b64('-----BEGIN PRIVATE KEY-----'), '  csr: ' + b64('-----BEGIN CERTIFICATE REQUEST-----'), '  short: LS0tLS1CRUdJTiBDRVJU');
  assert.deepEqual(hits('kubeconfig.yaml', data), ['2 x509-classic ' + ID, '3 private-key-file ' + C, '3 rsa ' + ID, '4 ecdsa ' + ID, '4 private-key-file ' + C, '5 dsa ' + ID, '5 private-key-file ' + C, '6 pgp ' + ID, '6 private-key-file ' + C, '7 private-key-file ' + C]);
  const key = (n) => btoa('k'.repeat(n));
  const enc = lines('apiVersion: apiserver.config.k8s.io/v1', 'kind: EncryptionConfiguration', 'resources:', '  - resources: [secrets]', '    providers:',
    '      - aescbc:', '          keys:', '            - name: k1', '              secret: ' + key(32),   // 6 aes-256
    '      - aesgcm:', '          keys:', '            - secret: ' + key(16),                           // 10 aes-128
    '      - aesgcm:', '          keys:', '            - secret: ' + key(24),                           // 13 aes-192
    '      - aescbc:', '          keys:', '            - secret: ${ENCRYPTION_KEY}',                    // 16 aes-unknown
    '      - secretbox:', '          keys:', '            - secret: ' + key(32),                        // 19
    '      - kms:', '          name: vault',                                                            // 22
    '      - identity: {}');
  assert.deepEqual(hits('enc.yaml', enc), ['6 aes-256 ' + C, '10 aes-128 ' + C, '13 aes-192 ' + C, '16 aes-unknown ' + C, '19 xsalsa20-poly1305 ' + C, '22 aes-unknown ' + C]);
  assert.deepEqual(hits('other.yaml', 'providers:\n  - aescbc:\n      secret: ' + key(32)), [], 'not an EncryptionConfiguration');
});

test('Terraform and CloudFormation resources: certificates issued, and what a key holds when its block does not say', () => {
  const tf = lines(
    'resource "tls_self_signed_cert" "ca" {', '  is_ca_certificate = true', '}',                       // 1
    'resource "tls_cert_request" "r" {}',                                                               // 4
    'resource "aws_kms_key" "plain" {', '  description = "RSA keys are not used here"', '}',            // 5 aes-256 default
    'resource "aws_kms_key" "spec" {', '  customer_master_key_spec = "RSA_2048"', '}',                  // 8 (spec line 9)
    'resource "google_kms_crypto_key" "sym" {', '  name = "k"', '}',                                    // 11 default
    'resource "google_kms_crypto_key" "sym2" {', '  purpose = "ENCRYPT_DECRYPT"', '}',                  // 14 default
    'resource "google_kms_crypto_key" "mac" {', '  purpose = "MAC"', '}',                               // 17 none
    'resource "vault_transit_secret_backend_key" "d" {', '  name = "d"', '}',                           // 20 default
    'resource "vault_transit_secret_backend_key" "e" {', '  type = "ecdsa-p384"', '}',                  // 23 (type line 24)
    'resource "aws_acm_certificate" "m" {', '  domain_name = "a.example.com"', '}',                     // 26 x509 + rsa
    'resource "aws_acm_certificate" "i" {', '  private_key = tls_private_key.k.private_key_pem', '}',    // 29 x509 only
    'resource "vault_pki_secret_backend_root_cert" "root" {', '  key_type = "ec"', '  key_bits = 384', '}', // 32 x509 (key line 33)
    'resource "vault_pki_secret_backend_intermediate_cert_request" "i" {', '  common_name = "x"', '}', // 36 x509 + rsa
    'resource "aws_lb_listener" "https" {', '  protocol = "HTTPS"', '}',                                // 39 tls-classic
    'resource "aws_lb_listener" "http" {', '  protocol = "HTTP"', '}',                                  // 42 none
    'resource "aws_alb_listener" "tls" {', '  protocol = "TLS"', '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"', '}', // 45 (policy line 47)
    'resource "aws_s3_bucket_server_side_encryption_configuration" "s" {', '  rule {', '    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }', '  }', '}', // 49
    'resource "aws_ebs_volume" "v" {', '  encrypted = true', '}',                                       // 54
    'resource "aws_db_instance" "db" {', '  storage_encrypted = true', '}',                             // 57
    'resource "google_sql_database_instance" "g" {', '  encrypted = true', '}',                         // 60 not AWS
    'resource "aws_key_pair" "deploy" {', '  public_key = file("~/.ssh/id_ed25519.pub")', '}',          // 63
    'resource "digitalocean_ssh_key" "k" {', '  public_key = file("keys/deploy.pub")', '}');            // 66 unknown type: nothing
  assert.deepEqual(hits('main.tf', tf), [
    '1 x509-classic ' + ID, '4 x509-classic ' + ID, '5 aes-256 ' + C, '9 rsa ' + ID, '11 aes-256 ' + C, '14 aes-256 ' + C, '20 aes-256 ' + C, '24 p-384 ' + ID,
    '26 rsa ' + ID, '26 x509-classic ' + ID, '29 x509-classic ' + ID, '32 x509-classic ' + ID, '33 p-384 ' + ID, '36 rsa ' + ID, '36 x509-classic ' + ID, '39 tls-classic ' + C,
    '47 tls-pq-hybrid ' + C, '51 aes-256 ' + C, '55 aes-256 ' + C, '58 aes-256 ' + C, '64 ssh-ed25519 ' + ID]);
  assert.deepEqual(hits('v.tf', 'resource "vault_transit_secret_backend_key" "t" {\n  type = "chacha20-poly1305"\n}\nresource "vault_transit_secret_backend_key" "u" {\n  type = "managed_key"\n}\nresource "null_resource" "n" {\n  type = "rsa-4096"\n}'), ['2 chacha20-poly1305 ' + C]);
  assert.deepEqual(hits('main.tf', 'encrypted = true'), [], 'outside any resource');
  const cfn = lines('Resources:', '  Key:', '    Type: AWS::KMS::Key', '    Properties:', '      Description: data', '  Sign:', '    Type: "AWS::KMS::Key"', '    Properties:', '      KeySpec: ECC_NIST_P521', '      KeyUsage: SIGN_VERIFY',
    '  Pair:', '    Type: AWS::EC2::KeyPair', '  Pair2:', '    Type: AWS::EC2::KeyPair', '    Properties:', '      KeyType: ed25519', '  Srv:', '    Type: AWS::IAM::ServerCertificate', '  Bucket:', '    Type: AWS::S3::Bucket', '    Properties:', '      SSEAlgorithm: AES256');
  assert.deepEqual(hits('stack.yaml', cfn), ['3 aes-256 ' + C, '9 p-521 ' + ID, '12 ssh-rsa ' + ID, '16 ed25519 ' + ID, '18 x509-classic ' + ID, '22 aes-256 ' + C]);
  assert.deepEqual(hits('stack.json', '{"Resources": {"K": {"Type": "AWS::KMS::Key", "Properties": {"KeySpec": "SYMMETRIC_DEFAULT"}}}}'), ['1 aes-256 ' + C]);
});

test('Ansible community.crypto: private keys by type and curve, SSH key pairs, CSRs and certificates, DH parameters, user SSH keys', () => {
  const play = lines(
    '- hosts: all',
    '  tasks:',
    '    - name: ec key',
    '      community.crypto.openssl_privatekey:',   // 4
    '        path: /etc/ssl/private/ec.pem',
    '',
    '        type: ECC',
    '        curve: secp384r1',
    '    - name: default key',
    '      openssl_privatekey:',                    // 10 rsa
    '        path: /etc/ssl/private/rsa.pem',
    '      vars:',
    '        type: ECC',
    '    - community.crypto.openssl_privatekey_pipe: type=Ed25519',  // 14
    '    - community.crypto.openssl_csr:',          // 15
    '        path: /etc/ssl/a.csr',
    '    - x509_certificate:',                      // 17
    '        provider: selfsigned',
    '    - openssh_keypair:',                       // 19 ssh-rsa default
    '        path: /tmp/id',
    '    - openssh_keypair:',                       // 21
    '        type: ecdsa',
    '    - openssh_keypair: { path: /tmp/x, type: dsa }',  // 23
    '    - community.crypto.openssl_dhparam:',      // 24
    '        path: /etc/ssl/dh.pem',
    '    - community.crypto.acme_certificate:',     // 26
    '        csr: /etc/ssl/a.csr',
    '    - user:',
    '        name: deploy',
    '        generate_ssh_key: yes',                // 30 rsa default
    '    - user:',
    '        generate_ssh_key: true',               // 32
    '        ssh_key_type: ed25519',
    '    - openssh_keypair:',                       // 34
    '        type: rsa1');
  assert.deepEqual(hits('site.yml', play), ['4 p-384 ' + ID, '10 rsa ' + ID, '14 ed25519 ' + ID, '15 x509-classic ' + ID, '17 x509-classic ' + ID, '19 ssh-rsa ' + ID, '21 ssh-ecdsa ' + ID, '23 dsa ' + ID,
    '24 dh ' + C, '26 x509-classic ' + ID, '30 ssh-rsa ' + ID, '32 ssh-ed25519 ' + ID, '34 ssh-rsa ' + ID]);
  assert.deepEqual(hits('site.yml', '- openssh_keypair:\n    type: sk-ecdsa'), ['1 unknown ' + ID]);
  assert.deepEqual(hits('site.yml', '- debug:\n    msg: "community.crypto.openssl_privatekey makes RSA keys"\n- user:\n    generate_ssh_key: no'), []);
});

test('npm, Composer and Deno manifests: single-purpose libraries in a dependencies section; general ones, keywords and lockfiles are not', () => {
  const pkg = lines('{', '  "name": "svc",', '  "keywords": ["bcrypt", "md5"],', '  "dependencies": {', '    "@noble/ed25519": "^2",', '    "bcryptjs": "^2",', '    "jsonwebtoken": "^9",', '    "tweetnacl": "^1"', '  },',
    '  "devDependencies": { "js-sha3": "1", "blueimp-md5": "2", "@node-rs/argon2": "1" },', '  "peerDependencies": { "tiny-secp256k1": "2" },', '  "optionalDependencies": { "simple-peer": "9" },', '  "bcrypt": "not here",', '  "scripts": { "md5": "node md5.js" }', '}');
  assert.deepEqual(hits('package.json', pkg), ['5 ed25519 ' + ID, '6 bcrypt ' + C, '10 argon2 ' + C, '10 md5 ' + I, '10 sha3 ' + I, '11 secp256k1 ' + ID, '12 dtls-webrtc ' + C]);
  assert.ok(vias('package.json', pkg).includes('dependency @noble/ed25519'));
  assert.deepEqual(hits('composer.json', '{"require": {"php": ">=8.1", "pragmarx/google2fa": "^8"}, "require-dev": {"kornrunner/secp256k1": "^0.2"}}'), ['1 hmac-sha1 ' + I, '1 secp256k1 ' + ID]);
  assert.deepEqual(hits('deno.json', '{"imports": {"@noble/secp256k1": "npm:@noble/secp256k1@2"}}'), ['1 secp256k1 ' + ID]);
  assert.deepEqual(hits('package-lock.json', '{"packages": {"": {"dependencies": {"bcrypt": "5"}}}}'), [], 'a lockfile lists the tree, not the choice');
  assert.deepEqual(hits('npm-shrinkwrap.json', '{"dependencies": {"md5": "2"}}'), []);
  assert.deepEqual(hits('i18n.json', '{"dependencies_note": {"bcrypt": "label"}}'), []);
});

test('Python manifests: requirements files, Pipfile, pyproject (PEP 621 and Poetry), setup.py, conda', () => {
  const req = lines('bcrypt==4.1.2', 'argon2_cffi>=23 ; python_version > "3.8"', 'passlib[bcrypt, argon2]', 'Flask-Bcrypt', 'cryptography', 'PyNaCl', '-r base.txt', 'python-gnupg @ https://example.com/g.tar.gz', 'pyotp', 'rsa-tools==1', 'scrypt,');
  assert.deepEqual(hits('requirements.txt', req), ['1 bcrypt ' + C, '2 argon2 ' + C, '3 argon2 ' + C, '3 bcrypt ' + C, '4 bcrypt ' + C, '8 pgp ' + ID, '9 hmac-sha1 ' + I, '11 scrypt ' + C]);
  assert.deepEqual(hits('requirements/prod.txt', 'bcrypt'), [], 'the reader does not read that name');
  assert.deepEqual(hits('constraints-dev.txt', 'ecdsa==0.19'), ['1 ecdsa ' + ID]);
  assert.deepEqual(hits('notes.yaml', 'bcrypt==4.1.2\npasslib[bcrypt]'), [], 'not a requirements file');
  const pipfile = lines('[packages]', 'argon2-cffi = "*"', '"python-gnupg" = "*"', '[dev-packages]', 'pysha3 = "*"', '[scripts]', 'bcrypt = "python -m bcrypt"');
  assert.deepEqual(hits('Pipfile', pipfile), ['2 argon2 ' + C, '3 pgp ' + ID, '5 sha3 ' + I]);
  const pyproject = lines('[project]', 'name = "svc"', 'keywords = ["rsa", "bcrypt"]', 'dependencies = [', '  "cryptography>=42",', '  "bcrypt>=4",', '  "pyjwt[crypto]",', '  "passlib[argon2]>=1.7",', ']',
    '[project.optional-dependencies]', 'fast = ["blake3"]', '[tool.poetry.dependencies]', 'python = "^3.12"', 'scrypt = "^0.8"', '[tool.poetry.group.dev.dependencies]', 'ecdsa = "*"', '[tool.other]', 'md5 = "label"');
  assert.deepEqual(hits('pyproject.toml', pyproject), ['6 bcrypt ' + C, '8 argon2 ' + C, '11 blake3 ' + I, '14 scrypt ' + C, '16 ecdsa ' + ID]);
  assert.deepEqual(hits('pyproject.toml', '[dependency-groups]\ndev = ["rsa"]'), ['2 rsa ' + ID]);
  const setup = lines('from setuptools import setup', 'setup(', '    name="svc",', '    keywords=["bcrypt"],', '    install_requires=["bcrypt>=4", "requests"],', '    extras_require={"pgp": ["python-gnupg", "passlib[bcrypt]"]},', ')');
  assert.deepEqual(hits('setup.py', setup), ['5 bcrypt ' + C, '6 bcrypt ' + C, '6 pgp ' + ID]);
  assert.deepEqual(hits('values.yaml', 'install_requires = ["bcrypt>=4"]'), [], 'only in Python manifests');
  const conda = lines('name: svc', 'dependencies:', '  - python=3.11', '  - bcrypt', '  - pip:', '    - argon2-cffi>=23', 'channels:', '  - bcrypt');
  assert.deepEqual(hits('environment.yml', conda), ['4 bcrypt ' + C, '6 argon2 ' + C]);
});

test('Rust, Go, Java, .NET and Ruby manifests', () => {
  const cargo = lines('[package]', 'name = "ed25519-dalek"', '[dependencies]', 'ed25519-dalek = { version = "2", features = ["rand_core"] }', 'sha2 = "0.10"', 'k256 = "0.13"', 'aes-gcm = "0.10"', 'x25519-dalek.workspace = true', 'ring = "0.17"',
    'p384 = "0.13"', 'mykem = { package = "ml-kem", version = "0.2" }', '[dependencies.chacha20poly1305]', 'version = "0.10"', '[target.\'cfg(unix)\'.dependencies]', 'blake3 = "1"', '[dev-dependencies]', 'md-5 = "0.10"', '[build-dependencies]', 'bls12_381 = "0.8"', '[features]', 'rsa = ["dep:rsa"]');
  assert.deepEqual(hits('Cargo.toml', cargo), ['4 ed25519 ' + ID, '6 secp256k1 ' + ID, '7 aes-unknown ' + C, '8 x25519 ' + C, '10 p-384 ' + ID, '11 ml-kem ' + C, '12 chacha20-poly1305 ' + C, '15 blake3 ' + I, '17 md5 ' + I, '19 bls12-381 ' + ID]);
  assert.deepEqual(hits('settings.ini', '[dependencies]\nbcrypt = 1\n[dependencies.rsa]\npackage = "rsa"'), [], 'TOML tables only in TOML files');
  assert.deepEqual(hits('settings.ini', '[dependencies]\nfoo = { package = "rsa" }'), [], 'a renamed crate only in a TOML file');
  assert.deepEqual(hits('Cargo.toml', '[features]\nfoo = { package = "rsa" }'), [], 'a renamed crate only in a dependency table');
  const gomod = lines('module example.com/x', 'go 1.22', 'require (', '\tfilippo.io/edwards25519 v1.1.0', '\tgithub.com/btcsuite/btcd/btcec/v2 v2.3.2', '\tgolang.org/x/crypto v0.20.0 // indirect', '\tgithub.com/pion/webrtc/v4 v4.0.0', ')', 'require github.com/alexedwards/argon2id v1.0.0');
  assert.deepEqual(hits('go.mod', gomod), ['4 ed25519 ' + ID, '5 secp256k1 ' + ID, '7 dtls-webrtc ' + C, '9 argon2 ' + C]);
  assert.deepEqual(hits('modules.yaml', 'filippo.io/edwards25519 v1.1.0'), [], 'go.mod lines only in go.mod');
  const pom = lines('<project>', '  <artifactId>bcrypt</artifactId>', '  <dependencies>', '    <dependency>', '      <groupId>at.favre.lib</groupId>', '      <artifactId>bcrypt</artifactId>', '    </dependency>',
    '    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId></dependency>', '    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcpg-jdk18on</artifactId></dependency>', '  </dependencies>', '  <build><plugins><plugin><artifactId>argon2-jvm</artifactId></plugin></plugins></build>', '</project>');
  assert.deepEqual(hits('pom.xml', pom), ['6 bcrypt ' + C, '9 pgp ' + ID]);
  const gradle = lines('dependencies {', "  implementation 'at.favre.lib:bcrypt:0.10.2'", '  implementation("de.mkammerer:argon2-jvm:2.11")', "  implementation group: 'org.mindrot', name: 'jbcrypt', version: '0.4'", "  implementation 'org.bouncycastle:bcprov-jdk18on:1.78'", '}');
  assert.deepEqual(hits('build.gradle', gradle), ['2 bcrypt ' + C, '3 argon2 ' + C, '4 bcrypt ' + C]);
  assert.deepEqual(hits('app/build.gradle.kts', 'dependencies { implementation("com.lambdaworks:scrypt:1.4.0") }'), ['1 scrypt ' + C]);
  assert.deepEqual(hits('gradle/libs.versions.toml', '[libraries]\nbc = { module = "org.bouncycastle:bcpg-jdk18on", version = "1.78" }'), ['2 pgp ' + ID]);
  assert.deepEqual(hits('compose.yaml', 'image: "at.favre.lib:bcrypt:1"\nname: "group: \'x\', name: \'jbcrypt\'"'), [], 'coordinates only in Gradle builds and catalogs');
  assert.deepEqual(hits('notes.toml', "group: 'org.mindrot', name: 'jbcrypt'"), [], 'group and name only in Gradle builds');
  assert.deepEqual(hits('App.csproj', '<Project><ItemGroup>\n<PackageReference Include="BCrypt.Net-Next" Version="4.0.3" />\n<PackageReference Include="Konscious.Security.Cryptography.Argon2" />\n<PackageReference Include="Newtonsoft.Json" />\n</ItemGroup></Project>'), ['2 bcrypt ' + C, '3 argon2 ' + C]);
  assert.deepEqual(hits('packages.config', '<packages><package id="NBitcoin.Secp256k1" version="3" /></packages>'), ['1 secp256k1 ' + ID]);
  assert.deepEqual(hits('Directory.Packages.props', '<Project><ItemGroup><PackageVersion Include="Otp.NET" Version="1.4" /></ItemGroup></Project>'), ['1 hmac-sha1 ' + I]);
  assert.deepEqual(hits('Gemfile', lines("source 'https://rubygems.org'", "gem 'rails'", "gem 'bcrypt', '~> 3.1.7'", 'gem "ed25519"', "gem 'rbnacl'", "  gem 'rotp'")), ['3 bcrypt ' + C, '4 ed25519 ' + ID, '6 hmac-sha1 ' + I]);
});

test('content pinned by hash and dependencies pinned by commit: lockfiles, pip hashes, image digests, git revisions', () => {
  assert.deepEqual(hits('yarn.lock', 'bcrypt@^5:\n  version "5.1.1"\n  integrity sha512-AbCdEf==\nmd5@2:\n  integrity sha1-AbCd='), ['3 sri-sha512 ' + I, '5 sha1 ' + I]);
  assert.deepEqual(hits('pnpm-lock.yaml', 'packages:\n  /ms@2.1.3:\n    resolution: {integrity: sha384-6Flz==}'), ['3 sri-sha384 ' + I]);
  assert.deepEqual(hits('a.json', '{"integrity": "sha512-AbC"}'), [], 'the JSON form is the first rules\' own');
  const h64 = '0123456789abcdef'.repeat(4), h128 = h64 + h64, h40 = '0123456789abcdef01234567890abcdef0123456'.slice(0, 40);
  assert.deepEqual(hits('requirements.txt', 'bcrypt==4.1.2 --hash=sha256:' + h64 + ' \\\n    --hash=sha512:' + h128), ['1 bcrypt ' + C, '1 sha-256 ' + I, '2 sha-512 ' + I]);
  assert.deepEqual(hits('poetry.lock', 'files = [\n    {file = "bcrypt-4.tar.gz", hash = "sha256:' + h64 + '"},\n]'), ['2 sha-256 ' + I]);
  assert.deepEqual(hits('compose.yaml', 'services:\n  web:\n    image: nginx@sha256:' + h64 + '\n    x: sha384=' + h64 + h64.slice(0, 32)), ['3 sha-256 ' + I, '4 sha-384 ' + I]);
  assert.deepEqual(hits('Cargo.lock', '[[package]]\nname = "ed25519"\nchecksum = "' + h64 + '"'), ['3 sha-256 ' + I]);
  assert.deepEqual(hits('yarn.lock', '"ms@npm:2.1.3":\n  checksum: 10c0/' + h128), ['2 sha-512 ' + I]);
  assert.deepEqual(hits('composer.lock', '{"dist": {"shasum": "' + h40 + '"}, "x": {"shasum": ""}}'), ['1 sha1 ' + I]);
  assert.deepEqual(hits('Cargo.toml', '[dependencies]\nfoo = { git = "https://github.com/a/foo", rev = "' + h40 + '" }'), ['2 git-sha1 ' + I]);
  assert.deepEqual(hits('main.tf', 'module "vpc" {\n  source = "git::https://example.com/vpc.git?ref=' + h40 + '"\n}'), ['2 git-sha1 ' + I]);
  assert.deepEqual(hits('package.json', '{"dependencies": {"foo": "github:a/foo#' + h40 + '"}}'), ['1 git-sha1 ' + I]);
  assert.deepEqual(hits('requirements.txt', 'foo @ git+https://github.com/a/foo.git@' + h40), ['1 git-sha1 ' + I]);
  assert.deepEqual(hits('a.yaml', 'note: "sha256 is used"\nid: sha256:abc\nrev = "' + h40.slice(1) + '"'), [], 'too short to be a pin');
  // Terraform provider locks: h1 (a hash of the unpacked provider) and zh (a hash of each zip), both SHA-256
  assert.deepEqual(hits('.terraform.lock.hcl', 'provider "x" {\n  hashes = [\n    "h1:' + 'A'.repeat(43) + '=",\n    "zh:' + h64 + '",\n    "zh:' + h64.slice(2) + '",\n  ]\n}'), ['3 sha-256 ' + I, '4 sha-256 ' + I]);
});

test('applies: translations are words for people; the new configuration and manifest names are read', () => {
  for (const p of ['i18n/en.json', 'locales/fr/app.json', 'public/locale/strings.json', 'src/translations/de.yaml', 'en.json', 'pt-BR.json', 'C:\\web\\l10n\\x.json'])
    assert.equal(MOD.applies(kindOf(p), p), false, p);
  for (const p of ['mix.exs', 'setup.cfg', 'gpg.conf', '.terraform.lock.hcl', 'pubspec.yaml', 'appsettings.json', 'db.json', 'enterprise.json', 'rabbitmq.conf'])
    assert.equal(MOD.applies(kindOf(p), p), true, p);
  assert.equal(MOD.applies('hash', 'config.exs'), false);
  assert.deepEqual(hits('i18n/en.json', '{"settings.protocols": "TLSv1.2"}'), []);
  assert.deepEqual(hits('config/en.json', '{"ssl_protocols": "TLSv1.2"}'), []);
  assert.deepEqual(hits('config/app.json', '{"ssl_protocols": "TLSv1.2"}'), ['1 tls-classic ' + C]);
});

test('a key in every spelling: snake, kebab, camel and Pascal case, a side prefix, --flag, and after ? & ( or =>', () => {
  for (const k of ['ssl_protocols', 'ssl-protocols', 'sslProtocols', 'SslProtocols', 'SSL_PROTOCOLS', 'client_ssl_protocols', 'server-ssl-protocols', 'peer_ssl_protocols', 'KC_HTTPS_PROTOCOLS'])
    assert.deepEqual(hits('a.yaml', k + ': TLSv1.3'), ['1 tls-classic ' + C], k);
  for (const k of ['my_ssl_protocols', 'ssl__protocols', 'sslprotocolsx', 'ssl protocols'])
    assert.deepEqual(hits('a.yaml', k + ': TLSv1.3'), [], k);
  assert.deepEqual(hits('kubelet.yaml', 'tlsCipherSuites:\n  - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\nTLSMinVersion: VersionTLS12\ntls-min-version: VersionTLS13'), ['1 tls-classic ' + C, '3 tls-classic ' + C, '4 tls-classic ' + C]);
  // a --flag inside a quoted list of arguments; a key after ? & ; in a URL; Lighttpd's ("Key" => "value")
  assert.deepEqual(hits('etcd.yaml', 'command: ["etcd", "--peer-cert-file=/etc/etcd/peer.crt", "--cipher-suites=TLS_AES_128_GCM_SHA256"]'), ['1 tls-classic ' + C, '1 x509-classic ' + ID]);
  assert.deepEqual(hits('broker.xml', '<acceptor name="a">tcp://0.0.0.0:61617?sslEnabled=true;keyStorePath=certs/broker.ks;enabledProtocols=TLSv1.2</acceptor>'), ['1 tls-classic ' + C, '1 x509-classic ' + ID]);
  assert.deepEqual(hits('lighttpd.conf', 'ssl.openssl.ssl-conf-cmd = ("MinProtocol" => "TLSv1.2")'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('lighttpd.conf', 'ssl.openssl.ssl-conf-cmd = ("MinProtocol" => "TLSv1.3", "Groups" => "X25519MLKEM768:X25519")'), ['1 tls-pq-hybrid ' + C], 'groups named: a version pin beside them is not a classic-only configuration');
  assert.ok(vias('a.conf', 'ssl_ecdh_curve X25519;').includes('TLS groups ssl_ecdh_curve'), 'the via names the key as written');
  assert.ok(vias('a.conf', 'SSLOpenSSLConfCmd   Curves X25519').includes('TLS groups sslopensslconfcmd curves'));
});

test('a value on the lines below its key: a block map or list, never a sibling at the same depth', () => {
  const envoy = lines('tls_certificates:', '  - certificate_chain:', '      filename: /etc/envoy/chain.pem', '    private_key:', '      filename: tls/key.pem');
  assert.deepEqual(hits('envoy.yaml', envoy), ['2 tls-classic ' + C, '2 x509-classic ' + ID, '4 private-key-file ' + C, '4 tls-classic ' + C]);
  assert.deepEqual(hits('a.yaml', 'certificate:\nca_path: /etc/ca/bundle.crt'), [], 'a sibling is not the value');
  assert.deepEqual(hits('a.yaml', 'ssl_ciphers: >\n  ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA\nnext: 1'), ['1 rc4 ' + C, '1 tls-classic ' + C]);
});

test('a setting under a UI, help, example or ban-list block is a label; so is a value that reads as a sentence', () => {
  assert.deepEqual(hits('a.yaml', 'ui:\n  ciphers: ECDHE-RSA-AES256-GCM-SHA384\n  algorithm: RS256'), []);
  assert.deepEqual(hits('a.yaml', 'policy:\n  banned:\n    ssl_protocols: [SSLv3, TLSv1]\n  deprecated:\n    - cipher: rc4'), []);
  assert.deepEqual(hits('a.json', '{"examples": {"jwt": {"alg": "RS256"}}}'), []);
  assert.deepEqual(hits('a.json', '{\n  "help": {\n    "ssl_protocols": "TLSv1.2"\n  }\n}'), []);
  // a closed block beside it is not its owner, however deeply it nests
  assert.deepEqual(hits('a.json', '{"ui": {"a": {"b": {"c": {}}}}, "tls": {"ssl_protocols": "TLSv1.2"}}'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('a.yaml', 'tips: {help: x, list: [1, 2]}\nssl_protocols: TLSv1.2'), ['2 tls-classic ' + C]);
  assert.deepEqual(hits('a.yaml', 'description: |\n  Our tokens:\n  algorithm: RS256\nnotes:\n  cipher: aes-128-cbc'), [], 'lines of a description block, a notes block');
  for (const v of ['ssl_protocols: "TLSv1.2 and TLSv1.3"', 'ciphers: "HIGH or MEDIUM"', 'tls_version: "TLS version"', 'protocols: "only TLSv1.3"', 'ciphers: "e.g. ECDHE-RSA-AES128-GCM-SHA256"'])
    assert.deepEqual(hits('a.yaml', v), [], v);
});

test('protocols taken away, and SSH key files: what each says, and nothing more', () => {
  assert.deepEqual(hits('security.properties', 'jdk.tls.disabledAlgorithms=SSLv3, RC4, 3DES_EDE_CBC, DES40_CBC'), ['1 tls-classic ' + C], 'a disabled cipher is not offered');
  assert.deepEqual(hits('mongod.yaml', 'net:\n  tls:\n    disabledProtocols: TLS1_0,TLS1_1'), ['3 tls-classic ' + C]);
  assert.deepEqual(hits('a.yaml', 'excludeProtocols: [none]'), []);
  // an SSH key by its file name: the key it holds and, inside the repository, a private key file; never a TLS endpoint
  assert.deepEqual(hits('group_vars/all.yml', 'ansible_ssh_private_key_file: keys/id_ed25519'), ['1 private-key-file ' + C, '1 ssh-ed25519 ' + ID]);
  assert.deepEqual(hits('main.tf', 'resource "null_resource" "p" {\n  connection {\n    private_key = file("~/.ssh/id_rsa")\n  }\n}'), ['3 ssh-rsa ' + ID]);
  assert.deepEqual(hits('a.yaml', 'ssh_key_file: deploy/id_ecdsa.pub'), ['1 ssh-ecdsa ' + ID], 'a public key is not a private key file');
});

test('algorithms by name: JWS and JWE, password hashes, hashes (an HMAC under a one-time password), HMACs, signatures, ciphers', () => {
  const jwe = lines('jwe:', '  alg: RSA-OAEP-256', '  enc: A256GCM', 'kw:', '  alg: ECDH-ES+A128KW', 'pw:', '  alg: PBES2-HS256+A128KW', 'old:', '  alg: RSA1_5', 'btc:', '  alg: ES256K');
  assert.deepEqual(hits('jose.yaml', jwe), ['2 rsa-oaep ' + C, '3 aes-256 ' + C, '5 aes-128 ' + C, '5 ecdh ' + C, '7 aes-128 ' + C, '7 pbkdf2-sha256 ' + C, '9 rsa-pkcs1 ' + C, '11 jwt-es ' + ID]);
  const named = lines('hashers:', '  algorithm: argon2id', 'oidc:', '  password_hash_algorithm: PBKDF2_SHA256', 'mfa:', '  totp:', '    algorithm: SHA1', 'files:', '  checksum_algorithm: sha256',
    '  digest_algorithm: SHA-1', 'webhook:', '  signature_algorithm: HmacSHA256', 'saml:', '  signature_algorithm: SHA256withRSA', 'vault:', '  cipher: aes-256-gcm', '  cipher_algorithm: des-ede3-cbc', 'legacy:', '  cipher: xchacha20-poly1305',
    'kc:', '  algorithm: pbkdf2', '  hash: bcrypt');
  assert.deepEqual(hits('auth.yaml', named), ['2 argon2 ' + C, '4 pbkdf2-sha256 ' + C, '7 hmac-sha1 ' + I, '9 sha-256 ' + I, '10 sha1 ' + I, '12 hmac-sha256 ' + I, '14 rsa-pkcs1 ' + ID, '16 aes-256 ' + C, '17 3des ' + C, '19 chacha20-poly1305 ' + C, '21 pbkdf2-sha1 ' + C]);
  // a one-time password named by the key's own prefix; a password hash under a one-time password stays what it is
  assert.deepEqual(hits('app.properties', 'totp.algorithm=SHA256\nmfa.algorithm=bcrypt'), ['1 hmac-sha256 ' + I, '2 bcrypt ' + C]);
  // a Keycloak password policy names its hash
  assert.deepEqual(hits('realm.json', '{"passwordPolicy": "length(12) and hashAlgorithm(pbkdf2-sha256)",\n "other": "hashAlgorithm( pbkdf2 )", "x": "hashAlgorithm(custom)"}'), ['1 pbkdf2-sha256 ' + C, '2 pbkdf2-sha1 ' + C]);
  // a list or a block names choices, not the one in use; an unknown word, or a word that only starts like a cipher, is nothing
  for (const v of ['algorithms: [md5, sha1]', 'algorithm:\n  - md5', 'algorithm: lz4', 'cipher: describe-me', 'cipher: aesthetic', 'enc: utf8', 'alg: none'])
    assert.deepEqual(hits('a.yaml', v), [], v);
  // a key algorithm: by a key-ish setting name anywhere, or a generic one under a key, certificate or signing block
  const keys = lines('signing:', '  algorithm: ecdsa', '  curve: P-384', 'certs:', '  key:', '    algorithm: rsa', '    bits: 3072', 'key_alg: Ed25519', 'app:', '  algorithm: ecdsa', 'encryption_algorithm: RSAES_OAEP_SHA_256');
  assert.deepEqual(hits('keys.yaml', keys), ['2 p-384 ' + ID, '6 rsa ' + ID, '8 ed25519 ' + ID, '11 rsa-oaep ' + C]);
  assert.deepEqual(hits('a.yaml', 'key_type: AES\nkey_type: oct'), ['1 aes-unknown ' + C, '2 aes-unknown ' + C]);
});

test('more password settings and connection strings: PostgreSQL in containers, URL and connection-string TLS', () => {
  assert.deepEqual(hits('docker-compose.yml', 'services:\n  db:\n    environment:\n      POSTGRES_HOST_AUTH_METHOD: md5\n      POSTGRES_INITDB_ARGS: "--auth-host=scram-sha-256 --auth-local=trust"'), ['4 md5 ' + C, '5 pbkdf2-sha256 ' + C]);
  assert.deepEqual(hits('appsettings.json', '{"ConnectionStrings": {"Db": "Server=tcp:db,1433;Database=app;Encrypt=True;"}}'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('application.properties', 'spring.datasource.url=jdbc:mysql://db/app?useSSL=true&requireSSL=true\nmongo.uri=mongodb://m/app?tls=true\nother.url=jdbc:mysql://db/app?useSSL=false'), ['1 tls-classic ' + C, '2 tls-classic ' + C]);
  assert.deepEqual(hits('a.ini', ';encrypt=true\nnote = x;Encrypt=no'), []);
});

test('RabbitMQ ssl_options, Node TLS flags, Go GODEBUG switches, GnuPG preferences, gossip encryption keys', () => {
  const rmq = lines('listeners.ssl.default = 5671', 'ssl_options.cacertfile = /etc/rabbitmq/ca.pem', 'ssl_options.keyfile = certs/server_key.pem', 'ssl_options.fail_if_no_peer_cert = true',
    'ssl_options.versions.1 = tlsv1.2', 'ssl_options.ciphers.1 = ECDHE-RSA-RC4-SHA', 'management.ssl.versions.2 = tlsv1.3', 'ssl_options.versions.3 = none');
  assert.deepEqual(hits('rabbitmq.conf', rmq), ['1 tls-classic ' + C, '2 tls-classic ' + C, '2 x509-classic ' + ID, '3 private-key-file ' + C, '3 tls-classic ' + C, '4 x509-classic ' + ID, '5 tls-classic ' + C, '6 rc4 ' + C, '6 tls-classic ' + C, '7 tls-classic ' + C]);
  assert.deepEqual(hits('compose.yaml', 'environment:\n  NODE_OPTIONS: "--tls-min-v1.2 --max-old-space-size=4096"\n  OTHER: "--tls-min-v1.4"'), ['2 tls-classic ' + C]);
  assert.deepEqual(hits('compose.yaml', 'environment:\n  - GODEBUG=tlsmlkem=0,x509sha1=1,http2client=0\n  - GODEBUG=tlskyber=1,tlsrsakex=1,tls3des=1'),
    ['2 sha1 ' + I, '2 tls-classic ' + C, '3 3des ' + C, '3 rsa ' + ID, '3 tls-pq-hybrid ' + C]);
  const gpg = lines('personal-cipher-preferences AES256 AES192 AES', 'personal-digest-preferences SHA512 SHA1', 'default-new-key-algo rsa4096/cert,sign+cv25519/encr', 'keyid-format 0xlong');
  assert.deepEqual(hits('gpg.conf', gpg), ['1 aes-128 ' + C, '1 aes-192 ' + C, '1 aes-256 ' + C, '1 pgp ' + ID, '2 pgp ' + ID, '2 sha-512 ' + I, '2 sha1 ' + I, '3 pgp ' + ID, '3 rsa ' + ID, '3 x25519 ' + C]);
  assert.deepEqual(hits('other.conf', gpg), [], 'GnuPG preferences only in gpg.conf');
  const k = (n) => btoa('k'.repeat(n));
  assert.deepEqual(hits('consul.hcl', 'encrypt = "' + k(32) + '"'), ['1 aes-256 ' + C]);
  assert.deepEqual(hits('consul.json', '{\n  "encrypt": "' + k(16) + '"\n}'), ['2 aes-128 ' + C]);
  assert.deepEqual(hits('nomad.hcl', 'encrypt = "' + k(24) + '"'), ['1 aes-192 ' + C]);
  assert.deepEqual(hits('a.hcl', 'encrypt = "true"\nencrypt = "not a key at all, a sentence"'), []);
});

test('password hashes written into configuration: bcrypt, md5-crypt and apr1, sha-crypt, argon2, LDAP, Django', () => {
  const b = '$2y$10$' + 'a'.repeat(53), md5c = '$1$saltsalt$' + 'b'.repeat(22), apr = '$apr1$H6uskkkW$' + 'c'.repeat(22), s5 = '$5$rounds=5000$salt$' + 'd'.repeat(43), s6 = '$6$salt$' + 'e'.repeat(86);
  const yml = lines('users:', '  - "admin:' + b + '"', '  - "ops:' + apr + '"', 'root_password: "' + s6 + '"', 'old: ' + md5c, 'svc: ' + s5, 'argon: "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaA"', 'compose: "user:$$apr1$$H6uskkkW$$' + 'c'.repeat(22) + '"');
  assert.deepEqual(hits('traefik.yml', yml), ['2 bcrypt ' + C, '3 md5 ' + C, '4 sha-512 ' + C, '5 md5 ' + C, '6 sha-256 ' + C, '7 argon2 ' + C, '8 md5 ' + C]);
  // not a hash: the wrong length for bcrypt, a cost that is not two digits, a shell field reference, a hash too short
  for (const v of ['x: "$2b$12$' + 'a'.repeat(40) + '"', 'x: "$2b$5$' + 'a'.repeat(53) + '"', "cmd: \"awk '{print $1$2}'\"", 'x: $1$salt$' + 'b'.repeat(21), 'x: a$2y$10$' + 'a'.repeat(53)])
    assert.deepEqual(hits('a.yaml', v), [], v);
  assert.deepEqual(hits('ldap.yaml', 'a: "{SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="\nb: "{sha512}' + 'Q'.repeat(30) + '"\nc: "{MD5}' + 'f'.repeat(32) + '"\nd: "{SHA}abc"'), ['1 sha1 ' + C, '2 sha-512 ' + C, '3 md5 ' + C]);
  const dj = '[{"fields": {"password": "pbkdf2_sha256$600000$s4lt$' + 'Zm9v'.repeat(8) + '="}}, {"fields": {"password": "pbkdf2_sha1$10000$salt$' + 'Zm9v'.repeat(8) + '"}},\n {"p": "sha1$ab$' + 'a'.repeat(40) + '", "q": "md5$$' + 'b'.repeat(32) + '"}]';
  assert.deepEqual(hits('fixtures.json', dj), ['1 pbkdf2-sha1 ' + C, '1 pbkdf2-sha256 ' + C, '2 md5 ' + C, '2 sha1 ' + C]);
});

test('JSON Web Keys in configuration: the key type and curve, what it is for, and a private key when it carries d', () => {
  const n = 'A'.repeat(40);
  assert.deepEqual(hits('jwk.json', '{"kty":"RSA","n":"' + n + '","e":"AQAB"}'), ['1 rsa ' + ID], 'an object at the start of the file');
  const set = lines('{"keys": [', '  {"kty": "RSA", "use": "enc", "n": "' + n + '", "e": "AQAB"},', '  {"kty": "EC", "crv": "P-256", "x": "' + n + '", "y": "' + n + '"},', '  {"kty": "OKP", "crv": "Ed25519", "x": "' + n + '", "d": "' + n + '"},',
    '  {"kty": "OKP", "crv": "X25519", "x": "' + n + '"},', '  {"kty": "EC", "crv": "secp256k1", "x": "' + n + '"},', '  {"kty": "RSA", "n": "short"},', '  {"kty": "EC", "crv": "P-256"},', '  {"kty": "EC", "crv": "brainpoolP256r1", "x": "' + n + '"},', '  {"kty": "oct", "k": "' + n + '"}', ']}');
  assert.deepEqual(hits('jwks.json', set), ['2 rsa ' + C, '3 p-256 ' + ID, '4 ed25519 ' + ID, '4 private-key-file ' + C, '5 x25519 ' + C, '6 secp256k1 ' + ID]);
  assert.deepEqual(hits('jwk.json', '{"kty": "RSA", "n": "' + n + '"'), ['1 rsa ' + ID], 'an object the file never closes');
  assert.deepEqual(hits('schema.json', '{"properties": {"kty": {"enum": ["RSA", "EC"]}}}'), [], 'a schema names key types; it holds no key');
});

test('more resources: a Kubernetes TLS secret in HCL, ACME key sizes, encryption at rest and in transit, service account, CloudFront and IoT keys', () => {
  const tf = lines(
    'resource "kubernetes_secret" "tls" {', '  type = "kubernetes.io/tls"', '}',
    'resource "acme_certificate" "c" {', '  key_type = "4096"', '}',
    'resource "aws_elasticache_replication_group" "r" {', '  transit_encryption_enabled = true', '  at_rest_encryption_enabled = true', '}',
    'resource "google_service_account_key" "k" {', '  service_account_id = "sa"', '}',
    'resource "google_service_account_key" "e" {', '  key_algorithm = "KEY_ALG_RSA_1024"', '}',
    'resource "aws_cloudfront_public_key" "p" {', '  encoded_key = file("public_key.pem")', '}',
    'resource "aws_iot_certificate" "d" {', '  active = true', '}',
    'resource "gcp_thing" "x" {', '  transit_encryption_enabled = true', '}');
  assert.deepEqual(hits('main.tf', tf), ['2 x509-classic ' + ID, '4 x509-classic ' + ID, '5 rsa ' + ID, '8 tls-classic ' + C, '9 aes-256 ' + C, '11 rsa ' + ID, '15 rsa ' + ID, '17 rsa ' + ID, '20 x509-classic ' + ID]);
  const cfn = lines('Resources:', '  Db:', '    Type: AWS::RDS::DBInstance', '    Properties:', '      StorageEncrypted: true', '  Vol:', '    Type: AWS::EC2::Volume', '    Properties:', '      Encrypted: "true"', '  Cert:', '    Type: AWS::IoT::Certificate');
  assert.deepEqual(hits('stack.yaml', cfn), ['5 aes-256 ' + C, '9 aes-256 ' + C, '11 x509-classic ' + ID]);
  assert.deepEqual(hits('app.yaml', 'disk:\n  Encrypted: true'), [], 'not a CloudFormation template');
});

test('more manifests: setup.cfg, pub, Hex, and the single-purpose libraries added to the table', () => {
  const cfg = lines('[metadata]', 'name = bcrypt-tools', '[options]', 'packages =', '    rsa', 'install_requires =', '    requests>=2', '    bcrypt>=4.0', '    PyNaCl', '[options.extras_require]', 'fast =', '    blake3', '[flake8]', 'select =', '    md5');
  assert.deepEqual(hits('setup.cfg', cfg), ['8 bcrypt ' + C, '12 blake3 ' + I]);
  assert.deepEqual(hits('tox.ini', 'install_requires =\n    bcrypt'), [], 'only in setup.cfg');
  assert.deepEqual(hits('pubspec.yaml', lines('name: wallet', 'dependencies:', '  flutter:', '    sdk: flutter', '  bcrypt: ^1.1.3', '  pointycastle: ^3.7.0', 'dev_dependencies:', '  ed25519_edwards: ^0.3.1', 'flutter:', '  bcrypt: label')), ['5 bcrypt ' + C, '8 ed25519 ' + ID]);
  assert.deepEqual(hits('values.yaml', 'dependencies:\n  bcrypt: ^1.1.3'), [], 'only in pubspec.yaml');
  assert.deepEqual(hits('mix.exs', lines('defp deps do', '  [', '    {:phoenix, "~> 1.7"},', '    {:bcrypt_elixir, "~> 3.0"},', '    {:argon2_elixir, "~> 4.0", only: :prod}', '  ]', 'end')), ['4 bcrypt ' + C, '5 argon2 ' + C]);
  assert.deepEqual(hits('package.json', '{"dependencies": {"elliptic": "6", "keypair": "1", "pbkdf2": "3", "curve25519-dalek": "4"}}'), ['1 ecdsa ' + ID, '1 pbkdf2-sha1 ' + C, '1 rsa ' + ID, '1 x25519 ' + C]);
  assert.deepEqual(hits('go.mod', 'require (\n\tgithub.com/ProtonMail/go-crypto v1.1.0\n\tgithub.com/herumi/bls-eth-go-binary v1.3.0\n)'), ['2 pgp ' + ID, '3 bls12-381 ' + ID]);
});

// keys are made when the test runs: no key material is kept in the repository
const spki = (type, opts) => generateKeyPairSync(type, opts).publicKey.export({ type: 'spki', format: 'pem' });
const pkcs8 = (type, opts, enc) => generateKeyPairSync(type, opts).privateKey.export({ type: 'pkcs8', format: 'pem', ...enc });
const block = (label, bytes) => '-----BEGIN ' + label + '-----\n' + btoa(bytes) + '\n-----END ' + label + '-----\n';

test('key material written out: a PEM block read by the algorithm its DER bytes name', () => {
  const cases = [
    [spki('rsa', { modulusLength: 1024 }), '1 rsa ' + ID], [spki('rsa-pss', { modulusLength: 1024 }), '1 rsa-pss ' + ID],
    [spki('ec', { namedCurve: 'prime256v1' }), '1 p-256 ' + ID], [spki('ec', { namedCurve: 'secp384r1' }), '1 p-384 ' + ID],
    [spki('ec', { namedCurve: 'secp521r1' }), '1 p-521 ' + ID], [spki('ec', { namedCurve: 'secp256k1' }), '1 secp256k1 ' + ID],
    [spki('ed25519'), '1 ed25519 ' + ID], [spki('x25519'), '1 x25519 ' + C], [spki('ed448'), '1 ed448 ' + ID], [spki('x448'), '1 x448 ' + C],
    [spki('dsa', { modulusLength: 1024, divisorLength: 160 }), '1 dsa ' + ID],
    [spki('ml-dsa-44'), '1 ml-dsa ' + ID], [spki('ml-kem-768'), '1 ml-kem ' + C], [spki('slh-dsa-sha2-128s'), '1 slh-dsa ' + ID],
    [pkcs8('ed25519'), '1 ed25519 ' + ID], [pkcs8('rsa', { modulusLength: 1024 }), '1 rsa ' + ID],
    [generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).privateKey.export({ type: 'sec1', format: 'pem' }), '1 p-384 ' + ID],
    [generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ type: 'pkcs1', format: 'pem' }), '1 rsa ' + ID],
  ];
  for (const [pem, want] of cases) assert.deepEqual(hits('keys/k.pem', pem), [want], pem.split('\n')[0] + ' ' + want);
  // an encrypted private key names how it is locked: PBKDF2 with its PRF, and the cipher
  for (const [cipher, aes] of [['aes-256-cbc', 'aes-256'], ['aes-192-cbc', 'aes-192'], ['aes-128-cbc', 'aes-128']])
    assert.deepEqual(hits('keys/k.pem', pkcs8('ed25519', {}, { cipher, passphrase: 'test only' })), ['1 ' + aes + ' ' + C, '1 pbkdf2-sha256 ' + C], cipher);
  const pbkdf2 = '\x30\x20\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c\x30\x0a\x04\x02\x00\x01\x02\x02\x08\x00', sha1prf = pbkdf2 + '\x06\x08\x2a\x86\x48\x86\xf7\x0d\x03\x07';
  assert.deepEqual(hits('k.key', block('ENCRYPTED PRIVATE KEY', sha1prf)), ['1 3des ' + C, '1 pbkdf2-sha1 ' + C], 'no PRF named: HMAC-SHA1');
  // an OpenSSH private key carries its key type, and when locked, its cipher and KDF by name
  const openssh = 'openssh-key-v1\x00\x00\x00\x00\x0aaes256-ctr\x00\x00\x00\x06bcrypt\x00\x00\x00\x18' + '\x00'.repeat(24) + '\x00\x00\x00\x01\x00\x00\x00\x33\x00\x00\x00\x0bssh-ed25519';
  assert.deepEqual(hits('id_ed25519', block('OPENSSH PRIVATE KEY', openssh)), ['1 aes-256 ' + C, '1 bcrypt ' + C, '1 ssh-ed25519 ' + ID]);
  assert.deepEqual(hits('keys/id_rsa', block('OPENSSH PRIVATE KEY', 'openssh-key-v1\x00none\x00\x00\x00\x07ssh-rsa' + '\x00'.repeat(9))), ['1 ssh-rsa ' + ID]);
  assert.deepEqual(hits('keys/id_ecdsa', block('OPENSSH PRIVATE KEY', 'openssh-key-v1\x00none\x00\x00\x00\x13ecdsa-sha2-nistp256\x00')), ['1 ssh-ecdsa ' + ID]);
  // a block written into configuration: header lines set aside, a JSON string's escaped newlines read as newlines
  const ed = spki('ed25519');
  assert.deepEqual(hits('keys/k.pem', ed.replace('-----\n', '-----\nComment: deploy key\n')), ['1 ed25519 ' + ID]);
  assert.deepEqual(hits('keys/k.pem', ed.replace('\n-----END', 'AB\n-----END')), ['1 ed25519 ' + ID], 'a stray last character does not stop the decode');
  assert.deepEqual(hits('jwt.json', '{"publicKey": "' + ed.replace(/\n/g, '\\n') + '"}'), ['1 ed25519 ' + ID]);
  assert.deepEqual(hits('cosign.yaml', 'verifyImages:\n  - key: |-\n      ' + spki('ec', { namedCurve: 'prime256v1' }).replace(/\n/g, '\n      ')), ['3 p-256 ' + ID]);
});

test('key material by its label or file name when the bytes do not say; certificate requests; encrypted-key headers', () => {
  const fake = 'MIIBfakefakefakefakefakefake';
  assert.deepEqual(hits('keys/jwt-rsa-public.pem', '-----BEGIN PUBLIC KEY-----\n' + fake + '\n-----END PUBLIC KEY-----'), ['1 rsa ' + ID]);
  assert.deepEqual(hits('keys/ec_pub.pem', '-----BEGIN PUBLIC KEY-----\n' + fake + '\n-----END PUBLIC KEY-----'), ['1 ecdsa ' + ID]);
  assert.deepEqual(hits('keys/public.pem', '-----BEGIN PUBLIC KEY-----\n' + fake + '\n-----END PUBLIC KEY-----'), ['1 unknown ' + ID], 'a key of a type not shown');
  assert.deepEqual(hits('keys/server.key', '-----BEGIN PRIVATE KEY-----\n' + fake + '\n-----END PRIVATE KEY-----'), [], 'the first rules name a private key file');
  assert.deepEqual(hits('keys/rsa-pub.pem', '-----BEGIN RSA PUBLIC KEY-----\n' + fake + '\n-----END RSA PUBLIC KEY-----'), ['1 rsa ' + ID]);
  assert.deepEqual(hits('dh.pem', '-----BEGIN DH PARAMETERS-----\n' + fake + '\n-----END DH PARAMETERS-----\n-----BEGIN X9.42 DH PARAMETERS-----\n' + fake + '\n-----END X9.42 DH PARAMETERS-----'), ['1 dh ' + C, '4 dh ' + C]);
  assert.deepEqual(hits('dsa.pem', '-----BEGIN DSA PARAMETERS-----\n' + fake + '\n-----END DSA PARAMETERS-----'), ['1 dsa ' + ID]);
  assert.deepEqual(hits('ec.pem', block('EC PARAMETERS', '\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07')), ['1 p-256 ' + ID]);
  assert.deepEqual(hits('req.csr', '-----BEGIN CERTIFICATE REQUEST-----\n' + fake + '\n-----END CERTIFICATE REQUEST-----'), ['1 x509-classic ' + ID]);
  assert.deepEqual(hits('req.csr', block('NEW CERTIFICATE REQUEST', '\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07')), ['1 p-256 ' + ID, '1 x509-classic ' + ID]);
  // a traditional encrypted key names its cipher in a header
  const trad = (c) => '-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: ' + c + ',0123456789ABCDEF\n\n' + fake + '\n-----END RSA PRIVATE KEY-----';
  assert.deepEqual(hits('k.key', trad('AES-256-CBC')), ['3 aes-256 ' + C]);
  assert.deepEqual(hits('k.key', trad('DES-EDE3-CBC')), ['3 3des ' + C]);
  assert.deepEqual(hits('k.key', trad('BF-CBC')), [], 'a cipher not in the vocabulary');
  // the words in a comment or a sentence are not a block
  assert.deepEqual(hits('a.yaml', 'note: "paste the BEGIN PUBLIC KEY block here"\n# -----BEGIN PUBLIC KEY-----'), []);
});

test('encrypted files and values: Ansible Vault, SOPS, Bitnami Sealed Secrets; Kubernetes certificate signing requests', () => {
  const vault = ['1 aes-256 ' + C, '1 hmac-sha256 ' + I, '1 pbkdf2-sha256 ' + C];
  assert.deepEqual(hits('group_vars/all/vault.yml', '$ANSIBLE_VAULT;1.1;AES256\n61626364656667686970'), vault);
  assert.deepEqual(hits('host_vars/db.yml', 'db_user: app\ndb_password: !vault |\n  $ANSIBLE_VAULT;1.2;AES256;prod\n  30366531'), vault.map((h) => h.replace(/^1/, '3')));
  assert.deepEqual(hits('secrets.enc.yaml', 'password: ENC[AES256_GCM,data:abc=,iv:x=,tag:y=,type:str]\nsops:\n  version: 3.9.0'), ['1 aes-256 ' + C]);
  assert.deepEqual(hits('notes.yaml', 'how: "run ansible-vault encrypt (AES256)"'), []);
  assert.deepEqual(hits('sealed.yaml', 'apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nspec:\n  encryptedData:\n    password: AgBy8hCF'), ['2 aes-256 ' + C, '2 rsa-oaep ' + C]);
  assert.deepEqual(hits('other.yaml', 'apiVersion: example.io/v1\nkind: SealedSecret'), []);
  assert.deepEqual(hits('csr.yaml', 'apiVersion: certificates.k8s.io/v1\nkind: CertificateSigningRequest\nspec:\n  signerName: kubernetes.io/kube-apiserver-client'), ['2 x509-classic ' + ID]);
  assert.deepEqual(hits('csr.yaml', 'apiVersion: example.io/v1\nkind: CertificateSigningRequest'), []);
});

// ── round 3: settings by the tail of their name, templates, lockfiles, .NET and Java settings, XML Signature, SAML ──
const H64 = 'a1b2c3d4e5f60718'.repeat(4), H40 = '0123456789abcdef0123456789abcdef01234567', H128 = H64 + H64;

test('settings templates: .env.example and its siblings are read as settings, by the tail of each key', () => {
  const env = lines(
    '# copy to .env; we moved off RS256 and SHA1 in 2024',
    'JWT_ALGORITHM=RS256',                                  // 2
    'OIDC_ID_TOKEN_SIGNING_ALG=ES384',                      // 3
    'TOKEN_ALG="HS512"',                                    // 4
    'PASSWORD_HASHER=argon2id',                             // 5
    'HASH_ALGORITHM=sha1',                                  // 6
    'WEBHOOK_SIGNATURE_ALGORITHM=sha256',                   // 7 an HMAC: a webhook signs with a shared key
    'SESSION_CIPHER=aes-128-cbc',                           // 8
    'FIELD_ENCRYPTION_ALGORITHM=AES-256-GCM',               // 9
    'LEGACY_EXPORT_CIPHER=DESede/CBC/PKCS5Padding',         // 10
    'SIGNING_KEY_TYPE=EC',                                  // 11
    'SIGNING_KEY_CURVE=P-384',
    'JWT_PRIVATE_KEY_PATH=./keys/jwt-private.pem',          // 13
    'JWT_PUBLIC_KEY_PATH=./keys/jwt-public.pem',            // 14 a public key is no private key file
    'SAML_SP_PRIVATE_KEY_FILE=config/saml/sp.key',          // 15
    'TLS_KEY_PATH=/etc/ssl/private/server.key',             // 16 outside the repository
    'TOTP_ALGORITHM=SHA1',                                  // 17
    'BCRYPT_ROUNDS=12',                                     // 18
    'NGINX_SSL_PROTOCOLS=TLSv1.2',                          // 19 a settings template pins TLS by any prefix
    'SIGNING_CERT_PATH=certs/signing.crt',                  // 20 a certificate, and no TLS endpoint from its name
    'JWT_ALGORITHM=',
    'HASH_ALGORITHM=<choose one>',
    'BANNED_HASH_ALGORITHMS=md5,sha1',
    'UI_DEFAULT_ALGORITHM_LABEL="RSA-2048 (legacy)"',
    'HELP_JWT_ALGORITHM=RS256',
    'EXAMPLE_PRIVATE_KEY_PATH=./keys/example.pem');
  assert.deepEqual(hits('.env.example', env), ['2 jwt-rs ' + ID, '3 jwt-es ' + ID, '4 jwt-hs ' + ID, '5 argon2 ' + C, '6 sha1 ' + I, '7 hmac-sha256 ' + I, '8 aes-128 ' + C,
    '9 aes-256 ' + C, '10 3des ' + C, '11 p-384 ' + ID, '13 private-key-file ' + C, '15 private-key-file ' + C, '16 tls-classic ' + C, '17 hmac-sha1 ' + I, '18 bcrypt ' + C, '19 tls-classic ' + C, '20 x509-classic ' + ID]);
  for (const p of ['.env.sample', '.env.template', 'deploy/.env.dist']) assert.deepEqual(hits(p, 'JWT_ALG=PS256'), ['1 jwt-ps ' + ID], p);
  assert.deepEqual(hits('.env', 'JWT_ALG=PS256'), [], 'a .env file is never read');
  // outside a settings template a TLS pin is read only by its own name or a known side or server prefix
  assert.deepEqual(hits('vars.yml', 'MYAPP_SSL_PROTOCOLS: TLSv1.2\nnginx_ssl_protocols: TLSv1.2\nsmtpd_tls_ciphers: HIGH'), ['2 tls-classic ' + C, '3 tls-classic ' + C]);
  // a group list is read by any prefix: every word must be a group, so the value proves it
  assert.deepEqual(hits('vars.yml', 'APP_ECDH_CURVE: X25519:P-256\nAPP_TLS_GROUPS: [X25519MLKEM768, X25519]'), ['1 tls-classic ' + C, '2 tls-pq-hybrid ' + C]);
  // the same keys in other settings files, in every spelling
  assert.deepEqual(hits('config.toml', '[auth]\ntoken_signing_alg = "EdDSA"\npassword_hash_algorithm = "scrypt"'), ['2 jwt-eddsa ' + ID, '3 scrypt ' + C]);
  assert.deepEqual(hits('app.properties', 'app.jwt.signing-alg=PS384\napp.crypto.cipher=AES/GCM/NoPadding\napp.ui.label.algorithm=RS256\ndocs.jwt.signing-alg=RS256'), ['1 jwt-ps ' + ID, '2 aes-unknown ' + C]);
  assert.deepEqual(hits('settings.json', '{\n  "OidcSigningAlg": "ES512",\n  "CertAlgorithm": "RSA",\n  "SortAlgorithm": "RSA"\n}'), ['2 jwt-es ' + ID, '3 rsa ' + ID]);
  // a Kubernetes env entry and a compose environment list
  assert.deepEqual(hits('deploy.yaml', 'env:\n  - name: JWT_SIGNING_ALG\n    value: "ES256"\n  - name: LOG_LEVEL\n    value: info'), ['2 jwt-es ' + ID]);
  assert.deepEqual(hits('compose.yaml', 'environment:\n  - OIDC_TOKEN_SIGNING_ALG=PS256\n  - SESSION_CIPHER=aes-192-gcm'), ['2 jwt-ps ' + ID, '3 aes-192 ' + C]);
});

test('by the tail of a name: what a value must prove, the words that silence a key, and SSH key types', () => {
  // a key, certificate or store setting must name such a file; a public key is never a private key file
  assert.deepEqual(hits('a.yaml', 'MYAPP_CERT_PATH: docs/how-to.md\nMYAPP_KEY_PATH: keys/signing\nMYAPP_STORE_PATH: build/out.txt'), []);
  assert.deepEqual(hits('a.yaml', 'MYAPP_CERT_PATH: certs/app.crt\nMYAPP_KEY_PATH: keys/signing.pem\nMYAPP_PFX_PATH: certs/app.p12'),
    ['1 x509-classic ' + ID, '2 private-key-file ' + C, '3 private-key-file ' + C, '3 x509-classic ' + ID]);
  assert.deepEqual(hits('a.yaml', 'SIGNING_PUBLIC_KEY_PATH: keys/pub.pem\nPUB_KEY_LOCATION: keys/pub.pem\nWEAK_KEY_PATH: keys/old.pem'), []);
  // a TLS key named by its setting keeps the TLS endpoint; other keys do not make one
  assert.deepEqual(hits('a.yaml', 'MYAPP_TLS_KEY_PATH: certs/tls.key\nMYAPP_SIGNING_KEY_PATH: keys/sign.key'), ['1 private-key-file ' + C, '1 tls-classic ' + C, '2 private-key-file ' + C]);
  // an SSH key type is the SSH rules' to read, a key file beside it is still a key file
  assert.deepEqual(hits('a.yaml', 'deploy_ssh_key_type: ed25519\ndeploy_ssh_private_key_path: ./keys/id_ed25519'), ['2 private-key-file ' + C, '2 ssh-ed25519 ' + ID]);
  assert.deepEqual(hits('.env.example', 'DEPLOY_SSH_KEY_TYPE=ed25519'), ['1 ed25519 ' + ID]);
  // the tail that is known decides: a known setting of another kind is not read as a shorter one
  assert.deepEqual(hits('a.yaml', 'MYMAIL_SSL_CIPHER: ECDHE-RSA-AES128-GCM-SHA256\nMYMAIL_USE_TLS: true'), []);
  // (a server or service the setting names is a known prefix, and its TLS settings are read whole)
  assert.deepEqual(hits('a.yaml', 'MAIL_SSL_CIPHER: ECDHE-RSA-AES128-GCM-SHA256\nMAIL_USE_TLS: true'), ['1 tls-classic ' + C, '2 tls-classic ' + C]);
  // a key with no words, and keys that only end like a setting
  assert.deepEqual(hits('a.yaml', '_: RS256\nsignal: RS256\nprincipal: RS256'), []);
  // a block value that defines a schema property, or is a map where a map is no value
  assert.deepEqual(hits('openapi.yaml', 'properties:\n  keyPath:\n    type: string\n    example: certs/server.key\n  algorithm:\n    name: RS256'), []);
  assert.deepEqual(hits('schema.json', '{"jwt_algorithm": { "enum": ["RS256"] }, "hash_algorithm": {\n  "default": "sha256"\n}}'), []);
  assert.deepEqual(hits('a.yaml', 'algorithm:\n  name: RS256'), [], 'a map under an algorithm is not its value');
  assert.deepEqual(hits('a.yaml', 'client_auth:\n  ca_files:\n    - /certs/ca.crt'), ['1 x509-classic ' + ID, '2 tls-classic ' + C, '2 x509-classic ' + ID], 'a map is the value of a client certificate setting');
});

test('templates: a value a template fills in gives nothing, unless a literal default sits beside it', () => {
  const j2 = lines(
    'server {',
    '    listen 443 ssl;',
    '    ssl_certificate     {{ tls_cert_path }};',                                         // 3 nothing: not resolved
    "    ssl_protocols       {{ nginx_ssl_protocols | default('TLSv1.2 TLSv1.3') }};",     // 4 the default
    '    ssl_ciphers         {{ nginx_ssl_ciphers }};',                                     // 5 nothing
    '    ssl_trusted_certificate {{ playbook_dir }}/files/ca.pem;',                         // 6 inside the repository
    '    ssl_certificate_key {{ playbook_dir }}/files/site.key;',                           // 7
    '}');
  assert.deepEqual(hits('roles/web/templates/nginx.conf.j2', j2), ['2 tls-classic ' + C, '4 tls-classic ' + C, '6 tls-classic ' + C, '6 x509-classic ' + ID, '7 private-key-file ' + C, '7 tls-classic ' + C]);
  // a hybrid offered by the default: one post-quantum entry, and the pins beside it say nothing more
  assert.deepEqual(hits('nginx.conf.j2', "listen 443 ssl;\nssl_ecdh_curve {{ curves | default('X25519MLKEM768:X25519') }};\nssl_protocols {{ protos | d(\"TLSv1.3\") }};"), ['2 tls-pq-hybrid ' + C]);
  const helm = lines(
    'tls:',
    '  minVersion: {{ .Values.tls.minVersion | default "VersionTLS12" }}',      // 2
    '  cipherSuites: {{ .Values.tls.ciphers }}',                                // 3 nothing
    'secret:',
    '  tls.crt: {{ .Files.Get "certs/tls.crt" | b64enc }}',                    // 5 a file of the chart: inside the repository
    '  tls.key: {{ .Files.Get "certs/tls.key" | b64enc }}',                    // 6
    'jwt:',
    '  algorithm: "{{ .Values.jwt.alg }}"',                                     // 8 nothing
    '  signingAlgorithm: ${JWT_ALG:-ES256}',                                    // 9 the shell default
    '  keyAlgorithm: ${KEY_ALG-Ed25519}',                                       // 10
    '  ciphers: <%= ENV.fetch("CIPHERS", "ECDHE-RSA-AES128-GCM-SHA256") %>',   // 11
    '  minProto: <%= ENV["MIN"] || "TLSv1.2" %>',
    '  digest: {% if fips %}sha256{% endif %}');                                // 13 the literal a block keeps
  assert.deepEqual(hits('chart/values.yaml.tpl', helm), ['2 tls-classic ' + C, '5 tls-classic ' + C, '5 x509-classic ' + ID, '6 private-key-file ' + C, '6 tls-classic ' + C, '9 jwt-es ' + ID, '10 ed25519 ' + ID, '11 tls-classic ' + C, '13 sha-256 ' + I]);
  assert.deepEqual(hits('application.yml', 'server:\n  ssl:\n    enabled-protocols: ${TLS_PROTOCOLS:TLSv1.3}\n    ciphers: ${TLS_CIPHERS}\n    key-store: ${KEYSTORE:classpath:server.p12}'),
    ['3 tls-classic ' + C, '5 private-key-file ' + C, '5 tls-classic ' + C, '5 x509-classic ' + ID]);
  // a Terraform path built on the module's own folder stays in the repository; another variable does not
  assert.deepEqual(hits('main.tf', 'ssl_key_file = "${path.module}/certs/k.pem"\nssl_key_file = "${var.dir}/certs/k.pem"'), ['1 private-key-file ' + C, '1 tls-classic ' + C, '2 tls-classic ' + C]);
});

test('lockfiles and checksum files: each format by its own pins, once per file where every package carries one', () => {
  const sum = lines('github.com/google/uuid v1.6.0 h1:' + 'A'.repeat(43) + '=', 'github.com/google/uuid v1.6.0/go.mod h1:' + 'B'.repeat(43) + '=', 'golang.org/x/crypto v0.31.0 h1:' + 'C'.repeat(43) + '=');
  assert.deepEqual(hits('go.sum', sum), ['1 sha-256 ' + I]);
  assert.deepEqual(hits('vendor/go.sum', '\n' + sum), ['2 sha-256 ' + I]);
  assert.deepEqual(hits('notes.yaml', 'x: h1:' + 'A'.repeat(43) + '='), [], 'an h1 hash is go.sum\'s');
  // Nix: a flake input's narHash and rev; a fetcher's SRI, base32 or hex hash
  const flake = '{\n  "nodes": { "nixpkgs": { "locked": {\n    "narHash": "sha256-' + 'A'.repeat(43) + '=",\n    "rev": "' + H40 + '"\n  } } }\n}';
  assert.deepEqual(hits('flake.lock', flake), ['3 sha-256 ' + I, '3 sri-sha256 ' + I, '4 git-sha1 ' + I]);
  assert.deepEqual(hits('default.nix', 'src = fetchurl {\n  url = "https://example.test/x.tar.gz";\n  sha256 = "' + '0123456789abcdfghijklmnpqrsvwxyz'.repeat(2).slice(0, 52) + '";\n};\nhash = "' + H64 + '";'), ['3 sha-256 ' + I, '5 sha-256 ' + I]);
  assert.deepEqual(hits('default.nix', 'sha256 = "' + 'e'.repeat(52) + '";'), [], 'not the Nix alphabet');
  // CocoaPods, Hex, pub, Bundler, Composer, NuGet, Deno, Gradle, yarn
  assert.deepEqual(hits('ios/Podfile.lock', 'SPEC CHECKSUMS:\n  Alamofire: ' + H40 + '\n  Kingfisher: ' + H40 + '\n\nPODFILE CHECKSUM: ' + H40 + '\n\n  :commit: ' + H40), ['1 sha1 ' + I, '5 sha1 ' + I, '7 git-sha1 ' + I]);
  assert.deepEqual(hits('mix.lock', '%{\n  "plug": {:hex, :plug, "1.15.3", "' + H64 + '", [:mix], [], "hexpm", "' + H64 + '"},\n  "jose": {:hex, :jose, "1.11.6", "' + H64 + '", [:mix], [], "hexpm", "' + H64 + '"},\n  "dep": {:git, "https://github.com/x/dep.git", "' + H40 + '", []},\n}'),
    ['2 sha-256 ' + I, '4 git-sha1 ' + I]);
  assert.deepEqual(hits('pubspec.lock', 'packages:\n  collection:\n    description:\n      name: collection\n      sha256: "' + H64 + '"'), ['5 sha-256 ' + I]);
  assert.deepEqual(hits('Gemfile.lock', 'GIT\n  remote: https://github.com/x/y.git\n  revision: ' + H40 + '\n\nCHECKSUMS\n  bcrypt (3.1.20) sha256=' + H64), ['3 git-sha1 ' + I, '6 sha-256 ' + I]);
  assert.deepEqual(hits('composer.lock', '{"packages": [{\n  "source": {"type": "git", "reference": "' + H40 + '"},\n  "dist": {"reference": "' + H40 + '", "shasum": ""}\n}]}'), ['2 git-sha1 ' + I, '3 git-sha1 ' + I]);
  assert.deepEqual(hits('composer.json', '{"extra": {"reference": "' + H40 + '"}}'), [], 'a commit id in a manifest that is not a lockfile');
  assert.deepEqual(hits('poetry.lock', '[package.source]\ntype = "git"\nresolved_reference = "' + H40 + '"'), ['3 git-sha1 ' + I]);
  assert.deepEqual(hits('pnpm-lock.yaml', 'packages:\n  x:\n    resolution: {commit: ' + H40 + ', repo: https://example.test/x.git, type: git}'), ['3 git-sha1 ' + I]);
  const nuget = '{\n  "dependencies": { "net8.0": {\n    "BCrypt.Net-Next": { "type": "Direct", "contentHash": "' + 'Ab12'.repeat(21) + 'Ab==" },\n    "Other": { "contentHash": "' + 'Cd34'.repeat(21) + 'Cd==" }\n  } }\n}';
  assert.deepEqual(hits('src/App/packages.lock.json', nuget), ['3 sha-512 ' + I]);
  assert.deepEqual(hits('deno.lock', '{\n  "version": "4",\n  "jsr": { "@std/path@1.0.8": { "integrity": "' + H64 + '" } },\n  "remote": { "https://deno.land/std@0.224.0/x.ts": "' + H64 + '" }\n}'), ['3 sha-256 ' + I]);
  assert.deepEqual(hits('deno.lock', '{\n  "remote": { "https://deno.land/x.ts": "' + H64 + '" }\n}'), ['2 sha-256 ' + I]);
  assert.deepEqual(hits('config.json', '{"integrity": "' + H64 + '"}'), [], 'a bare hash in settings that are not a lockfile');
  const gradle = lines('<verification-metadata>', '  <configuration>', '    <verify-signatures>true</verify-signatures>', '    <trusted-keys>', '      <trusted-key id="6F538074CCEBF35F28AF9B066A0E33A3C0D71A3B" group="org.bouncycastle"/>',
    '    </trusted-keys>', '  </configuration>', '  <component group="g" name="n" version="1">', '    <artifact name="n-1.jar">', '      <sha256 value="' + H64 + '" origin="Generated by Gradle"/>', '      <sha1 value="' + H40 + '"/>', '      <pgp value="6F538074CCEBF35F"/>', '    </artifact>', '  </component>', '</verification-metadata>');
  assert.deepEqual(hits('gradle/verification-metadata.xml', gradle), ['3 pgp ' + ID, '5 pgp ' + ID, '10 sha-256 ' + I, '11 sha1 ' + I, '12 pgp ' + ID]);
  assert.deepEqual(hits('yarn.lock', 'ms@2.1.3:\n  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#' + H40 + '"\n  integrity sha512-AbC='), ['2 sha1 ' + I, '3 sri-sha512 ' + I]);
  assert.deepEqual(hits('other.lock', '  resolved "https://example.test/ms.tgz#' + H40 + '"'), [], 'the tarball sha1 is yarn\'s');
  // a hash beside its algorithm's name, of that algorithm's length
  assert.deepEqual(hits('conda-lock.yml', 'package:\n  - name: openssl\n    hash:\n      md5: ' + H64.slice(0, 32) + '\n      sha256: ' + H64 + '\n      sha1: ' + H64), ['4 md5 ' + I, '5 sha-256 ' + I]);
  // checksum files: by the length of the hex, BLAKE2 by its name; the BSD form names its digest
  assert.deepEqual(hits('dist/SHA256SUMS', '\n' + H64 + '  app-linux.tar.gz\n' + H64 + ' *app-darwin.tar.gz'), ['2 sha-256 ' + I]);
  assert.deepEqual(hits('sha1sums.txt', H40 + '  a.tgz'), ['1 sha1 ' + I]);
  assert.deepEqual(hits('app.jar.md5', H64.slice(0, 32)), ['1 md5 ' + I]);
  assert.deepEqual(hits('checksums.txt', H128 + '  a.tgz'), ['1 sha-512 ' + I]);
  assert.deepEqual(hits('B2SUMS', H128 + '  a.tgz'), ['1 blake2 ' + I]);
  assert.deepEqual(hits('SHA512SUMS', H64 + '0000  a.tgz'), [], 'a length no digest has');
  assert.deepEqual(hits('a.yaml', H64 + '  a.tgz'), [], 'hex at the start of a line outside a checksum file');
  assert.deepEqual(hits('CHECKSUMS', 'SHA256 (app.tar.gz) = ' + H64 + '\nSHA512 (b.tar.gz) = ' + H128), ['1 sha-256 ' + I]);
  assert.deepEqual(hits('a.yaml', 'MD5 (x) = ' + H64.slice(0, 32)), ['1 md5 ' + I]);
});

test('.NET settings: Kestrel certificates and protocols, JWT bearer algorithms, Data Protection, Identity, machineKey, WCF, IIS', () => {
  const app = lines(
    '{',
    '  "Kestrel": {',
    '    "Endpoints": {',
    '      "Https": {',
    '        "SslProtocols": [ "Tls12", "Tls13" ],',            // 5
    '        "Certificate": {',
    '          "Path": "certs/api.pfx",',                         // 7 a store: a key and its certificate
    '          "Password": "dev-only"',
    '        }',
    '      },',
    '      "Internal": {',
    '        "Certificate": { "Subject": "internal.example.test", "Store": "My" }',
    '      }',
    '    },',
    '    "Certificates": {',
    '      "Default": {',
    '        "Path": "certs/default.crt",',                       // 17
    '        "KeyPath": "certs/default.key",',                    // 18
    '        "Subject": ""',
    '      }',
    '    }',
    '  },',
    '  "Authentication": { "Schemes": { "Bearer": {',
    '    "ValidAlgorithms": [ "RS256", "PS256" ]',                // 24
    '  } } },',
    '  "DataProtection": {',
    '    "EncryptionAlgorithm": "AES_256_CBC",',                  // 27
    '    "ValidationAlgorithm": "HMACSHA256"',                    // 28
    '  },',
    '  "PasswordHasher": { "CompatibilityMode": "IdentityV2" },', // 30
    '  "Ui": { "Algorithm": "RS512" },',
    '  "Export": { "Path": "out/report.pem" }',
    '}');
  assert.deepEqual(hits('appsettings.Production.json', app), ['5 tls-classic ' + C, '7 private-key-file ' + C, '7 x509-classic ' + ID, '17 x509-classic ' + ID, '18 private-key-file ' + C,
    '24 jwt-ps ' + ID, '24 jwt-rs ' + ID, '27 aes-256 ' + C, '28 hmac-sha256 ' + I, '30 pbkdf2-sha1 ' + C]);
  assert.deepEqual(hits('appsettings.json', '{\n  "Certificate": {\n    "Subject": "localhost",\n    "Location": "CurrentUser"\n  }\n}'), ['3 x509-classic ' + ID]);
  assert.deepEqual(hits('appsettings.json', '{\n  "SigningKey": {\n    "FilePath": "keys/signing.pem"\n  },\n  "Credential": {\n    "FilePath": "keys/signing-cert.pem"\n  }\n}'), ['3 private-key-file ' + C, '6 x509-classic ' + ID]);
  assert.deepEqual(hits('appsettings.json', '{\n  "Certificate": {\n    "Path": "${CERT_DIR}"\n  }\n}'), [], 'a path a template fills in');
  assert.deepEqual(hits('appsettings.json', '{"PasswordHasher": {"CompatibilityMode": "IdentityV3"}}'), ['1 pbkdf2-sha256 ' + C]);
  // web.config and machine.config: machineKey validation and decryption, with the size the key shows
  const mk = (a) => hits('web.config', '<configuration>\n  <system.web>\n    <machineKey ' + a + ' />\n  </system.web>\n</configuration>');
  assert.deepEqual(mk('validationKey="' + 'AB'.repeat(64) + '"\n      decryptionKey="' + '0A'.repeat(24) + '"\n      validation="SHA1" decryption="AES"'), ['3 aes-192 ' + C, '3 hmac-sha1 ' + I]);
  assert.deepEqual(mk('decryptionKey="' + '0A'.repeat(32) + '" validation="MD5" decryption="3DES"'), ['3 3des ' + C, '3 hmac-md5 ' + I]);
  assert.deepEqual(mk('decryptionKey="' + '0A'.repeat(16) + '" validation="HMACSHA512" decryption="DES"'), ['3 des ' + C, '3 hmac-sha512 ' + I]);
  assert.deepEqual(mk('decryptionKey="' + '0A'.repeat(16) + '" validation="AES"'), ['3 aes-128 ' + C], 'validation by encryption takes the key size too');
  assert.deepEqual(mk('decryptionKey="AutoGenerate,IsolateApps"'), ['3 aes-unknown ' + C, '3 hmac-sha256 ' + I], 'the .NET 4.5 defaults');
  assert.deepEqual(hits('web.config', '<!-- <machineKey validation="MD5" decryption="DES" /> -->'), []);
  // appSettings by name and value; a store certificate; IIS client certificates; WCF algorithm suites
  const wc = lines('<configuration>', '  <appSettings>', '    <add key="Jwt.SigningAlgorithm" value="RS256" />', '    <add key="Help.Text" value="Use RS256" />', '    <add key="Security:HashAlgorithm" value="MD5" />', '  </appSettings>',
    '  <system.webServer><security><access sslFlags="Ssl, SslRequireCert" /></security></system.webServer>', '  <serviceCertificate findValue="CN=svc.example.test" storeLocation="LocalMachine" x509FindType="FindBySubjectName" />',
    '  <security algorithmSuite="Basic128" />', '  <security algorithmSuite="Basic256Sha256Rsa15" />', '  <security algorithmSuite="Default" />', '  <security algorithmSuite="TripleDes" />', '  <access sslFlags="Ssl" />', '</configuration>');
  assert.deepEqual(hits('web.config', wc), ['3 jwt-rs ' + ID, '5 md5 ' + I, '7 x509-classic ' + ID, '8 x509-classic ' + ID,
    '9 aes-128 ' + C, '9 hmac-sha1 ' + I, '9 rsa-oaep ' + C, '10 aes-256 ' + C, '10 hmac-sha256 ' + I, '10 rsa-pkcs1 ' + C, '11 aes-256 ' + C, '11 hmac-sha1 ' + I, '11 rsa-oaep ' + C, '12 3des ' + C, '12 hmac-sha1 ' + I, '12 rsa-oaep ' + C]);
  assert.deepEqual(hits('web.config', '<security algorithmSuite="Custom" />\n<security algorithmSuite="MyBasic256" />'), [], 'not a WCF suite');
  // NuGet trusted signers pin a certificate by its fingerprint and hash
  assert.deepEqual(hits('NuGet.config', '<trustedSigners><author name="a"><certificate fingerprint="' + H64 + '" hashAlgorithm="SHA256" allowUntrustedRoot="false" /></author></trustedSigners>'), ['1 sha-256 ' + I, '1 x509-classic ' + ID]);
  // strong-name signing: an RSA key pair, inside the repository unless its path says otherwise
  assert.deepEqual(hits('App.csproj', '<PropertyGroup>\n  <SignAssembly>true</SignAssembly>\n  <AssemblyOriginatorKeyFile>$(MSBuildThisFileDirectory)keys\\app.snk</AssemblyOriginatorKeyFile>\n</PropertyGroup>'), ['2 rsa ' + ID, '3 private-key-file ' + C, '3 rsa ' + ID]);
  assert.deepEqual(hits('App.csproj', '<AssemblyOriginatorKeyFile>C:\\keys\\app.snk</AssemblyOriginatorKeyFile>\n<SignAssembly>false</SignAssembly>'), ['1 rsa ' + ID]);
});

test('Java settings: Spring TLS and SAML, Spring Security password ids, JCA names, Gradle and Maven signing, Android keystores', () => {
  const yml = lines(
    'server:',
    '  ssl:',
    '    key-store: classpath:keystore/server.p12',               // 3
    'spring:',
    '  security:',
    '    saml2:',
    '      relyingparty:',
    '        registration:',
    '          okta:',
    '            signing:',
    '              credentials:',
    '                - private-key-location: classpath:saml/rp-private.key',   // 12
    '                  certificate-location: classpath:saml/rp-certificate.crt', // 13
    'app:',
    '  security:',
    '    password-hasher: bcrypt',                                // 16
    '    totp:',
    '      digest: SHA1',                                         // 18
    '    hmac-algorithm: HmacSHA512',                             // 19
    '    signature-method: RSA-SHA1');                            // 20
  assert.deepEqual(hits('src/main/resources/application.yml', yml), ['3 private-key-file ' + C, '3 tls-classic ' + C, '3 x509-classic ' + ID, '12 private-key-file ' + C, '13 x509-classic ' + ID,
    '16 bcrypt ' + C, '18 hmac-sha1 ' + I, '19 hmac-sha512 ' + I, '20 rsa-pkcs1 ' + ID, '20 sha1 ' + ID]);
  const props = lines(
    'spring.security.saml2.relyingparty.registration.idp.signing.credentials[0].private-key-location=classpath:credentials/rp-private.key',
    'encrypt.key-store.location=classpath:/config-server.jks',
    'spring.ssl.bundle.jks.web.truststore.location=classpath:trust.jks',
    'app.crypto.transformation.cipher=RSA/ECB/OAEPWithSHA-256AndMGF1Padding',
    'legacy.cipher=RSA/ECB/PKCS1Padding',
    'old.cipher=ARCFOUR',
    'tomcat.credential.algorithm=PBKDF2WithHmacSHA512',
    'legacy.credential.algorithm=PBKDF2WithHmacSHA1');
  assert.deepEqual(hits('application.properties', props), ['1 private-key-file ' + C, '2 private-key-file ' + C, '2 x509-classic ' + ID, '3 tls-classic ' + C, '3 x509-classic ' + ID, '4 rsa-oaep ' + C, '5 rsa-pkcs1 ' + C, '6 rc4 ' + C, '7 pbkdf2-sha256 ' + C, '8 pbkdf2-sha1 ' + C]);
  // Spring Security's password encoder ids, in users written into configuration
  const users = lines('users:', '  - "{bcrypt}$2a$10$' + 'a'.repeat(53) + '"', '  - "{pbkdf2}5d923b44a6d129f3ddf3e3c8d29412723dcbde72445e8ef6bf3b508fbf17fa4ed4d6b99ca763d8dc"',
    '  - "{pbkdf2@SpringSecurity_v5_8}5d923b44a6d129f3"', '  - "{sha256}97cde38028ad898ebc02e690819fa220e88c62e0699403e94fff291cfffaf8410849f27605abcbc0"', '  - "{MD5}{salt}abcdef0123456789"', '  - "{noop}password"', '  - "{argon2}$argon2id$v=19$m=16384,t=2,p=1$abc"');
  assert.deepEqual(hits('users.yml', users), ['2 bcrypt ' + C, '3 pbkdf2-sha1 ' + C, '3 pbkdf2-sha256 ' + C, '4 pbkdf2-sha256 ' + C, '5 sha-256 ' + C, '6 md5 ' + C, '8 argon2 ' + C]);
  assert.deepEqual(hits('a.yaml', 'x: "${bcrypt}abcdefghijk"\ny: "{{sha256 .Values.x}}"\nz: "{bcrypt}short"'), []);
  // Maven GnuPG and jarsigner plugins and settings; Gradle signing; an Android signing keystore
  const pom = lines('<project>', '  <build><plugins>', '    <plugin><artifactId>maven-gpg-plugin</artifactId></plugin>', '    <plugin>', '      <artifactId>maven-jarsigner-plugin</artifactId>',
    '      <configuration><keystore>src/main/keystore/release.jks</keystore><alias>release</alias></configuration>', '    </plugin>', '  </plugins></build>', '</project>');
  assert.deepEqual(hits('pom.xml', pom), ['3 pgp ' + ID, '5 x509-classic ' + ID, '6 private-key-file ' + C, '6 x509-classic ' + ID]);
  assert.deepEqual(hits('settings.xml', '<settings><profiles><profile><properties>\n  <gpg.keyname>0xABCDEF01</gpg.keyname>\n</properties></profile></profiles>\n<servers><server><id>scm</id><privateKey>${user.home}/.ssh/id_ed25519</privateKey></server></servers></settings>'), ['2 pgp ' + ID, '4 ssh-ed25519 ' + ID]);
  const gradle = lines('plugins { id "signing" }', 'signing {', '    useInMemoryPgpKeys(signingKey, signingPassword)', '    sign publishing.publications', '}', 'android {', '  signingConfigs {', '    release {', '      storeFile file("keystore/release.jks")', '      storeFile = rootProject.file("/opt/keys/upload.jks")', '    }', '  }', '}');
  assert.deepEqual(hits('app/build.gradle', gradle), ['3 pgp ' + ID, '9 private-key-file ' + C, '9 x509-classic ' + ID, '10 x509-classic ' + ID]);
  assert.deepEqual(hits('build.gradle.kts', 'signing {\n    useGpgCmd()\n}'), ['2 pgp ' + ID]);
  assert.deepEqual(hits('pom.xml', '<p>useGpgCmd()</p>'), [], 'Gradle signing only in a Gradle build');
  assert.deepEqual(hits('gradle.properties', 'signing.keyId=24875D73\nsigning.password=secret\nsigning.secretKeyRingFile=secring.gpg\nsigning.secretKeyRingFile=/home/ci/.gnupg/secring.gpg'),
    ['1 pgp ' + ID, '2 pgp ' + ID, '3 pgp ' + ID, '3 private-key-file ' + C, '4 pgp ' + ID]);
  assert.deepEqual(hits('keystore.properties', 'storeFile=upload-keystore.jks\nkeyAlias=upload'), ['1 private-key-file ' + C, '1 x509-classic ' + ID]);
});

test('Keycloak realms, OAuth and OIDC settings, JSON Web Key sets, and signed tokens written out', () => {
  const realm = lines(
    '{',
    '  "defaultSignatureAlgorithm": "RS256",',                                                                      // 2
    '  "passwordPolicy": "length(12) and hashAlgorithm(pbkdf2-sha512)",',                                          // 3
    '  "components": { "org.keycloak.keys.KeyProvider": [',
    '    { "providerId": "rsa-generated", "subComponents": {}, "config": { "keySize": ["2048"] } },',                // 5
    '    { "providerId": "rsa-enc-generated", "config": {} },',                                                     // 6
    '    { "providerId": "ecdsa-generated", "subComponents": {}, "config": { "ecdsaEllipticCurveKey": ["P-384"] } },', // 7
    '    { "providerId": "aes-generated", "subComponents": {}, "config": { "secretSize": ["32"] } },',              // 8
    '    { "providerId": "aes-generated", "config": {} },',                                                         // 9 the default 16 bytes
    '    { "providerId": "hmac-generated", "config": { "algorithm": ["HS512"] } },',                                // 10
    '    { "providerId": "eddsa-generated", "config": { "eddsaEllipticCurveKey": ["Ed448"] } },',                   // 11
    '    { "providerId": "eddsa-generated", "config": {} },',                                                       // 12
    '    { "providerId": "ecdh-generated", "config": {} },',                                                        // 13
    '    { "providerId": "declarative-user-profile", "config": {} }',
    '  ] },',
    '  "clients": [ { "attributes": { "id.token.signed.response.alg": "ES256", "saml.signature.algorithm": "RSA_SHA1", "x": "ECDSA_SHA384" } } ]',  // 16
    '}');
  assert.deepEqual(hits('keycloak/realm-export.json', realm), ['2 jwt-rs ' + ID, '3 pbkdf2-sha256 ' + C, '5 rsa ' + ID, '6 rsa-oaep ' + C, '7 p-384 ' + ID, '8 aes-256 ' + C, '9 aes-128 ' + C,
    '10 jwt-hs ' + ID, '11 ed448 ' + ID, '12 ed25519 ' + ID, '13 ecdh ' + C, '16 jwt-es ' + ID, '16 rsa-pkcs1 ' + ID, '16 sha1 ' + ID]);
  // the next provider's config is its own: a curve or size after another providerId is not this one's
  assert.deepEqual(hits('realm.json', '{"providerId": "aes-generated"}, {"providerId": "x", "config": {"secretSize": ["32"]}}'), ['1 aes-128 ' + C]);
  const oidc = lines('{', '  "id_token_signing_alg_values_supported": ["RS256", "ES256"],', '  "token_endpoint_auth_signing_alg_values_supported": ["PS256"],', '  "request_object_signing_alg_values_supported": ["EdDSA"],',
    '  "id_token_encryption_enc_values_supported": ["A128CBC-HS256"],', '  "jwks_uri": "https://login.example.test/jwks"', '}');
  assert.deepEqual(hits('.well-known/openid-configuration.json', oidc), ['2 jwt-es ' + ID, '2 jwt-rs ' + ID, '3 jwt-ps ' + ID, '4 jwt-eddsa ' + ID, '5 aes-128 ' + C]);
  // a JWK's x5c chain is a classic certificate
  const x5c = 'MIIC' + 'FAKEcert'.repeat(10);
  assert.deepEqual(hits('jwks.json', '{ "keys": [ { "kty": "RSA", "alg": "RS256", "n": "' + 'n'.repeat(40) + '", "e": "AQAB", "x5c": ["' + x5c + '"] } ] }'), ['1 jwt-rs ' + ID, '1 rsa ' + ID, '1 x509-classic ' + ID]);
  // a signed token: its header names the algorithm; an unsigned one, a header that does not decode, a token in an example
  const tok = (alg) => Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url') + '.eyJzdWIiOiIxMjMifQ.' + 'FAKEsignature'.repeat(2);
  assert.deepEqual(hits('test/fixtures/session.json', '{\n  "accessToken": "' + tok('RS256') + '",\n  "idToken": "Bearer ' + tok('ES384') + '",\n  "legacy": "' + tok('HS256') + '"\n}'), ['2 jwt-rs ' + ID, '3 jwt-es ' + ID, '4 jwt-hs ' + ID]);
  assert.deepEqual(hits('test/fixtures/session.json', '{"a": "' + tok('none') + '", "b": "eyJ!!!!!!!!!!.eyJzdWIiOiIxMjMifQ.' + 'x'.repeat(20) + '", "c": "eyJhbGciOiJ.eyJzdWIiOiIxMjMifQ.' + 'x'.repeat(20) + '"}'), []);
  assert.deepEqual(hits('docs.json', '{"examples": {"token": "' + tok('RS256') + '"}}'), []);
  assert.deepEqual(hits('docs.json', '{"sampleToken": "' + tok('RS256') + '"}'), []);
  assert.deepEqual(hits('a.json', '{"t": "' + tok('RS256').split('.').slice(0, 2).join('.') + '.short"}'), [], 'no signature');
});

test('XML Signature and Encryption, SAML metadata and settings: algorithm URIs where they set an algorithm, certificates, signed flags', () => {
  const cert = 'MIID' + 'FAKEcert'.repeat(8);
  const md = lines(
    '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
    '  <md:Extensions>',
    '    <alg:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>',                     // 3
    '    <alg:SigningMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>',          // 4
    '  </md:Extensions>',
    '  <md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="false">',                  // 6
    '    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data>',
    '      <ds:X509Certificate>' + cert + '</ds:X509Certificate>',                                     // 8
    '    </ds:X509Data></ds:KeyInfo></md:KeyDescriptor>',
    '    <md:KeyDescriptor use="encryption">',
    '      <ds:KeyInfo><ds:KeyValue><ds:RSAKeyValue><ds:Modulus>AAAA</ds:Modulus></ds:RSAKeyValue></ds:KeyValue></ds:KeyInfo>', // 11
    '      <md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>',             // 12
    '      <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>',        // 13
    '      <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#tripledes-cbc"/>',         // 14
    '      <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/>',             // 15
    '      <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/>',               // 16
    '    </md:KeyDescriptor>',
    '  </md:SPSSODescriptor>',
    '</md:EntityDescriptor>');
  assert.deepEqual(hits('saml/sp-metadata.xml', md), ['3 sha-256 ' + I, '4 rsa-pkcs1 ' + ID, '6 x509-classic ' + ID, '8 x509-classic ' + ID, '11 rsa ' + ID, '12 aes-256 ' + C, '13 rsa-oaep ' + C, '14 3des ' + C, '15 aes-128 ' + C, '16 rsa-pkcs1 ' + C]);
  const signed = lines(
    '<samlp:Response>',
    '  <ds:Signature>',
    '    <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>',              // 3 the key, and the broken hash
    '    <ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>',                     // 4
    '    <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"/>',     // 5
    '    <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1"/>',             // 6
    '    <ds:SignatureMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1"/>',    // 7
    '    <ds:SignatureMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"/>',  // 8
    '    <ds:SignatureMethod Algorithm="http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519"/>',    // 9
    '    <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha3-256"/>',            // 10
    '    <ds:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#ECDH-ES"/>',                // 11
    '    <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha224"/>',
    '    <xenc:AgreementMethod Algorithm="http://www.w3.org/2001/04/xmlenc#dh"/>',                   // 13
    '    <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#md5"/>',                 // 14
    '  </ds:Signature>',
    '  <!-- <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/> -->',
    '  <see href="http://www.w3.org/2000/09/xmldsig#dsa-sha1">DSA</see>',
    '  <p>http://www.w3.org/2000/09/xmldsig#dsa-sha1</p>',
    '  <Algorithm>http://www.w3.org/2000/09/xmldsig#dsa-sha1</Algorithm>',                           // 19
    '  <documentation><Algorithm>http://www.w3.org/2000/09/xmldsig#rsa-sha1</Algorithm></documentation>',
    '</samlp:Response>');
  assert.deepEqual(hits('test/fixtures/signed-response.xml', signed), ['3 rsa-pkcs1 ' + ID, '3 sha1 ' + ID, '4 sha1 ' + I, '5 ecdsa ' + ID, '6 hmac-sha1 ' + I, '7 rsa-pss ' + ID, '7 sha1 ' + ID, '8 rsa-pss ' + ID,
    '9 ed25519 ' + ID, '10 sha3 ' + I, '11 ecdh ' + C, '13 dh ' + C, '14 md5 ' + I, '19 dsa ' + ID, '19 sha1 ' + ID]);
  // python3-saml settings: the certificate and key written in, signed flags, algorithm URIs as values
  const py = lines('{', '  "sp": {', '    "x509cert": "' + cert + '",', '    "privateKey": "MIIE' + 'FAKEkey0'.repeat(9) + '"', '  },', '  "idp": { "x509cert": "" },', '  "security": {',
    '    "authnRequestsSigned": true,', '    "wantAssertionsSigned": false,', '    "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",', '    "digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha512"', '  }', '}');
  assert.deepEqual(hits('saml/settings.json', py), ['3 x509-classic ' + ID, '4 private-key-file ' + C, '8 x509-classic ' + ID, '10 rsa-pkcs1 ' + ID, '11 sha-512 ' + I]);
  // a URI that is a link, a label, sits under a label, or sits in a sentence sets nothing
  for (const v of ['href: http://www.w3.org/2000/09/xmldsig#rsa-sha1', 'description: http://www.w3.org/2000/09/xmldsig#rsa-sha1', 'examples:\n  signatureAlgorithm: http://www.w3.org/2000/09/xmldsig#rsa-sha1',
    'note: "see http://www.w3.org/2000/09/xmldsig#rsa-sha1"', 'algorithms:\n  - http://www.w3.org/2000/09/xmldsig#rsa-sha1'])
    assert.deepEqual(hits('a.yaml', v), v.startsWith('algorithms') ? ['1 rsa-pkcs1 ' + ID, '1 sha1 ' + ID, '2 rsa-pkcs1 ' + ID, '2 sha1 ' + ID] : [], v);
  assert.deepEqual(hits('a.properties', 'saml.signature.algorithm=http://www.w3.org/2000/09/xmldsig#rsa-sha1\nxmlns=http://www.w3.org/2000/09/xmldsig#rsa-sha1'), ['1 rsa-pkcs1 ' + ID, '1 sha1 ' + ID]);
  // signed flags: at a key's place, not in a sentence, not under a label; true only
  assert.deepEqual(hits('saml.json', '{"note": "set wantAssertionsSigned: true", "examples": {"wantAssertionsSigned": true}, "signMetadata": 0}'), []);
  assert.deepEqual(hits('saml.yaml', 'examples:\n  wantAssertionsSigned: true\nsingle-sign-on:\n  sign-request: true'), ['4 x509-classic ' + ID]);
  assert.deepEqual(hits('saml.xml', '<docs><WantAssertionsSigned>true</WantAssertionsSigned></docs>\n<help><md:SPSSODescriptor WantAssertionsSigned="true"/></help>'), []);
});

test('key material in settings, XML settings by name and value, and the elements a match sits in', () => {
  const b64 = 'MIIE' + 'FAKEkey0'.repeat(9);
  // a certificate or private key written into a setting: by its key's words; a long value under any other name is nothing
  assert.deepEqual(hits('realm.json', '{\n"certificate": "' + b64 + '",\n"privateKey": "' + b64 + '",\n"publicKey": "' + b64 + '",\n"secret": "' + b64 + '"\n}'), ['2 x509-classic ' + ID, '3 private-key-file ' + C]);
  assert.deepEqual(hits('a.yaml', 'notes:\n  privateKey: ' + b64 + '\nhelpCertificate: ' + b64), [], 'under a label, or named for one');
  assert.deepEqual(hits('a.yaml', 'certificate_sha256: ' + H64 + H64), [], 'hex alone is a digest, not key material');
  assert.deepEqual(hits('a.json', '{"note": "certificate: ' + b64 + '"}'), [], 'inside a sentence');
  // XML settings: <add key value>, <property name value>, <Set name>text</Set>, an element named for the setting
  const xml = lines('<Configure>', '  <Set name="KeyStorePath">etc/keystore.p12</Set>', '  <property name="signatureAlgorithm" value="SHA256withECDSA" />', '  <add key="Ui.Algorithm" value="RS256" />',
    '  <entry key="jwt.alg">ES512</entry>', '  <signatureAlgorithm>SHA1withRSA</signatureAlgorithm>', '  <PrivateKey>' + b64 + '</PrivateKey>', '  <keystore>${user.home}/release.jks</keystore>', '  <docs><cipher>RC4</cipher></docs>',
    '  <property name="password" ref="pw" />', '</Configure>');
  assert.deepEqual(hits('jetty.xml', xml), ['2 private-key-file ' + C, '2 x509-classic ' + ID, '3 ecdsa ' + ID, '5 jwt-es ' + ID, '6 rsa-pkcs1 ' + ID, '7 private-key-file ' + C, '8 x509-classic ' + ID]);
  // the elements open at a match: a closing tag closes the nearest of its name, a self-closing tag none
  assert.deepEqual(hits('a.xml', '<help><x/></help>\n<signatureAlgorithm>SHA1withRSA</signatureAlgorithm>'), ['2 rsa-pkcs1 ' + ID]);
  assert.deepEqual(hits('a.xml', '<help><a></a><x/>\n<signatureAlgorithm>SHA1withRSA</signatureAlgorithm></help>'), []);
  assert.deepEqual(hits('a.xml', '</stray><signatureAlgorithm>SHA1withRSA</signatureAlgorithm>'), ['1 rsa-pkcs1 ' + ID]);
  assert.deepEqual(hits('a.xml', '<x509cert>' + b64 + '</x509cert>'), ['1 x509-classic ' + ID], 'key material in an element no setting is named for');
});

test('more settings: password hash costs, Django hashers, service account keys, SOPS recipients, a bare key file', () => {
  assert.deepEqual(hits('.env.example', 'BCRYPT_ROUNDS=12\nARGON2_MEMORY_COST=65536\nSCRYPT_N=16384\nAPP_BCRYPT_SALT_ROUNDS=10\nBCRYPT_ROUNDS=\nBCRYPT_ENABLED=true'), ['1 bcrypt ' + C, '2 argon2 ' + C, '3 scrypt ' + C, '4 bcrypt ' + C]);
  assert.deepEqual(hits('config.yaml', 'auth:\n  argon2:\n    time_cost: 3\n  bcrypt_cost: 12'), ['4 bcrypt ' + C]);
  assert.deepEqual(hits('settings.yaml', 'PASSWORD_HASHERS:\n  - django.contrib.auth.hashers.Argon2PasswordHasher\n  - django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher\n  - django.contrib.auth.hashers.UnsaltedMD5PasswordHasher\n  - django.contrib.auth.hashers.CustomPasswordHasher'),
    ['2 argon2 ' + C, '3 pbkdf2-sha1 ' + C, '4 md5 ' + C]);
  assert.deepEqual(hits('.env.example', 'PASSWORD_HASH_ALGO=PASSWORD_ARGON2ID\nHASH_DRIVER=bcrypt'), ['1 argon2 ' + C, '2 bcrypt ' + C]);
  const sa = '{\n  "type": "service_account",\n  "private_key": "-----BEGIN PRIVATE KEY-----\\nFAKE\\n-----END PRIVATE KEY-----\\n"\n}';
  assert.deepEqual(hits('keys/sa.json', sa), ['2 rsa ' + ID]);
  assert.deepEqual(hits('keys/sa.json', '{"type": "service_account", "private_key_id": "x"}'), []);
  assert.deepEqual(hits('.sops.yaml', 'creation_rules:\n  - path_regex: secrets/.*\n    pgp: FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4\n  - key_groups:\n      - pgp:\n          - 85D77543B3D624B63CEA9E6DBC17301B491B3F21\n    age: x'), ['3 pgp ' + C, '5 pgp ' + C]);
  assert.deepEqual(hits('.sops.yaml', 'pgp: not-a-fingerprint'), []);
  assert.deepEqual(hits('config/master.key', 'f4c0ffee0123456789abcdef01234567\n'), ['1 private-key-file ' + C]);
  assert.deepEqual(hits('wg/peer.key', 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk='), ['1 private-key-file ' + C]);
  assert.deepEqual(hits('keys/README.key', 'put the key here'), [], 'words are not a key');
  assert.deepEqual(hits('keys/id.pub', 'AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'), [], 'a bare key only in a .key file');
});

test('applies, round 3: lockfiles, checksum files, Nix files and settings templates are read; documentation sites are not', () => {
  for (const p of ['go.sum', 'flake.lock', 'pubspec.lock', 'ios/Podfile.lock', 'mix.lock', 'uv.lock', 'Gemfile.lock', 'deno.lock', 'composer.lock', 'Pipfile.lock', 'packages.lock.json',
    'default.nix', 'SHA256SUMS', 'sha256sums.txt', 'checksums.txt', 'B2SUMS', 'MD5SUMS', 'app.tar.gz.sha256', 'app.jar.md5', '.env.example', '.env.sample', 'config/.env.template', 'web.config', 'machine.config', 'gradle/verification-metadata.xml'])
    assert.equal(MOD.applies(kindOf(p), readAs(p)), true, p);
  for (const p of ['mkdocs.yml', 'docs/mkdocs.yaml', '_config.yml', 'book.toml', 'antora.yml', 'docfx.json', '.readthedocs.yaml', 'notes.lock.md', '.env'])
    assert.equal(MOD.applies(kindOf(p), readAs(p)), false, p);
  assert.deepEqual(hits('mkdocs.yml', 'extra:\n  algorithms: [RS256, ES256]\n  tls_groups: X25519MLKEM768'), []);
});

test('SSH algorithm lists in settings: a key exchange list with a hybrid is one entry, other lists say what they name', () => {
  const ssh = lines(
    'ssh_kex:',
    '  - mlkem768x25519-sha256',
    '  - curve25519-sha256',
    'sshd_kex_algorithms: [curve25519-sha256@libssh.org, ecdh-sha2-nistp384, diffie-hellman-group14-sha256]',  // 4
    'ssh_ciphers: chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr,3des-cbc',                     // 5
    'ssh_macs: [hmac-sha2-512-etm@openssh.com, hmac-sha1, umac-128@openssh.com]',                               // 6
    'ssh_host_key_algorithms: [ssh-ed25519, rsa-sha2-512, ecdsa-sha2-nistp256, ssh-dss]',                       // 7
    'KexAlgorithms: curve448-sha512',                                                                            // 8
    'ssh_banner: curve25519',
    'ssh_port: 22',
    'ssh_ciphers: "Use chacha20 or aes256 here"');
  assert.deepEqual(hits('group_vars/all.yml', ssh), ['1 tls-pq-hybrid ' + C, '4 dh ' + C, '4 p-384 ' + C, '4 x25519 ' + C, '5 3des ' + C, '5 aes-128 ' + C, '5 aes-256 ' + C, '5 chacha20-poly1305 ' + C,
    '6 hmac-sha1 ' + I, '6 hmac-sha512 ' + I, '7 dsa ' + ID, '7 ssh-ecdsa ' + ID, '7 ssh-ed25519 ' + ID, '7 ssh-rsa ' + ID, '8 x448 ' + C]);
  assert.deepEqual(hits('vars.yml', 'docs:\n  ssh_kex: [curve25519-sha256]\nssh_macs:\n  name: x'), []);
  assert.deepEqual(hits('vars.yml', 'ssh_ciphers: [mlkem768x25519-sha256]'), [], 'a hybrid is a key exchange, not a cipher');
});

test('CSP hash sources, Android and iOS certificate pins, App Transport Security, a browser extension key', () => {
  const csp = "add_header Content-Security-Policy \"default-src 'self'; script-src 'self' 'sha256-" + 'A'.repeat(43) + "=' 'sha384-" + 'B'.repeat(64) + "'\";";
  assert.deepEqual(hits('nginx.conf', csp), ['1 sha-256 ' + I, '1 sha-384 ' + I, '1 sri-sha256 ' + I, '1 sri-sha384 ' + I]);
  assert.deepEqual(hits('vercel.json', '{"headers": [{"key": "Content-Security-Policy", "value": "script-src \'sha512-' + 'C'.repeat(86) + '==\'"}]}'), ['1 sha-512 ' + I, '1 sri-sha512 ' + I]);
  assert.deepEqual(hits('a.yaml', "examples:\n  csp: \"script-src 'sha256-" + 'A'.repeat(43) + "='\""), [], 'under a label');
  assert.deepEqual(hits('a.yaml', "csp: \"script-src 'sha256-tooShort='\""), []);
  const nsc = lines('<network-security-config>', '  <domain-config>', '    <pin-set expiration="2027-01-01">', '      <pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>', '    </pin-set>',
    '    <trust-anchors>', '      <certificates src="@raw/internal_ca"/>', '      <certificates src="system"/>', '    </trust-anchors>', '  </domain-config>', '</network-security-config>');
  assert.deepEqual(hits('app/src/main/res/xml/network_security_config.xml', nsc), ['4 sha-256 ' + I, '4 x509-classic ' + ID, '7 x509-classic ' + ID]);
  // (a pin by a digest Android does not take is no certificate pin; the digest setting still names its hash)
  assert.deepEqual(hits('nsc.xml', '<pin digest="SHA-1">\n  7HIpactkIAq2Y49orFOOQKurWxm=</pin>\n<pin digest="MD5">7HIpactkIAq2Y49orFOOQKurWxm=</pin>'), ['1 sha1 ' + I, '1 x509-classic ' + ID, '3 md5 ' + I]);
  const ats = lines('<dict>', '  <key>NSAppTransportSecurity</key>', '  <dict>', '    <key>NSExceptionDomains</key>', '    <dict><key>legacy.example.test</key><dict>', '      <key>NSExceptionMinimumTLSVersion</key>', '      <string>TLSv1.0</string>',
    '    </dict></dict>', '    <key>NSPinnedLeafIdentities</key><array><dict>', '      <key>SPKI-SHA256-BASE64</key>', '      <string>r/mIkG3eEpVdm+u/ko/cwxzOMo1bk4TyHIlByibiA5E=</string>', '    </dict></array>', '  </dict>', '</dict>');
  assert.deepEqual(hits('ios/App/Info.plist', ats), ['6 tls-classic ' + C, '10 sha-256 ' + I, '10 x509-classic ' + ID]);
  assert.deepEqual(hits('Info.plist', '<key>NSExceptionMinimumTLSVersion</key>\n<string>$(TLS_MIN)</string>'), []);
  // a browser extension's key: in its manifest only
  const key = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' + 'FAKEkey0'.repeat(12);
  assert.deepEqual(hits('extension/manifest.json', '{\n  "manifest_version": 3,\n  "name": "Example",\n  "key": "' + key + '"\n}'), ['4 rsa ' + ID]);
  assert.deepEqual(hits('extension/manifest.json', '{\n  "name": "Example",\n  "key": "' + key + '"\n}'), [], 'not an extension manifest');
  assert.deepEqual(hits('config.json', '{\n  "manifest_version": 3,\n  "key": "' + key + '"\n}'), [], 'not a manifest');
});

test('nginx secure links: MD5 by secure_link, secure_link_md5 and secure_link_secret, an HMAC by secure_link_hmac_algorithm, wherever nginx starts a statement', () => {
  const site = lines(
    'server {',
    '  listen 443 ssl;',
    '  location /exports/ {',
    '    secure_link $arg_st,$arg_e;',                                                      // 4 the stock module checks MD5
    '    secure_link_md5 "$secure_link_expires$uri$remote_addr $export_secret";',           // 5
    '    if ($secure_link = "") { return 403; }',                                            // 6 a variable, not a directive
    '  }',
    '  location /p/ { secure_link_secret s3cr3t; }',                                         // 8 after {
    '  location /q/ { set $a 1; secure_link_md5 $uri$secret; }',                             // 9 after ;
    '}');
  assert.deepEqual(hits('sites-available/files.conf', site), ['2 tls-classic ' + C, '4 md5 ' + I, '5 md5 ' + I, '8 md5 ' + I, '9 md5 ' + I]);
  assert.ok(vias('a.conf', 'secure_link_md5 "$uri x";').includes('nginx secure_link_md5, MD5'));
  const hmac = lines('location /f/ {', '  secure_link_hmac $arg_st,$arg_ts,$arg_e;', '  secure_link_hmac_secret my_secret_key;', '  secure_link_hmac_message $uri|$arg_ts|$arg_e;', '  secure_link_hmac_algorithm sha256;', '}',
    'location /g/ { secure_link_hmac_algorithm SHA512; }', 'location /h/ { secure_link_hmac_algorithm "sha1"; }', 'location /i/ { secure_link_hmac_algorithm sha3-256; }');
  assert.deepEqual(hits('hmac.conf', hmac), ['5 hmac-sha256 ' + I, '7 hmac-sha512 ' + I, '8 hmac-sha1 ' + I], 'the HMAC its algorithm names; a hash it has no HMAC for says nothing');
  assert.ok(vias('hmac.conf', hmac).includes('nginx secure_link_hmac sha256'));
  // an ingress controller's snippets: a block scalar, or the first statement of a quoted snippet
  const ing = lines('metadata:', '  annotations:', '    nginx.ingress.kubernetes.io/configuration-snippet: |', '      secure_link $arg_md5,$arg_expires;', '      secure_link_md5 "$secure_link_expires$uri secret";',
    '    nginx.ingress.kubernetes.io/server-snippet: "secure_link_secret abc;"', "    nginx.ingress.kubernetes.io/location-snippet: 'secure_link_hmac_algorithm sha384;'");
  assert.deepEqual(hits('ingress.yaml', ing), ['4 md5 ' + I, '5 md5 ' + I, '6 md5 ' + I, '7 hmac-sha384 ' + I]);
  // not a signed link: a comment, nginx variables, an empty expression, a string, a longer key, a label, prose without a ;
  assert.deepEqual(hits('notes.conf', lines('# secure_link_md5 "$uri secret";', "log_format sl '$secure_link $secure_link_expires';", 'if ($secure_link = "0") { return 410; }', 'secure_link_md5 "";', 'map $uri $x { default 1; }')), []);
  assert.deepEqual(hits('notes.yaml', lines('description: |', '  secure_link_md5 "$uri x";', 'note: "secure_link_md5 x;"', 'secure_link_md5_help: x', 'text: |', '  secure_link_md5 builds the hash')), []);
  assert.deepEqual(hits('notes.md.yaml', 'snippet: "secure_link_md5 x;"'), [], 'a key that only ends like a snippet');
  // an upstream hash is load balancing, not a checksum
  assert.deepEqual(hits('upstream.conf', lines('upstream b {', '  hash $request_uri consistent;', '  server a.internal:1;', '}', 'server_names_hash_bucket_size 64;')), []);
});

test('digest authentication and mail logins: nginx auth_digest, CRAM-MD5 and APOP, Apache AuthType Digest and AuthDigestAlgorithm in any case; basic authentication is no use', () => {
  assert.deepEqual(hits('auth.conf', lines('location /admin/ {', '  auth_digest "Restricted";', '  auth_digest_user_file /etc/nginx/passwd.digest;', '}', 'location /open/ { auth_digest off; }',
    'location /b/ {', '  auth_basic "x";', '  auth_basic_user_file /etc/nginx/.htpasswd;', '}')), ['2 md5 ' + C]);
  assert.deepEqual(hits('mail.conf', lines('mail {', '  server {', '    listen 25;', '    protocol smtp;', '    smtp_auth login plain cram-md5;', '    pop3_auth plain apop cram-md5;', '    imap_auth login plain;', '    smtp_auth cram-md5x xapop;', '  }', '}')),
    ['5 hmac-md5 ' + C, '6 hmac-md5 ' + C, '6 md5 ' + C]);
  assert.ok(vias('mail.conf', 'pop3_auth apop;').includes('nginx mail pop3_auth apop'));
  const apache = lines('<Location "/private/">', '    AuthType Digest', '    AuthName "private area"', '    AuthDigestProvider file', '    AuthUserFile "/web/auth/.digest_pw"', '    Require valid-user', '</Location>');
  assert.deepEqual(hits('httpd.conf', apache), ['2 md5 ' + C]);
  assert.ok(vias('httpd.conf', apache).includes('Apache digest authentication, MD5'));
  assert.equal(MOD.applies(kindOf('public/.htaccess'), readAs('public/.htaccess')), true, '.htaccess is Apache configuration');
  assert.deepEqual(hits('public/.htaccess', lines('AuthType "Digest"', 'AuthDigestAlgorithm MD5-sess', 'authtype digest', 'AUTHDIGESTALGORITHM md5', 'AuthType Basic', 'AuthBasicProvider file', 'AuthUserFile /srv/.htpasswd')),
    ['1 md5 ' + C, '2 md5 ' + C, '3 md5 ' + C, '4 md5 ' + C]);
  // a comment, a sentence, an algorithm mod_auth_digest does not have, a longer word, a label; Apache in a ConfigMap is read
  assert.deepEqual(hits('vhost.conf', lines('# AuthType Digest', 'AuthType Digest is weak', 'AuthDigestAlgorithm SHA-256', 'AuthTypeDigest x')), []);
  assert.deepEqual(hits('cm.yaml', lines('help: |', '  AuthType Digest', 'data:', '  httpd.conf: |', '    AuthType Digest')), ['5 md5 ' + C]);
});

test('TLS signature algorithms: OpenSSL SignatureAlgorithms and sigalgs, HAProxy, Envoy, Java; each scheme names its key, curve and a broken hash', () => {
  assert.deepEqual(hits('ssl.conf', lines('SSLOpenSSLConfCmd SignatureAlgorithms rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519:rsa_pkcs1_sha1', 'SSLOpenSSLConfCmd ClientSignatureAlgorithms RSA+SHA256:ECDSA+SHA1')), [
    '1 ed25519 ' + ID, '1 p-256 ' + ID, '1 rsa-pkcs1 ' + ID, '1 rsa-pss ' + ID, '1 sha1 ' + ID, '1 tls-classic ' + C,
    '2 ecdsa ' + ID, '2 rsa-pkcs1 ' + ID, '2 sha1 ' + ID, '2 tls-classic ' + C]);
  assert.ok(vias('ssl.conf', 'SSLOpenSSLConfCmd SignatureAlgorithms rsa_pkcs1_sha1').includes('TLS signature scheme rsa_pkcs1_sha1'));
  // a file that names its groups: the schemes still count, the key exchange is the groups' to say
  assert.deepEqual(hits('nginx.conf', lines('ssl_conf_command SignatureAlgorithms RSA-PSS+SHA256:ECDSA+SHA384;', 'ssl_conf_command Groups X25519MLKEM768;', 'proxy_ssl_conf_command ClientSignatureAlgorithms PSS+SHA512;')),
    ['1 ecdsa ' + ID, '1 rsa-pss ' + ID, '2 tls-pq-hybrid ' + C, '3 rsa-pss ' + ID]);
  assert.deepEqual(hits('haproxy.cfg', lines('global', '  ssl-default-bind-sigalgs RSA-PSS+SHA256:ed448:DSA+SHA1', '  ssl-default-server-client-sigalgs RSA+MD5', 'frontend f', '  bind :443 ssl crt /etc/haproxy/a.pem sigalgs ecdsa_secp384r1_sha384 client-sigalgs rsa_pkcs1_sha1 alpn h2')), [
    '2 dsa ' + ID, '2 ed448 ' + ID, '2 rsa-pss ' + ID, '2 sha1 ' + ID, '2 tls-classic ' + C, '3 md5 ' + ID, '3 rsa-pkcs1 ' + ID, '3 tls-classic ' + C,
    '5 p-384 ' + ID, '5 rsa-pkcs1 ' + ID, '5 sha1 ' + ID, '5 tls-classic ' + C, '5 x509-classic ' + ID]);
  assert.deepEqual(hits('envoy.yaml', lines('common_tls_context:', '  tls_params:', '    signature_algorithms:', '      - rsa_pss_pss_sha384', '      - ecdsa_secp521r1_sha512', '      - mldsa65', '      - ML-DSA-87', '      - ecdsa_sha1')),
    ['3 ml-dsa ' + ID, '3 p-521 ' + ID, '3 rsa-pss ' + ID, '3 sha1 ' + ID, '3 tls-classic ' + C]);
  assert.deepEqual(hits('openssl.cnf', lines('[system_default_sect]', 'SignatureAlgorithms = RSA+SHA1:ECDSA+SHA256', 'MinProtocol = TLSv1.2')), ['2 ecdsa ' + ID, '2 rsa-pkcs1 ' + ID, '2 sha1 ' + ID, '2 tls-classic ' + C, '3 tls-classic ' + C]);
  assert.deepEqual(hits('java.properties', lines('jdk.tls.client.SignatureSchemes=ecdsa_secp256r1_sha256,rsa_pkcs1_sha1', 'jdk.tls.server.SignatureSchemes=ed25519')),
    ['1 p-256 ' + ID, '1 rsa-pkcs1 ' + ID, '1 sha1 ' + ID, '1 tls-classic ' + C, '2 ed25519 ' + ID, '2 tls-classic ' + C]);
  assert.deepEqual(hits('deploy.yaml', 'env:\n  JAVA_TOOL_OPTIONS: "-Djdk.tls.client.SignatureSchemes=rsa_pkcs1_sha1"'), ['2 rsa-pkcs1 ' + ID, '2 sha1 ' + ID, '2 tls-classic ' + C]);
  // a value with no TLS scheme is an algorithm setting (JWS names, an XML signature word), by name or by a key's tail
  assert.deepEqual(hits('.env.example', lines('JWT_SIGNATURE_ALGORITHMS=RS256', 'TLS_SIGNATURE_ALGORITHMS=rsa_pkcs1_sha1')), ['1 jwt-rs ' + ID, '2 rsa-pkcs1 ' + ID, '2 sha1 ' + ID, '2 tls-classic ' + C]);
  assert.deepEqual(hits('oidc.yaml', lines('client:', '  signature_algorithms: [RS256, ES256]', '  signature-algorithms: rsa-sha256')), ['2 jwt-es ' + ID, '2 jwt-rs ' + ID, '3 rsa-pkcs1 ' + ID]);
  // a label, a key that says help, a sentence, an empty list, words that only start like schemes
  assert.deepEqual(hits('ui.yaml', lines('ui:', '  signature_algorithms: [rsa_pkcs1_sha1]', 'help_sigalgs: rsa_pkcs1_sha1', 'sigalgs: "Pick the signature algorithms"', 'signature_algorithms: []', 'sigalgs: rsa_pss ecdsa ed25519ph rsa_pkcs1 xrsa+sha256 mldsa')), []);
});

test('session ticket and QUIC token keys: a key kept by a relative path (or written as base64) is a key in the repository; absolute, home, variable and template paths are not', () => {
  const nginx = lines('ssl_session_ticket_key tickets/current.key;', 'ssl_session_ticket_key /etc/nginx/tickets/prev.key;', 'quic_host_key ./quic/host.key;', 'ssl_session_tickets off;', 'ssl_session_ticket_key {{ nginx_ticket_key }};',
    'ssl_session_ticket_key C:/nginx/t.key;', 'ssl_session_ticket_key ~/t.key;', 'ssl_session_ticket_key $prefix/t.key;');
  assert.deepEqual(hits('tickets.conf', nginx), ['1 private-key-file ' + C, '1 tls-classic ' + C, '2 tls-classic ' + C, '3 private-key-file ' + C, '3 tls-classic ' + C, '6 tls-classic ' + C, '7 tls-classic ' + C, '8 tls-classic ' + C]);
  assert.ok(vias('tickets.conf', nginx).includes('TLS ticket key in the repository, ssl_session_ticket_key'));
  assert.deepEqual(hits('tickets.conf', 'ssl_ecdh_curve X25519MLKEM768;\nssl_session_ticket_key ticket.key;'), ['1 tls-pq-hybrid ' + C, '2 private-key-file ' + C]);
  assert.deepEqual(hits('ssl.conf', 'SSLSessionTicketKeyFile conf/ticket.key\nSSLSessionTicketKeyFile /etc/httpd/ticket.key'), ['1 private-key-file ' + C, '1 tls-classic ' + C, '2 tls-classic ' + C]);
  assert.deepEqual(hits('haproxy.cfg', 'frontend f\n  bind :443 ssl crt /etc/haproxy/a.pem tls-ticket-keys certs/tickets.key alpn h2'), ['2 private-key-file ' + C, '2 tls-classic ' + C, '2 x509-classic ' + ID]);
  const b64 = 'Q'.repeat(20) + 'abcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJKLMNOPQRSTUVWXYZxyz0123456789abcdefghij';
  assert.deepEqual(hits('cm.yaml', 'data:\n  ssl-session-ticket-key: "' + b64 + '"\n  ssl-session-ticket-key-note: x'), ['2 private-key-file ' + C, '2 tls-classic ' + C]);
});

test('Apache: proxy client certificates, the proxy engine, ECDH parameters, mod_md, mod_session_crypto, mod_auth_openidc, mod_auth_mellon; nginx ACME, HAProxy jwt_verify, lighttpd secdownload', () => {
  const proxy = lines('<VirtualHost *:443>', '  SSLProxyEngine on', '  SSLProxyMachineCertificateFile conf/proxy-client.pem', '  SSLProxyMachineCertificatePath /etc/pki/proxy', '  SSLProxyMachineCertificateChainFile /etc/pki/chain.pem',
    '  SSLProxyCACertificatePath /etc/pki/ca', '  SSLProxyVerify require', '  SSLProxyVerify none', '</VirtualHost>');
  assert.deepEqual(hits('proxy.conf', proxy), ['2 tls-classic ' + C, '3 private-key-file ' + C, '3 tls-classic ' + C, '3 x509-classic ' + ID, '4 tls-classic ' + C, '4 x509-classic ' + ID,
    '5 tls-classic ' + C, '5 x509-classic ' + ID, '6 tls-classic ' + C, '6 x509-classic ' + ID, '7 x509-classic ' + ID]);
  assert.deepEqual(hits('ecdh.conf', 'SSLOpenSSLConfCmd ECDHParameters secp384r1\nSSLOpenSSLConfCmd ECDHParameters Automatic'), ['1 tls-classic ' + C]);
  assert.deepEqual(hits('ecdh.conf', 'SSLOpenSSLConfCmd ECDHParameters X25519MLKEM768'), ['1 tls-pq-hybrid ' + C]);
  // mod_md: a managed domain's certificate, RSA 2048 unless MDPrivateKeys says; its static certificate and key files
  assert.deepEqual(hits('md.conf', lines('MDomain example.org www.example.org', 'MDCertificateAgreement accepted', 'MDCertificateFile /etc/md/a.crt', 'MDCertificateKeyFile md/a.key')),
    ['1 rsa ' + ID, '1 x509-classic ' + ID, '3 tls-classic ' + C, '3 x509-classic ' + ID, '4 private-key-file ' + C, '4 tls-classic ' + C]);
  assert.ok(vias('md.conf', 'MDomain example.org').includes('mod_md default key, RSA 2048'));
  assert.deepEqual(hits('md.conf', lines('<MDomainSet example.net>', '  MDPrivateKeys secp384r1 rsa3072', '</MDomainSet>', 'MDPrivateKeys RSA 4096')), ['1 x509-classic ' + ID, '2 p-384 ' + ID, '2 rsa ' + ID, '4 rsa ' + ID]);
  assert.deepEqual(hits('md.conf', lines('MDomain is set below', 'MDomain localhost', 'MDPrivateKeys ;;')), []);
  assert.deepEqual(hits('md.yaml', 'notes: |\n  MDomain example.org'), [], 'under a label');
  // mod_session_crypto: the cipher SessionCryptoCipher names, else aes256 where sessions are on and a passphrase is set
  assert.deepEqual(hits('session.conf', lines('Session On', 'SessionCookieName session path=/', 'SessionCryptoPassphrase secret')), ['3 aes-256 ' + C]);
  assert.deepEqual(hits('session.conf', lines('Session On', 'SessionCryptoCipher 3des192', 'SessionCryptoPassphraseFile conf/pass')), ['2 3des ' + C]);
  assert.deepEqual(hits('session.conf', 'SessionCryptoPassphrase secret'), [], 'sessions not on');
  assert.deepEqual(hits('session.conf', lines('SessionCryptoPassphrase secret', 'SessionCryptoCipher aes128', 'SessionCryptoCipher blowfish')), ['2 aes-128 ' + C]);
  assert.deepEqual(hits('session.yaml', lines('help: |', '  Session On', '  SessionCryptoCipher aes128', '  SessionCryptoPassphrase x')), []);
  // mod_auth_openidc and mod_auth_mellon: JWS and JWE algorithms, an XML signature method, signing keys and certificates
  assert.deepEqual(hits('openidc.conf', lines('OIDCIDTokenSignedResponseAlg RS256', 'OIDCIDTokenEncryptedResponseAlg RSA-OAEP', 'OIDCIDTokenEncryptedResponseEnc A256GCM', 'OIDCUserInfoSignedResponseAlg ES384', 'OIDCPrivateKeyFiles sig1#conf/oidc-sig.pem', 'OIDCPrivateKeyFiles /etc/httpd/oidc.pem')),
    ['1 jwt-rs ' + ID, '2 rsa-oaep ' + C, '3 aes-256 ' + C, '4 jwt-es ' + ID, '5 private-key-file ' + C]);
  assert.deepEqual(hits('mellon.conf', lines('<Location />', '  MellonSPPrivateKeyFile saml/sp.key', '  MellonSPCertFile /etc/httpd/saml/sp.crt', '  MellonSignatureMethod rsa-sha1', '  MellonSPCertFile is the file', '</Location>')),
    ['2 private-key-file ' + C, '3 x509-classic ' + ID, '4 rsa-pkcs1 ' + ID, '4 sha1 ' + ID]);
  assert.deepEqual(hits('mellon.yaml', 'notes: |\n  MellonSPCertFile /etc/httpd/saml/sp.crt'), [], 'under a label');
  // nginx's ACME module: the certificate it asks for, and the key its key= names
  assert.deepEqual(hits('acme.conf', lines('acme_issuer le { uri https://acme.example.test/directory; }', 'server {', '  acme_certificate le key=ecdsa:384;', '  acme_certificate le;', '  acme_certificate le example.test key=rsa:2048;', '  ssl_certificate $acme_certificate;', '}')),
    ['3 p-384 ' + ID, '3 x509-classic ' + ID, '4 x509-classic ' + ID, '5 rsa ' + ID, '5 x509-classic ' + ID]);
  // HAProxy's jwt_verify: the algorithm written there, or the one an ACL pins the variable it reads to
  const jwt = lines('frontend api', '  http-request set-var(txn.alg) http_auth_bearer,jwt_header_query("$.alg")', '  http-request deny unless { var(txn.alg) -m str RS256 }', '  http-request deny unless { var(txn.kid) -m str HS256 }',
    '  http-request deny unless { http_auth_bearer,jwt_verify(txn.alg,"/etc/haproxy/pub.pem") -m int 1 }', '  http-request deny unless { http_auth_bearer,jwt_verify("ES256","/etc/haproxy/ec.pem") -m int 1 }', '  http-request deny unless { http_auth_bearer,jwt_verify(txn.none,"/k.pem") -m int 1 }');
  assert.deepEqual(hits('haproxy.cfg', jwt), ['5 jwt-rs ' + ID, '6 jwt-es ' + ID]);
  // lighttpd's secure downloads: MD5 unless secdownload.algorithm names another
  assert.deepEqual(hits('lighttpd.conf', lines('server.modules += ( "mod_secdownload" )', 'secdownload.secret = "verysecret"', 'secdownload.uri-prefix = "/dl/"')), ['2 md5 ' + I]);
  assert.deepEqual(hits('lighttpd.conf', 'secdownload.algorithm = "hmac-sha256"\nsecdownload.secret = "verysecret"'), ['1 hmac-sha256 ' + I]);
  assert.deepEqual(hits('lighttpd.conf', 'secdownload.secret = ""\nsecdownload.uri-prefix = "/dl/"'), []);
});

test('performance: the nginx and Apache directive rules over a 2 MB text dense with them stay fast (what a whole file says is read once)', () => {
  const unit = lines('secure_link_md5 x;', 'auth_digest "r";', 'AuthType Digest', 'SessionCryptoPassphrase x', 'MDomain a.example', 'MellonSPCertFile a/b.crt',
    'http-request deny unless { jwt_verify(txn.a,"/k") }', 'secdownload.secret = "x"', 'sigalgs RSA+SHA1', 'ssl_session_ticket_key t.key;', '');
  const big = unit.repeat(Math.floor((2 * 1024 * 1024 - 100) / unit.length)), t0 = Date.now();
  for (const [re, fn] of MOD.RULES) { re.lastIndex = 0; let m, n = 0; while ((m = re.exec(big)) !== null && n++ < 5000) assert.ok(Array.isArray(fn(m, big, m.index, 'big.conf'))); }
  assert.ok(Date.now() - t0 < 30000);
  assert.deepEqual(hits('two.conf', lines('Session On', 'SessionCryptoPassphrase x')), ['2 aes-256 ' + C], 'and read again for the next file');
  assert.deepEqual(hits('two.conf', lines('Session Off', 'SessionCryptoPassphrase x')), []);
});
