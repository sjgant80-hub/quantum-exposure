// rules-config.mjs — service configuration, declarative resources and dependency manifests. TLS settings of servers and
// proxies (nginx, Apache, HAProxy, Envoy, Traefik, Caddy, ingress-nginx, Istio, PostgreSQL, MySQL, Redis, Kafka, Spring,
// Tomcat, MongoDB, RabbitMQ, Consul, Vault), certificates and keys declared as resources (cert-manager, Kubernetes,
// Terraform, CloudFormation, Ansible, cloud KMS, Vault), password hashes and JSON Web Keys written into configuration,
// and the single-purpose crypto libraries a manifest declares.
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
// It reads a setting with its value, never a bare word: a TLS key must name a protocol, a cipher or a group, a certificate
// key must name a file, a library must sit in a dependencies section. A key is read in every spelling (snake_case,
// kebab-case, camelCase, dotted Java properties) and a setting under a UI, help, example or ban-list block is a label.
// Every table is plain words split when it loads, and every lookup is a Map, so no word reads as a use of this file.
import { table, aesOf, cipherOf, HASHES, HMACS } from './lexicon.mjs';

export const NAME = 'config';

const C = 'confidentiality', I = 'integrity', ID = 'identity';
const map = (spec) => new Map(Object.entries(table(spec)));
const base = (path) => String(path).replace(/\\/g, '/').split('/').pop().toLowerCase();
const norm = (s) => String(s).trim().toLowerCase().replace(/[-_.]+/g, '-');
const nk = (s) => String(s).toLowerCase().replace(/[-_]/g, '');
// the text before i on its line (at most 300 characters), and how deep a line sits (the "- " of a list item counts)
const before = (t, i) => t.slice(Math.max(0, i - 300), i).split('\n').pop();
const ind = (l) => /^[ \t]*(?:-[ \t]+)?/.exec(l)[0].length;

const NEVER = /(?!)/;
const APPLY = new Map([
  ['hcl', /^/], ['xml', /^/], ['json', /^/], ['key', /^/],
  ['hash', /\.(?:ya?ml|toml|conf|cfg|ini|cnf|properties|nginx)$|^(?:caddyfile|gemfile|gemfile\.lock|pipfile|setup\.py|mix\.exs|yarn\.lock|cargo\.lock|poetry\.lock)$|^(?:requirements|constraints)[\w.-]*\.txt$/],
  ['js', /^go\.mod$|\.gradle(?:\.kts)?$/],
]);
// translations are words for people: a locale folder, or a file named for a language
const LOCALE = /(?:^|\/)(?:i18n|l10n|locales?|translations?)\/|(?:^|\/)(?:en|fr|de|es|it|pt|nl|ja|zh|ko|ru|pl|sv|da|fi|nb|tr|ar|he|cs|uk|el|hu|ro|id|th|vi|hi)(?:[-_][a-z]{2})?\.json$/i;
/** applies(kind, path) → configuration, resource and manifest files: every HCL, XML and JSON file but translations, every
 *  key file, the configuration kinds among #-comment files (not scripts or Python), go.mod and Gradle builds */
export function applies(kind, path) { return (APPLY.get(kind) ?? NEVER).test(base(path)) && !LOCALE.test(String(path).replace(/\\/g, '/')); }

// integrity for hashes and MACs, confidentiality for ciphers, key agreement, TLS, password hashing and key files, else identity
const axisOf = (p) => (/^(?:sha|md5|blake|hmac|sri|git)/.test(p) ? I : /^(?:aes|chacha|xsalsa|nacl-box|x25519|x448|ml-kem|dh|ecdh|rc4|des|3des|dtls|tls|bcrypt|argon2|scrypt|pbkdf2|hkdf|rsa-oaep|private)/.test(p) ? C : ID);

// ── key algorithms, as clouds, Vault, Ansible, cert-manager and proxies spell them ──────────────────────────────────────
const HMAC_BITS = map('1:hmac-sha1 224:unknown 256:hmac-sha256 384:hmac-sha384 512:hmac-sha512');
const CURVE = '(?<![a-z])(?:p|ec|ecdsa|secp|nistp)[_-]?';
const KEYALG = [
  [/ml[_-]?kem|xwing|kyber/i, () => ['ml-kem']],
  [/ml[_-]?dsa|dilithium/i, () => ['ml-dsa']],
  [/slh[_-]?dsa|sphincs/i, () => ['slh-dsa']],
  [/hmac[_-]?(?:sha[_-]?)?(?:2[_-])?(1|224|256|384|512)?(?!\d)/i, (m) => [HMAC_BITS.get(m[1] ?? '256')]],
  [/aes[_-]?(128|192|256)/i, (m) => [aesOf(m[1])]],
  [/^aes/i, () => ['aes-unknown']],
  [/symmetric_default|google_symmetric_encryption/i, () => ['aes-256']],
  [/^oct(?:-hsm)?(?:_(\d+))?/i, (m) => [aesOf(m[1])]],
  [/chacha20/i, () => ['chacha20-poly1305']],
  [/rsa[\w-]*?oaep|oaep/i, () => ['rsa-oaep']],
  [/rsa[\w-]*?pss/i, () => ['rsa-pss']],
  [/rsa[\w-]*?pkcs1|withrsa/i, () => ['rsa-pkcs1']],
  [/rsa|^(?:1024|2048|3072|4096|8192)(?!\d)/i, () => ['rsa']],
  [/p[_-]?256[_-]?k|secp256k1/i, () => ['secp256k1']],
  [/ed25519/i, () => ['ed25519']], [/ed448/i, () => ['ed448']], [/x25519/i, () => ['x25519']], [/x448/i, () => ['x448']],
  [new RegExp(CURVE + '521', 'i'), () => ['ecdsa', 'p-521']],
  [new RegExp(CURVE + '384', 'i'), () => ['ecdsa', 'p-384']],
  [new RegExp(CURVE + '256|prime256v1', 'i'), () => ['ecdsa', 'p-256']],
  [/ecdsa|^ecc?(?:[_-]|$)/i, () => ['ecdsa']],
  [/(?:^|\W)dsa/i, () => ['dsa']],
];
/** keyAlg(s) → the primitives a key-type name stands for; ['unknown'] when it is a key but not one this table knows */
function keyAlg(s) {
  for (const [re, out] of KEYALG) { const m = re.exec(s); if (m) return out(m); }
  return ['unknown'];
}
// what a key is for, when the resource says: MAC first (GENERATE_VERIFY_MAC also says VERIFY)
const USAGE = [[/mac/i, I], [/sign|verify/i, ID], [/crypt|wrap|agree|kem/i, C]];
/** keyHits(s, usage, via) → hits for a key type; an elliptic-curve key used for agreement is ECDH */
function keyHits(s, usage, via) {
  const ax = USAGE.find(([re]) => re.test(usage))?.[1];
  return keyAlg(s).map((p) => { const a = ax ?? axisOf(p); return [a === C && p === 'ecdsa' ? 'ecdh' : p, a, via]; });
}
const known = (hits) => hits.filter((h) => h[0] !== 'unknown');
// the size or curve set beside a key type: "_521", "_P384"
const SIZE = /\b(?:key_?size|key_bits|rsa_bits|size|bits|ecdsa_curve|curve|named_curve|curve_?name)["']?[ \t]*[:=][ \t]*["']?([\w-]+)/gi;
const sizes = (s) => [...s.matchAll(SIZE)].map((m) => '_' + m[1]).join('');

// ── where a match sits ──────────────────────────────────────────────────────────────────────────────────────────────
/** siblings(t, i) → the line i sits on and the lines beside it at the same depth or deeper, up to a shallower line */
function siblings(t, i) {
  const up = t.slice(Math.max(0, i - 3000), i).split('\n'), pre = up.pop(), cur = ind(pre), down = t.slice(i, i + 3000).split('\n');
  const keep = (ls) => { const out = []; for (const l of ls) { if (l.trim() && ind(l) < cur) break; out.push(l); } return out; };
  const here = pre + down.shift();
  return [...keep(up.reverse()), here, ...keep(down)].join('\n');
}
/** children(t, i, cur) → the line at i and at most 40 lines below it that sit deeper than cur */
function children(t, i, cur) {
  const down = t.slice(i, i + 3000).split('\n'), out = [down.shift()];
  for (const l of down.slice(0, 40)) { if (l.trim() && ind(l) <= cur) break; out.push(l); }
  return out.join('\n');
}
/** parents(t, i) → the YAML keys (or indented JSON keys) a match sits under, nearest first */
function parents(t, i) {
  const lines = t.slice(Math.max(0, i - 4000), i).split('\n'), out = [];
  let cur = ind(lines.pop());
  for (const l of lines.reverse()) {
    const m = /^([ \t]*(?:-[ \t]+)?)["']?([\w.\/-]+)["']?[ \t]*:(?:[ \t]|$)/.exec(l);
    if (m?.[1].length < cur) { out.push(m[2]); cur = m[1].length; }
  }
  return out;
}
/** owners(t, i) → every key a match sits under, nearest first: the open {…} and […] of JSON or a flow map, then YAML */
function owners(t, i) {
  let w = t.slice(Math.max(0, i - 4000), i), prev;
  do { prev = w; w = w.replace(/\{[^{}]*\}|\[[^[\]]*\]/g, ''); } while (w !== prev);
  return [...[...w.matchAll(/["']?([\w.\/-]+)["']?[ \t]*[:=][ \t]*[{[]/g)].map((m) => m[1]).reverse(), ...parents(t, i)];
}
// a block written for people or listing what is refused: what sits under it is a label, an example or a ban, not a setting
const LABELS = /^(?:ui|i18n|l10n|locales?|messages?|msg|strings|texts?|titles?|copy|docs?|readme|changelog|notes?|comments?|summary|usage|help|descriptions?|examples?|samples?|placeholders?|hints?|tooltips?|translations?|glossary|faq|banned|forbidden|deprecated|disallowed|denied|denylist|blocklist|rejected|choices|enum)$/i;
/** doc(t, i) → the YAML document around i (between --- lines), at most 6000 characters either side */
const doc = (t, i) => t.slice(Math.max(0, i - 6000), i).split(/^---/m).pop() + t.slice(i, i + 6000).split(/^---/m)[0];
/** hclType(t, i) → the type of the Terraform resource whose block holds i ('' when none) */
// (the last resource header before i, unless its block has closed: terraform fmt closes a resource with } at column 0)
function hclType(t, i) {
  const w = t.slice(Math.max(0, i - 6000), i), h = [...w.matchAll(/resource[ \t]+"([\w-]+)"[ \t]+"[^"\n]*"[ \t]*\{/g)].pop();
  return /\n\}/.test(w.slice(h?.index ?? w.length)) ? '' : h?.[1] ?? '';
}
/** section(t, i) → the TOML or INI section a line sits in ('' before any) */
const section = (t, i) => [...t.slice(Math.max(0, i - 20000), i).matchAll(/^[ \t]*\[\[?([^\]\n]+)\]/gm)].pop()?.[1].trim() ?? '';
// a setting whose block says enabled: false is not in force
const OFF = /(?:^|[\s{,])["']?enabled?["']?[ \t]*[:=][ \t]*["']?(?:false|no|off)\b/im;

// ── TLS settings ──────────────────────────────────────────────────────────────────────────────────────────────────────
// type: G groups or curves offered, P protocols, ciphers or a policy pinned, Z protocols or ciphers taken away, C a
// certificate loaded, K a private key loaded, B a store holding both, D Diffie-Hellman parameters, A client certificates
// required, E TLS switched on, S how passwords are hashed, T a key type, R certificates issued for it, M a TLS mode, N a
// certificate named under tls, L enabled under ssl or tls, KS a cloud KMS key spec, AL a key, token, hash or cipher
// algorithm, H the digest certificates are signed with, RB an RSA key size, X certificate request settings, EN Kerberos
// encryption types. A name is written with _ between its words and read with -, _ or nothing there; "+" joins two words.
const KEYS = [
  'G ssl_ecdh_curve ssl_ecdh_curves ssl_groups ecdh_curves ecdh_curve curve_preferences jdk.tls.named_groups ssl_default_bind_curves ssl_default_server_curves named_groups named_curves supported_groups elliptic_curves tls_groups tls_curves tls_ecdh_curve curves groups ecdhe ssl_conf_command+groups ssl_conf_command+curves ssl_openssl_conf_cmd+groups ssl_openssl_conf_cmd+curves ssl_curve_list ssl_curves',
  'P ssl_protocols ssl_ciphers ssl_protocol ssl_cipher_suite ssl_proxy_protocol ssl_proxy_cipher_suite ssl_default_bind_ciphers ssl_default_bind_ciphersuites ssl_default_bind_options ssl_default_server_ciphers ssl_default_server_ciphersuites ssl_default_server_options ssl_min_ver ssl_max_ver tls_minimum_protocol_version tls_maximum_protocol_version cipher_suites ciphers cipher_suite cipher_list min_protocol_version max_protocol_version ssl_min_protocol_version ssl_max_protocol_version tls_version tls_versions ssl_cipher ssl_ciphersuites tls_ciphersuites tls_protocols tls_ciphers tls_protos tls_cipher_config ssl.enabled.protocols ssl.protocol ssl.cipher.suites enabled_protocols ssl_enabled_protocols protocols include_protocols include_cipher_suites jdk.tls.client.protocols jdk.tls.server.protocols https.protocols https_protocols protocol_min protocol_max min_version max_version min_tls_version max_tls_version tls_min_version tls_max_version tls_version_min tls_version_max minimum_tls_version minimum_protocol_version ssl_minimal_tls_version_enforced tls_security_policy security_policy security_policy_name ssl_policy tls_policy policy_name ssl_negotiation_policy aws_load_balancer_ssl_negotiation_policy ssl_conf_command+ciphersuites ssl_conf_command+min_protocol ssl_conf_command+cipher_string ssl_openssl_conf_cmd+min_protocol ssl_openssl_conf_cmd+ciphersuites ssl_openssl_conf_cmd+cipher_string ssl_min_protocol ssl_cipher_list ssl_version ssl_version_min supported_protocols min_protocol cipher_string',
  'Z disabled_protocols exclude_protocols exclude_cipher_suites jdk.tls.disabled_algorithms tls_disabled_protocols',
  'C ssl_certificate certificate_body ssl_client_certificate ssl_trusted_certificate ssl_certificate_file ssl_certificate_chain_file ssl_ca_certificate_file ssl_ca_certificate_path ssl_proxy_ca_certificate_file certificate_chain cert_chain_file trusted_ca trusted_certificate cert_file ca_files ca_file cacert_file ca_cert ca_certs ca_cert_file certificate_file certificate_path cert_path tls_cert_file tls_ca_cert_file tls_client_cert_file tls_ca_file tls_cert tls_ca tls_ca_cert ssl_cert_file ssl_ca_file ssl_cert ssl_ca ssl.certificate ssl.truststore.location ssl.keystore.certificate.chain trust_store truststore_file crt crt_list cert certificate ca root_ca root_ca_file client_ca client_ca_file ssl_root_cert trusted_ca_file certificate_authorities certificate.files truststore.path aws_load_balancer_ssl_cert',
  'K ssl_certificate_key ssl_certificate_key_file key_file tls_key_file tls_client_key_file ssl_key_file ssl_key ssl.key private_key_file private_key private_key_path certificate_private_key tls_key tls_key_path ssl_key_path tls_private_key_file cert_key certificate.key_files ansible_ssh_private_key_file ssh_private_key_file ssh_key_file',
  'B key_store keystore_file ssl.keystore.location certificate_keystore_file certificate_key_file tls_certificate_key_file pem_key_file keystore.path key_store_path certificate.key_store_file',
  'D ssl_dhparam ssl_dh ssl_openssl_conf_cmd+dh_parameters ssl_dh_param_file tune.ssl.default_dh_param ssl_dh_params_file tls_dh_params_file tls_dhe_params dhparam dh_params dh_param_file',
  'A ssl_verify_client ssl.client.auth client_auth client_auth_type auth_tls_verify_client verify_client verify_client_cert require_client_cert tls_auth_clients require_client_certificate certificate_verification client_certificate_mode proxy_ssl_verify client_cert_auth verify_incoming verify_incoming_rpc verify_incoming_https fail_if_no_peer_cert',
  'E ssl tls ssl_engine ssl_enabled tls_enabled enable_ssl enable_tls use_ssl use_tls ssl.enabled tls.enabled require_secure_transport tls_port ssl_port tls_verify start_tls listeners.ssl.default',
  'S password_encryption sasl.mechanism sasl.enabled.mechanisms sasl_mechanism sasl_mechanisms authentication_mechanisms auth_mechanism default_authentication_plugin authentication_policy postgres_host_auth_method auth_method auth_host auth_local',
  'T key_type', 'R cert_resolver certificates_resolvers cert-manager.io/cluster-issuer cert-manager.io/issuer', 'M mode', 'N secret_name credential_name certificate_refs', 'L enabled',
  'KS customer_master_key_spec key_spec',
  'AL algorithm algorithms alg key_algorithm key_alg signing_algorithm signature_algorithm sig_alg signing_alg signing_algs jwt_algorithm jwt_alg jwt_signing_algorithm token_algorithm jws_alg jws_algorithm jws_algorithms id_token_signed_response_alg id_token_signing_alg_values_supported default_signature_algorithm token_endpoint_auth_signing_alg request_object_signing_alg userinfo_signed_response_alg hash_algorithm hashing_algorithm digest_algorithm checksum_algorithm password_hash_algorithm password_hashing_algorithm cipher cipher_algorithm cipher_name encryption_cipher encryption_algorithm symmetric_algorithm enc',
  'H default_md', 'RB default_bits', 'X distinguished_name x509_extensions req_extensions', 'EN default_tkt_enctypes default_tgs_enctypes permitted_enctypes supported_enctypes',
].flatMap((l) => { const [type, ...names] = l.split(' '); return names.map((n) => [n, type]); });
const KEYN = new Map(KEYS.map(([n, type]) => [nk(n), type]));
// a key may follow a prefix that names which side of the connection it sets: client_tls_ciphers, peer-cert-file
const PREFIX = '(?:(?:client|server|proxy|upstream|downstream|backend|frontend|admin|grpc|uwsgi|internal|external|peer|cluster|listener|replication|kc)[-_])?';
const keySrc = (n) => n.replace(/\./g, '\\.').replace(/\+/g, '[ \\t]+').replace(/[-_]/g, '[-_]?');
// a key in its spellings: "key value", "key: value", "key = value", "key"=, "key" =>, an XML attribute; -Dkey= and --key=
const keyRe = (names) => new RegExp(`(?<![\\w$-](?<!-D)(?<!--))${PREFIX}(${names.sort((a, b) => b.length - a.length).map(keySrc).join('|')})["']?(?=[ \\t]*[:=]|[ \\t]+[^\\s:=])`, 'gi');
const ALL_KEYS = keyRe(KEYS.map(([n]) => n));
const GROUP_KEYS = keyRe(KEYS.filter(([, type]) => type === 'G').map(([n]) => n));
// where a key may start: a line (after indentation, a list dash, a quote or a dotted or slashed prefix), after { ( , ; ? &
// inside an XML tag, after -D or --, or among the options of an HAProxy bind or server line
// (a ";" that starts a line is an INI comment, not a separator)
const KEYPOS = /^[ \t]*(?:-[ \t]+)?["']?[\w.\/-]*$|(?:\S[ \t]*[,;?&]|[{(])[ \t]*["']?[\w.\/-]*$|<\w[^>]*[ \t]$|(?:^|[\s"'=])(?:-D|--)$|^[ \t]*(?:bind|server|default-server)[ \t][^\n]*[ \t]$/;
const HAPROXY = /^[ \t]*(?:bind|server|default-server)[ \t]/;

/** valueAt(t, j, one) → the value after a key: a [flow list] across lines, the deeper lines below when the line holds
 * none (a block list or map), or the rest of the line up to a ";", or a quoted string (only its first word for an HAProxy
 * option) */
function valueAt(t, j, one) {
  const r = t.slice(j, j + 2000), head = /^["']?[ \t]*(?:[:=]>?)?[ \t]*([^\n]*)/.exec(r)[1].trim();
  if (head.startsWith('[')) return /\[[^\]]*/.exec(r)[0];
  if (/^[|>]?$/.test(head)) return children(t, j, ind(before(t, j))).split('\n').slice(1).join('\n');
  const q = /^(["'])(.*?)\1/.exec(head), v = (q ? q[2] : head).split(';')[0];
  return one ? v.split(/\s/)[0] : v;
}

const PQ_GROUP = /mlkem|kyber/i;
const CLASSIC_GROUP = /^(?:x25519|x448|p-?(?:256|384|521)|prime256v1|secp(?:256|384|521)r1|secp256k1|curvep(?:256|384|521)|ffdhe(?:2048|3072|4096|6144|8192)|brainpoolp\d+(?:r1|tls13)|nistp(?:256|384|521))$/i;
/** groupsOf(v) → { pq, cl } counts when every word of the value is a TLS group name, else null (a label is not a list) */
function groupsOf(v) {
  const toks = v.match(/[A-Za-z][\w-]*/g) ?? [], pq = toks.filter((x) => PQ_GROUP.test(x)).length, cl = toks.filter((x) => CLASSIC_GROUP.test(x)).length;
  return toks.length && pq + cl === toks.length ? { pq, cl } : null;
}
// does the file name its TLS groups anywhere? (then a protocol or cipher pin says nothing more about key exchange)
const memo = { t: null, v: false };
function named(t) {
  if (memo.t !== t) { memo.t = t; memo.v = [...t.matchAll(GROUP_KEYS)].some((m) => groupsOf(valueAt(t, m.index + m[0].length, HAPROXY.test(before(t, m.index))))); }
  return memo.v;
}
const marker = (t, via) => (named(t) ? [] : [['tls-classic', C, via]]);

// a value that pins TLS: a protocol version, a cipher-suite name or OpenSSL cipher keyword, or a named policy
// (a bare "1.2" counts only as the whole value)
const STRONG_V = /(?<![a-z\d])(?:tlsv?1(?:[._]?[0-3])?|sslv[23]|tls_1_[0-3]|versiontls1[0-3])(?!\d)|^["']?1\.[0-3]["']?\s*[,;}]?\s*$/i;
const STRONG_C = /(?:^|[\s:'",!+@[-])(?:ECDHE|EECDH|DHE|EDH|AES\d*|CHACHA20|ARIA\d*|CAMELLIA\d*|3DES|DES|RC4|kEECDH|kEDH|kRSA)[-_+:\s'",\]]|TLS_[A-Z0-9]+_|(?:^|[\s:'"])(?:HIGH|MEDIUM|DEFAULT|PROFILE=SYSTEM)(?!\w)|[!-](?:aNULL|eNULL|MD5|RC4|3DES|DES|EXPORT|EXP|LOW)\b|Polic(?:y|ies)[-\d]/;
const pins = (v) => STRONG_V.test(v) || STRONG_C.test(v);
// a value written for people (two plain words in a row, not parts of hyphenated names, or a word that joins a sentence) is
// a label, not a setting
const LABEL = /(?<![\w-])[A-Za-z][a-z]{2,}[ \t]+[a-z]{2,}(?![\w-])|(?:^|[\s,(])(?:and|or|the|is|are|with|for|only|use|not|e\.g\.)(?=[\s,)])/i;
const PQ_POLICY = /(?:^|[\W_])PQ(?:[\W_]|$)|mlkem|kyber/i;
const WEAK = [[/RC4/i, 'rc4'], [/3DES|DES[-_]CBC3|DES[-_]EDE/i, '3des'], [/(?:^|[-_+])DES[-_]CBC[-_]/i, 'des'], [/^(?:TLS_)?(?:DHE|EDH)[-_]/i, 'dh']];
/** weak(v) → broken ciphers a cipher list offers (an entry after ! or - is taken away, not offered) */
function weak(v) {
  const on = (v.match(/[^\s:,;'"[\]]+/g) ?? []).filter((x) => !/^[!-]/.test(x));
  return WEAK.filter(([re]) => on.some((x) => re.test(x))).map(([, p]) => [p, C, 'TLS cipher list offers ' + p]);
}
const PATHISH = /(?:^|[\s"'=:({,[])[\w.$~-]*\/[\w.\/-]*\w|[\w-]\.(?:pem|crt|cer|der|p12|pfx|jks|key|keystore|truststore|bcfks|p7b)\b/i;
const KEYPATH = /(?:classpath:|file:)?[\w.$~{}\\\/:-]*(?:\.(?:pem|key|p12|pfx|jks|keystore|der|p8)\b|id_(?:rsa|ed25519|ecdsa|dsa)(?![\w.]))/i;
/** inRepo(v, k) → private-key-file when the value loads a key by a path inside the repository (relative, or classpath:) */
function inRepo(v, k) {
  const p = KEYPATH.exec(v.replace(/\$\{path\.(?:module|root|cwd)\}\//g, '').replace(/\{\{[^}]*\}\}/g, '{{}}'));
  return p && !/^(?:file:)?(?:[\/~$%{}\\]|[a-z]:[\\\/])/i.test(p[0]) ? [['private-key-file', C, 'private key file in the repository, ' + k]] : [];
}
// an SSH key file by its conventional name: what it holds, and no TLS endpoint
const SSH_FILE = /id_(rsa|ed25519|ecdsa|dsa)\b/;
const SSH = map('rsa:ssh-rsa rsa1:ssh-rsa ed25519:ssh-ed25519 ecdsa:ssh-ecdsa dsa:dsa');
const sshOf = (k) => SSH.get(String(k).toLowerCase()) ?? 'unknown';
const EMPTY = /^["']?\s*(?:off|none|false|no|0|null|~|disabled?|optional_no_ca)?\s*["']?[,;]?\s*$/i;
const ON = /^["']?(?:on|true|yes|1|required?|always|\d{2,5})["']?[,;]?\s*$/i;
const AUTH = [[/scram-sha-1\b/i, 'pbkdf2-sha1'], [/scram-sha-(?:256|512)/i, 'pbkdf2-sha256'], [/(?:^|[^\w-])md5\b/i, 'md5'], [/mysql_native_password/i, 'sha1'], [/sha256_password|caching_sha2_password/i, 'sha-256']];
const TLSP = /^(?:tls|ssl)$/i;
const DIGEST = new Map(Object.entries(HASHES)), HMAC = new Map(Object.entries(HMACS));
const KRB = [[/^aes256/i, 'aes-256'], [/^aes128/i, 'aes-128'], [/^aes$/i, 'aes-unknown'], [/hmac-sha1/i, 'hmac-sha1'], [/^(?:des3|des-cbc3|des-ede3)/i, '3des'], [/^des-(?:cbc-|hmac)|^des$/i, 'des'], [/^(?:rc4|arcfour)/i, 'rc4']];

// algorithms by name: JOSE (JWS and JWE), and the one word a hash, password-hash, HMAC, signature or cipher setting holds
const JOSE = map('RS256:jwt-rs RS384:jwt-rs RS512:jwt-rs ES256:jwt-es ES384:jwt-es ES512:jwt-es ES256K:jwt-es PS256:jwt-ps PS384:jwt-ps PS512:jwt-ps HS256:jwt-hs HS384:jwt-hs HS512:jwt-hs EDDSA:jwt-eddsa RSA-OAEP:rsa-oaep RSA-OAEP-256:rsa-oaep RSA-OAEP-384:rsa-oaep RSA-OAEP-512:rsa-oaep RSA1_5:rsa-pkcs1 ECDH-ES:ecdh ECDH-ES+A128KW:ecdh:aes-128 ECDH-ES+A192KW:ecdh:aes-192 ECDH-ES+A256KW:ecdh:aes-256 A128KW:aes-128 A192KW:aes-192 A256KW:aes-256 A128GCMKW:aes-128 A192GCMKW:aes-192 A256GCMKW:aes-256 A128GCM:aes-128 A192GCM:aes-192 A256GCM:aes-256 A128CBC-HS256:aes-128 A192CBC-HS384:aes-192 A256CBC-HS512:aes-256 PBES2-HS256+A128KW:pbkdf2-sha256:aes-128 PBES2-HS384+A192KW:pbkdf2-sha256:aes-192 PBES2-HS512+A256KW:pbkdf2-sha256:aes-256');
/** jose(v) → every JOSE algorithm a value names (a JWT signature is identity; a JWE key or content algorithm is secrecy) */
const jose = (v) => (v.match(/[\w+-]+/g) ?? []).flatMap((x) => [].concat(JOSE.get(x.toUpperCase()) ?? []).map((p) => [p, /^jwt/.test(p) ? ID : C, 'JOSE algorithm ' + x]));
const WORD = map([
  'bcrypt:bcrypt bcrypt-sha256:bcrypt argon2:argon2 argon2id:argon2 argon2i:argon2 argon2d:argon2 scrypt:scrypt pbkdf2:pbkdf2-sha1 pbkdf2-sha1:pbkdf2-sha1 pbkdf2-sha256:pbkdf2-sha256 pbkdf2-sha512:pbkdf2-sha256 pbkdf2-stretch:pbkdf2-sha256',
  'sha1:sha1 sha-1:sha1 md5:md5 sha256:sha-256 sha-256:sha-256 sha384:sha-384 sha-384:sha-384 sha512:sha-512 sha-512:sha-512 sha3-256:sha3 sha3-384:sha3 sha3-512:sha3 blake2b:blake2 blake2s:blake2 blake3:blake3',
  'hmac-sha1:hmac-sha1 hmacsha1:hmac-sha1 hmac-sha256:hmac-sha256 hmacsha256:hmac-sha256 hmac-sha384:hmac-sha384 hmacsha384:hmac-sha384 hmac-sha512:hmac-sha512 hmacsha512:hmac-sha512 hmac-md5:hmac-md5 hmacmd5:hmac-md5',
  'md5withrsa:rsa-pkcs1 sha1withrsa:rsa-pkcs1 sha256withrsa:rsa-pkcs1 sha384withrsa:rsa-pkcs1 sha512withrsa:rsa-pkcs1 sha256withecdsa:ecdsa sha384withecdsa:ecdsa sha512withecdsa:ecdsa rsassa-pss:rsa-pss xchacha20-poly1305:chacha20-poly1305 xsalsa20-poly1305:xsalsa20-poly1305',
].join(' '));
const CIPHER = /^(?:aes|chacha20|des|3des|rc4)(?![a-z])/;
// one-time passwords take a hash name and use it as an HMAC
const OTP = /otp|mfa|2fa/i;
// key-ish setting names, and the blocks a key algorithm is set under
const KEYNAME = /^(?:key|sign|signature|encryption)/;
const KEYOWNER = /key|cert|tls|ssl|pki|acme|sign|issuer|^ca$/i;
/** word(v, mac) → what a one-word algorithm setting names: a password hash, hash (an HMAC under a one-time password),
 *  HMAC, signature or cipher; [] when it names none */
function word(v, mac) {
  const w = (/[\w.\/+-]+/.exec(v)?.[0] ?? '').toLowerCase().replace(/_/g, '-'), p = WORD.get(w);
  const q = (mac && HMAC.get(w)) || p;
  return q ? [[q, axisOf(q), 'algorithm ' + w]] : CIPHER.test(w) ? [[cipherOf(w), C, 'cipher ' + w]] : [];
}

const KV = {
  // a list that offers an ML-KEM hybrid is a post-quantum offer; a classic fallback beside it does not make it classic
  G: (v, t, k) => { const g = groupsOf(v); return g ? (g.pq ? [['tls-pq-hybrid', C, 'TLS groups ' + k]] : g.cl ? [['tls-classic', C, 'TLS groups ' + k]] : []) : []; },
  P: (v, t, k) => (pins(v) ? [...(PQ_POLICY.test(v) ? [['tls-pq-hybrid', C, 'TLS policy ' + k]] : marker(t, 'TLS settings ' + k)), ...weak(v)] : []),
  Z: (v, t, k) => (pins(v) ? marker(t, 'TLS settings ' + k) : []),
  C: (v, t, k) => (PATHISH.test(v) ? [['x509-classic', ID, 'certificate loaded, ' + k], ...marker(t, 'TLS certificate ' + k)] : []),
  K: (v, t, k) => { const s = SSH_FILE.exec(v); return PATHISH.test(v) ? [...inRepo(v, k), ...(s ? [[sshOf(s[1]), ID, 'SSH key file ' + k]] : marker(t, 'TLS key ' + k))] : []; },
  B: (v, t, k) => [...KV.C(v, t, k), ...KV.K(v, t, k)],
  D: (v, t, k) => (EMPTY.test(v) ? [] : [['dh', C, 'DH parameters ' + k]]),
  A: (v, t, k) => (EMPTY.test(v) ? [] : [['x509-classic', ID, 'client certificates required, ' + k]]),
  E: (v, t, k) => (ON.test(v) ? marker(t, 'TLS switched on, ' + k) : []),
  S: (v, t, k) => AUTH.filter(([re]) => re.test(v)).map(([, p]) => [p, C, 'password hashing ' + k]),
  T: (v, t, k, i) => known(keyHits(v + sizes(siblings(t, i)), '', 'key type ' + k)),
  R: (v, t, k) => [['x509-classic', ID, 'certificates issued, ' + k], ...marker(t, 'TLS certificates issued, ' + k)],
  M: (v, t, k, i) => {
    if (/^["']?(?:require|prefer|allow)(?:TLS|SSL)\b/i.test(v)) return marker(t, 'TLS mode ' + v.slice(0, 20));
    const p = owners(t, i)[0], mutual = /^["']?(?:SIMPLE|MUTUAL|ISTIO_MUTUAL|OPTIONAL_MUTUAL|Terminate)\b/.exec(v), strict = /^["']?(?:STRICT|PERMISSIVE)\b/.test(v);
    const tls = TLSP.test(p) && mutual, mtls = /^mtls$/i.test(p) && strict;
    return [...(tls || mtls ? [['tls-classic', C, 'TLS mode ' + k]] : []), ...(mtls || /MUTUAL/.test(tls) ? [['x509-classic', ID, 'mutual TLS certificates']] : [])];
  },
  N: (v, t, k, i) => (TLSP.test(owners(t, i)[0]) && !EMPTY.test(v) ? [['x509-classic', ID, 'TLS certificate secret ' + k], ...marker(t, 'TLS certificate secret ' + k)] : []),
  L: (v, t, k, i) => (TLSP.test(owners(t, i)[0]) ? KV.E(v, t, k) : []),
  KS: (v, t, k, i) => (/^\w+$/.test(v) ? keyHits(v, /\b(?:key_usage|keyusage)["']?[ \t]*[:=][ \t]*["']?(\w+)/i.exec(siblings(t, i))?.[1] ?? '', 'KMS key spec ' + v) : []),
  H: (v, t, k) => { const h = DIGEST.get((/[\w-]+/.exec(v)?.[0] ?? '').toLowerCase()); return h ? [[h, axisOf(h), 'certificate digest ' + k]] : []; },
  RB: (v, t, k) => (/^["']?\d{3,5}\b/.test(v) ? [['rsa', ID, 'RSA key size ' + k]] : []),
  X: (v, t, k) => (EMPTY.test(v) ? [] : [['x509-classic', ID, 'certificate request settings ' + k]]),
  EN: (v, t, k) => { const tok = v.match(/[\w-]+/g) ?? []; return KRB.filter(([re]) => tok.some((x) => re.test(x))).map(([, p]) => [p, axisOf(p), 'Kerberos enctype ' + p]); },
  AL: (v, t, k, i) => {
    const named = jose(v);
    if (named.length) return named;
    const own = owners(t, i), one = /^[^[\n][^\n]*$/.test(v) ? word(v, own.some((o) => OTP.test(o)) || OTP.test(before(t, i))) : [];
    if (one.length) return one;
    const s = sizes(siblings(t, i));
    if (/^(?:tls_|google_kms|google_privateca|google_service_account_key|aws_acm|vault_|oci_kms|azurerm_key_vault|acme_)/.test(hclType(t, i)) || /AWS::(?:CertificateManager|ACMPCA)/.test(doc(t, i))) return known(keyHits(v + s, v, 'key algorithm ' + k));
    if (/^privatekey$/i.test(own[0])) return known(keyHits(v + (s || '_256'), v, 'cert-manager private key'));
    return KEYNAME.test(k) || own.some((o) => KEYOWNER.test(o)) ? known(keyHits(v + s, v, 'key algorithm ' + k)) : [];
  },
};
function kv(m, t, i) {
  const pre = before(t, i), k = m[1].toLowerCase().replace(/[ \t]+/g, ' ');
  const v = valueAt(t, i + m[0].length, HAPROXY.test(pre));
  if (!KEYPOS.test(pre) || LABEL.test(v)) return [];
  // what the setting says first; then (only for a setting that says something) whether its block is off or a label
  const said = KV[KEYN.get(nk(k.replace(' ', '+')))](v, t, k, i);
  return said.length && !OFF.test(siblings(t, i)) && !owners(t, i).some((o) => LABELS.test(o)) ? said : [];
}

// ── resources by type ───────────────────────────────────────────────────────────────────────────────────────────────
const X509_RESOURCES = new Set('tls_self_signed_cert tls_cert_request tls_locally_signed_cert aws_acm_certificate aws_acmpca_certificate_authority aws_acmpca_certificate aws_iam_server_certificate aws_iam_signing_certificate aws_iot_certificate azurerm_key_vault_certificate azurerm_app_service_certificate google_privateca_certificate_authority google_privateca_certificate google_compute_ssl_certificate google_compute_region_ssl_certificate google_compute_managed_ssl_certificate google_certificate_manager_certificate vault_pki_secret_backend_root_cert vault_pki_secret_backend_intermediate_cert_request vault_pki_secret_backend_root_sign_intermediate vault_pki_secret_backend_cert vault_pki_secret_backend_sign kubernetes_certificate_signing_request kubernetes_certificate_signing_request_v1 acme_certificate cloudflare_origin_ca_certificate digitalocean_certificate AWS::CertificateManager::Certificate AWS::ACMPCA::CertificateAuthority AWS::ACMPCA::Certificate AWS::IAM::ServerCertificate AWS::IoT::Certificate'.split(' '));
// what a resource holds when its block does not say: [block lacks this, primitive, axis, why]
const DEFAULTS = new Map([
  ['aws_kms_key', [/\b(?:customer_master_key_spec|key_spec)\b/, 'aes-256', C, 'KMS key, symmetric default AES-256']],
  ['AWS::KMS::Key', [/\bKeySpec\b/, 'aes-256', C, 'KMS key, symmetric default AES-256']],
  ['google_kms_crypto_key', [/\balgorithm\b|\bpurpose[ \t]*=[ \t]*"(?!ENCRYPT_DECRYPT")/, 'aes-256', C, 'Cloud KMS key, symmetric default AES-256']],
  ['vault_transit_secret_backend_key', [/\btype[ \t]*=/, 'aes-256', C, 'Vault transit key, default aes256-gcm96']],
  ['aws_acm_certificate', [/\bkey_algorithm\b|\bprivate_key\b/, 'rsa', ID, 'ACM certificate, default RSA 2048']],
  ['AWS::CertificateManager::Certificate', [/\bKeyAlgorithm\b/, 'rsa', ID, 'ACM certificate, default RSA 2048']],
  ['vault_pki_secret_backend_root_cert', [/\bkey_type\b/, 'rsa', ID, 'Vault PKI, default RSA 2048']],
  ['vault_pki_secret_backend_intermediate_cert_request', [/\bkey_type\b/, 'rsa', ID, 'Vault PKI, default RSA 2048']],
  ['google_service_account_key', [/\bkey_algorithm\b/, 'rsa', ID, 'service account key, default RSA 2048']],
  ['aws_cloudfront_public_key', [NEVER, 'rsa', ID, 'CloudFront signing key, RSA']],
  ['aws_lb_listener', [/\bssl_policy\b|\bprotocol[ \t]*=[ \t]*"(?!HTTPS"|TLS")/, 'tls-classic', C, 'listener on the default TLS policy']],
  ['aws_alb_listener', [/\bssl_policy\b|\bprotocol[ \t]*=[ \t]*"(?!HTTPS"|TLS")/, 'tls-classic', C, 'listener on the default TLS policy']],
  ['AWS::EC2::KeyPair', [/\bKeyType["']?[ \t]*:[ \t]*["']?ed25519/, 'ssh-rsa', ID, 'EC2 key pair, default RSA']],
]);
/** resource(type, body) → the certificate a resource issues, and what it holds when its block does not say */
function resource(type, body) {
  const d = DEFAULTS.get(type);
  return [...(X509_RESOURCES.has(type) ? [['x509-classic', ID, 'certificate resource ' + type]] : []), ...(d && !d[0].test(body) ? [[d[1], d[2], d[3]]] : [])];
}
// Ansible community.crypto modules: what each makes
const ANSIBLE = map('openssl_privatekey:key openssl_privatekey_pipe:key openssh_keypair:ssh openssl_csr:x509 openssl_csr_pipe:x509 x509_certificate:x509 x509_certificate_pipe:x509 acme_certificate:x509 openssl_pkcs12:x509 x509_crl:x509 ecs_certificate:x509 openssl_dhparam:dh');
function ansible(mod, args) {
  const type = /\btype[ \t]*[:=][ \t]*["']?([\w-]+)/i.exec(args)?.[1], curve = /\bcurve[ \t]*[:=][ \t]*["']?([\w-]+)/i.exec(args)?.[1] ?? '';
  const what = ANSIBLE.get(mod);
  if (what === 'key') return keyHits((type ?? 'RSA') + '_' + curve, '', 'Ansible ' + mod);
  if (what === 'ssh') return [[sshOf(type ?? 'rsa'), ID, 'Ansible ' + mod]];
  return what === 'dh' ? [['dh', C, 'Ansible ' + mod]] : [['x509-classic', ID, 'Ansible ' + mod]];
}
/** pem64(s) → what a base64-wrapped PEM block (a Kubernetes Secret's tls.key, a kubeconfig's client-key-data) holds */
// (the rule hands it 60 or more base64 characters, so the first 60 always decode)
function pem64(s) {
  const pem = atob(s.slice(0, 60)), k = /^-{5}BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP |)PRIVATE KEY/.exec(pem);
  if (k) return [['private-key-file', C, 'a base64 private key block'], ...({ 'RSA ': [['rsa', ID, 'RSA private key']], 'EC ': [['ecdsa', ID, 'EC private key']], 'DSA ': [['dsa', ID, 'DSA private key']], 'PGP ': [['pgp', ID, 'PGP private key']] }[k[1]] ?? [])];
  return /^-{5}BEGIN CERTIFICATE-{5}/.test(pem) ? [['x509-classic', ID, 'a base64 certificate']] : [];
}
/** bytes(s) → how many bytes a base64 text holds */
const bytes = (s) => Math.floor(s.replace(/=+$/, '').length * 6 / 8);
/** encryption(provider, block) → what a Kubernetes EncryptionConfiguration provider encrypts Secrets with */
function encryption(provider, block) {
  if (provider === 'secretbox') return [['xsalsa20-poly1305', C, 'Kubernetes secretbox encryption']];
  const s = /\bsecret[ \t]*:[ \t]*["']?([A-Za-z0-9+\/]+=*)/.exec(block)?.[1] ?? '';
  return [[provider === 'kms' ? 'aes-unknown' : aesOf(String(bytes(s) * 8)), C, 'Kubernetes ' + provider + ' encryption']];
}
/** jwk(kty, o) → what a JSON Web Key holds: its key type and curve, and a private key when it carries "d" */
const JWK_CRV = map('p-256:p-256 p-384:p-384 p-521:p-521 secp256k1:secp256k1 ed25519:ed25519 ed448:ed448 x25519:x25519 x448:x448');
function jwk(kty, o) {
  const crv = /["']crv["'][ \t]*:[ \t]*["']([\w-]+)["']/.exec(o)?.[1] ?? '', enc = /["']use["'][ \t]*:[ \t]*["']enc["']/.test(o);
  const p = kty === 'RSA' ? (/["']n["'][ \t]*:[ \t]*["'][\w-]{20}/.test(o) ? 'rsa' : '') : /["']x["'][ \t]*:[ \t]*["'][\w-]{20}/.test(o) ? JWK_CRV.get(crv.toLowerCase()) ?? '' : '';
  return p ? [[p, enc || /^x/.test(p) ? C : ID, 'JSON Web Key ' + kty + (crv ? ' ' + crv : '')], ...(/["']d["'][ \t]*:[ \t]*["'][\w-]{20}/.test(o) ? [['private-key-file', C, 'a private JSON Web Key']] : [])] : [];
}
// key material written out as PEM: what its DER bytes hold. Algorithm identifiers are matched as their encoded bytes (a
// named curve and the EC key type it refines are one key: the reader counts them once), PBKDF2 by the PRF that follows it
// (none named is HMAC-SHA1), and an OpenSSH key by the names it carries
const DER = [
  [/\x2a\x86\x48\xce\x3d\x03\x01\x07/, 'p-256'], [/\x2b\x81\x04\x00\x22/, 'p-384'], [/\x2b\x81\x04\x00\x23/, 'p-521'], [/\x2b\x81\x04\x00\x0a/, 'secp256k1'],
  [/\x2a\x86\x48\xce\x3d\x02\x01/, 'ecdsa'], [/\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a/, 'rsa-pss'], [/\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01/, 'rsa'],
  [/\x06\x03\x2b\x65\x70/, 'ed25519'], [/\x06\x03\x2b\x65\x6e/, 'x25519'], [/\x06\x03\x2b\x65\x71/, 'ed448'], [/\x06\x03\x2b\x65\x6f/, 'x448'], [/\x2a\x86\x48\xce\x38\x04\x01/, 'dsa'],
  [/\x60\x86\x48\x01\x65\x03\x04\x03[\x11-\x13]/, 'ml-dsa'], [/\x60\x86\x48\x01\x65\x03\x04\x03[\x14-\x1f]/, 'slh-dsa'], [/\x60\x86\x48\x01\x65\x03\x04\x04[\x01-\x03]/, 'ml-kem'],
  [/\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c[^]{0,64}\x2a\x86\x48\x86\xf7\x0d\x02[\x09-\x0b]/, 'pbkdf2-sha256'], [/\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c(?![^]{0,64}\x2a\x86\x48\x86\xf7\x0d\x02[\x09-\x0b])/, 'pbkdf2-sha1'],
  [/\x60\x86\x48\x01\x65\x03\x04\x01[\x29-\x2f]|aes256-(?:ctr|cbc|gcm)/, 'aes-256'], [/\x60\x86\x48\x01\x65\x03\x04\x01[\x15-\x1b]/, 'aes-192'], [/\x60\x86\x48\x01\x65\x03\x04\x01[\x01-\x07]|aes128-(?:ctr|cbc|gcm)/, 'aes-128'], [/\x2a\x86\x48\x86\xf7\x0d\x03\x07/, '3des'],
  [/ssh-ed25519/, 'ssh-ed25519'], [/ssh-rsa/, 'ssh-rsa'], [/ecdsa-sha2-nistp/, 'ssh-ecdsa'], [/\x06bcrypt/, 'bcrypt'],
];
/** der(body) → the primitives a PEM body's DER bytes name (header lines and JSON's escaped newlines set aside; padding is
 *  optional, and a last character that cannot complete a byte is dropped, so the decode never fails) */
function der(body) {
  const b = body.replace(/\\n/g, '\n').replace(/^[ \t]*[\w-]+:[^\n]*$/gm, '').replace(/[^A-Za-z0-9+\/]/g, ''), bin = atob(b.replace(/^((?:[^]{4})*)[^]$/, '$1'));
  return DER.filter(([re]) => re.test(bin)).map(([, p]) => p);
}
// what a PEM label says when its bytes do not: PKCS#1 RSA, Diffie-Hellman and DSA parameters
const PEMSAYS = map('RSA_PUBLIC_KEY:rsa DH_PARAMETERS:dh X9.42_DH_PARAMETERS:dh DSA_PARAMETERS:dsa');
/** pem(label, body, path) → a certificate request is a classic certificate asked for; the key a block holds by its bytes,
 *  else by its label, else (a public key) by its file name, else a key of a type not shown */
function pem(label, body, path) {
  const l = label.replace(/ /g, '_'), ids = der(body);
  const keys = ids.length ? ids : [].concat(PEMSAYS.get(l) ?? (/PUBLIC/.test(l) ? keyAlg(base(path)) : []));
  return [...(/REQUEST/.test(l) ? [['x509-classic', ID, 'a certificate request']] : []), ...keys.map((p) => [p, axisOf(p), 'key block ' + p])];
}
// GnuPG preferences: the algorithms gpg.conf names
const GPG = map('aes256:aes-256 aes192:aes-192 aes128:aes-128 aes:aes-128 3des:3des tripledes:3des sha512:sha-512 sha384:sha-384 sha256:sha-256 sha1:sha1 md5:md5 rsa:rsa dsa:dsa elg:dh ed25519:ed25519 ed448:ed448 cv25519:x25519 cv448:x448 nistp256:p-256 nistp384:p-384 nistp521:p-521 secp256k1:secp256k1');
const gpgconf = (key, v) => [['pgp', ID, 'gpg.conf ' + key], ...(v.match(/[\w]+/g) ?? []).flatMap((x) => { const p = GPG.get(x.toLowerCase().replace(/^(rsa|dsa|elg)\d+$/, '$1')); return p ? [[p, axisOf(p), 'gpg.conf ' + key + ' ' + x.toLowerCase()]] : []; })];
// Go's GODEBUG switches that change what TLS and X.509 accept
const GODEBUG = map('tlsmlkem=0:tls-classic tlskyber=0:tls-classic tlsmlkem=1:tls-pq-hybrid tlskyber=1:tls-pq-hybrid tls10server=1:tls-classic tlsrsakex=1:rsa tls3des=1:3des x509sha1=1:sha1');

// ── dependency manifests and lockfiles ─────────────────────────────────────────────────────────────────────────────────
// single-purpose crypto libraries, by normalised name (npm, PyPI, crates, Go modules, Maven artifacts, NuGet, gems, Composer,
// Hex, pub)
const DEPS = map([
  'bcrypt:bcrypt bcryptjs:bcrypt bcrypt-nodejs:bcrypt @node-rs/bcrypt:bcrypt bcrypt-ts:bcrypt flask-bcrypt:bcrypt py-bcrypt:bcrypt jbcrypt:bcrypt bcrypt-net-next:bcrypt bcrypt-net:bcrypt bcrypt-pbkdf:bcrypt bcrypt-elixir:bcrypt ircmaxell/password-compat:bcrypt',
  'argon2:argon2 @node-rs/argon2:argon2 argon2-browser:argon2 argon2-wasm:argon2 argon2-cffi:argon2 argon2-cffi-bindings:argon2 argon2pure:argon2 argon2-jvm:argon2 argon2-jvm-nolibs:argon2 konscious-security-cryptography-argon2:argon2 isopoh-cryptography-argon2:argon2 rust-argon2:argon2 argon2-elixir:argon2 dargon2:argon2 github-com/alexedwards/argon2id:argon2 github-com/matthewhartstonge/argon2:argon2',
  'scrypt:scrypt scrypt-js:scrypt scryptsy:scrypt scrypt-async:scrypt pyscrypt:scrypt scrypt-net:scrypt github-com/elithrar/simple-scrypt:scrypt pbkdf2:pbkdf2-sha1 pbkdf2-elixir:pbkdf2-sha256',
  '@noble/ed25519:ed25519 ed25519:ed25519 ed25519-dalek:ed25519 ed25519-compact:ed25519 ed25519-zebra:ed25519 @stablelib/ed25519:ed25519 ed25519-supercop:ed25519 pure25519:ed25519 eddsa:ed25519 ed25519-java:ed25519 ed25519-edwards:ed25519 filippo-io/edwards25519:ed25519 github-com/hdevalence/ed25519consensus:ed25519 ed25519-blake2b:ed25519 ed448-goldilocks:ed448',
  'x25519-dalek:x25519 curve25519-dalek:x25519 @stablelib/x25519:x25519 x25519:x25519 curve25519-donna:x25519 curve25519-java:x25519 x448:x448',
  'secp256k1:secp256k1 tiny-secp256k1:secp256k1 @noble/secp256k1:secp256k1 @bitcoinerlab/secp256k1:secp256k1 k256:secp256k1 libsecp256k1:secp256k1 coincurve:secp256k1 eccrypto:secp256k1 eth-keys:secp256k1 rbsecp256k1:secp256k1 kornrunner/secp256k1:secp256k1 nbitcoin-secp256k1:secp256k1 secp256k1-net:secp256k1 github-com/btcsuite/btcd/btcec:secp256k1 github-com/decred/dcrd/dcrec/secp256k1:secp256k1',
  'p256:p-256 secp256r1:p-256 ecdsa-secp256r1:p-256 p384:p-384 p521:p-521 node-rsa:rsa rsa:rsa ursa:rsa keypair:rsa ecdsa:ecdsa elliptic:ecdsa fastecdsa:ecdsa starkbank-ecdsa:ecdsa simplito/elliptic-php:ecdsa mdanter/ecc:ecdsa dsa:dsa',
  'js-sha3:sha3 sha3:sha3 pysha3:sha3 safe-pysha3:sha3 keccak:sha3 tiny-keccak:sha3 digest-sha3:sha3 blake3:blake3 blake3-wasm:blake3 blake3-rb:blake3 lukechampine-com/blake3:blake3 github-com/zeebo/blake3:blake3 blake2:blake2 blakejs:blake2 blake2b:blake2 blake2b-wasm:blake2 blake2s:blake2 blake2b-simd:blake2 blake2s-simd:blake2 blake2-rfc:blake2 pyblake2:blake2 blake2fast:blake2 konscious-security-cryptography-blake2:blake2 github-com/minio/blake2b-simd:blake2',
  'md5:md5 blueimp-md5:md5 md-5:md5 js-md5:md5 spark-md5:md5 ts-md5:md5 md5-file:md5 md5-js:md5 sha1:sha1 sha1-smol:sha1 js-sha1:sha1 sha-1:sha1 js-sha256:sha-256 fast-sha256:sha-256 github-com/minio/sha256-simd:sha-256 js-sha512:sha-512 hmac-sha1:hmac-sha1 hmac-sha256:hmac-sha256 hmac-sha512:hmac-sha512 des:des pydes:des rc4:rc4',
  'aes-gcm:aes-unknown aes-gcm-siv:aes-unknown aes-siv:aes-unknown aes:aes-unknown aes-js:aes-unknown pyaes:aes-unknown @stablelib/aes:aes-unknown aes256:aes-256 defuse/php-encryption:aes-256 chacha20poly1305:chacha20-poly1305 @stablelib/chacha20poly1305:chacha20-poly1305 @stablelib/xchacha20poly1305:chacha20-poly1305 xsalsa20poly1305:xsalsa20-poly1305 crypto-secretbox:xsalsa20-poly1305 crypto-box:nacl-box hkdf:hkdf-sha256 @stablelib/hkdf:hkdf-sha256 futoin-hkdf:hkdf-sha256',
  'ml-kem:ml-kem mlkem:ml-kem crystals-kyber:ml-kem pqc-kyber:ml-kem pqcrypto-kyber:ml-kem pqcrypto-mlkem:ml-kem kyber-py:ml-kem kyberlib:ml-kem fips203:ml-kem libcrux-ml-kem:ml-kem ml-dsa:ml-dsa pqcrypto-dilithium:ml-dsa pqcrypto-mldsa:ml-dsa dilithium-py:ml-dsa crystals-dilithium:ml-dsa fips204:ml-dsa libcrux-ml-dsa:ml-dsa slh-dsa:slh-dsa pqcrypto-sphincsplus:slh-dsa fips205:slh-dsa',
  'bls12-381:bls12-381 bls12-381-plus:bls12-381 @noble/bls12-381:bls12-381 blst:bls12-381 @chainsafe/bls:bls12-381 @chainsafe/blst:bls12-381 bls-signatures:bls12-381 blspy:bls12-381 milagro-bls-binding:bls12-381 github-com/supranational/blst:bls12-381 github-com/kilic/bls12-381:bls12-381 github-com/herumi/bls-eth-go-binary:bls12-381',
  'openpgp:pgp pgp:pgp rpgp:pgp sequoia-openpgp:pgp python-gnupg:pgp gnupg:pgp pgpy:pgp pretty-bad-protocol:pgp gpgme:pgp bcpg-jdk18on:pgp bcpg-jdk15on:pgp bcpg-jdk15to18:pgp pgpainless-core:pgp bouncy-gpg:pgp pgpcore:pgp github-com/protonmail/gopenpgp:pgp github-com/protonmail/go-crypto:pgp singpolyma/openpgp-php:pgp kbpgp:pgp',
  'otplib:hmac-sha1 speakeasy:hmac-sha1 otpauth:hmac-sha1 pyotp:hmac-sha1 rotp:hmac-sha1 totp-rs:hmac-sha1 totp:hmac-sha1 github-com/pquerna/otp:hmac-sha1 googleauth:hmac-sha1 java-otp:hmac-sha1 otp-net:hmac-sha1 pragmarx/google2fa:hmac-sha1 spomky-labs/otphp:hmac-sha1',
  'simple-peer:dtls-webrtc peerjs:dtls-webrtc wrtc:dtls-webrtc @roamhq/wrtc:dtls-webrtc werift:dtls-webrtc aiortc:dtls-webrtc webrtc:dtls-webrtc github-com/pion/webrtc:dtls-webrtc github-com/pion/dtls:dtls-webrtc webrtc-java:dtls-webrtc',
  'selfsigned:x509-classic @peculiar/x509:x509-classic rcgen:x509-classic devcert:x509-classic',
].join(' '));
const dep = (name, via) => { const p = DEPS.get(norm(name)); return p ? [[p, axisOf(p), via + ' ' + String(name).trim().slice(0, 60)]] : []; };
const deps = (names, via) => names.flatMap((n) => dep(n, via));
const LOCKS = /^(?:package-lock|npm-shrinkwrap)\.json$|\.lock$/;
const DEP_SECTION = /^(?:(?:tool\.poetry\.)?(?:group\.[\w-]+\.)?(?:dev-|build-)?dependencies|packages|dev-packages|workspace\.dependencies|target\..+\.(?:dev-|build-)?dependencies|libraries)$/;
const TOML = /\.toml$|^pipfile$/;
const REQS = /^(?:requirements|constraints)[\w.-]*\.txt$/;
// a manifest rule matches only the names in the table (so ordinary files cost little): - _ and . are one separator
const NAMES = [...DEPS.keys()].sort((a, b) => b.length - a.length).map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/-/g, '[-_.]')).join('|');
const lib = (pre, post, flags) => new RegExp(`${pre}(${NAMES})${post}`, flags);
/** pyReq(t, i, path) → a quoted string sits in a Python dependency list (pyproject, setup.py, Pipfile); the [extras] of
 *  a requirement before it do not close the list */
const pyReq = (t, i, path) => /^(?:pyproject\.toml|setup\.py|pipfile)$/.test(base(path)) && (/(?:^|[\s{,])["']?(?:dependencies|dev-dependencies|requires|install_requires|tests_require|setup_requires|requirements)["']?[ \t]*[=:][ \t]*\[[^\]]*$|extras_require[ \t]*=[ \t]*\{[^}]*$/.test(t.slice(Math.max(0, i - 3000), i).replace(/\[[^[\]"'\n]*\]/g, '')) || /optional-dependencies|dependency-groups/.test(section(t, i)));
/** cfgReq(t, i) → a line of setup.cfg sits in a requirements value: install_requires and the like, or an extra */
const cfgReq = (t, i) => /^options\.extras_require$/.test(section(t, i)) || /^(?:install_requires|tests_require|setup_requires)$/.test([...t.slice(Math.max(0, i - 3000), i).matchAll(/^([\w.-]+)[ \t]*=/gm)].pop()?.[1]);
const HASH_PIN = map('256:sha-256 384:sha-384 512:sha-512');
// password hashes written into configuration, in their crypt(3), LDAP, Django and Spring forms ($ may be doubled, as
// docker compose writes it)
const CRYPT = map('2:bcrypt 2a:bcrypt 2b:bcrypt 2x:bcrypt 2y:bcrypt 1:md5 apr1:md5 5:sha-256 6:sha-512');
const LDAP = map('ssha:sha1 sha:sha1 ssha256:sha-256 sha256:sha-256 ssha512:sha-512 sha512:sha-512 md5:md5 smd5:md5');
const DJANGO = map('pbkdf2_sha256:pbkdf2-sha256 pbkdf2_sha1:pbkdf2-sha1 sha1:sha1 md5:md5');

export const RULES = [
  // TLS, certificates, keys, client auth, password hashing and key algorithms set by name and value
  [ALL_KEYS, kv],
  [/^[ \t]*listen[ \t]+[^;\n]*?[ \t](?:ssl|quic)\b/gm, (m, t) => marker(t, 'nginx listen with TLS')],
  [/^[ \t]*tls[ \t]+(?:internal|\{|[^\s{]+@[^\s{]+|[^\s{]+\.(?:pem|crt|cer))/gm, (m, t, i, path) => (/^caddyfile$/.test(base(path)) ? [['x509-classic', ID, 'Caddy tls certificate'], ...marker(t, 'Caddy tls')] : [])],
  [/\bssl[-_]?mode["']?[ \t]*[:=][ \t]*["']?(require[d]?|verify[-_](?:ca|full|identity))\b/gi, (m, t) => [...marker(t, 'database TLS mode ' + m[1]), ...(/verify/i.test(m[1]) ? [['x509-classic', ID, 'database TLS verifies the certificate']] : [])]],
  [/(?:[?&]|(?<=\w);)(?:use|require)?(?:ssl|tls|encrypt)=(?:true|yes|required?|strict|mandatory)\b/gi, (m, t) => marker(t, 'connection string TLS')],
  [/\bsecurity\.protocol[ \t]*[:=][ \t]*["']?(?:SASL_)?SSL\b|\b(?:advertised\.)?listeners[ \t]*=[^\n]*\bSSL:\/\//g, (m, t) => marker(t, 'Kafka TLS listener')],
  [/^[ \t]*(?:[\w-]+\.)*ssl(?:_options)?\.(versions|ciphers)\.\d+[ \t]*=[ \t]*([^\n]+)/gm, (m, t) => KV.P(m[2].trim(), t, 'rabbitmq ' + m[1])],
  [/--tls-(?:min|max)-v1\.[0-3]\b/g, (m, t) => marker(t, 'node TLS version flag')],
  [/\bGODEBUG["']?[ \t]*[:=][ \t]*["']?([\w=,.-]+)/g, (m) => m[1].toLowerCase().split(',').flatMap((x) => { const p = GODEBUG.get(x); return p ? [[p, axisOf(p), 'GODEBUG ' + x]] : []; })],
  [/^[ \t]*(local|host|hostssl|hostnossl|hostgssenc|hostnogssenc)[ \t][^\n]*/gm, (m, t, i, path) => (/^pg_hba\.conf$/.test(base(path)) ? [
    ...(/[ \t]md5(?:[ \t]|$)/.test(m[0]) ? [['md5', C, 'pg_hba md5 passwords']] : []),
    ...(/[ \t]scram-sha-256(?:[ \t]|$)/.test(m[0]) ? [['pbkdf2-sha256', C, 'pg_hba scram-sha-256']] : []),
    ...(/[ \t](?:cert|clientcert=verify-(?:ca|full))(?:[ \t]|$)/.test(m[0]) ? [['x509-classic', ID, 'pg_hba client certificates']] : []),
  ] : [])],
  [/\bgenerate_ssh_key[ \t]*[:=][ \t]*["']?(?:true|yes)\b/gi, (m, t, i) => [[sshOf(/\bssh_key_type[ \t]*[:=][ \t]*["']?(\w+)/.exec(siblings(t, i))?.[1] ?? 'rsa'), ID, 'Ansible user SSH key']]],
  [/^[ \t]*(personal-cipher-preferences|personal-digest-preferences|default-preference-list|cipher-algo|digest-algo|cert-digest-algo|s2k-cipher-algo|s2k-digest-algo|default-new-key-algo)[ \t]+([^\n]+)/gm, (m, t, i, path) => (/^gpg\.conf$/.test(base(path)) ? gpgconf(m[1], m[2]) : [])],
  [/^[ \t]*["']?encrypt["']?[ \t]*[:=][ \t]*["']([A-Za-z0-9+\/]{22,44}={0,2})["']/gm, (m) => [[aesOf(String(bytes(m[1]) * 8)), C, 'gossip encryption key']]],
  [/\bhashAlgorithm\(\s*([\w-]+)\s*\)/g, (m) => word(m[1], false)],
  // password hashes and JSON Web Keys written into the configuration
  [/(?<![\w$])\$\$?(2[abxy]?|1|apr1|5|6)\$\$?(?:rounds=\d+\$\$?)?([.\/A-Za-z0-9]{1,22})(?:\$\$?([.\/A-Za-z0-9]{22,86}))?(?![.\/A-Za-z0-9$])/g, (m) => (/^2/.test(m[1]) ? /^\d\d$/.test(m[2]) && m[3]?.length === 53 : m[3]?.length >= 22) ? [[CRYPT.get(m[1]), C, 'password hash ' + m[1]]] : []],
  [/(?<![\w$])\$\$?argon2(?:id|i|d)\$\$?(?:v=\d+\$\$?)?m=\d+,t=\d+,p=\d+\$/g, () => [['argon2', C, 'password hash argon2']]],
  [/\{(SSHA|SHA|SSHA256|SHA256|SSHA512|SHA512|MD5|SMD5)\}[A-Za-z0-9+\/]{20,}/gi, (m) => [[LDAP.get(m[1].toLowerCase()), C, 'password hash ' + m[1].toLowerCase()]]],
  [/\b(pbkdf2_sha256|pbkdf2_sha1)\$\d+\$[\w.\/+]+\$[A-Za-z0-9+\/]{20,}|\b(sha1|md5)\$[\w]*\$[0-9a-f]{32,40}\b/g, (m) => [[DJANGO.get(m[1] ?? m[2]), C, 'password hash ' + (m[1] ?? m[2])]]],
  [/-----BEGIN ((?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY|(?:RSA )?PUBLIC KEY|(?:NEW )?CERTIFICATE REQUEST|(?:X9\.42 )?DH PARAMETERS|EC PARAMETERS|DSA PARAMETERS)-----/g, (m, t, i, path) => pem(m[1], t.slice(i + m[0].length, i + m[0].length + 6000).split('-----END')[0], path)],
  [/^DEK-Info:[ \t]*([\w-]+)/gm, (m) => known([[cipherOf(m[1]), C, 'encrypted key ' + m[1].toLowerCase()]])],
  // encrypted files and values: Ansible Vault, SOPS, Bitnami Sealed Secrets
  [/\$ANSIBLE_VAULT;1\.[12];AES256\b/g, () => [['aes-256', C, 'Ansible Vault'], ['hmac-sha256', I, 'Ansible Vault'], ['pbkdf2-sha256', C, 'Ansible Vault']]],
  [/\bENC\[AES256_GCM,data:/g, () => [['aes-256', C, 'SOPS encrypted value']]],
  [/^kind:[ \t]*["']?(SealedSecret|CertificateSigningRequest)["']?[ \t]*$/gm, (m, t, i) => { const d = doc(t, i); return m[1] === 'SealedSecret' ? (/bitnami\.com/.test(d) ? [['rsa-oaep', C, 'Sealed Secret'], ['aes-256', C, 'Sealed Secret']] : []) : /certificates\.k8s\.io/.test(d) ? [['x509-classic', ID, 'Kubernetes certificate signing request']] : []; }],
  [/["']kty["'][ \t]*:[ \t]*["'](RSA|EC|OKP)["']/g, (m, t, i) => jwk(m[1], t.slice(Math.max(0, i - 4000), i).split(/[{}]/).pop() + t.slice(i, i + 4000).split(/[{}]/)[0])],
  // Kubernetes: cert-manager, TLS Secrets, encryption at rest; a base64 PEM block anywhere
  [/^kind:[ \t]*["']?(Certificate|CertificateRequest|Issuer|ClusterIssuer)["']?[ \t]*$/gm, (m, t, i) => { const d = doc(t, i); return /cert-manager\.io/.test(d) ? [['x509-classic', ID, 'cert-manager ' + m[1]], ...(m[1] === 'Certificate' && !/^[ \t]+algorithm:/m.test(d) ? [['rsa', ID, 'cert-manager default key, RSA 2048']] : [])] : []; }],
  [/\btype["']?[ \t]*[:=][ \t]*["']?kubernetes\.io\/tls\b/g, () => [['x509-classic', ID, 'Kubernetes TLS Secret']]],
  [/^[ \t]*-[ \t]*(aescbc|aesgcm|secretbox|kms)[ \t]*:/gm, (m, t, i) => (/EncryptionConfiguration/.test(t.slice(Math.max(0, i - 4000), i)) ? encryption(m[1], t.slice(i, i + 600).split(/\n[ \t]*-[ \t]*(?:aescbc|aesgcm|secretbox|kms|identity)[ \t]*:/)[0]) : [])],
  [/LS0tLS1CRUdJTi[A-Za-z0-9+\/]{46,}/g, (m) => pem64(m[0])],
  // Terraform and CloudFormation resources
  [/\bresource[ \t]+"([\w-]+)"[ \t]+"[^"\n]*"[ \t]*\{/g, (m, t, i) => resource(m[1], t.slice(i + m[0].length, i + 6000).split(/\n\}/)[0])],
  [/\bType["']?[ \t]*:[ \t]*["']?(AWS::[\w:]+)/g, (m, t, i) => resource(m[1], t.slice(i + m[0].length, i + 3000).split(/\bType["']?[ \t]*:[ \t]*["']?AWS::/)[0])],
  [/\b(type|key_type)[ \t]*=[ \t]*"([\w-]+)"/g, (m, t, i) => (/^vault_(?:transit|pki)/.test(hclType(t, i)) ? known(keyHits(m[2] + sizes(siblings(t, i)), m[2], 'Vault key type ' + m[2])) : [])],
  [/<Certificate\b[^>]*?\btype="(RSA|EC|DSA)"/g, (m) => keyHits(m[1], '', 'Tomcat certificate key ' + m[1])],
  [/\bpublic_key[ \t]*=[ \t]*file\(\s*"([^"\n]*)"/g, (m) => { const f = SSH_FILE.exec(m[1]); return f ? [[sshOf(f[1]), ID, 'SSH public key file']] : []; }],
  [/\b(?:sse_algorithm|SSEAlgorithm|server_side_encryption|ServerSideEncryption)["']?[ \t]*[:=][ \t]*["']?(?:AES256|aws:kms)\b/g, () => [['aes-256', C, 'storage encryption AES-256']]],
  [/\b(storage_encrypted|encrypted|at_rest_encryption_enabled|transit_encryption_enabled)[ \t]*=[ \t]*true\b/g, (m, t, i) => (/^aws_/.test(hclType(t, i)) ? /^transit/.test(m[1]) ? marker(t, 'AWS encryption in transit') : [['aes-256', C, 'AWS storage encryption AES-256']] : [])],
  [/\b(?:StorageEncrypted|Encrypted)["']?[ \t]*:[ \t]*["']?true\b/g, (m, t, i) => (/AWS::/.test(doc(t, i)) ? [['aes-256', C, 'AWS storage encryption AES-256']] : [])],
  // Ansible community.crypto
  [/^[ \t]*(?:-[ \t]+)?(?:community\.crypto\.)?(openssl_privatekey(?:_pipe)?|openssh_keypair|openssl_csr(?:_pipe)?|x509_certificate(?:_pipe)?|acme_certificate|openssl_pkcs12|x509_crl|ecs_certificate|openssl_dhparam)[ \t]*:/gm, (m, t, i) => ansible(m[1], children(t, i, ind(m[0])))],
  // manifests: npm and Composer sections, requirements files, TOML dependency tables, quoted Python requirements, setup.cfg,
  // conda and pub, go.mod, Maven, Gradle, NuGet, Gemfile, mix.exs
  [lib('"', '"[ \\t]*:', 'gi'), (m, t, i, path) => (!LOCKS.test(base(path)) && /"(?:(?:dev|peer|optional)?[dD]ependencies|require(?:-dev)?|imports)"\s*:\s*\{[^{}]*$/.test(t.slice(Math.max(0, i - 4000), i)) ? dep(m[1], 'dependency') : [])],
  [lib('^[ \\t]*', '[ \\t]*(?:\\[[^\\]\\n]*\\])?(?=[ \\t]*(?:[<>=!~;@,]|$))', 'gim'), (m, t, i, path) => (REQS.test(base(path)) || /^setup\.cfg$/.test(base(path)) && cfgReq(t, i) ? dep(m[1], 'requirement') : [])],
  [/^[ \t]*[A-Za-z0-9][\w.-]*[ \t]*\[([^\]\n]*)\]/gm, (m, t, i, path) => (REQS.test(base(path)) ? deps(m[1].split(','), 'requirement extra') : [])],
  [lib('^[ \\t]*["\']?', '["\']?[ \\t]*(?:\\.workspace)?[ \\t]*=', 'gim'), (m, t, i, path) => (TOML.test(base(path)) && DEP_SECTION.test(section(t, i)) ? dep(m[1], 'dependency') : [])],
  [/^[ \t]*\[(?:[^\]\n]*\.)?(?:dev-|build-)?dependencies\.([\w-]+)\][ \t]*$/gm, (m, t, i, path) => (TOML.test(base(path)) ? dep(m[1], 'crate') : [])],
  [/\bpackage[ \t]*=[ \t]*"([\w-]+)"/g, (m, t, i, path) => (TOML.test(base(path)) && DEP_SECTION.test(section(t, i)) ? dep(m[1], 'crate') : [])],
  [lib('["\']', '[ \\t]*(?:\\[[^\\]"\'\\n]*\\])?[ \\t]*(?:(?:[<>=!~]=?|===)[^"\'\\n]*|;[^"\'\\n]*|@[^"\'\\n]*)?["\']', 'gi'), (m, t, i, path) => (pyReq(t, i, path) ? dep(m[1], 'requirement') : [])],
  [/["'][A-Za-z0-9][\w.-]*[ \t]*\[([^\]"'\n]*)\][^"'\n]*["']/g, (m, t, i, path) => (pyReq(t, i, path) ? deps(m[1].split(','), 'requirement extra') : [])],
  [lib('^[ \\t]*-[ \\t]+', '(?:[ \\t]*[=<>!~][^\\n]*)?[ \\t]*$', 'gim'), (m, t, i) => (/^(?:dependencies|pip)$/.test(parents(t, i + m[0].indexOf(m[1]))[0]) ? dep(m[1], 'conda dependency') : [])],
  [lib('^[ \\t]+', '[ \\t]*:', 'gim'), (m, t, i, path) => (/^pubspec\.ya?ml$/.test(base(path)) && /^(?:dev_)?dependencies$/.test(parents(t, i + m[0].indexOf(m[1]))[0]) ? dep(m[1], 'pub package') : [])],
  [lib('^[ \\t]*(?:require[ \\t]+)?', '(?:\\/v\\d+)?[ \\t]+v\\d', 'gim'), (m, t, i, path) => (/^go\.mod$/.test(base(path)) ? dep(m[1], 'Go module') : [])],
  [lib('<artifactId>[ \\t]*', '[ \\t]*<\\/artifactId>', 'gi'), (m, t, i) => (/<dependency>(?:(?!<\/dependency>)[^])*$/.test(t.slice(Math.max(0, i - 1500), i)) ? dep(m[1], 'Maven artifact') : [])],
  [lib('["\'][\\w.-]+:', '(?::[^"\'\\s]*)?["\']', 'gi'), (m, t, i, path) => (/\.gradle(?:\.kts)?$|\.versions\.toml$/.test(base(path)) ? dep(m[1], 'Gradle artifact') : [])],
  [lib('\\bgroup[ \\t]*[:=][ \\t]*["\'][\\w.-]+["\'][ \\t]*,[ \\t]*name[ \\t]*[:=][ \\t]*["\']', '["\']', 'gi'), (m, t, i, path) => (/\.gradle(?:\.kts)?$|\.versions\.toml$/.test(base(path)) ? dep(m[1], 'Gradle artifact') : [])],
  [lib('<(?:PackageReference|PackageVersion|package)\\b[^>]*?\\b(?:Include|id)[ \\t]*=[ \\t]*"', '"', 'gi'), (m) => dep(m[1], 'NuGet package')],
  [lib('^[ \\t]*gem[ \\t]+["\']', '["\']', 'gim'), (m) => dep(m[1], 'gem')],
  [/\{[ \t]*:(\w+)[ \t]*,/g, (m, t, i, path) => (/^mix\.exs$/.test(base(path)) ? dep(m[1], 'Hex package') : [])],
  // content pinned by hash: lockfiles, pip --hash, image digests, Terraform provider locks; dependencies pinned by git commit
  [/\bintegrity:?[ \t]+["']?(sha512|sha384|sha256|sha1)-[A-Za-z0-9+\/]/g, (m) => [[m[1] === 'sha1' ? 'sha1' : 'sri-' + m[1], I, 'lockfile integrity ' + m[1]]]],
  [/(?<![\w-])sha(256|384|512)[:=][0-9a-f]{64,128}\b/g, (m) => [[HASH_PIN.get(m[1]), I, 'pinned by sha' + m[1]]]],
  [/^checksum[ \t]*=[ \t]*"[0-9a-f]{64}"|^[ \t]+checksum:[ \t]*(?:\w+\/)?[0-9a-f]{128}\b/gm, (m) => [[/"/.test(m[0]) ? 'sha-256' : 'sha-512', I, 'lockfile checksum']]],
  [/"(?:h1:[A-Za-z0-9+\/]{43}=|zh:[0-9a-f]{64})"/g, () => [['sha-256', I, 'provider lock hash']]],
  [/"shasum"[ \t]*:[ \t]*"[0-9a-f]{40}"/g, () => [['sha1', I, 'Composer lock shasum']]],
  [/\b(?:rev|commit)[ \t]*=[ \t]*"[0-9a-f]{40}"|[?&]ref=[0-9a-f]{40}\b|(?:git\+[\w+.:\/@-]*|github:[\w.\/-]+|\.git)[#@][0-9a-f]{40}\b/g, () => [['git-sha1', I, 'dependency pinned by git commit']]],
];

export default Object.freeze({ NAME, applies, RULES });
