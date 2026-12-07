// rules-native.mjs — Go, Rust, Java and Kotlin (and Scala, Groovy), C# and .NET, Swift, C and C++ (and Objective-C).
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
// It reads what each ecosystem's crypto APIs are called with: a package call (Go), a crate path, type or constant (Rust),
// a getInstance, Create or fetch name (JCA, .NET, OpenSSL 3, Botan), a constructor or typed constant (BouncyCastle,
// CryptoKit, CommonCrypto, mbedTLS, wolfSSL), and the lists a TLS or SSH configuration takes. A name in a string counts
// only in such an algorithm-taking position, and a call written inside a string literal (help text, a log line, a doc
// string) is not a call. AES takes its size from the call when the call names it, else from the one key size the file
// shows, else it stays unknown. Pure and total: tables are words split when the module loads, and the regex sources are
// written so that this file, read by the scanner, shows nothing.
import { table, aesOf } from './lexicon.mjs';

export const NAME = 'native';
const C = 'confidentiality', I = 'integrity', ID = 'identity';

/** applies(kind, path) → Go, Rust, JVM (Java, Kotlin, Scala, Groovy), C#, Swift, C, C++ and Objective-C sources */
export function applies(kind, path) {
  return /^js [^]*\.(?:go|rs|java|kt|kts|scala|groovy|cs|swift|c|cc|cpp|cxx|h|hpp|m|mm)$/i.test(String(kind) + ' ' + String(path));
}

// ── reading helpers ──────────────────────────────────────────────────────────────────────────────────────────────────
/** get(o, k) → o's own value at k, never one inherited (a name like "constructor" is not a table entry) */
export const get = (o, k) => (Object.hasOwn(o, k) ? o[k] : undefined);
/** MEMO holds the facts of the last text read: every rule of one scan reads the same text, so a fact is worked out once */
export const MEMO = { t: null, f: null };
/** once(t, key, make) → make(), worked out once for this text */
export function once(t, key, make) {
  if (MEMO.t !== t) MEMO.f = new Map();
  MEMO.t = t;
  if (!MEMO.f.has(key)) MEMO.f.set(key, make());
  return MEMO.f.get(key);
}
/** has(t, re) → whether the text matches re (a regex without the g flag), worked out once */
export const has = (t, re) => once(t, 'has ' + re.source, () => re.test(t));
/** the string literals of these languages: Go raw strings, text blocks, Rust raw strings, C# verbatim strings, quoted
 *  strings and character literals. Every form but the character literal runs on to the end of its line (a quoted string)
 *  or of the text when it is not closed, so the scan never backs up: a text of unclosed quotes is read in linear time */
export const STR = /`[^`]*(?:`|$)|"""(?:[^"]|"(?!""))*(?:"""|$)|\br(#+)"(?:[^"]|"(?!\1))*(?:"\1|$)|@"(?:[^"]|"")*(?:"|$)|"(?:[^"\\\n]|\\[^]?)*(?:"|(?=\n)|$)|'(?:[^'\\\n]|\\[^]){0,80}'/g;
/** masked(t) → the text with every string literal blanked, newlines kept */
export const masked = (t) => once(t, 'mask', () => t.replace(STR, (m) => m.replace(/[^\n]/g, ' ')));
/** inString(t, i) → whether index i sits inside a string literal: a call written in help text is not a call */
export const inString = (t, i) => masked(t)[i] !== t[i];
/** lineOf(t, i) → the line index i sits on */
export const lineOf = (t, i) => /[^\n]*$/.exec(t.slice(Math.max(0, i - 400), i))[0] + /^[^\n]*/.exec(t.slice(i, i + 400))[0];
/** args(t, j) → the arguments of a call whose "(" ends just before j: the text up to the bracket that closes it */
export function args(t, j) {
  const w = t.slice(j, j + 800);
  let d = 0, k = 0;
  for (const c of w) { d += c === '(' ? 1 : c === ')' ? -1 : 0; if (d < 0) break; k++; }
  return w.slice(0, k);
}
/** callee(t, i) → the name of the call whose brackets index i sits in ('' when none) */
export function callee(t, i) {
  const w = t.slice(Math.max(0, i - 400), i);
  let d = 0, k = w.length;
  for (const c of [...w].reverse()) { d += c === ')' ? 1 : c === '(' ? -1 : 0; k--; if (d < 0) break; }
  return (/([A-Za-z_][\w.:]*)\s*$/.exec(w.slice(0, k)) ?? ['', ''])[1];
}
/** strs(s) → the text of each string literal written in s */
export const strs = (s) => [...String(s).matchAll(/"((?:[^"\\\n]|\\.){0,300})"|'((?:[^'\\\n]|\\.){0,300})'/g)].map((m) => m[1] ?? m[2]);
/** bound(t, name) → the string this file binds a name to (a constant, a field, a val, a Go const), or undefined */
export const bound = (t, name) => once(t, 'bind ' + name, () => { const b = new RegExp(`\\b${name}\\b[^=\\n;(){},]{0,80}=\\s*(?:"([^"\\n]{1,120})"|'([^'\\n]{1,120})')`).exec(t); return b ? b[1] ?? b[2] : undefined; });
/** valueOf(t, e) → what an argument holds: the string written in it (a $NAME in it read through its binding), the parts
 *  of a concatenation each read so, else the string its last name is bound to in this file, else that name itself (a
 *  typed constant such as KEY_ALGORITHM_EC) */
export function valueOf(t, e) {
  const s = String(e).trim(), lit = /^["']/.test(s) ? strs(s) : [];
  if (/\+/.test(s.replace(/"[^"\n]*"|'[^'\n]*'/g, ''))) return s.split('+').map((p) => valueOf(t, p)).join('');
  if (lit.length) return lit[0].replace(/\$\{?([A-Za-z_]\w*)\}?/g, (x, n) => bound(t, n) ?? x);
  const id = /([A-Za-z_]\w*)\s*(?:\(\s*\))?\s*$/.exec(s);
  return (id ? bound(t, id[1]) ?? id[1] : s);
}

// ── names ────────────────────────────────────────────────────────────────────────────────────────────────────────────
const INTEG = /^(?:sha|md5|blake|hmac|git)/, CONF = /^(?:aes|chacha|xsalsa|nacl-box|x25519|x448|ml-kem|dh|ecdh|rc4|des|3des|tls|bcrypt|argon2|scrypt|pbkdf2|hkdf|rsa-oaep|private)/;
/** axisOf(p) → integrity for hashes and MACs, confidentiality for ciphers, agreement, KEMs, TLS, KDFs and key files, else identity */
export const axisOf = (p) => (INTEG.test(p) ? I : CONF.test(p) ? C : ID);
/** h(p, via, axis) → one hit; via never carries an opening bracket */
export const h = (p, via, axis) => [p, axis ?? axisOf(p), String(via).replace(/\(/g, ' ').slice(0, 80)];
export const hs = (ps, via, axis) => ps.map((p) => h(p, via, axis));
/** UP(s) → an algorithm name in capitals and digits only, without the prefix its constant carries */
export const UP = (s) => String(s).toUpperCase().replace(/[^A-Z0-9]/g, '').replace(/^(?:KEYALGORITHM|NID|NAMEDCURVES|CALG|BCRYPT(?=[A-Z0-9])|MBEDTLS(?:ECPDP|CIPHER|MD|PK)?|WC)/, '').replace(/^X962/, '').replace(/(?<=.)ALGORITHM$/, '');
export const CURVEN = table('P256:p-256 SECP256R1:p-256 PRIME256V1:p-256 NISTP256:p-256 CURVEP256:p-256 P384:p-384 SECP384R1:p-384 NISTP384:p-384 CURVEP384:p-384 P521:p-521 SECP521R1:p-521 NISTP521:p-521 CURVEP521:p-521 SECP256K1:secp256k1');
export const OIDS = table('1.2.840.10045.3.1.7:p-256 1.3.132.0.34:p-384 1.3.132.0.35:p-521 1.3.132.0.10:secp256k1');
export const HASHN = table('MD5:md5 SHA:sha1 SHA1:sha1 SHA224:sha-256 SHA256:sha-256 SHA384:sha-384 SHA512:sha-512 SHA512224:sha-512 SHA512256:sha-512 SHA2224:sha-256 SHA2256:sha-256 SHA2384:sha-384 SHA2512:sha-512 SHA3:sha3 SHA3224:sha3 SHA3256:sha3 SHA3384:sha3 SHA3512:sha3 KECCAK256:sha3 KECCAK512:sha3 SHAKE128:sha3 SHAKE256:sha3 BLAKE2B:blake2 BLAKE2S:blake2 BLAKE2B256:blake2 BLAKE2B512:blake2 BLAKE2S256:blake2 BLAKE2BVAR:blake2 BLAKE2SVAR:blake2 BLAKE3:blake3');
export const HMACN = table('MD5:hmac-md5 SHA:hmac-sha1 SHA1:hmac-sha1 SHA224:hmac-sha256 SHA256:hmac-sha256 SHA384:hmac-sha384 SHA512:hmac-sha512 SHA512256:hmac-sha512 SHA3256:hmac-sha256 SHA3384:hmac-sha384 SHA3512:hmac-sha512');
const SIGK = table('RSA:rsa-pkcs1 RSAPSS:rsa-pss RSAANDMGF1:rsa-pss ECDSA:ecdsa PLAINECDSA:ecdsa CVCECDSA:ecdsa ECDSAINP1363FORMAT:ecdsa DSA:dsa DSAINP1363FORMAT:dsa ECNR:ecdsa');
const WEAK = table('MD5:md5 SHA1:sha1 SHA:sha1');
const RSAPAD = table('OAEP:rsa-oaep PKCS1:rsa-pkcs1 NOPADDING:rsa');
const BARE = table('cipher:rsa-pkcs1'), AGREE = table('agree:ecdh');
/** pbk(digest) → PBKDF2 over that digest: SHA-1 (also MD5, and when none is named: the usual default), a SHA-2, else unknown */
export const pbk = (x) => (/^(?:SHA1?|MD5)?$/.test(x) ? 'pbkdf2-sha1' : /^SHA/.test(x) ? 'pbkdf2-sha256' : 'unknown');
// [name (capitals and digits), what it stands for]; the first that matches decides
export const NAMED = [
  [/^PBEWITH(HMAC)?(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA)AND(\w*)$/, (m) => [m[1] ? pbk(m[2]) : get(HASHN, m[2]), ...named(m[3], 'cipher')]],
  [/^PBKDF[2](?:WITH)?(?:HMAC)?(SHA1|SHA224|SHA256|SHA384|SHA512|SHA)?/, (m) => [pbk(m[1] ?? '')]],
  [/^HMAC(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3256|SHA3384|SHA3512|SHA)/, (m) => [get(HMACN, m[1])]],
  [/^HKDF(?:SHA)?(?:256|384|512)/, () => ['hkdf-sha256']],
  [/^(NONE|MD5|MD2|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3224|SHA3256|SHA3384|SHA3512|SHA)WITH(RSAANDMGF1|RSAPSS|RSA|PLAINECDSA|CVCECDSA|ECDSAINP1363FORMAT|ECDSA|DSAINP1363FORMAT|DSA|ECNR)/, (m) => [get(SIGK, m[2]), get(WEAK, m[1])]],
  [/^(?:RSASSAPSS|PSS|EMSA4|EMSAPSS|RSAPSS)/, () => ['rsa-pss']],
  [/^(?:RSASSAPKCS1|EMSA3|EMSAPKCS1|PKCS1V15|RSAPKCS1)/, () => ['rsa-pkcs1']],
  [/^(?:EMEOAEP|EME1|OAEP|RSAOAEP)/, () => ['rsa-oaep']],
  [/^RSA(?:ECB|NONE)?(OAEP|PKCS1|NOPADDING)/, (m) => [get(RSAPAD, m[1])]],
  [/^RSA/, (m, api) => [get(BARE, api) ?? 'rsa']],
  [/^(ECDSA|DSA)WITH(SHA\d*|MD5)/, (m) => [get(SIGK, m[1]), get(WEAK, m[2])]],
  [/^(?:PURE)?(?:ED25519|EDDSA)/, () => ['ed25519']],
  [/^ED448/, () => ['ed448']],
  [/^(?:X25519MLKEM|SECP256R1MLKEM|SECP384R1MLKEM|MLKEM|KYBER|XWING)/, () => ['ml-kem']],
  [/^(?:X25519|XDH|CURVE25519|DHKEMX25519)/, () => ['x25519']],
  [/^(?:X448|CURVE448)/, () => ['x448']],
  [/^(?:MLDSA|DILITHIUM)/, () => ['ml-dsa']],
  [/^(?:SLHDSA|SPHINCS)/, () => ['slh-dsa']],
  [/^(?:ECDSAP|ECDHP)(256|384|521)/, (m) => [get(CURVEN, 'P' + m[1])]],
  [/^(?:ECDH|ECMQV|ECIES)/, () => ['ecdh']],
  [/^(?:EC|ECDSA)$/, (m, api) => [get(AGREE, api) ?? 'ecdsa']],
  [/^(?:DH|DHX|DIFFIEHELLMAN|DHEPHEM|DHSF|DH\d+\w*|DHGEX\w*)$/, () => ['dh']],
  [/^DSA/, () => ['dsa']],
  [/^(?:AES|RIJNDAEL)(128|192|256)?/, (m) => [aesOf(m[1])]],
  [/^(?:DESEDE|TRIPLEDES|3DES|DES3|TDEA)/, () => ['3des']],
  [/^DES/, () => ['des']],
  [/^(?:RC4|ARCFOUR|ARC4)/, () => ['rc4']],
  [/^X?CHACHA20/, () => ['chacha20-poly1305']],
  [/^XSALSA20/, () => ['xsalsa20-poly1305']],
  [/^ARGON2/, () => ['argon2']],
  [/^SCRYPT/, () => ['scrypt']],
  [/^BCRYPT/, () => ['bcrypt']],
  [/^(?:TLS|SSL|DTLS)(?:V\d*)?$/, () => ['tls-classic']],
  [/^(?:X509|X509V3|PKCS12|JKS|BKS)$/, () => ['x509-classic']],
  [/^BLAKE2/, () => ['blake2']],
  [/^(MD5|SHA1|SHA224|SHA256|SHA384|SHA512\d*|SHA2\d+|SHA3\d*|KECCAK\d+|SHAKE\d+|BLAKE3|SHA)$/, (m) => [get(HASHN, m[1])]],
];
/** named(s, api) → what an algorithm name stands for, in the spellings JCA, .NET, OpenSSL, Botan, Tink and NSec use; api
 *  ('cipher' | 'agree' | '') settles a bare RSA or EC */
export function named(s, api = '') {
  const n = UP(s), o = get(OIDS, String(s).trim()), c = get(CURVEN, n), hit = NAMED.find(([re]) => re.test(n));
  return (o ? [o] : c ? [c] : hit ? hit[1](hit[0].exec(n), api) : []).filter(Boolean);
}
// JOSE and JWT algorithm names, as the libraries spell their constants: [name, what it stands for]
export const JOSEN = [
  [/^(?:ES256K|ECDSA256K)$/, ['jwt-es', 'secp256k1']],
  [/^(?:PS\d+|PSS|RSAPSS|RSAPSSUSING\w*|RSASSAPSS\w*)$/, ['jwt-ps']],
  [/^(?:RS\d+|RSA|RSA(?:256|384|512)|RSAUSING\w*|RSASHA\d+\w*)$/, ['jwt-rs']],
  [/^(?:ES\d+|ECDSA|ECDSA\d+|ECDSAUSING\w*|ECDSASHA\d+\w*)$/, ['jwt-es']],
  [/^(?:HS\d+|HMAC|HMAC\d+|HMACSHA\d+\w*)$/, ['jwt-hs']],
  [/^(?:EDDSA|ED25519|ED448)$/, ['jwt-eddsa']],
  [/^RSAOAEP\w*$/, ['rsa-oaep']],
  [/^(?:RSA15|RSAPKCS1|RSAV15KEYWRAP)$/, ['rsa-pkcs1']],
  [/^ECDHES\w*$/, ['ecdh']],
  [/^A(?:ES)?128(?:GCM|KW|CBC)\w*$/, ['aes-128']],
  [/^A(?:ES)?192(?:GCM|KW|CBC)\w*$/, ['aes-192']],
  [/^A(?:ES)?256(?:GCM|KW|CBC)\w*$/, ['aes-256']],
];
/** joseOf(name) → what a JWS or JWE algorithm constant stands for */
export const joseOf = (name) => (JOSEN.find(([re]) => re.test(UP(name))) ?? [0, []])[1];
/** groupsOf(list) → the key exchange a TLS group list offers: tls-pq-hybrid when it offers an ML-KEM hybrid (a classic
 *  fallback beside it does not make it classic), else tls-classic for each classic group */
export const groupsOf = (list) => {
  const g = [...String(list).matchAll(/[A-Za-z][\w-]*/g)].flatMap(([x]) => (/mlkem|kyber/i.test(x) ? ['tls-pq-hybrid'] : /^(?:x25519|x448|secp\d+[rk]1|prime256v1|p-?(?:256|384|521)|curvep(?:256|384|521)|ffdhe\d+|brainpool\w+)$/i.test(x) ? ['tls-classic'] : []));
  return g.includes('tls-pq-hybrid') ? ['tls-pq-hybrid'] : g;
};
/** suitesOf(list) → a pinned TLS cipher-suite list: tls-classic, and each broken cipher it offers */
export const suitesOf = (list) => ['tls-classic', ...[[/3DES|DES[_-]EDE|DES-CBC3/i, '3des'], [/RC4/i, 'rc4'], [/(?:^|[_:\s'"-])DES[_-]CBC(?![3_-]*3)/i, 'des']].filter(([re]) => re.test(list)).map(([, p]) => p)];
// SSH algorithm names (RFC 4253 and OpenSSH), for key exchange, host keys, ciphers and MACs
export const SSHN = [
  [/mlkem/, ['ml-kem']], [/^curve25519/, ['x25519']], [/^ecdh-sha2-nistp(?:256|384|521)/, ['ecdh']], [/^diffie-hellman/, ['dh']],
  [/^(?:sk-)?ssh-ed25519/, ['ssh-ed25519']], [/^(?:ssh-rsa|rsa-sha2)/, ['ssh-rsa']], [/^(?:sk-)?ecdsa-sha2-nistp/, ['ssh-ecdsa']], [/^ssh-dss/, ['dsa']],
  [/^aes128-/, ['aes-128']], [/^aes192-/, ['aes-192']], [/^aes256-/, ['aes-256']], [/^chacha20-poly1305/, ['chacha20-poly1305']], [/^3des/, ['3des']], [/^arcfour/, ['rc4']],
  [/^hmac-sha2-256/, ['hmac-sha256']], [/^hmac-sha2-512/, ['hmac-sha512']], [/^hmac-sha1/, ['hmac-sha1']], [/^hmac-md5/, ['hmac-md5']],
];
/** sshOf(list) → what an SSH algorithm list (comma separated, or the strings of a list literal) offers */
export const sshOf = (list) => String(list).toLowerCase().split(/[\s,"'{}[\]]+/).flatMap((n) => (SSHN.find(([re]) => re.test(n)) ?? [0, []])[1]);

// ── AES key sizes ────────────────────────────────────────────────────────────────────────────────────────────────────
// a key size the file states: a key-size or key-length setting, KeyGenerator.init, setKeySize, a CommonCrypto or CryptoKit
// size, a key buffer of 16, 24 or 32 bytes, a KDF asked for that many bytes, a set-key call given the bits
export const KEYBITS = new RegExp([
  '\\b\\w*(?:KEY|Key|key)_?(?:SIZE|Size|size|LENGTH|Length|length|LEN|Len|len|BITS|Bits|bits)\\w*\\s*(?::\\s*\\w+\\s*)?[:=]\\s*(128|192|256|16|24|32)\\b',
  '\\.init\\(\\s*(128|192|256)\\s*[,)]', '\\bsetKeySize\\(\\s*(128|192|256)\\s*\\)', '\\bkCCKeySizeAES(128|192|256)\\b',
  '\\bSymmetricKey(?:Size)?\\s*\\(\\s*(?:size\\s*:\\s*)?\\.bits(128|192|256)\\b', '\\bSymmetricKeySize\\.bits(128|192|256)\\b',
  '\\bPBEKeySpec\\([^;]{0,200},\\s*(128|192|256)\\s*\\)',
  '\\b\\w*[Kk]ey\\w*\\s*:?=\\s*(?:new\\s+byte\\s*\\[\\s*|make\\(\\[\\]byte,\\s*|ByteArray\\(\\s*|\\[0u8;\\s*|RandomNumberGenerator\\.GetBytes\\(\\s*|\\w+\\.GetBytes\\(\\s*)(16|24|32)\\b',
  '\\b(?:pbkdf2|argon2|scrypt)\\.(?:Key|IDKey)\\([^\\n]{0,200}?,\\s*(16|24|32)\\s*(?:,\\s*[\\w.]+\\s*)?\\)',
  '\\b(?:unsigned\\s+char|uint8_t|u8|byte)\\s+\\w*key\\w*\\s*\\[\\s*(16|24|32)\\s*\\]', '\\bvar\\s+\\w*[Kk]ey\\w*\\s*\\[(16|24|32)\\]byte',
  '\\bmbedtls_aes_setkey_(?:enc|dec)\\([^,\\n]{1,200},[^,\\n]{1,200},\\s*(128|192|256)\\b', '\\bAES_set_(?:en|de)crypt_key\\([^,\\n]{1,200},\\s*(128|192|256)\\b',
].join('|'), 'g');
const BYTES = table('16:128 24:192 32:256');
/** fileAes(t) → the AES the file's keys are made at: one size stated, that size; none or two, aes-unknown */
export function fileAes(t) {
  return once(t, 'aes', () => {
    const sizes = new Set([...t.matchAll(KEYBITS)].map((m) => m.slice(1).find(Boolean)).map((b) => get(BYTES, b) ?? b));
    return sizes.size === 1 ? aesOf([...sizes][0]) : 'aes-unknown';
  });
}
/** sized(t) → a mapper that gives an unsized AES the size the file shows */
export const sized = (t) => (p) => (/^aes-unknown$/.test(p) ? fileAes(t) : p);

// ── shared readers ───────────────────────────────────────────────────────────────────────────────────────────────────
/** curveAx(t, i, p) → the axis of a curve named at i: confidentiality on a line about agreement, else identity; any
 *  other primitive keeps its own axis */
export const curveAx = (t, i, p = 'p-256') => (/^(?:p-\d|secp)/.test(p) ? (/diffie|ecdh|agree|exchange|derive|shared|scalarmult/i.test(lineOf(t, i)) ? C : ID) : axisOf(p));
/** digestIn(s) → the first digest written in s (MD5, SHA-1, SHA-2, SHA-3), in capitals and digits, or '' */
export const digestIn = (s) => UP((/MD5|SHA3[-_]?(?:256|384|512)|SHA-?(?:1|224|256|384|512)(?!\d)/i.exec(s) ?? [''])[0]);
/** keyAes(t, a) → the AES a key argument stands for: a slice or a literal of 16, 24 or 32 bytes, else what the file shows */
export function keyAes(t, a) {
  const cut = /\[\s*(?:0\s*)?(?::|\.\.)\s*(16|24|32)\s*\]/.exec(a), lit = strs(a).find((s) => get(BYTES, String(s.length)));
  return cut ? aesOf(get(BYTES, cut[1])) : lit ? aesOf(get(BYTES, String(lit.length))) : fileAes(t);
}
const SSHK = table('rsa:ssh-rsa ed25519:ssh-ed25519 ecdsa:ssh-ecdsa dsa:dsa');
/** a private key file named by a relative path (in the repository): a .key, a key or private .pem, a keystore, an SSH key */
export const KEYPATH = /^(?![/~$%\\]|[A-Za-z]:)[^\n]*?(?:\.key|(?:^|[/_.-])(?:priv(?:ate)?|key|privkey)[\w.-]*\.pem|\.p12|\.pfx|\.jks|\.keystore|(?:^|\/)id_(rsa|ed25519|ecdsa|dsa))$/i;
/** keyFiles(a) → a private-key-file hit for each such path written in a (and the SSH key type an id_ file names) */
export const keyFiles = (a) => strs(a).flatMap((s) => { const k = KEYPATH.exec(s); return k ? [h('private-key-file', 'a private key file in the repository', C), ...(k[1] ? [h(get(SSHK, k[1].toLowerCase()), 'SSH key file id_' + k[1], ID)] : [])] : []; });
/** sshKeys(t) → the SSH key types a file makes or loads, or unknown */
export const sshKeys = (t) => once(t, 'ssh', () => {
  const k = [[/id_ed25519|ssh-ed25519|KeyAlgoED25519|SSH_KEYTYPE_ED25519/, 'ssh-ed25519'], [/id_rsa\b|ssh-rsa|KeyAlgoRSA|SSH_KEYTYPE_RSA/, 'ssh-rsa'], [/id_ecdsa|ecdsa-sha2|KeyAlgoECDSA|SSH_KEYTYPE_ECDSA/, 'ssh-ecdsa']].filter(([re]) => re.test(t)).map(([, p]) => p);
  return k.length ? k : ['unknown'];
});
const KEYALGO = [[/RSA/, 'ssh-rsa'], [/ED25519/, 'ssh-ed25519'], [/ECDSA/, 'ssh-ecdsa'], [/DSA/, 'dsa']];
const keyAlgo = (n) => KEYALGO.filter(([re]) => re.test(n)).slice(0, 1).map(([, p]) => p);
const PAD = [[/oaep/i, 'rsa-oaep', C], [/pss/i, 'rsa-pss', ID], [/crypt/i, 'rsa-pkcs1', C], [/pkcs1/i, 'rsa-pkcs1', ID], [/[^]/, 'rsa', ID]];
/** pad(s, via) → the RSA padding a name or constant stands for */
export const pad = (s, via) => PAD.filter(([re]) => re.test(s)).slice(0, 1).map(([, p, axis]) => h(p, via, axis));

// tables of the rules below
const GOHASH = table('md5:md5 sha1:sha1 sha256:sha-256 sha512:sha-512 sha3:sha3 blake2b:blake2 blake2s:blake2 blake3:blake3');
const GOHMAC = table('sha1.New:hmac-sha1 md5.New:hmac-md5 sha256.New:hmac-sha256 sha256.New224:hmac-sha256 sha512.New:hmac-sha512 sha512.New384:hmac-sha384 sha512.New512_256:hmac-sha512 sha3.New256:hmac-sha256 sha3.New512:hmac-sha512 crypto.SHA1.New:hmac-sha1 crypto.MD5.New:hmac-md5 crypto.SHA256.New:hmac-sha256 crypto.SHA384.New:hmac-sha384 crypto.SHA512.New:hmac-sha512');
const GORSA = table('GenerateKey:rsa:identity GenerateMultiPrimeKey:rsa:identity EncryptOAEP:rsa-oaep:confidentiality DecryptOAEP:rsa-oaep:confidentiality SignPSS:rsa-pss:identity VerifyPSS:rsa-pss:identity SignPKCS1v15:rsa-pkcs1:identity VerifyPKCS1v15:rsa-pkcs1:identity EncryptPKCS1v15:rsa-pkcs1:confidentiality DecryptPKCS1v15:rsa-pkcs1:confidentiality DecryptPKCS1v15SessionKey:rsa-pkcs1:confidentiality');
const GOX509 = table('CreateCertificate:x509-classic CreateCertificateRequest:x509-classic ParseCertificate:x509-classic ParseCertificates:x509-classic CreateRevocationList:x509-classic ParseCertificateRequest:x509-classic ParsePKCS1PrivateKey:rsa MarshalPKCS1PrivateKey:rsa ParsePKCS1PublicKey:rsa MarshalPKCS1PublicKey:rsa ParseECPrivateKey:ecdsa MarshalECPrivateKey:ecdsa ParsePKCS8PrivateKey:unknown ParsePKIXPublicKey:unknown');
const CRATES = table('ed25519_dalek:ed25519 ed25519:ed25519 x25519_dalek:x25519 curve25519_dalek:x25519 p256:p-256 p384:p-384 p521:p-521 k256:secp256k1 secp256k1:secp256k1 ml_kem:ml-kem ml_dsa:ml-dsa slh_dsa:slh-dsa pqcrypto_kyber:ml-kem pqcrypto_mlkem:ml-kem pqcrypto_dilithium:ml-dsa pqcrypto_mldsa:ml-dsa pqcrypto_sphincsplus:slh-dsa libcrux_ml_kem:ml-kem libcrux_ml_dsa:ml-dsa blake2:blake2 blake3:blake3 sha3:sha3 sha1:sha1 sha1_smol:sha1 md5:md5 md_5:md5 chacha20poly1305:chacha20-poly1305 cryptosecretbox:xsalsa20-poly1305 cryptobox:nacl-box argon2:argon2 bcrypt:bcrypt scrypt:scrypt rcgen:x509-classic x448:x448 ed448_goldilocks:ed448 sequoia_openpgp:pgp pgp:pgp rsa:rsa dsa:dsa sha2:sha2 aes_gcm_siv:aes aes_gcm:aes aes:aes');
/** crate(name, t, i) → what a Rust crate path stands for: a SHA-2 or AES crate by the type it names next, a NIST curve
 *  crate by whether it signs or agrees */
export function crate(name, t, i) {
  const p = get(CRATES, name.replace(/^crypto_/, 'crypto')), next = t.slice(i, i + 200).split(/[;\n]/)[0], via = 'library path ' + name;
  if (/^sha2$/.test(p)) return [h(named((/Sha(?:224|256|384|512)/.exec(next) ?? ['SHA256'])[0])[0], via)];
  if (/^aes$/.test(p)) return [h(sized(t)(aesOf((/Aes(128|192|256)/.exec(next) ?? [])[1])), via)];
  if (/^p-/.test(p)) return /ecdh|EphemeralSecret|SharedSecret|diffie_hellman/.test(next) ? [h(p, via, C), h('ecdh', via, C)] : [h(p, via, ID)];
  return p ? [h(p, via)] : [];
}
const RINGCTX = /\b(?:ring|aws_lc_rs)::/;
const SODCTX = /\b(?:sodiumoxide|dryoc|libsodium_sys)\b/;
const SODN = table('box_:nacl-box sealedbox:nacl-box secretbox:xsalsa20-poly1305 sign:nacl-sign pwhash:argon2 argon2id13:argon2 scryptsalsa208sha256:scrypt generichash:blake2 kx:x25519 aead:chacha20-poly1305');
const PKEYS = table('generate_ed25519:ed25519 generate_ed448:ed448 generate_x25519:x25519 generate_x448:x448 ec_gen:ecdsa');
const GROUPSET = /\b(?:SSL_CTX_set1_groups|SSL_set1_groups|SSL_CTX_set1_curves|SSL_set1_curves|set_groups_list|set_curves_list)\w*\s*\(/;
const JCA_AXIS = table('MessageDigest:integrity Mac:integrity Cipher:confidentiality Signature:identity KeyPairGenerator:identity KeyGenerator:confidentiality KeyAgreement:confidentiality SecretKeyFactory:confidentiality KeyFactory:identity SSLContext:confidentiality CertificateFactory:identity KeyStore:identity KEM:confidentiality');
const JCA_API = table('Cipher:cipher KeyAgreement:agree cipher:cipher agree:agree');
const KEYISH = /^(?:rsa|unknown|p-\d|ecdsa|secp)/;
// classes constructed (or called through a static factory) whose name says what they use: BouncyCastle, Spring Security,
// Nimbus, password hashing libraries, .NET classes and their providers
export const CLS = table('SHA1Digest:sha1 SHA224Digest:sha-256 SHA256Digest:sha-256 SHA384Digest:sha-384 SHA512Digest:sha-512 SHA3Digest:sha3 KeccakDigest:sha3 SHAKEDigest:sha3 MD5Digest:md5 Blake2bDigest:blake2 Blake2sDigest:blake2 Blake3Digest:blake3 ' +
  'Ed25519Signer:ed25519 Ed25519ctxSigner:ed25519 Ed25519phSigner:ed25519 Ed448Signer:ed448 Ed25519KeyPairGenerator:ed25519 Ed448KeyPairGenerator:ed448 X25519Agreement:x25519 X25519KeyPairGenerator:x25519 X448Agreement:x448 ' +
  'RSAEngine:rsa RSABlindedEngine:rsa OAEPEncoding:rsa-oaep PKCS1Encoding:rsa-pkcs1 PSSSigner:rsa-pss RSADigestSigner:rsa-pkcs1 RSAKeyPairGenerator:rsa ECDSASigner:ecdsa-signer ECKeyPairGenerator:ecdsa ECDHBasicAgreement:ecdh ECDHCBasicAgreement:ecdh DSASigner:dsa DSAKeyPairGenerator:dsa DHBasicAgreement:dh DHKeyPairGenerator:dh ' +
  'AESEngine:aes-unknown AESFastEngine:aes-unknown AESLightEngine:aes-unknown DESedeEngine:3des DESEngine:des RC4Engine:rc4 SCrypt:scrypt SCryptUtil:scrypt Argon2BytesGenerator:argon2 OpenBSDBCrypt:bcrypt BCrypt:bcrypt HMac:hmac PKCS5S2ParametersGenerator:pbkdf2 HKDFBytesGenerator:hkdf ' +
  'X509v3CertificateBuilder:x509-classic JcaX509v3CertificateBuilder:x509-classic X509v1CertificateBuilder:x509-classic JcaX509v1CertificateBuilder:x509-classic PKCS10CertificationRequestBuilder:x509-classic JcaPKCS10CertificationRequestBuilder:x509-classic ' +
  'PGPSignatureGenerator:pgp PGPEncryptedDataGenerator:pgp PGPSecretKeyRing:pgp PGPPublicKeyRing:pgp PGPKeyRingGenerator:pgp JcePGPDataEncryptorBuilder:pgp BcPGPDataEncryptorBuilder:pgp PGPPublicKeyRingCollection:pgp PGPSecretKeyRingCollection:pgp ' +
  'MLKEMKeyPairGenerator:ml-kem MLKEMGenerator:ml-kem MLKEMExtractor:ml-kem KyberKeyPairGenerator:ml-kem MLDSASigner:ml-dsa MLDSAKeyPairGenerator:ml-dsa DilithiumSigner:ml-dsa SLHDSASigner:slh-dsa SPHINCSPlusSigner:slh-dsa ' +
  'BCryptPasswordEncoder:bcrypt Argon2PasswordEncoder:argon2 SCryptPasswordEncoder:scrypt Pbkdf2PasswordEncoder:pbkdf2 StandardPasswordEncoder:sha-256 Md5PasswordEncoder:md5 LdapShaPasswordEncoder:sha1 MessageDigestPasswordEncoder:digest ShaPasswordEncoder:sha ' +
  'Argon2Factory:argon2 Argon2Swift:argon2 Argon2:argon2 Argon2id:argon2 Argon2i:argon2 Argon2d:argon2 ScryptEncoder:scrypt PasswordHasher:pbkdf2-sha256 Rfc2898DeriveBytes:pbkdf2 KeyDerivation:pbkdf2 HKDF:hkdf ' +
  'RSASSASigner:jwt-rs RSASSAVerifier:jwt-rs MACSigner:jwt-hs MACVerifier:jwt-hs RSAEncrypter:rsa-oaep RSADecrypter:rsa-oaep ECDHEncrypter:ecdh ECDHDecrypter:ecdh ECDSAVerifier:ecdsa-signer Ed25519Verifier:ed25519 RSAKeyGenerator:rsa ECKeyGenerator:ecdsa OctetKeyPairGenerator:ed25519 ' +
  'CertificateRequest:x509-classic X509Certificate2:x509-classic X509Certificate:x509-classic X509CertificateLoader:x509-classic TripleDESCryptoServiceProvider:3des DESCryptoServiceProvider:des RC2CryptoServiceProvider:unknown ' +
  'RSACryptoServiceProvider:rsa RSACng:rsa RSAOpenSsl:rsa DSACryptoServiceProvider:dsa ECDsaCng:ecdsa ECDsaOpenSsl:ecdsa ECDiffieHellmanCng:ecdh ECDiffieHellmanOpenSsl:ecdh AesManaged:aes-unknown AesCryptoServiceProvider:aes-unknown AesCng:aes-unknown RijndaelManaged:aes-unknown ' +
  'RSAPKCS1SignatureFormatter:rsa-pkcs1 RSAPKCS1SignatureDeformatter:rsa-pkcs1 RSAOAEPKeyExchangeFormatter:rsa-oaep RSAOAEPKeyExchangeDeformatter:rsa-oaep RSAPKCS1KeyExchangeFormatter:rsa-pkcs1 RSAPKCS1KeyExchangeDeformatter:rsa-pkcs1 ' +
  'SHA1Managed:sha1 SHA256Managed:sha-256 SHA384Managed:sha-384 SHA512Managed:sha-512 MD5CryptoServiceProvider:md5 SHA1CryptoServiceProvider:sha1 SHA256CryptoServiceProvider:sha-256 SHA512CryptoServiceProvider:sha-512 SHA1Cng:sha1 SHA256Cng:sha-256 ' +
  'Sha1Digest:sha1 Sha256Digest:sha-256 Sha384Digest:sha-384 Sha512Digest:sha-512 Sha3Digest:sha3 RsaEngine:rsa OaepEncoding:rsa-oaep Pkcs1Encoding:rsa-pkcs1 PssSigner:rsa-pss RsaDigestSigner:rsa-pkcs1 RsaKeyPairGenerator:rsa ' +
  'ECDsaSigner:ecdsa AesEngine:aes-unknown DesEdeEngine:3des DesEngine:des Pkcs5S2ParametersGenerator:pbkdf2 HkdfBytesGenerator:hkdf X509V3CertificateGenerator:x509-classic Pkcs10CertificationRequest:x509-classic ' +
  'JcaContentSignerBuilder:signame HMACSHA1:hmac-sha1 HMACSHA256:hmac-sha256 HMACSHA384:hmac-sha384 HMACSHA512:hmac-sha512 HMACMD5:hmac-md5 HMACSHA3_256:hmac-sha256');
// the classes above whose arguments (or the file) settle what they use
export const CLSFN = {
  hmac: (a) => named('HMAC' + digestIn(a)).concat('unknown').slice(0, 1),
  pbkdf2: (a, m) => [/v5_8/.test(m[0]) ? 'pbkdf2-sha256' : pbk(digestIn(a))],
  hkdf: (a) => named('HKDF' + digestIn(a)).concat(named('HMAC' + digestIn(a)), 'unknown').slice(0, 1),
  digest: (a) => named(strs(a)[0] ?? '').concat('unknown').slice(0, 1),
  sha: (a) => named('SHA' + (/\b(?:256|384|512)\b/.exec(a) ?? ['1'])[0]),
  'ecdsa-signer': (a, m, t) => [has(t, /nimbusds/) ? 'jwt-es' : 'ecdsa'],
  signame: (a) => named(strs(a)[0] ?? ''),
};
const CLSAX = table('hmac:integrity digest:integrity');
export const CLSRE = new RegExp(`\\b(?:new\\s+)?(${Object.keys(CLS).join('|')})\\s*(?:<[^>\\n]{0,60}>\\s*)?(?:\\(|\\.\\s*\\w+\\s*\\()`, 'g');
const NETC = table('RSA:rsa ECDsa:ecdsa ECDiffieHellman:ecdh DSA:dsa Aes:aes-unknown Rijndael:aes-unknown TripleDES:3des DES:des RC2:unknown');
const SODNET = table('PublicKeyBox:nacl-box SealedPublicKeyBox:nacl-box SecretBox:xsalsa20-poly1305 PublicKeyAuth:nacl-sign PasswordHash:argon2 GenericHash:blake2 SecretAeadXChaCha20Poly1305:chacha20-poly1305 SecretAeadChaCha20Poly1305:chacha20-poly1305 SecretAeadAes:aes-256 ScalarMult:x25519');
const KITCURVE = table('P256Signing:p-256 P384Signing:p-384 P521Signing:p-521 Curve25519Signing:ed25519 P256KeyAgreement:p-256 P384KeyAgreement:p-384 P521KeyAgreement:p-521 Curve25519KeyAgreement:x25519');
const HPKE = [[/Curve25519|X25519/, 'x25519'], [/P256/, 'p-256'], [/P384/, 'p-384'], [/P521/, 'p-521'], [/XWing|MLKEM/, 'ml-kem'], [/AES_GCM_256|AES_256/, 'aes-256'], [/AES_GCM_128|AES_128/, 'aes-128'], [/ChaChaPoly/, 'chacha20-poly1305']];
const CCALG = table('DES:des 3DES:3des RC4:rc4 RC2:unknown CAST:unknown Blowfish:unknown');
const SECEC = { ecdsa: ['ecdsa'], ecdh: ['ecdh'], ecies: ['ecdh', 'aes-unknown'] };
const CSCTX = /\bimport\s+CryptoSwift\b/;
// an EVP digest handed to HMAC, PBKDF2 or HKDF is that MAC or KDF, not a bare hash
const EVPFN = [[/^HMAC/, (n) => named('HMAC' + n)], [/PBKDF2/i, (n) => [pbk(UP(n))]], [/hkdf/i, (n) => named('HKDF' + n)]];
/** fileDigest(t) → the digest an OpenSSL file sets as a MAC or KDF parameter, else the first EVP digest it names */
export const fileDigest = (t) => once(t, 'digest', () => digestIn((/OSSL_(?:MAC|KDF)_PARAM_DIGEST\s*,[^)\n]{0,80}|"digest"\s*,[^)\n]{0,80}/.exec(t) ?? /\bEVP_(?:md5|sha\w+)\s*\(\s*\)/.exec(t) ?? [''])[0]));
const FETCH = table('EVP_MD_fetch:md EVP_get_digestbyname:md EVP_Q_digest:md EVP_CIPHER_fetch:cipher EVP_get_cipherbyname:cipher EVP_ASYM_CIPHER_fetch:cipher EVP_PKEY_CTX_new_from_name:pkey EVP_PKEY_Q_keygen:pkey EVP_KEYMGMT_fetch:pkey EVP_SIGNATURE_fetch:sig EVP_KEM_fetch:kem EVP_KEYEXCH_fetch:agree EVP_MAC_fetch:mac EVP_Q_mac:mac EVP_KDF_fetch:kdf');
const KAX = table('md:integrity mac:integrity cipher:confidentiality kem:confidentiality agree:confidentiality kdf:confidentiality sig:identity');
/** fetched(fn, a, t) → what an OpenSSL 3 fetch or one-shot call names: every algorithm string it is given (a MAC or KDF
 *  with the digest it is given, or the one the file sets) */
export function fetched(fn, a, t) {
  const kind = get(FETCH, fn), ss = strs(a), via = 'OpenSSL ' + fn + ' ' + ss.join(' '), axis = get(KAX, kind);
  const ps = /^(?:mac|kdf)$/.test(kind) ? named((ss[0] ?? '') + (/^(?:HMAC|HKDF|PBKDF2)$/i.test(ss[0] ?? '') ? ss.slice(1).find((s) => digestIn(s)) ?? fileDigest(t) : '')) : ss.flatMap((s) => named(s, get(JCA_API, kind) ?? '')).map(sized(t));
  return ps.length ? hs(ps, via, axis) : [h('unknown', via, axis ?? ID)];
}
const MBED = table('sha1:sha1 sha256:sha-256 sha512:sha-512 sha3:sha3 md5:md5 aes:aes gcm:aes ccm:aes rsa:rsa ecdsa:ecdsa ecdh:ecdh des3:3des des:des arc4:rc4 chachapoly:chacha20-poly1305 chacha20:chacha20-poly1305 hkdf:hkdf ssl_conf:tls');
/** mbed(m, t, a) → what an mbedTLS call uses: AES at the bits it is given, RSA by its padding, SHA-512 or SHA-384 */
export function mbed(m, t, a) {
  const v = get(MBED, m[1]), via = 'mbedTLS ' + m[1] + m[2];
  if (/^aes$/.test(v)) return [h(sized(t)(aesOf((/(?:^|,)\s*(128|192|256)\s*$/.exec(a) ?? [])[1])), via, C)];
  if (/^rsa$/.test(v)) return pad('rsa' + m[2], via);
  if (/^hkdf$/.test(v)) return [h(named('HKDF' + digestIn(a))[0] ?? named('HMAC' + digestIn(a))[0] ?? 'unknown', via, C)];
  if (/^tls$/.test(v)) return /^_(?:min|max)_(?:tls_)?version|^_ciphersuites|^_curves|^_groups/.test(m[2]) ? [h('tls-classic', via, C)] : [];
  if (/^sha-512$/.test(v)) return [h(/,\s*1\s*$/.test(a) ? 'sha-384' : v, via, I)];
  return [h(v, via)];
}
const MBPK = table('RSA:rsa ECKEY:ecdsa ECDSA:ecdsa ECKEY_DH:ecdh');
/** mbedConst(m, t, i) → what an mbedTLS constant names: a curve, a cipher, a key type, a digest (HMAC in a file that
 *  MACs), a TLS group, an RSA padding */
export function mbedConst(m, t, i) {
  const kind = m[1], x = m[2], via = 'mbedTLS ' + m[0];
  if (/^PK$/.test(kind)) return get(MBPK, x) ? [h(get(MBPK, x), via)] : [];
  if (/^MD$/.test(kind)) return hs(named((has(t, /mbedtls_md_hmac/) ? 'HMAC' : '') + x), via);
  if (/^SSL_IANA_TLS_GROUP$/.test(kind)) return hs(groupsOf(x), via, C);
  if (/^RSA_PKCS$/.test(kind)) return pad(/^V15$/.test(x) ? 'pkcs1' : 'rsa', via);
  return named(x, 'cipher').map(sized(t)).map((p) => h(p, via, curveAx(t, i, p)));
}
const WC = table('InitSha256:sha-256 Sha256Hash:sha-256 Sha256Update:sha-256 InitSha:sha1 ShaHash:sha1 ShaUpdate:sha1 InitMd5:md5 Md5Hash:md5 Md5Update:md5 InitSha512:sha-512 Sha512Hash:sha-512 InitSha384:sha-384 Sha384Hash:sha-384 InitSha3_256:sha3 Sha3_256_Update:sha3 ' +
  'InitRsaKey:rsa MakeRsaKey:rsa RsaSSL_Sign:rsa-pkcs1 RsaSSL_Verify:rsa-pkcs1 RsaPSS_Sign:rsa-pss RsaPSS_Verify:rsa-pss RsaPublicEncrypt:rsa RsaPrivateDecrypt:rsa RsaPublicEncryptEx:rsa ' +
  'ecc_make_key:ecdsa ecc_make_key_ex:ecdsa ecc_sign_hash:ecdsa ecc_verify_hash:ecdsa ecc_shared_secret:ecdh ed25519_make_key:ed25519 ed25519_sign_msg:ed25519 ed25519_verify_msg:ed25519 curve25519_make_key:x25519 curve25519_shared_secret:x25519 ' +
  'AesSetKey:aes AesGcmSetKey:aes Des3_SetKey:3des Des_SetKey:des Arc4SetKey:rc4 ChaCha20Poly1305_Encrypt:chacha20-poly1305 ChaCha20Poly1305_Decrypt:chacha20-poly1305 HmacSetKey:hmac HKDF:hkdf MlKemKey_Init:ml-kem KyberKey_Init:ml-kem dilithium_init:ml-dsa');
/** wolf(name, a, t) → what a wolfCrypt call uses: AES at the bytes it is given, HMAC and HKDF over their digest */
export function wolf(name, a, t) {
  const v = get(WC, name), via = 'wolfSSL wc_' + name;
  if (/^aes$/.test(v)) return [h(sized(t)(aesOf(get(BYTES, (/,\s*(16|24|32)\s*(?:,|$)/.exec(a) ?? [])[1]))), via, C)];
  if (/^hmac$/.test(v)) return [h(named('HMAC' + digestIn(a))[0] ?? 'unknown', via, I)];
  if (/^hkdf$/.test(v)) return [h(named('HKDF' + digestIn(a))[0] ?? named('HMAC' + digestIn(a))[0] ?? 'unknown', via, C)];
  return v ? [h(v, via)] : [];
}
const PEMTYPE = [[/^RSA /, 'rsa'], [/^EC /, 'ecdsa'], [/^DSA /, 'dsa'], [/^CERTIFICATE/, 'x509-classic'], [/^(?:OPENSSH |ENCRYPTED )?PRIVATE KEY$/, 'unknown']];
const JWTKEY = table('rsa:jwt-rs ec:jwt-es ed:jwt-eddsa secret:jwt-hs base64_secret:jwt-hs');
const TINY = table('sha256:sha-256 aes128:aes-128 hmac:hmac-sha256 ecc:p-256 ecdh:ecdh ecdsa:ecdsa');
const BEAR = table('aes:aes-unknown des:des chacha20:chacha20-poly1305 rsa:rsa ec:ecdsa');
/** xmlDsig(x) → what an XML-signature algorithm URL constant names: an RSA or DSA signature (with SHA-1 where it is), an
 *  HMAC, a digest */
export const xmlDsig = (x) => (/^HMAC/.test(x) ? named(x) : /^RSA/.test(x) ? ['rsa-pkcs1', ...named(x.slice(3)).filter((p) => /^(?:sha1|md5)$/.test(p))] : /^DSA/.test(x) ? ['dsa', 'sha1'] : named(x));
const CPP = [[/^RSAES_OAEP/, 'rsa-oaep'], [/^RSAES_PKCS1/, 'rsa-pkcs1'], [/^RSASS$/, 'rsass'], [/^(?:RSA|InvertibleRSAFunction)$/, 'rsa'], [/^ECDSA$/, 'ecdsa'], [/^(?:ECDH|ECIES)$/, 'ecdh'], [/^ed25519/, 'ed25519'], [/^x25519$/, 'x25519'], [/^DH$/, 'dh'], [/^DSA$/, 'dsa'],
  [/^AES$/, 'aes-unknown'], [/^DES_EDE[23]$/, '3des'], [/^DES$/, 'des'], [/^ARC4$/, 'rc4'], [/^X?ChaCha20Poly1305$/, 'chacha20-poly1305'], [/^Scrypt$/, 'scrypt'], [/^(?:SHA\d+|SHA3_\d+|MD5|BLAKE2[bs])$/, 'named'], [/^secp\d+[rk]1$/, 'named']];
/** cpp(name, t, i) → what a Crypto++ class stands for; RSASS by the scheme it is given */
export function cpp(name, t, i) {
  const f = CPP.find(([re]) => re.test(name)), v = f ? f[1] : '', via = 'Crypto++ ' + name;
  if (/^rsass$/.test(v)) return pad(/PSS/.test(t.slice(i, i + 200)) ? 'pss' : 'pkcs1', via);
  if (/^named$/.test(v)) return named(name).map((p) => h(p, via, curveAx(t, i, p)));
  return v ? [h(sized(t)(v), via)] : [];
}
/** goBound(t, name) → the expression a Go (or any) name is first assigned in this file (h := sha256.New), or undefined */
export const goBound = (t, name) => (/^[A-Za-z_]\w*$/.test(name) ? once(t, 'expr ' + name, () => (new RegExp(`\\b${name}\\s*:?=\\s*([\\w.]+)`).exec(t) ?? [])[1]) : undefined);
/** digestOf(t, a) → the digest a call's arguments name, directly or through a name they pass */
export const digestOf = (t, a) => { const d = digestIn(a); return d ? d : digestIn(String(a).split(/[\s,()&*]+/).map((w) => goBound(t, w) ?? '').join(' ')); };
// what each JCA API takes, for the names a file writes when the call itself is handed a variable
const JCA_KIND = { MessageDigest: /^(?:sha|md5|blake)/, Mac: /^hmac/, Cipher: /^(?:aes|3des|des|rc4|chacha|rsa|ecdh)/, Signature: /^(?:rsa|ecdsa|dsa|ed25519|ed448|ml-dsa|slh-dsa)/, KeyPairGenerator: /^(?:rsa|ecdsa|ecdh|ed|x25519|x448|dsa|dh|ml-)/, KeyGenerator: /^(?:aes|hmac|3des|des|rc4|chacha)/, KeyAgreement: /^(?:ecdh|x25519|x448|dh)/, SecretKeyFactory: /^(?:pbkdf2|3des|des|aes)/ };
/** written(t, api) → the algorithms this file names in strings of the kind a JCA API takes (an enum of JCA names, a map) */
export const written = (t, api) => once(t, 'written ' + api, () => [...new Set(strs(t).flatMap((s) => named(s, get(JCA_API, api) ?? '')).filter((p) => (get(JCA_KIND, api) ?? /$^/).test(p)))]);
const R = (re, fn) => [re, (m, t, i, path) => (inString(t, i) ? [] : fn(m, t, i, path))];
const after = (t, i, m) => args(t, i + m[0].length);

export const RULES = [
  // ── Go ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
  R(/\b(md5|sha1|sha256|sha512|sha3|blake2b|blake2s|blake3)\.(Sum\w*|New\w*|Shake\w*)\s*\(/g, (m) => [h(/^sha512 \w*384$/.test(m[1] + ' ' + m[2]) ? 'sha-384' : get(GOHASH, m[1]), 'Go ' + m[1] + '.' + m[2], I)]),
  R(/\bcrypto\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA512_224|SHA512_256|SHA3_224|SHA3_256|SHA3_384|SHA3_512|BLAKE2b_256|BLAKE2b_384|BLAKE2b_512|BLAKE2s_256)\.New\s*\(/g, (m) => hs(named(m[1]), 'Go crypto.' + m[1], I)),
  R(/\bhmac\.New\s*\(\s*(?:func\s*\(\s*\)\s*hash\.Hash\s*\{\s*return\s+)?([\w.]+)/g, (m, t) => [h(get(GOHMAC, m[1]) ?? get(GOHMAC, goBound(t, m[1]) ?? '') ?? 'unknown', 'Go hmac ' + m[1], I)]),
  R(/\brsa\.(\w+)\s*\(/g, (m, t, i) => { const g = get(GORSA, m[1]); return g ? [h(g[0], 'Go rsa.' + m[1], g[1]), ...[...after(t, i, m).matchAll(/\bcrypto\.(MD5|SHA1)\b/g)].map((x) => h(get(WEAK, x[1]), 'Go rsa.' + m[1] + ' over ' + x[1], I))] : []; }),
  R(/\bx509\.(\w+)\s*\(/g, (m) => { const p = get(GOX509, m[1]); return p ? [h(p, 'Go x509.' + m[1], ID)] : []; }),
  R(/\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(/g, (m) => [h('ecdsa', 'Go ecdsa.' + m[1], ID)]),
  R(/\belliptic\.P(224|256|384|521)\s*\(\s*\)/g, (m, t, i) => { const p = get(CURVEN, 'P' + m[1]) ?? 'ecdsa'; return [h(p, 'Go elliptic P' + m[1], curveAx(t, i, p))]; }),
  R(/\bed25519\.(GenerateKey|Sign|Verify|VerifyWithOptions|NewKeyFromSeed)\s*\(/g, (m) => [h('ed25519', 'Go ed25519.' + m[1], ID)]),
  R(/\becdh\.(X25519|P256|P384|P521)\s*\(\s*\)/g, (m) => hs(named(m[1]), 'Go ecdh.' + m[1], C)),
  R(/\bcurve25519\.(X25519|ScalarMult|ScalarBaseMult)\s*\(/g, (m) => [h('x25519', 'Go curve25519.' + m[1], C)]),
  R(/\bdsa\.(GenerateParameters|GenerateKey|Sign|Verify)\s*\(/g, (m) => [h('dsa', 'Go dsa.' + m[1], ID)]),
  R(/\baes\.NewCipher\s*\(/g, (m, t, i) => [h(keyAes(t, after(t, i, m)), 'Go aes.NewCipher', C)]),
  R(/\bdes\.(NewTripleDESCipher|NewCipher)\s*\(/g, (m) => [h(/Triple/.test(m[1]) ? '3des' : 'des', 'Go des.' + m[1], C)]),
  R(/\brc4\.NewCipher\s*\(/g, () => [h('rc4', 'Go rc4.NewCipher', C)]),
  R(/\bchacha20poly1305\.(New|NewX)\s*\(/g, (m) => [h('chacha20-poly1305', 'Go chacha20poly1305.' + m[1], C)]),
  R(/\bargon2\.(IDKey|Key)\s*\(/g, (m) => [h('argon2', 'Go argon2.' + m[1], C)]),
  R(/\bbcrypt\.(GenerateFromPassword|CompareHashAndPassword)\s*\(/g, (m) => [h('bcrypt', 'Go bcrypt.' + m[1], C)]),
  R(/\bscrypt\.Key\s*\(/g, () => [h('scrypt', 'Go scrypt.Key', C)]),
  R(/\bpbkdf2\.Key\s*\(/g, (m, t, i) => { const d = digestOf(t, after(t, i, m)); return [h(d ? pbk(d) : 'unknown', 'Go pbkdf2.Key ' + d, C)]; }),
  R(/\bhkdf\.(New|Extract|Expand|Key)\s*\(\s*([\w.]+)/g, (m, t) => { const d = digestOf(t, m[2]); return [h(named('HKDF' + d)[0] ?? named('HMAC' + d)[0] ?? 'unknown', 'Go hkdf ' + m[2], C)]; }),
  R(/\bssh\.Fingerprint(SHA256|LegacyMD5)\s*\(/g, (m) => hs(named(m[1].replace(/^Legacy/, '')), 'Go ssh fingerprint ' + m[1], I)),
  R(/\bx509\.((?:MD5|SHA1|SHA256|SHA384|SHA512)WithRSA(?:PSS)?|ECDSAWithSHA\d+|DSAWithSHA\d+|PureEd25519)\b/g, (m) => hs(named(m[1]), 'Go x509 ' + m[1])),
  R(/\bbox\.(Seal|Open|GenerateKey|Precompute|SealAfterPrecomputation|OpenAfterPrecomputation|SealAnonymous|OpenAnonymous)\s*\(/g, (m, t) => (has(t, /nacl\/box/) ? [h('nacl-box', 'Go nacl box.' + m[1], C)] : [])),
  R(/\bsecretbox\.(Seal|Open)\s*\(/g, (m) => [h('xsalsa20-poly1305', 'Go nacl secretbox.' + m[1], C)]),
  R(/\bsign\.(Sign|Open|GenerateKey)\s*\(/g, (m, t) => (has(t, /nacl\/sign/) ? [h('nacl-sign', 'Go nacl sign.' + m[1], ID)] : [])),
  R(/\bssh\.(ParsePrivateKey\w*|ParseRawPrivateKey\w*|NewSignerFromKey|NewSignerFromSigner|NewPublicKey|ParseAuthorizedKey|MarshalAuthorizedKey|PublicKeys|ParsePublicKey)\s*\(/g, (m, t) => hs(sshKeys(t), 'Go ssh.' + m[1], ID)),
  R(/\bssh\.((?:Insecure)?(?:KeyExchange|Cipher|HMAC)\w+)\b/g, (m) => hs(named(m[1].replace(/^(?:Insecure)?(?:KeyExchange|Cipher)/, '')), 'Go ssh.' + m[1], /KeyExchange/.test(m[1]) ? C : undefined)),
  R(/\bssh\.((?:KeyAlgo|CertAlgo|SigAlgo)\w+)\b/g, (m) => hs(keyAlgo(m[1].toUpperCase()), 'Go ssh.' + m[1], ID)),
  R(/\b(KeyExchanges|Ciphers|MACs|HostKeyAlgorithms|PublicKeyAuthAlgorithms)\s*[:=]\s*\[\]string\s*\{([^}]{0,600})\}/g, (m) => hs(sshOf(strs(m[2]).join(',')), 'SSH ' + m[1])),
  R(/\[\]tls\.CurveID\s*\{([^}]{0,400})\}/g, (m) => hs(groupsOf(m[1]), 'Go tls CurvePreferences', C)),
  R(/\btls\.Config\s*\{/g, (m, t) => (has(t, /\bCurvePreferences\b/) ? [] : has(t, /\b(?:MinVersion|MaxVersion|CipherSuites)\s*[:=]/) ? [h('tls-classic', 'Go tls.Config with version or suites pinned', C)] : [])),
  R(/\btls\.(TLS_\w+)/g, (m) => hs(suitesOf(m[1]), 'Go tls ' + m[1], C)),
  R(/\btls\.(LoadX509KeyPair|X509KeyPair)\s*\(|\b(ListenAndServeTLS|ServeTLS)\s*\(/g, (m, t, i) => [h('x509-classic', 'Go ' + (m[1] ?? m[2]), ID), ...keyFiles(after(t, i, m))]),
  R(/\bjwt\.SigningMethod(\w+)\b/g, (m) => hs(joseOf(m[1]), 'Go jwt SigningMethod' + m[1])),
  R(/\b(?:jose|jwa)\.(\w+)\b/g, (m) => hs(joseOf(m[1]), 'JOSE ' + m[1])),
  R(/\bWithValidMethods\s*\(\s*\[\]string\s*\{([^}]{0,300})\}/g, (m) => hs(strs(m[1]).flatMap(joseOf), 'Go jwt valid methods')),
  R(/\b(mlkem(?:512|768|1024)?|kyber(?:512|768|1024)|xwing)\.\w+\s*\(/g, (m) => [h('ml-kem', 'Go ' + m[1], C)]),
  R(/\b(mldsa(?:44|65|87)?|dilithium[235])\.\w+\s*\(/g, (m) => [h('ml-dsa', 'Go ' + m[1], ID)]),
  R(/\bslhdsa\.\w+\s*\(/g, () => [h('slh-dsa', 'Go slhdsa', ID)]),
  R(/\bopenpgp\.([A-Z]\w*)\s*\(/g, (m) => [h('pgp', 'OpenPGP ' + m[1], /Encrypt|Decrypt|ReadMessage|Symmetric/.test(m[1]) ? C : ID)]),
  R(/\bhelper\.((?:Encrypt|Decrypt|Sign|Verify)\w*)\s*\(|\bcrypto\.(NewKeyFromArmored|NewKey|GenerateKey|NewPlainMessage\w*|NewPGP\w+)\s*\(/g, (m, t) => (has(t, /gopenpgp/) ? [h('pgp', 'gopenpgp ' + (m[1] ?? m[2]))] : [])),

  // ── Rust ───────────────────────────────────────────────────────────────────────────────────────────────────────────
  R(/\b(Sha1|Sha224|Sha256|Sha384|Sha512|Sha512_224|Sha512_256|Sha3_224|Sha3_256|Sha3_384|Sha3_512|Keccak256|Keccak512|Shake128|Shake256|Md5|Blake2b512|Blake2s256|Blake2b|Blake2s|Blake2bVar|Blake2sVar)::(?:new|digest|new_with_prefix|default|from|chain|chain_update|update|hash)\b/g, (m) => hs(named(m[1]), 'Rust ' + m[1], I)),
  R(/\b(?:Hmac|HMAC|SimpleHmac)\s*(?:::)?\s*<\s*(?:\w+(?:::|\.))*(\w+)\s*>/g, (m) => [h(named('HMAC' + m[1])[0] ?? 'unknown', 'HMAC ' + m[1], I)]),
  R(/\b(?:Hkdf|HKDF|SimpleHkdf)\s*(?:::)?\s*<\s*(?:\w+(?:::|\.))*(\w+)\s*[>,]/g, (m) => [h(named('HKDF' + m[1])[0] ?? named('HMAC' + m[1])[0] ?? 'unknown', 'HKDF ' + m[1], C)]),
  R(/\b(?:pbkdf[2](?:_hmac)?(?:_array)?\s*::|PKCS5_PBKDF2_HMAC)\s*<\s*(?:Hmac\s*<\s*)?(?:\w+(?:::|\.))*(\w+)/g, (m) => [h(pbk(UP(m[1])), 'PBKDF2 ' + m[1], C)]),
  R(/\bPbkdf2\s*(?:\.|::)\s*(?:hash_password\w*|default)\b/g, () => [h('pbkdf2-sha256', 'Rust Pbkdf2 HMAC-SHA256', C)]),
  R(/\b(?:RsaPrivateKey|RsaPublicKey)::\w+|\bRsa::(?:generate\w*|private_key_from\w+|public_key_from\w+|from_public_components|from_private_components\w*)\b/g, () => [h('rsa', 'Rust RSA key', ID)]),
  R(/\b(?:Oaep|Pss|Pkcs1v15Sign)::new\w*|\bPkcs1v15Encrypt\b|\bPaddingScheme::\w+|\b(?:oaep|pss|pkcs1v15)::(?:Blinded)?(?:SigningKey|VerifyingKey|EncryptingKey|DecryptingKey)\b|\bPadding::(?:PKCS1_OAE[P]|PKCS1_PSS|PKCS1|NONE)\b/g, (m) => pad(m[0], 'RSA padding ' + m[0])),
  R(/\bCipher::(\w+)\s*\(\s*\)/g, (m) => hs(named(m[1], 'cipher'), 'openssl Cipher ' + m[1], C)),
  R(/\bMessageDigest::(\w+)\s*\(\s*\)/g, (m) => hs(named(m[1]), 'openssl MessageDigest ' + m[1], I)),
  R(/\bPKey::(generate_ed25519|generate_ed448|generate_x25519|generate_x448|ec_gen)\s*\(/g, (m) => [h(get(PKEYS, m[1]), 'openssl PKey ' + m[1])]),
  R(/\bEcKey::(?:generate|from_curve_name|private_key_from_pem\w*|from_private_components)\s*\(/g, () => [h('ecdsa', 'openssl EcKey', ID)]),
  R(/\b(?:X509|X509Req)::builder\s*\(|\bX509(?:Req)?Builder::new\s*\(/g, () => [h('x509-classic', 'openssl X509 builder', ID)]),
  R(/\b(?:NID_|Nid::)(\w+)/g, (m, t, i) => named(m[1]).map((p) => h(p, 'NID ' + m[1], curveAx(t, i, p)))),
  // one group named alone sits in a list: beside an ML-KEM hybrid there, a classic fallback is not a classic offer
  R(/\bkx_group::(\w+)|\bkx_group::\{([^}]{0,300})\}|\bkx_groups\s*:\s*vec!\s*\[([^\]]{0,400})\]/g, (m, t, i) => hs(m[1] && /mlkem|kyber/i.test(t.slice(Math.max(0, i - 300), i + 300)) ? ['tls-pq-hybrid'] : groupsOf(m[1] ?? m[2] ?? m[3]), 'rustls kx groups', C)),
  R(/\bring::default_provider\s*\(|\.with_protocol_versions\s*\(|\brustls::version::TLS1[23]\b/g, (m, t) => (has(t, /MLKEM|mlkem/) ? [] : [h('tls-classic', 'rustls classic provider or pinned versions', C)])),
  R(/\bgenerate_simple_self_signed\s*\(/g, () => [h('x509-classic', 'rcgen self-signed certificate', ID), h('p-256', 'rcgen default key ECDSA P-256', ID)]),
  R(/\bCertificateParams::(?:new|default)\s*\(|\bCertificate::from_params\s*\(|\bKeyPair::generate\s*\(\s*\)|\.(?:self_signed|signed_by)\s*\(/g, (m, t) => (has(t, /\brcgen\b/) ? [h('x509-classic', 'rcgen certificate', ID), ...(/KeyPair/.test(m[0]) ? [h('p-256', 'rcgen default key ECDSA P-256', ID)] : [])] : [])),
  R(/\bPKCS_(ECDSA_P256_SHA256|ECDSA_P384_SHA384|ECDSA_P521_SHA512|ED25519|RSA_SHA256|RSA_SHA384|RSA_SHA512|RSA_PSS_SHA256)\b/g, (m) => hs(named(m[1]), 'certificate key ' + m[1], ID)),
  R(/\bECDSA_P(256|384)_SHA(?:256|384)_(?:ASN1|FIXED)(?:_SIGNING)?\b/g, (m, t) => (has(t, RINGCTX) ? [h(get(CURVEN, 'P' + m[1]), 'ring ECDSA P-' + m[1], ID)] : [])),
  R(/\b(?:signature::)?(?:ED25519|Ed25519KeyPair)\b/g, (m, t) => (has(t, RINGCTX) ? [h('ed25519', 'ring Ed25519', ID)] : [])),
  R(/\b(RSA_PKCS1_(?:\d+_\d+_)?SHA(?:1_FOR_LEGACY_USE_ONLY|256|384|512)|RSA_PSS_(?:\d+_\d+_)?SHA(?:256|384|512)|RsaKeyPair)\b/g, (m, t) => (has(t, RINGCTX) ? [...pad(m[1], 'ring ' + m[1]), ...(/SHA1/.test(m[1]) ? [h('sha1', 'ring ' + m[1], I)] : [])] : [])),
  R(/\b(?:agreement::|EphemeralPrivateKey::generate\s*\(\s*&(?:agreement::)?)?(X25519|ECDH_P256|ECDH_P384)\b/g, (m, t) => (has(t, RINGCTX) ? (/[:&]|^ECDH/.test(m[0]) ? hs(named(m[1].replace(/^ECDH_/, '')), 'ring agreement ' + m[1], C) : []) : [])),
  R(/(?:&|\baead::)(AES_128_GCM|AES_256_GCM|CHACHA20_POLY1305|AES_128_GCM_SIV|AES_256_GCM_SIV)\b/g, (m, t) => (has(t, RINGCTX) ? hs(named(m[1]), 'ring aead ' + m[1], C) : [])),
  R(/(?:&|\bdigest::)(SHA1_FOR_LEGACY_USE_ONLY|SHA256|SHA384|SHA512|SHA512_256)\b/g, (m, t) => (has(t, RINGCTX) ? hs(named(m[1].replace(/_FOR\w+/, '')), 'ring digest ' + m[1], I) : [])),
  R(/\b(HMAC_SHA(?:1_FOR_LEGACY_USE_ONLY|256|384|512)|PBKDF2_HMAC_SHA(?:1|256|384|512)|HKDF_SHA(?:256|384|512))\b/g, (m, t) => (has(t, RINGCTX) ? hs(named(m[1].replace(/_FOR\w+/, '')), 'ring ' + m[1]) : [])),
  R(/\bAes(128|192|256)(?:Gcm(?:Siv)?|Ccm|Siv|Ctr\w*|Cbc\w*|Ecb\w*|Cfb\w*|Ofb\w*|Kw)?(?:::(?:new|new_from_slice|new_from_slices|generate_key|generate_nonce)\b|\s*>)/g, (m) => [h(aesOf(m[1]), 'Rust Aes' + m[1], C)]),
  R(/\b(?:X?ChaCha20Poly1305|ChaCha8Poly1305|ChaCha12Poly1305)(?:::(?:new|new_from_slice|generate_key|generate_nonce)\b|\s*>)|\b(?:new\s+)?X?ChaCha20Poly1305\s*\(/g, () => [h('chacha20-poly1305', 'ChaCha20-Poly1305', C)]),
  R(/\bXSalsa20Poly1305(?:::(?:new|new_from_slice|generate_key)\b|\s*>)/g, () => [h('xsalsa20-poly1305', 'XSalsa20-Poly1305 secretbox', C)]),
  R(/\b(?:SalsaBox|ChaChaBox)::\w+/g, () => [h('nacl-box', 'crypto box crate', C)]),
  R(/\b(box_|sealedbox|secretbox|sign|pwhash|argon2id13|scryptsalsa208sha256|generichash|kx|aead)::(\w+)/g, (m, t) => (has(t, SODCTX) ? [h(get(SODN, m[1]), 'libsodium ' + m[1] + '::' + m[2])] : [])),
  R(/\b(ed25519_dalek|ed25519|x25519_dalek|curve25519_dalek|p256|p384|p521|k256|secp256k1|ml_kem|ml_dsa|slh_dsa|pqcrypto_\w+|libcrux_ml_\w+|blake2|blake3|sha3|sha1_smol|sha1|md5|md_5|chacha20poly1305|crypto_[s]ecretbox|crypto_[b]ox|argon2|bcrypt|scrypt|rcgen|x448|ed448_goldilocks|sequoia_openpgp|pgp|rsa|dsa|sha2|aes_gcm_siv|aes_gcm|aes)::/g, (m, t, i) => crate(m[1], t, i)),
  R(/\b(MlKem(?:512|768|1024)|MlDsa(?:44|65|87))(?:Params)?(?:::|\s*>)|\bAlgorithm::(MlKem\d+|Kyber\d+|MlDsa\d+|Dilithium\d|SphincsSha\w+|SphincsShake\w+|SlhDsa\w+)\b/g, (m) => hs(named(m[1] ?? m[2]), 'post-quantum ' + (m[1] ?? m[2]))),

  // ── Java, Kotlin, Scala, Groovy ────────────────────────────────────────────────────────────────────────────────────
  R(/\b(MessageDigest|Mac|Cipher|Signature|KeyPairGenerator|KeyGenerator|KeyAgreement|SecretKeyFactory|KeyFactory|SSLContext|CertificateFactory|KeyStore|KEM)\s*\.\s*getInstance\s*\(\s*([^,)\n]{1,160})/g, (m, t) => {
    const v = valueOf(t, m[2]), axis = get(JCA_AXIS, m[1]), own = named(v, get(JCA_API, m[1]) ?? '');
    // handed a name it cannot read (a parameter, an enum's field): the names of that kind this file writes
    const ps = (own.length ? own : /^["']/.test(m[2].trim()) ? [] : written(t, m[1])).map(sized(t));
    return (ps.length ? ps : /^KeyStore$/.test(m[1]) ? [] : ['unknown']).map((p) => h(p, 'JCA ' + m[1] + ' ' + v, KEYISH.test(p) ? axis : axisOf(p)));
  }),
  R(/\b(?:ECGenParameterSpec|NamedParameterSpec|ECNamedCurveTable\.getParameterSpec|ECNamedCurveTable\.getByName|CustomNamedCurves\.getByName|SECNamedCurves\.getByName|ECCurve\.CreateFromFriendlyName|ECCurve\.CreateFromValue|ECCurve\.CreateFromOid|EVP_EC_gen|EC_Group(?:::from_name)?|EC_GROUP_new_by_curve_name|EC_KEY_new_by_curve_name)\s*\(\s*([^,)\n]{1,120})|\bNamedParameterSpec\.(X25519|X448|ED25519|ED448)\b/g, (m, t, i) => { const v = m[2] ?? valueOf(t, m[1]); return named(v).map((p) => h(p, 'curve ' + v, curveAx(t, i, p))); }),
  R(CLSRE, (m, t, i) => { const v = get(CLS, m[1]), f = get(CLSFN, v); return (f ? f(after(t, i, m), m, t) : [v]).map(sized(t)).map((p) => h(p, m[1], /^unknown$/.test(p) ? get(CLSAX, v) ?? C : undefined)); }),
  R(/\bPasswordEncoderFactories\.createDelegatingPasswordEncoder\s*\(/g, () => [h('bcrypt', 'Spring delegating password encoder, bcrypt', C)]),
  R(/\b(?:Jwts\.(?:SIG|ENC|KEY)|SignatureAlgorithms?|JWSAlgorithm|JwsAlgorithms|MacAlgorithm|JWEAlgorithm|EncryptionMethod|KeyAlgorithms|AlgorithmIdentifiers|ContentEncryptionAlgorithmIdentifiers|KeyManagementAlgorithmIdentifiers|SecurityAlgorithms|JWTSigner)\.(\w+)|\bAlgorithm\.(RSA\d+|ECDSA\d+K?|HMAC\d+)\s*\(/g, (m) => hs(joseOf(m[1] ?? m[2]), 'JWT ' + (m[1] ?? m[2]))),
  R(/\bCurve\.(P_256|P_384|P_521|SECP256K1|Ed25519|X25519|Ed448|X448)\b/g, (m, t) => (has(t, /nimbusds/) ? hs(named(m[1]), 'Nimbus curve ' + m[1]) : [])),
  R(/\bValidAlgorithms\s*=\s*new[^{\n]{0,40}\{([^}]{0,300})\}/g, (m) => hs(strs(m[1]).flatMap(joseOf), '.NET JWT valid algorithms')),
  R(/\bKeyProperties\.(KEY_ALGORITHM_\w+|DIGEST_\w+|SIGNATURE_PADDING_\w+|ENCRYPTION_PADDING_RSA_\w+)/g, (m, t) => (/PADDING/.test(m[1]) ? pad(m[1], 'Android ' + m[1]) : hs(named(m[1].replace(/^DIGEST_/, '')).map(sized(t)), 'Android ' + m[1]))),
  R(/\b(?:MasterKeys|KeyScheme|PrefKeyEncryptionScheme|PrefValueEncryptionScheme|FileEncryptionScheme)\.(AES(?:128|256)_\w+)/g, (m) => hs(named(m[1]), 'Android security ' + m[1], C)),
  R(/\bKeyTemplates\.get\s*\(\s*"([A-Z0-9_]+)"|\bPredefined\w*Parameters\.(\w+)|\b\w+KeyManager\.(\w+Template)\s*\(/g, (m) => hs(named(m[1] ?? m[2] ?? m[3]), 'Tink ' + (m[1] ?? m[2] ?? m[3]))),
  R(/\.(?:setEnabledProtocols|setProtocols|setProtocol|protocols|tlsVersions|sslProtocol)\s*\(/g, (m, t, i) => (/TLS|SSL|Tls/.test(after(t, i, m)) ? [h('tls-classic', 'TLS protocols pinned', C)] : [])),
  R(/\.(?:setNamedGroups|namedGroups)\s*\(/g, (m, t, i) => hs(groupsOf(strs(after(t, i, m)).join(',')), 'TLS named groups', C)),
  R(/\.(?:setEnabledCipherSuites|setCipherSuites|cipherSuites|ciphers)\s*\(/g, (m, t, i) => { const a = after(t, i, m); return /TLS_|ECDHE|AES|CHACHA|RC4|DES/.test(a) ? hs(suitesOf(a), 'TLS cipher suites pinned', C) : []; }),
  R(/\bSystem\.setProperty\s*\(\s*"(jdk\.tls\.namedGroups|jdk\.tls\.client\.protocols|jdk\.tls\.server\.protocols|https\.protocols|https\.cipherSuites)"\s*,\s*"([^"\n]*)"/g, (m) => hs(/Groups/.test(m[1]) ? groupsOf(m[2]) : suitesOf(m[2]), 'JVM property ' + m[1], C)),
  R(/\.(?:setConfig|put)\s*\(\s*"(kex|server_host_key|cipher\.s2c|cipher\.c2s|mac\.s2c|mac\.c2s|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|HostKeyAlgorithms|KexAlgorithms|Ciphers|MACs)"\s*,\s*"([^"\n]{1,600})"/g, (m) => hs(sshOf(m[2]), 'SSH config ' + m[1])),
  R(/\.addIdentity\s*\(|\blibssh2_userauth_publickey_fromfile\w*\s*\(|\bssh_pki_import_privkey_file\s*\(|\bnew\s+PrivateKeyFile\s*\(/g, (m, t, i) => { const k = keyFiles(after(t, i, m)); return k.length ? k : hs(sshKeys(t), 'SSH private key', ID); }),

  // ── C# and .NET ────────────────────────────────────────────────────────────────────────────────────────────────────
  R(/\b(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\s*\.\s*(?:Create|HashData|HashDataAsync|TryHashData)\b/g, (m) => hs(named(m[1]), '.NET ' + m[1], I)),
  R(/\bHMAC(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\s*\.\s*(?:HashData|HashDataAsync|TryHashData)\b/g, (m) => hs(named('HMAC' + m[1]), '.NET HMAC' + m[1], I)),
  R(/\bIncrementalHash\.Create(HMAC|Hash)\s*\(\s*HashAlgorithmName\.(\w+)/g, (m) => hs(named(m[1].replace(/Hash/, '') + m[2]), '.NET IncrementalHash ' + m[2], I)),
  R(/\b(HashAlgorithm|HMAC|KeyedHashAlgorithm|SymmetricAlgorithm|AsymmetricAlgorithm|CryptoConfig|Aes|TripleDES|DES|RSA|ECDsa|DSA)\s*\.\s*Create(?:FromName)?\s*\(\s*"([^"\n]{1,60})"/g, (m, t) => hs(named(m[2]).map(sized(t)), '.NET ' + m[1] + ' ' + m[2])),
  R(/\b(RSA|ECDsa|ECDiffieHellman|DSA|Aes|Rijndael|TripleDES|DES|RC2)\s*\.\s*Create\s*\(/g, (m, t) => [h(sized(t)(get(NETC, m[1])), '.NET ' + m[1] + '.Create', /^(?:RC2|Aes|Rijndael|TripleDES|DES)$/.test(m[1]) ? C : undefined)]),
  R(/\bECCurve\.NamedCurves\.(\w+)/g, (m, t, i) => named(m[1]).map((p) => h(p, '.NET curve ' + m[1], curveAx(t, i, p)))),
  R(/\bRSA(Encryption|Signature)Padding\.(\w+)/g, (m) => pad(m[1].replace(/Encryption/, 'crypt ') + m[2], '.NET RSA' + m[1] + 'Padding ' + m[2])),
  R(/\.(?:Encrypt|Decrypt)\s*\(\s*[^,()\n]{1,80},\s*(true|false)\s*\)/g, (m, t) => (has(t, /RSACryptoServiceProvider/) ? [h(/true/.test(m[1]) ? 'rsa-oaep' : 'rsa-pkcs1', '.NET RSACryptoServiceProvider fOAEP ' + m[1], C)] : [])),
  R(/\b(?:ImportRSAPrivateKey|ImportRSAPublicKey|ExportRSAPrivateKey\w*|ExportRSAPublicKey\w*)\s*\(/g, () => [h('rsa', '.NET RSA key import', ID)]),
  R(/\b(?:SignData|VerifyData|SignHash|VerifyHash|CreateSignature)\s*\(/g, (m, t, i) => [...after(t, i, m).matchAll(/HashAlgorithmName\.(MD5|SHA1)\b/g)].map((x) => h(get(WEAK, x[1]), '.NET signature over ' + x[1], I))),
  R(/\bnew\s+(AesGcm|AesCcm)\s*\(/g, (m, t, i) => [h(keyAes(t, after(t, i, m)), '.NET ' + m[1], C)]),
  R(/\.CreateSelfSigned\s*\(/g, () => [h('x509-classic', '.NET self-signed certificate', ID)]),
  R(/\.Get(RSA|ECDsa|DSA|ECDiffieHellman)(?:Private|Public)Key\s*\(/g, (m) => [h(get(NETC, m[1]), '.NET certificate key ' + m[1])]),
  R(/\b(?:SslProtocols|SecurityProtocolType)\.(Tls\d*|Ssl\d)\b/g, (m) => [h('tls-classic', '.NET TLS pinned ' + m[1], C)]),
  R(/\bTlsCipherSuite\.(\w+)/g, (m) => hs(suitesOf(m[1]), '.NET cipher suite ' + m[1], C)),
  R(/\b(PublicKeyBox|SealedPublicKeyBox|SecretBox|PublicKeyAuth|PasswordHash|GenericHash|SecretAeadXChaCha20Poly1305|SecretAeadChaCha20Poly1305|SecretAeadAes|ScalarMult)\.(\w+)\s*\(/g, (m) => [h(/Scrypt/i.test(m[2]) ? 'scrypt' : get(SODNET, m[1]), 'libsodium ' + m[1] + '.' + m[2])]),
  R(/\b(?:KeyAgreementAlgorithm|AeadAlgorithm|KeyDerivationAlgorithm|PasswordBasedKeyDerivationAlgorithm)\.(\w+)\b/g, (m) => hs(named(m[1]), 'NSec ' + m[1])),

  // ── Swift: CryptoKit, CommonCrypto, Security, CryptoSwift ──────────────────────────────────────────────────────────
  R(/\b(?:Insecure\.)?(MD5|SHA1|SHA256|SHA384|SHA512)\s*\.\s*hash\s*\(|\bInsecure\.(MD5|SHA1)\b/g, (m) => hs(named(m[1] ?? m[2]), 'CryptoKit ' + (m[1] ?? m[2]), I)),
  R(/\bAES\.(?:GCM|CTR|KeyWrap)\.(?:seal|open|SealedBox|wrap|unwrap)\b/g, (m, t) => [h(fileAes(t), 'CryptoKit AES', C)]),
  R(/\bChaChaPoly\.(?:seal|open|SealedBox)\b/g, () => [h('chacha20-poly1305', 'CryptoKit ChaChaPoly', C)]),
  // HKDF from a shared secret or a key: over SHA-2 it is HKDF-SHA256's family; over SHA-1 it is that HMAC
  R(/\.hkdfDerivedSymmetricKey\s*\(\s*using\s*:\s*(?:Insecure\.)?(SHA1|SHA256|SHA384|SHA512)\.self|\bHKDF\s*<\s*(?:Insecure\.)?(SHA1|SHA256|SHA384|SHA512)\s*>/g, (m) => [h((m[1] ?? m[2]) === 'SHA1' ? 'hmac-sha1' : 'hkdf-sha256', 'CryptoKit HKDF ' + (m[1] ?? m[2]), C)]),
  R(/\b(P256|P384|P521|Curve25519)\.(Signing|KeyAgreement)\b/g, (m) => hs([get(KITCURVE, m[1] + m[2])], 'CryptoKit ' + m[1] + '.' + m[2], /Agree/.test(m[2]) ? C : ID)),
  R(/\b(MLKEM768|MLKEM1024|XWingMLKEM768X25519|MLDSA65|MLDSA87)\.(?:PrivateKey|PublicKey)\b/g, (m) => hs(named(m[1]), 'CryptoKit ' + m[1])),
  R(/\bHPKE\.Ciphersuite\b[^\n;]{0,200}/g, (m) => hs(HPKE.filter(([re]) => re.test(m[0])).map(([, p]) => p), 'HPKE ciphersuite', C)),
  R(/\bCC_(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)(?:_Init|_Update|_Final)?\s*\(/g, (m) => hs(named(m[1]), 'CommonCrypto CC_' + m[1], I)),
  R(/\bkCCHmacAlg(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\b/g, (m) => hs(named('HMAC' + m[1]), 'CommonCrypto HMAC ' + m[1], I)),
  R(/\bkCCAlgorithm(AES128|AES|DES|3DES|RC4|RC2|CAST|Blowfish)\b/g, (m, t) => [h(/^AES/.test(m[1]) ? fileAes(t) : get(CCALG, m[1]), 'CommonCrypto ' + m[1], C)]),
  R(/\bkCCPRFHmacAlg(SHA1|SHA224|SHA256|SHA384|SHA512)\b/g, (m) => [h(pbk(m[1]), 'CommonCrypto PBKDF2 ' + m[1], C)]),
  R(/\bkSecAttrKeyType(RSA|ECSECPrimeRandom|EC|ECDSA)\b/g, (m) => [h(/RSA/.test(m[1]) ? 'rsa' : 'ecdsa', 'Security key type ' + m[1], ID)]),
  R(/(?:\.|\bkSecKeyAlgorithm)(rsa|ecdsa|ecdh|ecies)(?:Encryption|Signature|KeyExchange)(?!Padding)\w*/gi, (m) => (/^rsa$/i.test(m[1]) ? pad(m[0], 'Security ' + m[0]) : hs(get(SECEC, m[1].toLowerCase()), 'Security ' + m[0]))),
  R(/\btls(?:Minimum|Maximum)SupportedProtocol(?:Version)?\s*=|\bsec_protocol_options_(?:set_(?:min|max)_tls_protocol_version|append_tls_ciphersuite)\s*\(/g, () => [h('tls-classic', 'Apple TLS version pinned', C)]),
  R(/\bAES\s*\(\s*key\s*:/g, (m, t) => (has(t, CSCTX) ? [h(fileAes(t), 'CryptoSwift AES', C)] : [])),
  R(/\.(md5|sha1|sha224|sha256|sha384|sha512)\s*\(\s*\)/g, (m, t) => (has(t, CSCTX) ? hs(named(m[1]), 'CryptoSwift ' + m[1], I) : [])),
  R(/\bHMAC\s*\(\s*key\s*:[^)\n]{0,200}?variant\s*:\s*\.(?:sha2\s*\(\s*\.)?(\w+)/g, (m, t) => (has(t, CSCTX) ? hs(named('HMAC' + m[1]), 'CryptoSwift HMAC ' + m[1], I) : [])),
  R(/\bPKCS5\.PBKDF2\s*\(/g, (m, t, i) => [h(pbk(digestIn(after(t, i, m))), 'CryptoSwift PBKDF2', C)]),
  R(/\.(rs|ps|es|hs)(256|384|512)\s*\(|\.add\s*\(\s*(hmac|ecdsa|rsa|eddsa|pss)\s*:/g, (m, t) => (has(t, /\bimport\s+(?:JWTKit|SwiftJWT|JWT)\b/) ? hs(joseOf(m[3] ?? m[1] + m[2]), 'Swift JWT ' + (m[3] ?? m[1] + m[2])) : [])),

  // ── C and C++: OpenSSL, mbedTLS, wolfSSL, Botan, Crypto++, Windows CNG ─────────────────────────────────────────────
  R(/(?<![\w.:>$])(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\s*\(/g, (m, t, i, path) => (/\.(?:c|cc|cpp|cxx|h|hpp|m|mm|swift)$/i.test(path) ? hs(named(m[1]), m[1], I) : [])),
  R(/\b(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)_(?:Init|Update|Final)\s*\(/g, (m) => hs(named(m[1]), 'OpenSSL ' + m[1], I)),
  R(/\bEVP_(md5|sha1|sha224|sha256|sha384|sha512|sha512_224|sha512_256|sha3_224|sha3_256|sha3_384|sha3_512|shake128|shake256|blake2b512|blake2s256|md4|ripemd160|sm3|md5_sha1)\s*\(\s*\)/g, (m, t, i) => { const fn = callee(t, i), f = EVPFN.find(([re]) => re.test(fn)), ps = f ? f[1](m[1]) : named(m[1]), via = 'OpenSSL EVP_' + m[1] + (fn ? ' in ' + fn : ''); return ps.length ? hs(ps, via) : [h('unknown', via, I)]; }),
  R(/\bEVP_(aes_(?:128|192|256)_\w+|des_ede3\w*|des_ede\w*|des_\w+|rc4\w*|chacha20_poly1305|chacha20|bf_\w+|camellia_\w+|sm4_\w+)\s*\(\s*\)/g, (m) => [h(named(m[1].replace(/^des_ede(?!3)/, 'des_ede3'), 'cipher')[0] ?? 'unknown', 'OpenSSL EVP_' + m[1], C)]),
  R(/\b(EVP_MD_fetch|EVP_get_digestbyname|EVP_CIPHER_fetch|EVP_get_cipherbyname|EVP_PKEY_CTX_new_from_name|EVP_PKEY_Q_keygen|EVP_SIGNATURE_fetch|EVP_KEM_fetch|EVP_KEYMGMT_fetch|EVP_KEYEXCH_fetch|EVP_MAC_fetch|EVP_KDF_fetch|EVP_ASYM_CIPHER_fetch|EVP_Q_mac|EVP_Q_digest)\s*\(/g, (m, t, i) => fetched(m[1], after(t, i, m), t)),
  R(/\bEVP_PKEY_(RSA_PSS|RSA|EC|ED25519|ED448|X25519|X448|DHX|DH|DSA|HMAC|HKDF|ML_KEM_\d+|ML_DSA_\d+)\b/g, (m, t) => { const ps = named(m[1] + (/^(?:HMAC|HKDF)$/.test(m[1]) ? fileDigest(t) : '')), via = 'OpenSSL EVP_PKEY_' + m[1]; return ps.length ? hs(ps, via) : [h('unknown', via, I)]; }),
  R(/\bRSA_(?:generate_key_ex|generate_key|new|sign|verify|public_encrypt|private_decrypt|private_encrypt|public_decrypt)\s*\(|\b(?:PEM_read(?:_bio)?_RSA\w*|d2i_RSA\w*|EVP_RSA_gen|EVP_PKEY_get1_RSA|EVP_PKEY_assign_RSA)\s*\(/g, (m) => [h(/sign|verify/.test(m[0]) ? 'rsa-pkcs1' : 'rsa', 'OpenSSL ' + m[0].replace(/\W+$/, ''), /crypt/.test(m[0]) ? C : ID)]),
  R(/\bRSA_(PKCS1_OAE[P]|PKCS1_PSS|PKCS1|NO|X931)_PADDING\b/g, (m) => pad(m[1] + (/OAEP|^PKCS1$/.test(m[1]) ? ' crypt' : ''), 'OpenSSL RSA_' + m[1] + '_PADDING')),
  R(/\bECDSA_(?:do_sign|do_verify|sign|verify|size)\s*\(|\bEC_KEY_(?:generate_key|new)\s*\(/g, (m) => [h('ecdsa', 'OpenSSL ' + m[0].replace(/\W+$/, ''), ID)]),
  R(/\bECDH_compute_key\s*\(/g, () => [h('ecdh', 'OpenSSL ECDH_compute_key', C)]),
  R(/\bDH_(?:new|generate_key|compute_key|generate_parameters_ex|get_\d+_\d+)\s*\(|\bSSL_CTX_set_tmp_dh\w*\s*\(|\bPEM_read_bio_DHparams\s*\(/g, (m) => [h('dh', 'OpenSSL ' + m[0].replace(/\W+$/, ''), C)]),
  R(/\bDSA_(?:new|generate_parameters_ex|generate_key|sign|verify|do_sign|do_verify)\s*\(/g, (m) => [h('dsa', 'OpenSSL ' + m[0].replace(/\W+$/, ''), ID)]),
  R(/\bAES_set_(?:en|de)crypt_key\s*\(\s*[^,\n]{1,200},\s*(\w+)|\bAES_(?:cbc|ecb|ctr128|cfb128|ofb128|ige)_encrypt\w*\s*\(/g, (m, t) => [h(sized(t)(aesOf(m[1])), 'OpenSSL AES', C)]),
  R(/\bDES_(?:ede3_\w+|ecb3_encrypt|ede2_\w+)\s*\(/g, () => [h('3des', 'OpenSSL DES-EDE3', C)]),
  R(/\bDES_(?:set_key\w*|ecb_encrypt|ncbc_encrypt|cbc_encrypt|key_sched)\s*\(/g, () => [h('des', 'OpenSSL DES', C)]),
  R(/\bRC4(?:_set_key)?\s*\(/g, () => [h('rc4', 'RC4', C)]),
  R(/\b(PKCS5_PBKDF2_HMAC_SHA1|PKCS5_PBKDF2_HMAC|pbkdf2_hmac|mbedtls_pkcs5_pbkdf2_hmac\w*|wc_PBKDF2|CCKeyDerivationPBKDF)\s*\(/g, (m, t, i) => { const d = digestIn(m[1] + ' ' + after(t, i, m).replace(/\bWC_SHA\b/, 'SHA1')); return [h(d ? pbk(d) : 'unknown', 'PBKDF2 ' + m[1] + ' ' + d, C)]; }),
  R(/\b(?:X509_sign|X509_REQ_sign|X509_new|X509_REQ_new|X509_sign_ctx|PEM_read_bio_X509|PEM_read_X509|d2i_X509|X509_STORE_add_cert|SSL_CTX_use_certificate\w*|SSL_use_certificate\w*|X509_CRL_sign|mbedtls_x509write_crt_\w+|mbedtls_x509write_csr_\w+|mbedtls_x509_crt_parse\w*|wc_MakeCert|wc_MakeSelfCert|wc_SignCert)\s*\(/g, (m) => [h('x509-classic', 'certificate ' + m[0].replace(/\W+$/, ''), ID)]),
  R(/\b(?:SSL_CTX_set1_groups_list|SSL_set1_groups_list|SSL_CTX_set1_curves_list|SSL_set1_curves_list|set_groups_list|set_curves_list|SSL_CTX_set1_groups|SSL_CTX_set1_curves|SSL_set1_groups)\s*\(/g, (m, t, i) => { const g = groupsOf(strs(after(t, i, m)).join(':')); return hs(g.length ? g : [has(t, /MLKEM|mlkem|Kyber|kyber/) ? 'tls-pq-hybrid' : 'tls-classic'], 'TLS groups ' + m[0].replace(/\W+$/, ''), C); }),
  R(/\b(?:SSL_CTX_set_min_proto_version|SSL_CTX_set_max_proto_version|SSL_set_min_proto_version|SSL_set_max_proto_version|SSL_CTX_set_cipher_list|SSL_set_cipher_list|SSL_CTX_set_ciphersuites|SSL_set_ciphersuites|set_min_proto_version|set_max_proto_version|set_cipher_list|set_ciphersuites|(?:TLSv1(?:_[12])?|SSLv3|DTLSv1(?:_2)?)_(?:client_|server_)?method)\s*\(|\bSSL_OP_NO_(?:SSLv[23]|TLSv1\w*)\b/g, (m, t, i) => (has(t, GROUPSET) ? [] : hs(suitesOf(strs(after(t, i, m)).join(':')), 'TLS ' + m[0].replace(/\W+$/, ''), C))),
  R(/\bmbedtls_(sha1|sha256|sha512|sha3|md5|aes|gcm|ccm|rsa|ecdsa|ecdh|des3|des|arc4|chachapoly|chacha20|hkdf|ssl_conf)(\w*)\s*\(/g, (m, t, i) => mbed(m, t, after(t, i, m))),
  R(/\bMBEDTLS_(ECP_DP|CIPHER|PK|MD|SSL_IANA_TLS_GROUP|RSA_PKCS)_(\w+)/g, (m, t, i) => mbedConst(m, t, i)),
  R(/\bwc_(\w+)\s*\(/g, (m, t, i) => wolf(m[1], after(t, i, m).replace(/\bWC_SHA\b/, 'SHA1'), t)),
  R(/\bBotan::(\w+?)_(?:Private|Public)Key\b/g, (m) => hs(named(m[1]), 'Botan ' + m[1])),
  R(/\bBotan::(?:HashFunction|Cipher_Mode|AEAD_Mode|MessageAuthenticationCode|PasswordHashFamily|KDF|BlockCipher|StreamCipher|PK_Signer|PK_Verifier|PK_Encryptor_EME|PK_Decryptor_EME|PK_Key_Agreement|EC_Group)\b/g, (m, t, i) => hs(strs(t.slice(i, i + 400).split(';')[0]).flatMap((x) => named(x, /Cipher|AEAD|Encryptor|Decryptor/.test(m[0]) ? 'cipher' : '')).map(sized(t)), m[0])),
  R(/\bBotan::(?:X509::create_self_signed_cert|X509::create_cert_req|X509_CA|PKCS10_Request|X509_Certificate|X509_Cert_Options)\b/g, (m) => [h('x509-classic', m[0], ID)]),
  R(/\bCryptoPP::(?:(?:Weak1?|ASN1)::)?(\w+)|(?<![\w:])(?:(?:Weak1?|ASN1)::)?(RSAES_OAEP_\w+|RSAES_PKCS1v15_\w+|RSASS|InvertibleRSAFunction|ECDSA|ECIES|ECDH|DES_EDE[23]|ARC4|MD5|secp\d+[rk]1)\b(?=\s*[<:(]|\s+\w+\s*[({;])/g, (m, t, i) => (m[1] ?? has(t, /\busing\s+namespace\s+CryptoPP\b/) ? cpp(m[1] ?? m[2], t, i) : [])),
  R(/\b(?:GCM|CBC_Mode|CTR_Mode|ECB_Mode|EAX|CCM|CFB_Mode|OFB_Mode)\s*<\s*(?:CryptoPP::)?(AES|DES_EDE3|DES_EDE2|DES)\s*>/g, (m, t) => hs(named(m[1], 'cipher').map(sized(t)), 'Crypto++ ' + m[1], C)),
  R(/\bBCRYPT_(\w+?)_ALGORITHM\b|\bCALG_(\w+)\b/g, (m, t, i) => named(m[1] ?? m[2]).map(sized(t)).map((p) => h(p, 'Windows ' + m[0], curveAx(t, i, p)))),
  R(/\bssh_options_set\s*\(\s*\w+\s*,\s*SSH_OPTIONS_(\w+)\s*,\s*"([^"\n]{1,400})"|\blibssh2_session_method_pref\s*\(\s*\w+\s*,\s*LIBSSH2_METHOD_(\w+)\s*,\s*"([^"\n]{1,400})"/g, (m) => hs(sshOf(m[2] ?? m[4]), 'SSH ' + (m[1] ?? m[3]))),
  R(/\bssh_pki_generate\s*\(\s*SSH_KEYTYPE_(\w+)/g, (m) => hs(keyAlgo(m[1]), 'libssh key ' + m[1], ID)),

  // ── more libraries: Go PEM blocks, Rust jsonwebtoken and openssl files, JVM helpers, C# BouncyCastle and XML signing,
  //    Linux kernel crypto, GnuTLS, libgcrypt, Qt, micro-ecc, TinyCrypt, BearSSL ──────────────────────────────────────
  R(/\bpem\.Block\s*\{\s*Type\s*:\s*"((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|CERTIFICATE|CERTIFICATE REQUEST|RSA PUBLIC KEY)"/g, (m) => hs(PEMTYPE.filter(([re]) => re.test(m[1])).map(([, p]) => p), 'Go PEM block ' + m[1])),
  R(/\bAlgorithm::(HS\d+|RS\d+|ES\d+|PS\d+|EdDSA)\b/g, (m) => hs(joseOf(m[1]), 'jsonwebtoken ' + m[1])),
  R(/\b(?:EncodingKey|DecodingKey)::from_(rsa|ec|ed|secret|base64_secret)\w*/g, (m) => [h(get(JWTKEY, m[1]), 'jsonwebtoken key from ' + m[1], ID)]),
  R(/\.set_certificate(?:_chain)?_file\s*\(/g, () => [h('x509-classic', 'openssl certificate file', ID)]),
  R(/\bDigestUtils\.(md5|md2|sha1|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512|sha512_256|sha)\w*\s*\(|\bHashing\.(md5|sha1|sha256|sha384|sha512|hmacMd5|hmacSha1|hmacSha256|hmacSha512)\s*\(|\bMessageDigestAlgorithms\.(\w+)/g, (m) => hs(named(m[1] ?? m[2] ?? m[3]), 'digest helper ' + (m[1] ?? m[2] ?? m[3]), I)),
  R(/\bHmacAlgorithms\.HMAC_(\w+)|\bHmacUtils\.hmac(Md5|Sha1|Sha256|Sha384|Sha512)\w*\s*\(/g, (m) => hs(named('HMAC' + (m[1] ?? m[2])), 'commons-codec HMAC ' + (m[1] ?? m[2]), I)),
  R(/\bSecretKeySpec\s*\(/g, (m, t, i) => { const a = after(t, i, m), v = valueOf(t, a.split(',').pop()); return hs(named(v, 'cipher').map((p) => (/^aes-unknown$/.test(p) ? keyAes(t, a) : p)), 'SecretKeySpec ' + v); }),
  R(/\bKeys\.hmacShaKeyFor\s*\(/g, () => [h('jwt-hs', 'jjwt HMAC key', ID)]),
  R(/\bSignedXml\.XmlDsig(\w+?)Url\b/g, (m) => hs(xmlDsig(m[1]), 'XML signature ' + m[1])),
  R(/\bcrypto_alloc_(?:shash|ahash|skcipher|aead|akcipher|kpp|cipher|sig|rng)\s*\(\s*"([^"\n]{1,60})"/g, (m) => hs(named(m[1].replace(/^(?:cbc|ecb|ctr|gcm|ccm|xts|cts|rfc4106|rfc4309|rfc4543|authenc)\((.*)\)$/i, '$1'), 'cipher'), 'Linux crypto ' + m[1])),
  R(/\bGNUTLS_(DIG|MAC|CIPHER|PK|SIGN|ECC_CURVE|GROUP)_(\w+)/g, (m, t, i) => named((/MAC/.test(m[1]) ? 'HMAC' : '') + m[2].replace(/^(?:EDDSA_|ECDH_)/, ''), 'cipher').map((p) => h(p, 'GnuTLS ' + m[0], curveAx(t, i, p)))),
  R(/\bgnutls_priority_(?:set_direct|init2?)\s*\(/g, (m, t, i) => { const s = strs(after(t, i, m)).join(':'); return /MLKEM/i.test(s) ? [h('tls-pq-hybrid', 'GnuTLS priority', C)] : /VERS-|SECURE|NORMAL|PFS|PERFORMANCE/.test(s) ? [h('tls-classic', 'GnuTLS priority', C)] : []; }),
  R(/\bgnutls_x509_crt_(?:sign\w*|init|import|set_key)\s*\(/g, () => [h('x509-classic', 'GnuTLS certificate', ID)]),
  R(/\bGCRY_(MD|CIPHER|MAC)_(\w+)/g, (m, t) => hs(named(m[2], 'cipher').map(sized(t)), 'libgcrypt ' + m[0])),
  R(/\bQCryptographicHash::(\w+)/g, (m) => hs(named(m[1]), 'Qt hash ' + m[1], I)),
  R(/\bQSsl::(?:TlsV1_\d\w*|SslV3|TlsV1\w*|DtlsV1_\d\w*)/g, () => [h('tls-classic', 'Qt TLS version pinned', C)]),
  R(/\buECC_(secp160r1|secp192r1|secp224r1|secp256r1|secp256k1)\s*\(/g, (m, t, i) => named(m[1]).concat('ecdsa').slice(0, 1).map((p) => h(p, 'micro-ecc ' + m[1], curveAx(t, i, p)))),
  R(/\btc_(sha256|aes128|hmac|ecc|ecdh|ecdsa)\w*\s*\(/g, (m) => [h(get(TINY, m[1]), 'TinyCrypt tc_' + m[1])].filter(([p]) => p)),
  R(/\bbr_(sha1|sha224|sha256|sha384|sha512|md5)_init\s*\(|\bbr_(aes|des|chacha20|rsa|ec|hmac)_\w+\s*\(/g, (m, t) => (m[1] ? hs(named(m[1]), 'BearSSL ' + m[1], I) : [h(sized(t)(get(BEAR, m[2])), 'BearSSL ' + m[2])])),

  // ── every language: a private key file read from the repository ───────────────────────────────────────────────────
  R(/\b(?:ReadFile|ReadAllBytes|ReadAllText|readAllBytes|readText|readBytes|read_to_string|File::open|fopen|FileInputStream|FileReader|Paths\.get|Path\.of|File|include_bytes!|include_str!|contentsOfFile|fs::read|CreateFromPemFile|LoadPkcs12FromFile|SSL_CTX_use_PrivateKey_file|SSL_use_PrivateKey_file|mbedtls_pk_parse_keyfile|BIO_new_file|PEM_read_bio_PrivateKey|set_private_key_file)\s*\(|\bifstream\s+\w+\s*\(/g, (m, t, i) => keyFiles(after(t, i, m))),
];

export default Object.freeze({ NAME, applies, RULES });
