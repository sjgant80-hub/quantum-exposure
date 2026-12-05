// detect.mjs — find every place a file's trust rests on cryptography, and every outside host its code talks to.
//
//   kindOf(path)            → 'js' | 'hash' | 'html' | 'json' | 'key' | 'skip'   how the file is read (or not read)
//   strip(text, kind)       → the text with comments blanked out, every newline kept, so line numbers stay true
//   scan(path, text)        → [{ path, line, primitive, axis, via }]   one hit per use, never the raw line
//   endpoints(path, text)   → [{ host, via, sri }]   hosts the code calls (fetch, sockets, scripts, SDKs), never links
//
// It reads API usage, not words: "we moved off RSA" in a comment or a sentence is not a use, and a hit names the
// call or the algorithm string (via) and nothing else of the line, so a scan cannot republish a secret or a path.
// Files named .env, prose (.md, .txt) and images are never read. Pure and total: nothing here throws.

const isText = (x) => typeof x === 'string';
const MAX = 2 * 1024 * 1024;
const ext = (p) => { const m = /\.([a-z0-9]+)$/i.exec(p); return m ? m[1].toLowerCase() : ''; };
const base = (p) => p.split('/').pop().toLowerCase();

/** kindOf(path) → how the file is read. A .env file is never read: it may hold secrets, and it is not code. */
export function kindOf(path) {
  if (!isText(path) || path.length === 0) return 'skip';
  const b = base(path.replace(/\\/g, '/')), e = ext(b);
  if (b.startsWith('.env')) return 'skip';
  if (['authorized_keys', 'known_hosts', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa'].includes(b) || ['pem', 'crt', 'cer', 'key', 'pub', 'asc', 'gpg'].includes(e)) return 'key';
  if (['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'mts', 'cts', 'go', 'rs', 'java', 'kt', 'swift', 'c', 'cc', 'cpp', 'h', 'cs', 'php', 'vue', 'svelte', 'dart', 'scala'].includes(e)) return 'js';
  if (['py', 'sh', 'bash', 'zsh', 'yml', 'yaml', 'toml', 'rb', 'conf', 'cfg', 'ini', 'ps1', 'r', 'pl', 'nginx'].includes(e) || ['dockerfile', 'makefile'].includes(b)) return 'hash';
  if (['html', 'htm'].includes(e)) return 'html';
  if (e === 'json') return 'json';
  return 'skip';
}

const blank = (s) => s.replace(/[^\n]/g, ' ');
// blank comments in C-like code: // and /* */ outside strings ('…', "…", `…`)
function stripC(t) {
  let out = '', i = 0, q = null;
  while (i < t.length) {
    const c = t[i], d = t[i + 1];
    if (q) { out += c; if (c === '\\' && i + 1 < t.length) { out += t[i + 1]; i += 2; continue; } if (c === q || (c === '\n' && q !== '`')) q = null; i++; continue; }
    if (c === '"' || c === "'" || c === '`') { q = c; out += c; i++; continue; }
    if (c === '/' && d === '/') { const j = t.indexOf('\n', i); const k = j === -1 ? t.length : j; out += blank(t.slice(i, k)); i = k; continue; }
    if (c === '/' && d === '*') { const j = t.indexOf('*/', i + 2); const k = j === -1 ? t.length : j + 2; out += blank(t.slice(i, k)); i = k; continue; }
    out += c; i++;
  }
  return out;
}
// blank # comments outside quotes, line by line: a quoted string is kept whole (an unclosed quote runs to the end of
// the line), and a # at the start of a line or after a space starts a comment
const HASHLINE = /"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|(?<![^\s])#.*$/g;
function stripHash(t) {
  return t.split('\n').map((line) => line.replace(HASHLINE, (m) => (m[0] === '#' ? blank(m) : m))).join('\n');
}
// HTML: blank <!-- --> everywhere, and C-like comments inside <script> blocks only
function stripHtml(t) {
  const noHtml = t.replace(/<!--[\s\S]*?-->/g, blank);
  return noHtml.replace(/(<script\b[^>]*>)([\s\S]*?)(<\/script>)/gi, (m, a, body, z) => a + stripC(body) + z);
}

/** strip(text, kind) → comments blanked, newlines kept. */
export function strip(text, kind) {
  if (!isText(text)) return '';
  try {
    if (kind === 'js') return stripC(text);
    if (kind === 'hash') return stripHash(text);
    if (kind === 'html') return stripHtml(text);
    return text;
  } catch { return ''; }
}

const Q = `['"\`]`;
const HASHES = { sha1: 'sha1', 'sha-1': 'sha1', md5: 'md5', sha256: 'sha-256', 'sha-256': 'sha-256', sha384: 'sha-384', 'sha-384': 'sha-384', sha512: 'sha-512', 'sha-512': 'sha-512', 'sha3-256': 'sha3', 'sha3-384': 'sha3', 'sha3-512': 'sha3', sha3_256: 'sha3', sha3_512: 'sha3', blake2b512: 'blake2', blake2s256: 'blake2', blake2b: 'blake2', blake2s: 'blake2', blake3: 'blake3' };
const HMACS = { sha1: 'hmac-sha1', 'sha-1': 'hmac-sha1', md5: 'hmac-md5', sha256: 'hmac-sha256', 'sha-256': 'hmac-sha256', sha384: 'hmac-sha384', 'sha-384': 'hmac-sha384', sha512: 'hmac-sha512', 'sha-512': 'hmac-sha512' };
const aesOf = (bits) => (bits === '128' ? 'aes-128' : bits === '192' ? 'aes-192' : bits === '256' ? 'aes-256' : 'aes-unknown');
const cipherOf = (name) => {
  const n = name.toLowerCase(), aes = /^aes-?(128|192|256)/.exec(n);
  if (aes) return aesOf(aes[1]);
  if (n.startsWith('aes')) return 'aes-unknown';
  if (n.startsWith('chacha20')) return 'chacha20-poly1305';
  if (n.startsWith('des-ede3') || n === 'des3' || n.startsWith('3des')) return '3des';
  if (n.startsWith('des')) return 'des';
  if (n.startsWith('rc4')) return 'rc4';
  return 'unknown';
};
const KEYGEN = { rsa: ['rsa', 'identity'], 'rsa-pss': ['rsa-pss', 'identity'], dsa: ['dsa', 'identity'], ec: ['ecdsa', 'identity'], ed25519: ['ed25519', 'identity'], ed448: ['ed448', 'identity'], x25519: ['x25519', 'confidentiality'], x448: ['x448', 'confidentiality'], dh: ['dh', 'confidentiality'] };
const SUBTLE = { 'rsassa-pkcs1-v1_5': ['rsa-pkcs1', 'identity'], 'rsa-pss': ['rsa-pss', 'identity'], 'rsa-oaep': ['rsa-oaep', 'confidentiality'], ecdsa: ['ecdsa', 'identity'], ecdh: ['ecdh', 'confidentiality'], ed25519: ['ed25519', 'identity'], x25519: ['x25519', 'confidentiality'], ed448: ['ed448', 'identity'], x448: ['x448', 'confidentiality'] };
const CURVES = { 'p-256': 'p-256', p256: 'p-256', prime256v1: 'p-256', secp256r1: 'p-256', 'p-384': 'p-384', p384: 'p-384', secp384r1: 'p-384', 'p-521': 'p-521', p521: 'p-521', secp521r1: 'p-521', secp256k1: 'secp256k1', ed25519: 'ed25519', curve25519: 'x25519', ed448: 'ed448', 'bls12-381': 'bls12-381', bls12_381: 'bls12-381' };
const JWT = { rs: 'jwt-rs', es: 'jwt-es', ps: 'jwt-ps', hs: 'jwt-hs' };
// the object literal a match sits in: from the last "{" before it to the first "}" after it (at most 400 characters)
const around = (t, i) => { const a = t.lastIndexOf('{', i), b = t.indexOf('}', i); return a !== -1 && b !== -1 && b - a <= 400 ? t.slice(a, b + 1) : ''; };
// the match of re nearest position i, within 300 characters either side
// (re never matches nothing, so the loop always moves on; at an equal distance the one before is kept)
const nearest = (re, t, i) => { const from = Math.max(0, i - 300), w = t.slice(from, i + 300), g = new RegExp(re.source, 'g'); let best = null, m; while ((m = g.exec(w)) !== null) { const d = Math.abs(from + m.index - i); if (!best || d < best.d) best = { m, d }; } return best ? best.m : null; };
// a JS import or require of a package, in its many spellings
const imp = (pkg) => new RegExp(`(?:\\bfrom\\s*|\\brequire\\(\\s*|\\bimport\\(\\s*|\\bimport\\s+)${Q}${pkg}${Q}`, 'gi');

// [regex (global), fn(match, text, index) → [[primitive, axis, via], ...]]
const RULES = [
  // Node crypto
  [new RegExp(`createHash\\(\\s*${Q}([\\w-]+)${Q}`, 'gi'), (m) => [[HASHES[m[1].toLowerCase()] || 'unknown', 'integrity', `createHash ${m[1].toLowerCase()}`]]],
  [/createHash\(\s*(?!['"`])[\w.$[\]]+\s*\)/g, () => [['unknown', 'integrity', 'createHash (algorithm not shown)']]],
  [new RegExp(`createHmac\\(\\s*${Q}([\\w-]+)${Q}`, 'gi'), (m) => [[HMACS[m[1].toLowerCase()] || 'unknown', 'integrity', `createHmac ${m[1].toLowerCase()}`]]],
  [new RegExp(`create(?:De)?[Cc]ipheriv\\(\\s*${Q}([\\w-]+)${Q}`, 'g'), (m) => [[cipherOf(m[1]), 'confidentiality', `cipher ${m[1].toLowerCase()}`]]],
  [/create(?:De)?[Cc]ipheriv\(\s*(?!['"`])[\w.$[\]]+/g, () => [['unknown', 'confidentiality', 'cipher (algorithm not shown)']]],
  [/\bcreate(?:Sign|Verify)\(/g, (m, t, i) => { const a = new RegExp(`^\\s*${Q}([\\w-]+)${Q}`).exec(t.slice(i + m[0].length)); return [[a && /rsa/i.test(a[1]) ? 'rsa' : 'unknown', 'identity', 'createSign/createVerify' + (a ? ' ' + a[1].toLowerCase() : '')]]; }],
  [new RegExp(`generateKeyPair(?:Sync)?\\(\\s*${Q}([\\w-]+)${Q}`, 'gi'), (m) => {
    const k = m[1].toLowerCase();
    if (k.startsWith('ml-kem')) return [['ml-kem', 'confidentiality', 'generateKeyPair ' + k]];
    if (k.startsWith('ml-dsa')) return [['ml-dsa', 'identity', 'generateKeyPair ' + k]];
    if (k.startsWith('slh-dsa')) return [['slh-dsa', 'identity', 'generateKeyPair ' + k]];
    const g = KEYGEN[k]; return [[g ? g[0] : 'unknown', g ? g[1] : 'identity', 'generateKeyPair ' + k]];
  }],
  [new RegExp(`namedCurve\\s*:\\s*${Q}([\\w-]+)${Q}`, 'gi'), (m, t, i) => { const near = around(t, i); return [[CURVES[m[1].toLowerCase()] || 'unknown', /ECDH|deriveBits|deriveKey/i.test(near) && !/ECDSA/i.test(near) ? 'confidentiality' : 'identity', 'curve ' + m[1]]]; }],
  [/\bcreateECDH\(/g, () => [['ecdh', 'confidentiality', 'createECDH']]],
  [/\b(?:createDiffie[H]ellman(?:Group)?|getDiffie[H]ellman)\(/g, () => [['dh', 'confidentiality', 'Diffie-Hellman']]],
  [/\b(?:public[E]ncrypt|private[D]ecrypt|RSA_PKCS1_OAEP[_]PADDING)\b/g, () => [['rsa-oaep', 'confidentiality', 'RSA encrypt/decrypt']]],
  [/\b(?:encapsulate|decapsulate)\(/g, () => [['ml-kem', 'confidentiality', 'ML-KEM encapsulate']]],
  [new RegExp(`pbkdf2(?:Sync)?\\([^)]*?${Q}(sha1|sha-1|sha256|sha-256|sha512|sha-512)${Q}`, 'gi'), (m) => [[/1$/.test(m[1]) ? 'pbkdf2-sha1' : 'pbkdf2-sha256', 'confidentiality', 'pbkdf2 ' + m[1].toLowerCase()]]],
  [/\bscrypt(?:Sync)?\(/g, () => [['scrypt', 'confidentiality', 'scrypt']]],
  [/\bhkdf(?:Sync)?\(\s*['"`](sha256|sha-256)/gi, () => [['hkdf-sha256', 'confidentiality', 'hkdf sha256']]],
  // WebCrypto
  [new RegExp(`\\.digest\\(\\s*(?:\\{\\s*name\\s*:\\s*)?${Q}(SHA-1|SHA-256|SHA-384|SHA-512)${Q}`, 'gi'), (m) => [[HASHES[m[1].toLowerCase()], 'integrity', 'digest ' + m[1].toUpperCase()]]],
  [new RegExp(`(?:\\bname\\s*:\\s*|\\.(?:generateKey|importKey)\\(\\s*${Q}raw${Q}\\s*,[^,]*,\\s*|\\.(?:generateKey|importKey)\\(\\s*)${Q}(RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|Ed25519|X25519|Ed448|X448)${Q}`, 'gi'), (m) => { const s = SUBTLE[m[1].toLowerCase()]; return [[s[0], s[1], 'WebCrypto ' + m[1]]]; }],
  [new RegExp(`\\bname\\s*:\\s*${Q}(AES-GCM|AES-CBC|AES-CTR|AES-KW)${Q}`, 'gi'), (m, t, i) => { const l = /\blength\s*:\s*(128|192|256)\b/.exec(around(t, i)); return [[aesOf(l && l[1]), 'confidentiality', 'WebCrypto ' + m[1].toUpperCase() + (l ? ' ' + l[1] : '')]]; }],
  [new RegExp(`\\bname\\s*:\\s*${Q}HMAC${Q}`, 'gi'), (m, t, i) => { const h = new RegExp(`hash\\s*:\\s*(?:\\{\\s*name\\s*:\\s*)?${Q}(SHA-1|SHA-256|SHA-384|SHA-512)${Q}`, 'i').exec(around(t, i).replace(/^[^]*?HMAC/, '')); return [[h ? HMACS[h[1].toLowerCase()] : 'unknown', 'integrity', 'WebCrypto HMAC' + (h ? ' ' + h[1].toUpperCase() : '')]]; }],
  [new RegExp(`\\bname\\s*:\\s*${Q}PBKDF2${Q}`, 'gi'), (m, t, i) => { const h = new RegExp(`hash\\s*:\\s*(?:\\{\\s*name\\s*:\\s*)?${Q}(SHA-1|SHA-256|SHA-384|SHA-512)${Q}`, 'i').exec(t.slice(i, i + 400)); return [[h ? (/1$/.test(h[1]) ? 'pbkdf2-sha1' : 'pbkdf2-sha256') : 'unknown', 'confidentiality', 'WebCrypto PBKDF2' + (h ? ' ' + h[1].toUpperCase() : '')]]; }],
  [new RegExp(`\\bname\\s*:\\s*${Q}HKDF${Q}`, 'gi'), () => [['hkdf-sha256', 'confidentiality', 'WebCrypto HKDF']]],
  // JWT
  [new RegExp(`\\balgorithms?\\s*[:=]\\s*\\[?\\s*${Q}(RS|ES|PS|HS)(256|384|512)${Q}`, 'gi'), (m) => [[JWT[m[1].toLowerCase()], 'identity', 'JWT ' + m[1].toUpperCase() + m[2]]]],
  [new RegExp(`\\b(?:alg|algorithms?)\\s*[:=]\\s*\\[?\\s*${Q}EdDSA${Q}`, 'g'), () => [['jwt-eddsa', 'identity', 'JWT EdDSA']]],
  // libraries
  [imp('node-rsa'), () => [['rsa', 'identity', 'node-rsa']]],
  [/\bforge\.pki\.rsa\b/g, () => [['rsa', 'identity', 'node-forge rsa']]],
  [/\bforge\.(?:pki\.)?ed25519\b/g, () => [['ed25519', 'identity', 'node-forge ed25519']]],
  [/\bforge\.md\.(md5|sha1|sha256|sha384|sha512)\b/g, (m) => [[HASHES[m[1]], 'integrity', 'node-forge ' + m[1]]]],
  [new RegExp(`\\bnew\\s+(?:EC|ec|EdDSA|eddsa|elliptic\\.ec|elliptic\\.eddsa)\\(\\s*${Q}([\\w-]+)${Q}`, 'g'), (m) => [[CURVES[m[1].toLowerCase()] || 'unknown', 'identity', 'elliptic ' + m[1].toLowerCase()]]],
  [new RegExp(`${Q}@noble/curves/(secp256k1|p256|p384|p521|ed25519|ed448|bls12-381|nist)(?:\\.js)?${Q}`, 'g'), (m) => [[CURVES[m[1]] || 'p-256', /ed25519|ed448|bls|secp256k1|p256|p384|p521|nist/.test(m[1]) ? 'identity' : 'identity', '@noble/curves ' + m[1]]]],
  [imp('@noble/ed25519'), () => [['ed25519', 'identity', '@noble/ed25519']]],
  [imp('@noble/secp256k1'), () => [['secp256k1', 'identity', '@noble/secp256k1']]],
  [new RegExp(`${Q}@noble/post-quantum/(ml-kem|ml-dsa|slh-dsa)(?:\\.js)?${Q}`, 'g'), (m) => [[m[1], m[1] === 'ml-kem' ? 'confidentiality' : 'identity', '@noble/post-quantum ' + m[1]]]],
  [/\bnacl\.box\b/g, () => [['nacl-box', 'confidentiality', 'NaCl box']]],
  [/\bnacl\.sign\b/g, () => [['nacl-sign', 'identity', 'NaCl sign']]],
  [/\bnacl\.secretbox\b/g, () => [['xsalsa20-poly1305', 'confidentiality', 'NaCl secretbox']]],
  [/\bcrypto_box_\w+/g, () => [['nacl-box', 'confidentiality', 'libsodium box']]],
  [/\bcrypto_(?:sign_\w+|sign)\b/g, () => [['ed25519', 'identity', 'libsodium sign']]],
  [/\bcrypto_(?:kx_\w+|scalarmult\w*)/g, () => [['x25519', 'confidentiality', 'libsodium key exchange']]],
  [/\bcrypto_secretbox_\w+/g, () => [['xsalsa20-poly1305', 'confidentiality', 'libsodium secretbox']]],
  [/\bcrypto_aead_x?chacha20poly1305\w*/g, () => [['chacha20-poly1305', 'confidentiality', 'libsodium chacha20-poly1305']]],
  [/\bcrypto_pwhash\w*/g, () => [['argon2', 'identity', 'libsodium password hash']]],
  [/\bcrypto_generichash\w*/g, () => [['blake2', 'integrity', 'libsodium generic hash']]],
  [/\bopenpgp\.(?:encrypt|decrypt)\b/g, () => [['pgp', 'confidentiality', 'openpgp encrypt']]],
  [/\bopenpgp\.(?:sign|verify|generateKey)\b/g, () => [['pgp', 'identity', 'openpgp sign']]],
  [imp('ssh2'), () => [['unknown', 'identity', 'ssh2 (key type not shown)']]],
  [new RegExp(`(?:${imp('ethers').source}|${imp('web3').source}|${imp('viem').source}|${imp('bitcoinjs-lib').source})`, 'gi'), () => [['secp256k1', 'identity', 'blockchain library (secp256k1)']]],
  [imp('@solana/web3\\.js'), () => [['ed25519', 'identity', 'Solana library (Ed25519)']]],
  [/\bCryptoJS\.(MD5|SHA1|SHA256|SHA512|SHA3|HmacSHA256|HmacSHA1|HmacMD5|HmacSHA512|AES|TripleDES|DES|RC4|PBKDF2)\b/g, (m) => {
    const x = { MD5: ['md5', 'integrity'], SHA1: ['sha1', 'integrity'], SHA256: ['sha-256', 'integrity'], SHA512: ['sha-512', 'integrity'], SHA3: ['sha3', 'integrity'], HmacSHA256: ['hmac-sha256', 'integrity'], HmacSHA512: ['hmac-sha512', 'integrity'], HmacSHA1: ['hmac-sha1', 'integrity'], HmacMD5: ['hmac-md5', 'integrity'], AES: ['aes-unknown', 'confidentiality'], TripleDES: ['3des', 'confidentiality'], DES: ['des', 'confidentiality'], RC4: ['rc4', 'confidentiality'], PBKDF2: ['pbkdf2-sha1', 'confidentiality'] }[m[1]];
    return [[x[0], x[1], 'crypto-js ' + m[1]]];
  }],
  [new RegExp(`(?:${imp('bcrypt').source}|${imp('bcryptjs').source})`, 'gi'), () => [['bcrypt', 'identity', 'bcrypt']]],
  [imp('argon2'), () => [['argon2', 'identity', 'argon2']]],
  [/\bnew\s+RTCPeerConnection\b/g, () => [['dtls-webrtc', 'confidentiality', 'WebRTC']]],
  [imp('simple-peer'), () => [['dtls-webrtc', 'confidentiality', 'simple-peer (WebRTC)']]],
  // Python
  [/\bhashlib\.(md5|sha1|sha256|sha384|sha512|sha3_256|sha3_512|blake2b|blake2s)\b/g, (m) => [[HASHES[m[1]], 'integrity', 'hashlib ' + m[1]]]],
  [new RegExp(`\\bhashlib\\.new\\(\\s*${Q}([\\w-]+)${Q}`, 'g'), (m) => [[HASHES[m[1].toLowerCase()] || 'unknown', 'integrity', 'hashlib.new ' + m[1].toLowerCase()]]],
  [/\bhmac\.new\([^)]*?\bhashlib\.(sha1|md5|sha256|sha384|sha512)\b/g, (m) => [[HMACS[m[1]], 'integrity', 'hmac ' + m[1]]]],
  [/\b(?:rsa\.generate_private_key|RSA\.generate|RSA\.import_key|RSA\.importKey|PKCS1[_]OAEP|PKCS1[_]v1_5)\b/g, (m) => [[/OAEP/.test(m[0]) ? 'rsa-oaep' : 'rsa', /OAEP/.test(m[0]) ? 'confidentiality' : 'identity', 'Python RSA']]],
  [/\bec\.(SECP256R1|SECP384R1|SECP521R1|SECP256K1)\b/g, (m) => [[CURVES[m[1].toLowerCase()], 'identity', 'Python curve ' + m[1]]]],
  [/\bEd25519Private(?:Key)?\b|\bed25519\.Ed25519\w+/g, () => [['ed25519', 'identity', 'Python Ed25519']]],
  [/\bX25519Private(?:Key)?\b|\bx25519\.X25519\w+/g, () => [['x25519', 'confidentiality', 'Python X25519']]],
  [/\bECC\.generate\(\s*curve\s*=\s*['"]([\w-]+)['"]/g, (m) => [[CURVES[m[1].toLowerCase()] || 'ecdsa', 'identity', 'pycryptodome ECC ' + m[1]]]],
  [/\bDSA\.generate\(/g, () => [['dsa', 'identity', 'pycryptodome DSA']]],
  [/\bAESGCM\.generate_key\(\s*bit_length\s*=\s*(128|192|256)\b/g, (m) => [[aesOf(m[1]), 'confidentiality', 'AESGCM ' + m[1]]]],
  [/\b(?:algorithms\.AES|AES\.new|AESGCM)\(/g, (m, t, i) => { const b = nearest(/\b(?:urandom|get_random_bytes|token_bytes)\(\s*(16|24|32)\s*\)|bit_length\s*=\s*(128|192|256)/, t, i); const bits = b ? (b[1] ? String(Number(b[1]) * 8) : b[2]) : null; return [[aesOf(bits), 'confidentiality', 'Python AES' + (bits ? ' ' + bits : '')]]; }],
  [/\bfrom\s+Crypto\.Cipher\s+import\s+([\w, ]+)/g, (m) => m[1].split(',').map((s) => s.trim()).filter((s) => ['DES', 'DES3', 'ARC4', 'ChaCha20_Poly1305'].includes(s)).map((s) => [{ DES: 'des', DES3: '3des', ARC4: 'rc4', ChaCha20_Poly1305: 'chacha20-poly1305' }[s], 'confidentiality', 'pycryptodome ' + s])],
  [/\bjwt\.encode\([^)]*?algorithm\s*=\s*['"](RS|ES|PS|HS)(256|384|512)['"]/g, (m) => [[JWT[m[1].toLowerCase()], 'identity', 'PyJWT ' + m[1] + m[2]]]],
  [/\bparamiko\.(RSAKey|Ed25519Key|ECDSAKey|DSSKey)\b/g, (m) => [[{ RSAKey: 'ssh-rsa', Ed25519Key: 'ssh-ed25519', ECDSAKey: 'ssh-ecdsa', DSSKey: 'dsa' }[m[1]], 'identity', 'paramiko ' + m[1]]]],
  [/\bbcrypt\.(?:hashpw|gensalt|checkpw)\b/g, () => [['bcrypt', 'identity', 'bcrypt']]],
  [/\bfrom\s+argon2\b|\bargon2\.PasswordHasher\b/g, () => [['argon2', 'identity', 'argon2']]],
  // Go and Rust standard and common crates
  [/["`]crypto\/(rsa|ecdsa|ed25519|ecdh|dsa|md5|sha1|sha256|sha512|mlkem|hmac|aes)["`]/g, (m) => [[{ rsa: 'rsa', ecdsa: 'ecdsa', ed25519: 'ed25519', ecdh: 'ecdh', dsa: 'dsa', md5: 'md5', sha1: 'sha1', sha256: 'sha-256', sha512: 'sha-512', mlkem: 'ml-kem', hmac: 'unknown', aes: 'aes-unknown' }[m[1]], { rsa: 'identity', ecdsa: 'identity', ed25519: 'identity', dsa: 'identity', ecdh: 'confidentiality', mlkem: 'confidentiality', aes: 'confidentiality' }[m[1]] || 'integrity', 'Go crypto/' + m[1]]]],
  [/\buse\s+(ed25519_dalek|x25519_dalek|rsa|p256|k256|sha1|md5|sha2|aes_gcm|ml_kem)\b/g, (m) => [[{ ed25519_dalek: 'ed25519', x25519_dalek: 'x25519', rsa: 'rsa', p256: 'p-256', k256: 'secp256k1', sha1: 'sha1', md5: 'md5', sha2: 'sha-256', aes_gcm: 'aes-unknown', ml_kem: 'ml-kem' }[m[1]], { x25519_dalek: 'confidentiality', aes_gcm: 'confidentiality', ml_kem: 'confidentiality', sha1: 'integrity', md5: 'integrity', sha2: 'integrity' }[m[1]] || 'identity', 'Rust ' + m[1]]]],
  // keys, certificates, SSH
  [/-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-----/g, (m) => [['private-key-file', 'confidentiality', 'a private key block'], ...({ 'RSA ': [['rsa', 'identity', 'RSA private key']], 'EC ': [['ecdsa', 'identity', 'EC private key']], 'DSA ': [['dsa', 'identity', 'DSA private key']] }[m[1]] || [])]],
  [/-----BEGIN PGP PRIVATE KEY BLOC[K]-----/g, () => [['private-key-file', 'confidentiality', 'a PGP private key block'], ['pgp', 'identity', 'PGP key']]],
  [/-----BEGIN PGP (?:PUBLIC KEY BLOCK|SIGNATURE|MESSAGE)-----/g, () => [['pgp', 'identity', 'PGP block']]],
  [/-----BEGIN CERTIFICAT[E]-----/g, () => [['x509-classic', 'identity', 'a certificate']]],
  [/(?<![\w-])(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-dss)\s+AAAA/gm, (m) => [[{ 'ssh-rsa': 'ssh-rsa', 'ssh-ed25519': 'ssh-ed25519', 'ssh-dss': 'dsa' }[m[1]] || 'ssh-ecdsa', 'identity', 'SSH key ' + m[1]]]],
  // integrity of what is loaded
  [/\bintegrity\s*=\s*["'](sha256|sha384|sha512)-/gi, (m) => [['sri-' + m[1].toLowerCase(), 'integrity', 'subresource integrity ' + m[1].toLowerCase()]]],
  [/"integrity"\s*:\s*"(sha512|sha384|sha256|sha1)-/g, (m) => [[m[1] === 'sha1' ? 'sha1' : 'sri-' + m[1], 'integrity', 'lockfile integrity ' + m[1]]]],
  // TLS configuration
  [new RegExp(`\\b(?:ecdhCurve|ssl_ecdh_curve|groups|Groups|curves)\\s*[:=]?\\s*${Q}?([\\w:-]+)`, 'g'), (m) => (/MLKEM|Kyber/i.test(m[1]) ? [['tls-pq-hybrid', 'confidentiality', 'TLS groups ' + m[1].slice(0, 40)]] : /X25519|P-?256|prime256v1|secp|ffdhe/i.test(m[1]) ? [['tls-classic', 'confidentiality', 'TLS groups ' + m[1].slice(0, 40)]] : [])],
  // CI actions pinned by a git commit id: the pin is a SHA-1
  [/\buses:\s*[\w.-]+\/[\w./-]+@([0-9a-f]{40})\b/g, () => [['git-sha1', 'integrity', 'action pinned by commit id']]],
];

const lineAt = (t, i) => t.slice(0, i).split('\n').length;

/** scan(path, text) → every crypto use the file shows, one hit per (line, primitive, axis). */
export function scan(path, text) {
  try {
    const kind = kindOf(path);
    if (kind === 'skip' || typeof text !== 'string') return [];
    if (text.length > MAX) return [];
    const t = strip(text, kind), out = [], seen = new Set();
    for (const [re, fn] of RULES) {
      re.lastIndex = 0;
      let m, guard = 0;
      while ((m = re.exec(t)) !== null && guard++ < 5000) {
        if (m[0].length === 0) { re.lastIndex++; continue; }
        let found = [];
        try { found = fn(m, t, m.index) || []; } catch { found = []; }
        const line = lineAt(t, m.index);
        for (const [primitive, axis, via] of found) {
          if (!primitive) continue;
          const k = line + '|' + primitive + '|' + axis;
          if (seen.has(k)) continue;
          seen.add(k); out.push({ path, line, primitive, axis, via: String(via).slice(0, 80) });
        }
      }
    }
    // AES used without its size where the key is made in the same file at one size only (WebCrypto encrypt/decrypt
    // calls name the mode, not the length): the use takes the size its key was made at. Two sizes in one file: unknown.
    const sizes = new Set(out.filter((h) => /^aes-(128|192|256)$/.test(h.primitive)).map((h) => h.primitive));
    if (sizes.size === 1) {
      const [size] = sizes;
      for (const h of out) if (h.primitive === 'aes-unknown' && /^WebCrypto AES-/.test(h.via)) { h.primitive = size; h.via = (h.via + ' (key made at ' + size.slice(4) + ' in this file)').slice(0, 80); }
    }
    // one key is one trust-point: ECDSA or ECDH named on a line that also names its curve is counted once, as the curve
    const CURVE = ['p-256', 'p-384', 'p-521', 'secp256k1'];
    const curved = new Set(out.filter((h) => CURVE.includes(h.primitive)).map((h) => h.line + '|' + h.axis));
    const once = new Map();
    for (const h of out) {
      if ((h.primitive === 'ecdsa' || h.primitive === 'ecdh') && curved.has(h.line + '|' + h.axis)) continue;
      const k = h.line + '|' + h.primitive + '|' + h.axis;
      if (!once.has(k)) once.set(k, h);
    }
    // sorted by one text key in code-unit order: the line (padded), then the primitive, then the axis
    return [...once.values()].map((h) => [String(h.line).padStart(9, '0') + '\u0000' + h.primitive + '\u0000' + h.axis, h]).sort().map((p) => p[1]);
  } catch { return []; }
}

// the hosts an SDK talks to, when the code imports it
export const SDK_HOSTS = Object.freeze({ '@anthropic-ai/sdk': 'api.anthropic.com', openai: 'api.openai.com', stripe: 'api.stripe.com', 'groq-sdk': 'api.groq.com', '@google/generative-ai': 'generativelanguage.googleapis.com', '@google/genai': 'generativelanguage.googleapis.com', '@huggingface/inference': 'api-inference.huggingface.co', '@huggingface/hub': 'huggingface.co', '@mlc-ai/web-llm': 'huggingface.co', '@octokit/rest': 'api.github.com', octokit: 'api.github.com', '@mistralai/mistralai': 'api.mistral.ai', 'cohere-ai': 'api.cohere.com' });
const CALLS = /(?:fetch\(|axios(?:\.\w+)?\(|\.open\(\s*['"`]\w+['"`]\s*,|new\s+(?:WebSocket|EventSource|URL)\(|import\(|baseURL\s*[:=]|\b(?:url|endpoint|apiBase|base_url|host)\s*[:=])\s*[^\n]{0,80}$/i;
// a tag that loads what it names: a script, or a link that loads a stylesheet or a module
const LOADS = (tag) => /^<script\b/i.test(tag) || (/^<link\b/i.test(tag) && /\brel\s*=\s*["']?(?:stylesheet|modulepreload|preload)\b/i.test(tag));
const HOST = /\b(?:https|wss|http|ws):\/\/((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?::\d+)?/gi;

/** endpoints(path, text) → the outside hosts the code calls, each once, with how (via) and whether a loaded script
 *  carries an integrity hash (sri). A link a person might click is not a call, and is left out. */
export function endpoints(path, text) {
  try {
    const kind = kindOf(path);
    if (kind === 'skip' || kind === 'key' || typeof text !== 'string') return [];
    if (text.length > MAX) return [];
    const t = strip(text, kind), out = new Map();
    let m;
    HOST.lastIndex = 0;
    while ((m = HOST.exec(t)) !== null) {   // HOST never matches nothing, so this always moves on
      const before = t.slice(Math.max(0, m.index - 120), m.index), host = m[1].toLowerCase();
      // a tag only when the address sits inside the tag itself (an attribute), not in the script a tag opens
      const open = t.slice(0, m.index).search(/<[^<>]*$/), tag = open === -1 ? '' : t.slice(open, t.indexOf('>', m.index) + 1);
      const called = tag ? LOADS(tag) : CALLS.test(before);
      if (!called || host === 'localhost' || /\.(?:test|example|invalid|localhost)$/.test(host) || /^(?:example\.(?:com|org|net))$/.test(host)) continue;
      const sri = tag ? /\bintegrity\s*=/.test(tag) : null;
      const via = /^<script\b/i.test(tag) ? 'script' : tag ? 'stylesheet' : /^wss?:/i.test(m[0]) || /WebSocket\(\s*['"`]$/.test(before) ? 'socket' : 'call';
      const prev = out.get(host);
      if (!prev) out.set(host, { host, via, sri });
      else if (prev.sri === true && sri === false) prev.sri = false;
    }
    for (const [pkg, host] of Object.entries(SDK_HOSTS)) {
      const re = imp(pkg.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&'));
      if (re.test(t) && !out.has(host)) out.set(host, { host, via: 'sdk ' + pkg, sri: null });
    }
    return [...out.keys()].sort().map((h) => out.get(h));
  } catch { return []; }
}

export default Object.freeze({ kindOf, strip, scan, endpoints, SDK_HOSTS });
