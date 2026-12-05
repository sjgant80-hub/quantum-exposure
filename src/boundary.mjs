// boundary.mjs — the dependency boundary, measured: what a TLS handshake with each outside host actually agreed.
//
// The estate's own crypto is the easy part. Every outside host it calls (an AI API, a CDN, a code host) is reached
// over TLS, and TLS agrees its keys with a public-key exchange. If that exchange is classic (X25519, P-256, RSA), a
// session recorded today can be read once Shor runs: harvest now, decrypt later. If the host agrees X25519MLKEM768,
// a recorded session stays secret unless both halves fall. Which one a host does is measured, not assumed.
//   parseProbe(text)          → { protocol, group, cipher, certSig, verified } from `openssl s_client -brief` output
//   groupPrimitive(group)     → 'tls-pq-hybrid' | 'tls-classic' | 'unknown'
//   certPrimitive(certSig)    → 'x509-classic' | 'ml-dsa' | 'slh-dsa' | 'unknown'
//   cipherPrimitive(cipher)   → 'aes-256' | 'aes-128' | 'chacha20-poly1305' | 'unknown'
//   hostRows(endpoint, probe) → the host's trust-points: [{ location, primitive, axis, harvestable, note }]
// A host not probed, or a probe that failed, is AMBER: never GREEN by default. Pure and total.

const isText = (x) => typeof x === 'string';
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const line = (text, label) => { const m = new RegExp('^' + label + ':\\s*(.+)$', 'mi').exec(text); return m ? m[1].trim() : null; };

/** parseProbe(text) → what the handshake agreed, read from openssl's -brief summary. */
export function parseProbe(text) {
  if (!isText(text)) return { protocol: null, group: null, cipher: null, certSig: null, verified: false };
  const protocol = line(text, 'Protocol version'), cipher = line(text, 'Ciphersuite'), certSig = line(text, 'Signature type');
  const negotiated = line(text, 'Negotiated TLS1\\.3 group'), temp = line(text, '(?:Peer|Server) Temp Key');
  let group = negotiated;
  if (!group && temp) { const t = temp.split(',').map((s) => s.trim()); group = /^(?:ECDH|DH)$/i.test(t[0]) && t[1] ? (t[0].toUpperCase() === 'DH' ? 'ffdhe-' + t[1] : t[1]) : t[0]; }
  const v = line(text, 'Verification');
  return { protocol, group: group || null, cipher, certSig, verified: isText(v) && /^OK\b/.test(v) };
}

/** groupPrimitive(group) → how the key exchange stands. */
export function groupPrimitive(group) {
  if (!isText(group) || group.trim() === '') return 'unknown';
  if (/MLKEM|KYBER|SNTRUP/i.test(group)) return 'tls-pq-hybrid';
  if (/^(?:X25519|X448|P-?256|P-?384|P-?521|prime256v1|secp\d+r1|secp256k1|brainpool\w*|ffdhe\S*|DH\b.*)$/i.test(group.trim())) return 'tls-classic';
  return 'unknown';
}

/** certPrimitive(certSig) → what the server's certificate signature rests on. */
export function certPrimitive(certSig) {
  if (!isText(certSig) || certSig.trim() === '') return 'unknown';
  const s = certSig.toLowerCase();
  if (/mldsa|ml-dsa|dilithium/.test(s)) return 'ml-dsa';
  if (/slhdsa|slh-dsa|sphincs/.test(s)) return 'slh-dsa';
  if (/ecdsa|rsa|ed25519|ed448|dsa/.test(s)) return 'x509-classic';
  return 'unknown';
}

/** cipherPrimitive(cipher) → the session cipher. */
export function cipherPrimitive(cipher) {
  if (!isText(cipher) || cipher.trim() === '') return 'unknown';
  const c = cipher.toUpperCase();
  if (/AES_?256|AES256/.test(c)) return 'aes-256';
  if (/AES_?128|AES128/.test(c)) return 'aes-128';
  if (/CHACHA20/.test(c)) return 'chacha20-poly1305';
  return 'unknown';
}

/** hostRows(endpoint, probe) → the trust-points of one outside host. endpoint: { host, via, sri }; probe: the parsed
 *  probe, or null when the host was not reached. */
export function hostRows(endpoint, probe) {
  if (!isObj(endpoint) || !isText(endpoint.host) || endpoint.host.length === 0) return [];
  const host = endpoint.host.slice(0, 253), at = 'host ' + host;
  if (!isObj(probe) || !isText(probe.protocol)) return [{ location: at, primitive: 'unknown', axis: 'confidentiality', harvestable: false, note: 'not reached: what its handshake agrees is not known' }];
  const g = groupPrimitive(probe.group), rows = [];
  rows.push({ location: at, primitive: g, axis: 'confidentiality', harvestable: g === 'tls-classic', note: 'key exchange ' + (probe.group || 'not shown') + ' (' + probe.protocol + ')' });
  rows.push({ location: at, primitive: cipherPrimitive(probe.cipher), axis: 'confidentiality', harvestable: false, note: 'session cipher ' + (probe.cipher || 'not shown') });
  rows.push({ location: at, primitive: certPrimitive(probe.certSig), axis: 'identity', harvestable: false, note: 'certificate signature ' + (probe.certSig || 'not shown') + (probe.verified ? '' : ', not verified') });
  if (endpoint.sri === false) rows.push({ location: at, primitive: certPrimitive(probe.certSig), axis: 'integrity', harvestable: false, note: 'a script loaded with no integrity hash: what runs rests on the certificate alone' });
  // a script loaded WITH an integrity hash is counted where the hash is written, with its own algorithm (detect.mjs)
  return rows;
}

export default Object.freeze({ parseProbe, groupPrimitive, certPrimitive, cipherPrimitive, hostRows });
