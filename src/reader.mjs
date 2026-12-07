// reader.mjs — how a file is read, and the engine that runs rule modules over it.
//
//   kindOf(path)               → 'js' | 'hash' | 'hcl' | 'html' | 'xml' | 'json' | 'key' | 'skip'   how the file is read
//   strip(text, kind)          → the text with comments blanked out, every newline kept, so line numbers stay true
//   scanWith(modules, path, text) → [{ path, line, primitive, axis, via }]   one hit per (line, primitive, axis)
//
// A rule module is { NAME, applies(kind, path) → boolean, RULES: [[regex (global), fn(match, text, index, path) →
// [[primitive, axis, via], ...]], ...] }. The engine strips comments once, runs every rule of every module that applies,
// and settles what a file shows. Files named .env, prose (.md, .txt) and images are never read. Pure and total.

export const MAX = 2 * 1024 * 1024;
const isText = (x) => typeof x === 'string';
const ext = (p) => { const m = /\.([a-z0-9]+)$/i.exec(p); return m ? m[1].toLowerCase() : ''; };
const words = (s) => s.split(' ');
const KEY_NAMES = words('authorized_keys authorized_keys2 known_hosts id_rsa id_ed25519 id_ecdsa id_dsa id_ed25519_sk id_ecdsa_sk');
const KEY_EXT = words('pem crt cer key pub asc gpg csr p8');
const C_LIKE = words('js mjs cjs ts tsx jsx mts cts go rs java kt kts swift c cc cpp cxx h hpp cs php vue svelte dart scala groovy gradle m mm zig sol');
const HASH_LIKE = words('py pyi sh bash zsh ksh fish yml yaml toml rb conf cfg ini ps1 psm1 r pl nginx service socket cnf properties ovpn ex exs');
const HASH_NAMES = words('dockerfile containerfile makefile caddyfile sshd_config ssh_config gemfile pipfile vagrantfile procfile brewfile gemfile.lock cargo.lock poetry.lock yarn.lock');
const HCL = words('tf tfvars hcl nomad');
const XML = words('xml csproj fsproj vbproj props targets config plist');

/** kindOf(path) → how the file is read. A .env file is never read: it may hold secrets, and it is not code. */
export function kindOf(path) {
  if (!isText(path) || path.length === 0) return 'skip';
  const p = path.replace(/\\/g, '/').toLowerCase(), b = p.split('/').pop(), e = ext(b);
  if (b.startsWith('.env')) return 'skip';
  if (KEY_NAMES.includes(b) || KEY_EXT.includes(e) || /^ssh_host_\w+_key$/.test(b)) return 'key';
  if (C_LIKE.includes(e) || b === 'go.mod' || b === 'jenkinsfile') return 'js';
  if (HASH_LIKE.includes(e) || HASH_NAMES.includes(b) || /^(?:requirements|constraints)[\w.-]*\.txt$/.test(b) || /(?:^|\.)dockerfile(?:\.|$)/.test(b) || /(?:^|\/)\.ssh\/config$/.test(p)) return 'hash';
  if (HCL.includes(e)) return 'hcl';
  if (e === 'html' || e === 'htm') return 'html';
  if (XML.includes(e)) return 'xml';
  if (e === 'json' || b === 'composer.lock') return 'json';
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
// the line), and a # at the start of a line or after a space starts a comment. A line that starts with ; is a comment
// too (php.ini, my.cnf, OpenVPN, Samba): no language read this way starts a line of code with one.
const HASHLINE = /"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|(?<![^\s])#.*$/g;
function stripHash(t) {
  return t.split('\n').map((line) => (/^\s*;/.test(line) ? blank(line) : line.replace(HASHLINE, (m) => (m[0] === '#' ? blank(m) : m)))).join('\n');
}
// HTML and XML: blank <!-- --> everywhere, and C-like comments inside <script> blocks only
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
    if (kind === 'hcl') return stripHash(stripC(text));
    if (kind === 'html' || kind === 'xml') return stripHtml(text);
    return text;
  } catch { return ''; }
}

const lineAt = (t, i) => t.slice(0, i).split('\n').length;
const CURVE = ['p-256', 'p-384', 'p-521', 'secp256k1', 'x25519', 'x448'];
// the hash inside each derived use
const DERIVED = Object.freeze({ 'hmac-sha1': 'sha1', 'hmac-md5': 'md5', 'hmac-sha256': 'sha-256', 'hmac-sha384': 'sha-384', 'hmac-sha512': 'sha-512', 'pbkdf2-sha1': 'sha1', 'pbkdf2-sha256': 'sha-256', 'hkdf-sha256': 'sha-256' });
// a line that only imports: import / use / from … import / require, or a quoted path alone (a Go import block)
const IMPORTLINE = /^\s*(?:import\b|use\s|from\s+\S+\s+import\b|(?:const|let|var)\s+[\w{}\s,]+=\s*require\(|["`][\w./-]+["`]\s*$)/;

/** scanWith(modules, path, text) → every crypto use the file shows, one hit per (line, primitive, axis). */
export function scanWith(modules, path, text) {
  try {
    const kind = kindOf(path);
    if (kind === 'skip') return [];
    if (text.length > MAX) return [];   // text that is not a string strips to nothing below, so it shows nothing
    const t = strip(text, kind), out = [], seen = new Set();
    for (const mod of modules) {
      if (!mod.applies(kind, path)) continue;
      for (const [re, fn] of mod.RULES) {
        re.lastIndex = 0;
        let m, guard = 0;
        while ((m = re.exec(t)) !== null && guard++ < 5000) {
          if (m[0].length === 0) { re.lastIndex++; continue; }
          let found = [];
          try { found = fn(m, t, m.index, path) || []; } catch { found = []; }
          const line = lineAt(t, m.index);
          for (const [primitive, axis, via] of found) {
            if (!primitive) continue;
            const k = line + '|' + primitive + '|' + axis;
            if (seen.has(k)) continue;
            seen.add(k); out.push({ path, line, primitive, axis, via: String(via).slice(0, 80) });
          }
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
    // one key is one trust-point: ECDSA or ECDH named on a line that also names its curve is counted once, as the curve;
    // a use the file names on the same line and axis says more than an 'unknown' there, which is dropped; and an AES
    // whose size is stated on the same line and axis says more than an AES of unknown size there, which is dropped too
    const curved = new Set(out.filter((h) => CURVE.includes(h.primitive)).map((h) => h.line + '|' + h.axis));
    const named = new Set(out.filter((h) => h.primitive !== 'unknown').map((h) => h.line + '|' + h.axis));
    const sized = new Set(out.filter((h) => /^aes-(128|192|256)$/.test(h.primitive)).map((h) => h.line + '|' + h.axis));
    // a hash whose only evidence is an import line, in a file that uses that hash inside an HMAC, PBKDF2 or HKDF, is that
    // derived use, not a second, bare one (Go "crypto/sha1" for pbkdf2.Key(..., sha1.New), Rust use sha1::Sha1 for
    // Hmac<Sha1>); a hash the file also calls on its own keeps that call's own hit
    const lines = t.split('\n'), within = new Set(out.filter((h) => DERIVED[h.primitive]).map((h) => DERIVED[h.primitive]));
    const once = new Map();
    for (const h of out) {
      if ((h.primitive === 'ecdsa' || h.primitive === 'ecdh') && curved.has(h.line + '|' + h.axis)) continue;
      if (h.primitive === 'unknown' && named.has(h.line + '|' + h.axis)) continue;
      if (h.primitive === 'aes-unknown' && sized.has(h.line + '|' + h.axis)) continue;
      if (within.has(h.primitive) && IMPORTLINE.test(lines[h.line - 1])) continue;
      const k = h.line + '|' + h.primitive + '|' + h.axis;
      if (!once.has(k)) once.set(k, h);
    }
    // sorted by one text key in code-unit order: the line (padded), then the primitive, then the axis
    return [...once.values()].map((h) => [String(h.line).padStart(9, '0') + '\u0000' + h.primitive + '\u0000' + h.axis, h]).sort().map((p) => p[1]);
  } catch { return []; }
}

export default Object.freeze({ MAX, kindOf, strip, scanWith });
