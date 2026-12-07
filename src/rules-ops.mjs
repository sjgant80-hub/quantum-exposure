// rules-ops.mjs — commands and operations configuration: shell, PowerShell, Dockerfiles, Makefiles, CI steps (GitHub
// Actions, GitLab CI, Azure Pipelines, Jenkins sh steps), commands handed to runners (subprocess lists, exec form,
// Kubernetes command arrays, docker run, kubectl exec, ssh host cmd), and the configuration of SSH, VPNs (OpenVPN,
// WireGuard, strongSwan and libreswan, Cisco IOS and ASA, Juniper), Kerberos (krb5.conf, kdc.conf, Active Directory,
// Samba), system password hashing (login.defs, PAM), and keys and certificates written as PEM.
//   { NAME, applies(kind, path), RULES: [[regex (global), fn(match, text, index, path) → [[primitive, axis, via], ...]], ...] }
// A tool counts only where it runs: at the start of a command (a line of a script, a pipe, &&, a subshell, a case arm,
// a CI run or script key, a Jenkins sh step, a -c string, a list handed to a runner, behind sudo, env, timeout or
// xargs). A tool named in an echo, a label, a usage heredoc or a usage string spread over lines, a PowerShell help
// block or here-string, the value of an assignment, a case pattern, a YAML key that runs nothing, or a comment is not
// a use. Configuration counts by its directive and the algorithm names in its value, never in program sources or in
// the prose of a YAML file. Pure and total: tables are words split when the module loads, and every regex source is
// written so that this file, read by the scanner, shows nothing.
import { table, HASHES, HMACS, aesOf, cipherOf, CURVES, spanAt } from './lexicon.mjs';

export const NAME = 'ops';

/** applies(kind, path) → every #-comment file (shell, YAML, Dockerfile, Makefile, conf), key files, JSON and HCL (their
 *  command keys), and of the C-like kind only a Jenkinsfile or a Groovy pipeline library */
export function applies(kind, path) {
  return /^(?:hash|key|json|hcl)$/.test(kind) ? true : kind === 'js' && /(?:^|[/\\])jenkinsfile$|\.groovy$/i.test(String(path));
}

// ── where a command runs ─────────────────────────────────────────────────────────────────────────────────────────
/** W(words) → a regex alternation of space-separated words */
export const W = (s) => s.split(' ').join('|');
export const KEYWORDS = W('run script before_script after_script cmd cmds command commands entrypoint shell bash sh pwsh powershell inlineScript runcmd bootcmd args install before_install after_success ExecStart\\w* ExecStop\\w* ExecReload');
export const CMDKEY = new RegExp(`^(?:${KEYWORDS})$`, 'i');
export const KEYED = /^\s*(?:-\s+)?[\w.-]+\s*:(?:\s|$)/;
/** OWNKEY: the key a keyed YAML line starts with (its last dotted part): a command runs on it only under a command key */
export const OWNKEY = /^\s*(?:-\s+)?(?:[\w-]+\.)*([\w-]+)\s*:/;
/** ASSIGNED: the tool is the value of an assignment (HASH=sha256, ENV ALGO=md5): a value, not a command, outside a
 *  Makefile, unless the name is itself a command key (ExecStart=, command=) */
export const ASSIGNED = /(?<![\w$])([A-Za-z_]\w*)\+?=\(?$/;
/** CASEPAT, CASEPRE: the tool name ends a case pattern (sha256|sha512) or "md5")), which runs nothing */
export const CASEPAT = /^[^\s|)('"]*['"]?(?:\|[^\s|)]*)*\)/;
export const CASEPRE = /(?:^\s*\(?|[\w*'"]\|)['"]?$/;
/** LOOKUP: command -v asks whether a tool is installed; it runs nothing */
export const LOOKUP = /\bcommand\s+-[vV]\s+$/;
export const MAKEFILE = /(?:^|[/\\])makefile$/i;
export const KEYLINE = /^\s*(?:-\s+)?(?:[\w-]+\.)*([\w-]+)\s*:\s*(?:[|>][-+0-9]*)?\s*$/;
export const SEP = /(\|\|?|&&|;|\$\(|[`({)]|\s-exec(?:dir)?(?=\s))/;
export const WRAP = new RegExp(`^\\s*(?:(?:${W('sudo doas env exec time timeout nice ionice stdbuf runuser nohup command builtin then do else elif if while until xargs parallel export local readonly declare call RUN CMD ENTRYPOINT iex Invoke-Expression')})(?![\\w:=-])(?:\\s+(?:-[^\\s=]*(?:=\\S*)?|\\d+[smhd]?)(?:\\s+(?=[^-\\s])[\\w.@%:/-]+(?=\\s))?)*|[-@+!&]|[A-Za-z_]\\w*=(?:"[^"]*"|'[^']*'|[^\\s'"]*)\\s|[A-Za-z_]\\w*\\s*[:?+!]{0,2}=|\\$[\\w:.]+\\s*=|\\[[\\w.]+\\]|(?:[\\w-]+\\.)*(?:${KEYWORDS})\\s*[:=]\\s*\\[?)\\s*`, 'i');
export const OPENER = new RegExp(`(?:(?:^|[\\s,(\\['"])-[a-z]*c['"]?,?|(?:^|\\s)(?:-command|/c)|\\brsync\\b[^'"]*\\s-e|\\bssh\\b[^'"]*|(?:^|[\\s{,"'(.\\[])(?:${W('sh bash zsh bat pwsh powershell eval iex Invoke-Expression exec system popen run call check_call check_output getoutput spawnSync execSync execute script scripts cmd cmds command commands entrypoint inlineScript inline args runcmd bootcmd ExecStart\\w* \\w*(?:ssh|cmd|command|subprocess_exec|subprocess_shell)\\w*')})['"]?\\s*(?:[:=(]\\s*)?\\[?)\\s*$`, 'i');
/** SHELLY: files where a line is itself a command (scripts, Dockerfiles, Makefiles, CI YAML, Jenkins, Vagrant); in any
 *  other file (Python, Ruby, configuration) a command runs only inside a string handed to a runner or a command key */
export const SHELLY = /\.(?:sh|bash|zsh|ksh|fish|psm?1|ya?ml|groovy)$|(?:^|[/\\])(?:jenkinsfile|vagrantfile|makefile|[\w.-]*dockerfile[\w.-]*|containerfile[\w.-]*)$/i;
/** STRPFX: a Python string prefix before the quote (f"…", r'…', b"…") */
export const STRPFX = /(?<![\w$])[fFrRbBuU]{1,2}$/;
/** LISTED: the strings before this one in the same list (inline = ["make", "sha256sum f"]): the list is what opens it */
export const LISTED = /(?:['"][^'"\n]*['"]\s*,\s*)+$/;
/** prevLine(t, i) → the line before the one i is on ('' on the first line) */
export const prevLine = (t, i) => t.slice(Math.max(0, i - 600), i).split('\n').slice(-2, -1).join('');
export const SCRIPTS = /"scripts"\s*:\s*\{[^{}]*$/;
export const HEREDOC = /^([^\n]*?)<<-?[ \t]*(['"]?)(\w+)\2([^\n]*)\n/gm;
export const PSMARK = /^\s*(?:<#|\.(?:SYNOPSIS|DESCRIPTION|EXAMPLE|NOTES|PARAMETER|LINK|INPUTS|OUTPUTS)\b|\$|param\b|function\b|\[)|^[ \t]+$/i;

/** before(t, i) → the logical line before i: continued lines (\, ` or ^ at the end) joined, at most 600 characters back */
export const before = (t, i) => t.slice(Math.max(0, i - 600), i).replace(/[\\`^][ \t]*\r?\n/g, '  ').split('\n').pop();
/** openQuote(s) → the index just after the quote that s ends inside (0 when s ends outside every quote) */
export const openQuote = (s) => { const m = /^(?:[^'"\\]|\\[^]|"(?:[^"\\]|\\[^])*"|'[^']*')*(['"])(?![^]*\1)/.exec(s); return m ? m[0].length : 0; };
/** heredoc(t, i) → i sits in an open heredoc that only prints (cat or read, no redirect, no pipe): usage text */
export function heredoc(t, i) {
  const w = t.slice(Math.max(0, i - 3000), i), h = [...w.matchAll(HEREDOC)].pop();
  return h ? !new RegExp(`^[ \\t]*${h[3]}[ \\t]*$`, 'm').test(w.slice(h.index + h[0].length)) && ((/(?:^|[\s;{(&|])(?:cat|read)\b[^>|]*$/.test(h[1]) && !/[>|]|\btee\b/.test(h[4])) || DOCFILE.test(h[1] + ' ' + h[4])) : false;
}
/** DOCFILE: a heredoc written to a document (README, notes.md, help.txt, motd): its lines are text, not commands */
export const DOCFILE = /(?:>|\btee(?:\s+-a)?)\s*['"]?[^\s'"]*(?:\.(?:md|txt|rst|adoc|html?)|README[^\s'"]*|motd|issue)['"]?(?:\s|$)/i;
/** OPENSTR: a line that opens a string it leaves open (an assignment, an echo, printf or Write-* argument, a here-string),
 *  for double quotes and for single quotes; a string that opens $( or a backtick holds commands and is left out */
export const OPENSTR = [/(?:^|[\s;(])(?:\$?[A-Za-z_][\w:]*\s*\+?=\s*|echo(?:\s+-\w+)*\s+|printf\s+|Write-\w+\s+(?:-\w+\s+)*)@?"(?:[^"\\`$]|\\.|\$(?!\())*$/, /(?:^|[\s;(])(?:\$?[A-Za-z_][\w:]*\s*\+?=\s*|echo(?:\s+-\w+)*\s+|printf\s+|Write-\w+\s+(?:-\w+\s+)*)@?'[^']*$/];
/** inString(t, i) → the line at i sits in a string opened on a line above: the nearest line above with that quote opens it */
export const inString = (t, i) => { const w = t.slice(Math.max(0, i - 3000), i), ls = w.slice(bodyEnd(w)).split('\n').slice(0, -1).reverse(); return OPENSTR.some((re, k) => re.test(ls.find((l) => l.includes(k ? "'" : '"')) || '')); };
/** bodyEnd(w) → where the last heredoc in w stops holding text: after its closing line, or after its opening line while it
 *  is still open (0 when w opens none): quotes inside a heredoc body are words, not strings */
export function bodyEnd(w) {
  const h = [...w.matchAll(HEREDOC)].pop();
  if (!h) return 0;
  const from = h.index + h[0].length, end = new RegExp(`^[ \\t]*${h[3]}[ \\t]*$`, 'm').exec(w.slice(from));
  return end ? from + end.index + end[0].length : from;
}
/** SCRIPT: shell and PowerShell scripts, where usage text is often a string spread over lines */
export const SCRIPT = /\.(?:sh|bash|zsh|ksh|fish|psm?1)$/i;
/** PROGSRC: program sources read as #-comment files; in their strings a backtick or $( is a character, not a command */
export const PROGSRC = /\.(?:py|pyi|rb|pl|r|ex|exs)$/i;
/** inTriple(t, i) → i sits inside a ''' or """ string (help text, a docstring): never a command */
export const inTriple = (t, i) => { const s = spanAt(t, i); return s !== null && /^(?:'''|""")/.test(t.slice(s[0], s[0] + 3)); };
/** FUNCDEF: the tool name is a function being defined (md5() {), not run */
export const FUNCDEF = /^[\w.-]+\s*\(\s*\)/;
/** psHelp(t, i) → i sits in a PowerShell comment-based help block: the nearest marker line above is <# or a .KEYWORD */
export function psHelp(t, i) {
  const ls = t.slice(Math.max(0, i - 3000), i).split('\n');
  ls.pop();
  const k = ls.reverse().find((l) => PSMARK.test(l));
  return k ? /^\s*(?:<#|\.\w)/.test(k) : false;
}
/** yamlKey(t, i) → the YAML key the line at i belongs to (a list item or a block scalar line), or '' */
export function yamlKey(t, i) {
  const ls = t.slice(Math.max(0, i - 4000), i).split('\n');
  let ind = ls.pop().search(/\S|$/);
  for (const l of ls.reverse()) {
    if (!l.trim()) continue;
    const n = l.search(/\S/), k = KEYLINE.exec(l);
    if (k && n <= ind) return k[1];
    ind = Math.min(ind, n);
  }
  return '';
}
/** cmdAt(t, i, path) → 'cmd' when a command starts at i, 'pipe' when it starts after a single pipe, '' when it does not */
export function cmdAt(t, i, path) {
  const p = String(path), s0 = before(t, i), q = openQuote(s0), prog = PROGSRC.test(p);
  if ((/\.psm?1$/i.test(p) ? psHelp(t, i) : heredoc(t, i)) || (SCRIPT.test(p) && inString(t, i)) || (prog && inTriple(t, i))) return '';
  if (/\.ya?ml$/i.test(p) && !CMDKEY.test(KEYED.test(s0) ? opt(s0, OWNKEY) : yamlKey(t, i))) return '';
  const asg = opt(s0, ASSIGNED);
  if (asg && !CMDKEY.test(asg) && !MAKEFILE.test(p)) return '';
  if ((CASEPAT.test(t.slice(i, i + 200)) && CASEPRE.test(s0)) || LOOKUP.test(s0) || FUNCDEF.test(t.slice(i, i + 200))) return '';
  const o = s0.slice(0, q - 1).replace(STRPFX, '').replace(LISTED, ''), inner = s0.slice(q), sh = SHELLY.test(p);
  const opened = OPENER.test(o) || (/^\s*\[?\s*$/.test(o) && OPENER.test(prevLine(t, i) + o.trim()));
  if (q && !(s0[q - 1] === '"' && /\$\(|`/.test(inner) && !prog) && !(opened || (/\.json$/i.test(p) ? /"\s*:\s*$/.test(o) && SCRIPTS.test(t.slice(Math.max(0, i - 3000), i)) : sh && /^\s*[-&]?\s*$/.test(o)))) return '';
  if (!q && !sh && !/\S/.test(s0)) return '';
  const parts = (q ? inner : s0).split(SEP), seg = parts.pop(), sep = parts.pop();
  let w = seg, was;
  do { was = w; w = w.replace(WRAP, ''); } while (w !== was);
  return /\S/.test(w) ? '' : sep === '|' ? 'pipe' : 'cmd';
}
/** tail(t, i) → the command from i to its end: continued lines and lines that go on with a flag joined, up to a pipe,
 *  &&, || or ; (at most 900 characters) */
export const tail = (t, i) => { const s = t.slice(i, i + 900).replace(/^['"]/, ''); return ARGV.test(s) ? argv(s) : s.replace(/[\\`^][ \t]*\r?\n|\r?\n(?=[ \t]*--?[A-Za-z])/g, ' ').split(/\n|&&|\|\||[|;]/)[0]; };
/** ARGV: the command's words follow as a list (["openssl", "genrsa", "2048"], [openssl, req], exec form, argv lists) */
export const ARGV = /^\s*,/;
/** argv(s) → the words of an argument list, up to the ] or ) that closes it, read as a command line */
export const argv = (s) => s.slice(0, (s + ']').search(/[\])]/)).split(',').map((x) => x.trim().replace(/^['"]|['"]$/g, '')).join(' ');
/** opt(a, re) → the first group of re in a, or '' */
export const opt = (a, re) => { const m = re.exec(a); return m ? m[1] : ''; };
/** flag(name) → a regex for -name or --name and its value (space or =) */
export const flag = (name) => new RegExp(`(?:^|\\s)--?(?:${name})(?:\\s+|=)['"]?([^\\s'"]+)`, 'i');

// ── names ────────────────────────────────────────────────────────────────────────────────────────────────────────
export const CONF = /^(?:x25519|x448|ml-kem|dh|ecdh|tls-|dtls|aes-|chacha|xsalsa|rsa-oaep|nacl-box|scrypt|argon2|bcrypt|pbkdf2|hkdf|3des|des|rc4)/;
export const INTEG = /^(?:hmac|sha|md5|blake|git-sha1|sri)/;
/** axisOf(p) → integrity for hashes and MACs, confidentiality for ciphers, key agreement, KEMs and KDFs, identity else */
export const axisOf = (p) => (INTEG.test(p) ? 'integrity' : CONF.test(p) ? 'confidentiality' : 'identity');
export const KEYNAME = /(?<![a-z])(ed25519|ed448|x25519|x448|ml-?kem|ml-?dsa|slh-?dsa|ecdsa|ec|rsa|dsa|p256|p384)(?![a-z])/i;
export const KEYNAMES = table('ed25519:ed25519 ed448:ed448 x25519:x25519 x448:x448 mlkem:ml-kem ml-kem:ml-kem mldsa:ml-dsa ml-dsa:ml-dsa slhdsa:slh-dsa slh-dsa:slh-dsa ecdsa:ecdsa ec:ecdsa rsa:rsa dsa:dsa p256:p-256 p384:p-384');
/** keyIn(s) → the key type a file name or argument shows (id_rsa, signing-ed25519.key, ec.pem), or 'unknown' */
export const keyIn = (s) => KEYNAMES[opt(s, KEYNAME).toLowerCase()] || 'unknown';
export const SSHNAME = /(ed25519|ecdsa|rsa|dsa|dss)/i;
export const SSHNAMES = table('ed25519:ssh-ed25519 ecdsa:ssh-ecdsa rsa:ssh-rsa dsa:dsa dss:dsa');
/** sshKeyIn(s) → the SSH key type a key file name shows (~/.ssh/id_ed25519, ssh_host_rsa_key), or 'unknown' */
export const sshKeyIn = (s) => SSHNAMES[opt(s, SSHNAME).toLowerCase()] || 'unknown';
/** curveOf(name) → the curve id for a curve name (P-256, prime256v1, secp384r1, nistp521, Ed25519…), or '' */
export const curveOf = (name) => CURVES[String(name).toLowerCase()] || '';
/** hashOf(name) → the hash id for sha256, SHA-256, sha3-256, md5…, or '' */
export const hashOf = (name) => HASHES[String(name).toLowerCase()] || '';
/** clean(s) → s as a short name for a via: word characters, dots, colons, plus, @ and dashes only */
export const clean = (s) => String(s).replace(/[^\w.:+@-]/g, '').slice(0, 40);
export const ALGS = table('rsa:rsa rsa-pss:rsa-pss rsassa-pss:rsa-pss dsa:dsa ec:ecdsa ecdsa:ecdsa ed25519:ed25519 eddsa:ed25519 ed448:ed448 x25519:x25519 xdh:x25519 x448:x448 dh:dh dhx:dh ml-dsa:ml-dsa ml-kem:ml-kem slh-dsa:slh-dsa');
/** keyAlg(name) → the key a key-algorithm name makes (RSA, rsa:4096, EC, Ed25519, ML-DSA-65, SLH-DSA-SHA2-128s…), or '' */
export const keyAlg = (g) => ALGS[String(g).toLowerCase().split(':')[0].replace(/^\w*mlkem\d*$/, 'ml-kem').replace(/^(ml-dsa|ml-kem|slh-dsa).*$/, '$1')] || '';
/** curveHit(name, axis, via) → the hit for a curve name, if one is given */
export const curveHit = (c, axis, via) => (c ? [[curveOf(c) || 'unknown', axis, via + ' curve ' + clean(c)]] : []);

// ── openssl ──────────────────────────────────────────────────────────────────────────────────────────────────────
export const CIPHERFLAG = /(?:^|\s)['"]?-(aes-?(?:128|192|256)(?:-\w+)*|aes|des3|des-ede3(?:-\w+)*|des(?:-\w+)?|rc4(?:-\w+)?|chacha20(?:-poly1305)?|camellia-?\d+(?:-\w+)*|aria-?\d+(?:-\w+)*|bf(?:-\w+)?|seed(?:-\w+)?)(?=['"\s]|$)/gi;
export const HFLAG = /(?:^|\s)-(?:(?:digest|md)\s+)?(sha[\w-]*|md[245]|blake2[bs]\d+|ripemd160|rmd160|sm3)(?![\w-])/i;
export const WEAK = /(?:^|\s)-(?:(?:md|digest|sigalg|digestalg)\s+)?(sha1|md5)(?![\w-])/gi;
export const CURVEOPT = /(?:ec_paramgen_curve|group)\s*:\s*([\w-]+)/i;
export const SIGNKEY = /(?:^|\s)-(?:sign|verify|prverify)\s+['"]?([^\s'"]+)/i;
export const TLSPIN = /(?:^|\s)--?(?:tlsv?1(?:[._]?[0-3])?|tls1_[0-3]|tls-max|ssl3|dtls1_2|no_tls1_3|ciphers?|ciphersuites|tls13-ciphers|sigalgs|secure-protocol)(?![\w-])/i;
export const CERTFLAG = /(?:^|\s)--?(?:cert|cacert|capath|CAfile|certificate|ca-certificate|E)(?=[\s=])/;
export const PADS = table('oaep:rsa-oaep pss:rsa-pss pkcs1:rsa-pkcs1 pkcs:rsa-pkcs1 raw:rsa none:rsa x931:rsa');
export const PASSWD = table('1:md5 apr1:md5 aixmd5:md5 5:sha-256 6:sha-512 crypt:des');
/** ciphersIn(a) → every cipher a command names as a flag (-aes-256-cbc, -aes256, -des3, -rc4, -chacha20…) */
export const ciphersIn = (a) => [...a.matchAll(CIPHERFLAG)].map((m) => [cipherOf(m[1]), 'confidentiality', 'cipher ' + m[1].toLowerCase()]);
/** weak(a, via) → SHA-1 and MD5 named as the digest a certificate or signature is made with */
export const weak = (a, via) => [...a.matchAll(WEAK)].map((m) => [hashOf(m[1]), 'identity', via + ' ' + m[1].toLowerCase()]);
/** pbe(a, via) → the ciphers of PKCS#5/#8/#12 password-based encryption options (-keypbe, -certpbe, -v1, -v2) */
export const pbe = (a, via) => [...a.matchAll(/(?:^|\s)-(?:keypbe|certpbe|v1|v2)\s+['"]?([\w-]+)/gi)].map((m) => [cipherOf(m[1].toLowerCase().replace(/^pbe-(?:sha1|md5|md2)-/, '')), 'confidentiality', via + ' ' + m[1].toLowerCase()]);
/** tlsFlags(a, via) → the TLS key exchange a client or server command pins: its groups, or a protocol or cipher pin */
export function tlsFlags(a, via) {
  const g = opt(a, flag('groups|curves|named_curve')), list = g.split(/[:,]/);
  const classic = g ? list.some((x) => /^(?:x25519|x448|p-?\d{3}|prime\d+v\d|secp\d+[rk]1|ffdhe\d+|brainpool\w+)$/i.test(x)) : TLSPIN.test(a);
  return [...(/mlkem|kyber/i.test(g) ? [['tls-pq-hybrid', 'confidentiality', via + ' groups']] : []), ...(classic ? [['tls-classic', 'confidentiality', via]] : []), ...(CERTFLAG.test(a) ? [['x509-classic', 'identity', via + ' certificate']] : [])];
}
/** encKdf(a, ax) → the key derivation of openssl enc: -pbkdf2 or -iter with -md (SHA-256 by default), or a weak -md alone.
 *  ax is its axis: integrity when the cipher is unknown, so the unknown cipher on the same line is not folded into it */
export function encKdf(a, ax) {
  const md = opt(a, flag('md')).toLowerCase();
  return /(?:^|\s)-(?:pbkdf2|iter)\b/i.test(a) ? [[/^sha-?1$/.test(md) ? 'pbkdf2-sha1' : 'pbkdf2-sha256', ax, 'openssl enc pbkdf2 ' + (md || 'sha256')]] : /^(?:md5|sha-?1)$/.test(md) ? [[hashOf(md), ax, 'openssl enc key from ' + md]] : [];
}
/** cert(sub) → a certificate command: issuing, signing, verifying or encrypting with a classic certificate */
export const cert = (sub) => (a) => [['x509-classic', /(?:^|\s)-(?:encrypt|decrypt)\b/i.test(a) ? 'confidentiality' : 'identity', 'openssl ' + sub], ...ciphersIn(a), ...weak(a, 'openssl ' + sub)];
export const KDFS = table('hkdf:hkdf pbkdf2:pbkdf2 scrypt:scrypt argon2i:argon2 argon2d:argon2 argon2id:argon2');
export const OSSL = {
  genrsa: (a) => [['rsa', 'identity', 'openssl genrsa'], ...ciphersIn(a)],
  rsa: (a) => [['rsa', 'identity', 'openssl rsa'], ...ciphersIn(a)],
  ec: (a) => [['ecdsa', 'identity', 'openssl ec'], ...ciphersIn(a)],
  gendsa: (a) => [['dsa', 'identity', 'openssl gendsa'], ...ciphersIn(a)],
  dsa: (a) => [['dsa', 'identity', 'openssl dsa'], ...ciphersIn(a)],
  dh: () => [['dh', 'confidentiality', 'openssl dh']],
  dsaparam: () => [['dsa', 'identity', 'openssl dsaparam']],
  dhparam: () => [['dh', 'confidentiality', 'openssl dhparam']],
  ecparam: (a) => { const c = opt(a, flag('name')); return c ? [['ecdsa', 'identity', 'openssl ecparam'], ...curveHit(c, 'identity', 'openssl ecparam')] : []; },
  genpkey: (a) => { const g = opt(a, flag('algorithm')), k = keyAlg(g) || 'unknown'; return [[k, axisOf(k), 'openssl genpkey ' + clean(g)], ...curveHit(opt(a, CURVEOPT), axisOf(k), 'openssl genpkey'), ...ciphersIn(a)]; },
  req: (a) => { const n = opt(a, flag('newkey')), k = keyAlg(n); return [...(/^(?:ml-dsa|slh-dsa)$/.test(k) ? [] : [['x509-classic', 'identity', 'openssl req']]), ...(k ? [[k, axisOf(k), 'openssl req newkey ' + clean(n)]] : []), ...curveHit(opt(a, CURVEOPT), 'identity', 'openssl req'), ...weak(a, 'openssl req')]; },
  x509: cert('x509'), ca: cert('ca'), verify: cert('verify'), crl: cert('crl'), ocsp: cert('ocsp'), cms: cert('cms'), smime: cert('smime'), ts: cert('ts'),
  pkcs12: (a) => [['x509-classic', 'identity', 'openssl pkcs12'], ...ciphersIn(a), ...(/(?:^|\s)-(?:legacy|descert)\b/i.test(a) ? [['3des', 'confidentiality', 'openssl pkcs12 legacy']] : []), ...pbe(a, 'openssl pkcs12'), ...[...a.matchAll(/(?:^|\s)-macalg\s+['"]?([\w-]+)/gi)].map((m) => [HMACS[m[1].toLowerCase()] || 'unknown', 'integrity', 'openssl pkcs12 mac ' + m[1].toLowerCase()])],
  pkey: (a) => [...[keyIn(opt(a, flag('in')))].filter((k) => k !== 'unknown').map((k) => [k, axisOf(k), 'openssl pkey']), ...ciphersIn(a)],
  pkcs8: (a) => [...pbe(a, 'openssl pkcs8'), ...(/hmacWithSHA1\b/i.test(a) ? [['pbkdf2-sha1', 'confidentiality', 'openssl pkcs8 prf']] : [])],
  enc: (a) => { const c = [...ciphersIn(a), ...(/(?:^|\s)['"]?-['"]?\$/.test(a) ? [['unknown', 'confidentiality', 'openssl enc cipher held in a variable']] : [])]; return c.length ? [...c, ...encKdf(a, c.some((h) => h[0] === 'unknown') ? 'integrity' : 'confidentiality')] : []; },
  dgst: (a) => {
    const n = opt(a, HFLAG).toLowerCase(), h = hashOf(n) || (n ? 'unknown' : 'sha-256'), k = opt(a, SIGNKEY), v = 'openssl dgst ' + (n || 'sha256');
    return /(?:^|\s)-(?:hmac|mac)\b/i.test(a) ? [[HMACS[h] || 'unknown', 'integrity', v + ' hmac']] : k ? [[/rsa_padding_mode:pss/i.test(a) ? 'rsa-pss' : keyIn(k), 'identity', v + ' sign'], [h, 'integrity', v + ' sign']] : [[h, 'integrity', v]];
  },
  s_client: (a) => tlsFlags(a, 'openssl s_client'), s_server: (a) => tlsFlags(a, 'openssl s_server'), s_time: (a) => tlsFlags(a, 'openssl s_time'),
  rsautl: (a) => [[/(?:^|\s)-oaep\b/i.test(a) ? 'rsa-oaep' : /(?:^|\s)-raw\b/i.test(a) ? 'rsa' : 'rsa-pkcs1', /(?:^|\s)-(?:encrypt|decrypt)\b/i.test(a) ? 'confidentiality' : 'identity', 'openssl rsautl']],
  pkeyutl: (a) => { const conf = /(?:^|\s)-(?:encrypt|decrypt|derive|encap|decap)\b/i.test(a), k = PADS[opt(a, /rsa_padding_mode:(\w+)/i).toLowerCase()] || keyIn(opt(a, flag('inkey|peerkey'))); return [[conf ? k.replace(/^ecdsa$/, 'ecdh') : k, conf ? 'confidentiality' : 'identity', 'openssl pkeyutl']]; },
  passwd: (a) => [[PASSWD[opt(a, /(?:^|\s)-(1|5|6|apr1|aixmd5|crypt)(?![\w-])/)] || 'unknown', 'confidentiality', 'openssl passwd']],
  kdf: (a) => { const k = KDFS[opt(a, /\s(HKDF|PBKDF2|SCRYPT|ARGON2\w*|TLS1-PRF|SSKDF|X963KDF|KBKDF)(?![\w-])/i).toLowerCase()], d = hashOf(opt(a, /digest:([\w-]+)/i)); return [[k === 'hkdf' ? (d === 'sha-256' ? 'hkdf-sha256' : 'unknown') : k === 'pbkdf2' ? (d === 'sha1' ? 'pbkdf2-sha1' : 'pbkdf2-sha256') : k || 'unknown', 'confidentiality', 'openssl kdf']]; },
  mac: (a) => (/\bHMAC\b/i.test(a) ? [[HMACS[hashOf(opt(a, /(?:-digest\s+|digest:)([\w-]+)/i))] || 'unknown', 'integrity', 'openssl mac hmac']] : /\bCMAC\b/i.test(a) ? [[cipherOf(opt(a, /(?:-cipher\s+|cipher:)([\w-]+)/i)), 'integrity', 'openssl mac cmac']] : []),
};
/** openssl(sub, a) → what an openssl subcommand and its arguments use; a cipher or digest named as the subcommand too */
export function openssl(sub, a) {
  const s = sub.toLowerCase(), f = Object.hasOwn(OSSL, s) ? OSSL[s] : null;
  return f ? f(a) : /^(?:aes|des|rc4|chacha20|camellia|aria|bf|seed)/.test(s) ? OSSL.enc(' -' + s + ' ' + a) : hashOf(s) ? OSSL.dgst(' -' + s + ' ' + a) : [];
}

// ── the other command-line tools ─────────────────────────────────────────────────────────────────────────────────
export const SSHT = table('rsa:ssh-rsa rsa1:ssh-rsa rsa-sha2-256:ssh-rsa rsa-sha2-512:ssh-rsa dsa:dsa ecdsa:ssh-ecdsa ecdsa-sk:ssh-ecdsa ed25519:ssh-ed25519 ed25519-sk:ssh-ed25519');
export const SUMS = table('sha1sum:sha1 sha224sum:unknown sha256sum:sha-256 sha384sum:sha-384 sha512sum:sha-512 md5sum:md5 b2sum:blake2 b3sum:blake3 md5:md5 sha1:sha1 sha256:sha-256 sha512:sha-512 sha3sum:sha3');
export const SHASUM = table('1:sha1 224:unknown 256:sha-256 384:sha-384 512:sha-512 512224:sha-512 512256:sha-512');
export const FILEHASH = table('sha1:sha1 sha256:sha-256 sha384:sha-384 sha512:sha-512 md5:md5 mactripledes:3des ripemd160:unknown sha3_256:sha3 sha3_384:sha3 sha3_512:sha3');
export const GPGALG = /(?<![\w-])(rsa\d*|dsa\d*|elg\d*|ed25519|ed448|cv25519|cv448|nistp\d{3}|brainpoolp\d+r1|secp256k1|future-default)(?![\w-])/gi;
export const GPGALGS = table('rsa:rsa dsa:dsa elg:dh ed25519:ed25519 ed448:ed448 cv25519:x25519 cv448:x448 nistp256:p-256 nistp384:p-384 nistp521:p-521 secp256k1:secp256k1 future-default:ed25519');
export const GPGCIPH = table('aes256:aes-256 aes192:aes-192 aes128:aes-128 aes:aes-128 3des:3des tripledes:3des idea:unknown cast5:unknown blowfish:unknown twofish:unknown camellia128:unknown camellia192:unknown camellia256:unknown');
export const GPGGEN = / --(?:gen-key|generate-key|full-gen-key|full-generate-key|quick-gen-key|quick-generate-key|quick-add-key|default-new-key-algo) /;
export const GPGID = / (?:-s|-b|--sign|--detach-sign|--detach-sig|--clearsign|--clear-sign|--verify|--verify-files|--sign-key|--lsign-key|--quick-sign-key|--import|--recv-keys?|--receive-keys|--fetch-keys|--dearmor|--edit-key|--gen-key|--generate-key|--full-gen-key|--full-generate-key|--quick-gen-key|--quick-generate-key|--quick-add-key) /;
export const GPGENC = / (?:-e|-d|-r|--encrypt|--decrypt|--recipient|--hidden-recipient|--encrypt-files|--decrypt-files) /;
export const MKPASSWD = table('sha-512:sha-512 sha512crypt:sha-512 sha512:sha-512 sha-256:sha-256 sha256crypt:sha-256 sha256:sha-256 md5:md5 md5crypt:md5 sunmd5:md5 bcrypt:bcrypt bcrypt-a:bcrypt yescrypt:scrypt gost-yescrypt:scrypt gost_yescrypt:scrypt scrypt:scrypt des:des descrypt:des bsdicrypt:des bigcrypt:des blowfish:bcrypt');
/** crypt(x, via) → the password hash a crypt method names (SHA512, yescrypt, md5, blowfish…), as a hit */
export const crypt = (x, via) => [[MKPASSWD[String(x).toLowerCase()] || 'unknown', 'confidentiality', via + ' ' + clean(x).toLowerCase()]];
export const SECKEY = table('des:des desede:3des tripledes:3des rc4:rc4 arcfour:rc4 hmacsha1:hmac-sha1 hmacsha256:hmac-sha256 hmacsha384:hmac-sha384 hmacsha512:hmac-sha512 hmacmd5:hmac-md5');
export const WINVPN = table('des:des des3:3des aes128:aes-128 aes192:aes-192 aes256:aes-256 gcmaes128:aes-128 gcmaes192:aes-192 gcmaes256:aes-256 md5:hmac-md5 md596:hmac-md5 sha1:hmac-sha1 sha196:hmac-sha1 sha256:hmac-sha256 sha256128:hmac-sha256 sha384:hmac-sha384 group1:dh group2:dh group14:dh group24:dh pfs1:dh pfs2:dh pfs2048:dh pfs24:dh pfsmm:dh ecp256:p-256 ecp384:p-384');
export const VAULT = table('aes128-gcm96:aes-128 aes256-gcm96:aes-256 chacha20-poly1305:chacha20-poly1305 ed25519:ed25519 ecdsa-p256:p-256 ecdsa-p384:p-384 ecdsa-p521:p-521 rsa-2048:rsa rsa-3072:rsa rsa-4096:rsa rsa:rsa ec:ecdsa ml-dsa:ml-dsa slh-dsa:slh-dsa');
export const DNSALG = table('rsasha1:rsa:sha1 nsec3rsasha1:rsa:sha1 rsamd5:rsa:md5 rsasha256:rsa rsasha512:rsa ecdsap256sha256:p-256 ecdsap384sha384:p-384 ed25519:ed25519 ed448:ed448 dsa:dsa:sha1 nsec3dsa:dsa:sha1 1:rsa:md5 3:dsa:sha1 5:rsa:sha1 6:dsa:sha1 7:rsa:sha1 8:rsa 10:rsa 13:p-256 14:p-384 15:ed25519 16:ed448 hmac-md5:hmac-md5 hmac-sha1:hmac-sha1 hmac-sha256:hmac-sha256 hmac-sha384:hmac-sha384 hmac-sha512:hmac-sha512');
export const KMS = [[/^rs\d/, 'rsa-pkcs1'], [/^ps\d/, 'rsa-pss'], [/^es256k/, 'secp256k1'], [/^es\d/, 'ecdsa'], [/^oct/, 'aes-unknown'], [/pss/, 'rsa-pss'], [/pkcs1/, 'rsa-pkcs1'], [/oaep/, 'rsa-oaep'], [/ml.?dsa/, 'ml-dsa'], [/slh.?dsa/, 'slh-dsa'], [/ml.?kem/, 'ml-kem'], [/secp256k1|p.?256k/, 'secp256k1'], [/p.?256|prime256v1/, 'p-256'], [/p.?384/, 'p-384'], [/p.?521/, 'p-521'], [/rsa/, 'rsa'], [/ecdsa|^ec/, 'ecdsa'], [/hmac.?(?:sha.?)?256/, 'hmac-sha256'], [/hmac.?(?:sha.?)?384/, 'hmac-sha384'], [/hmac.?(?:sha.?)?512/, 'hmac-sha512'], [/symmetric|aes.?256|a256/, 'aes-256'], [/aes.?128|a128/, 'aes-128']];
/** kmsName(x) → the primitive a cloud key spec or algorithm names (RSA_2048, ECC_NIST_P256, RSASSA_PSS_SHA_256, ec-sign-p256-sha256…) */
export const kmsName = (x) => (KMS.find(([re]) => re.test(String(x).toLowerCase())) || [null, 'unknown'])[1];
/** dnsAlg(x) → the DNSSEC or TSIG algorithm hits for a name or number */
export const dnsAlg = (x, via) => [].concat(DNSALG[String(x).toLowerCase()] || 'unknown').map((p) => [p, axisOf(p), via + ' ' + clean(x).toLowerCase()]);
/** noArgs(a, c) → the command has nothing to work on: no argument and nothing piped in, or only --version or --help */
export const noArgs = (a, c) => (/^\s*--?(?:version|help)\b/.test(a) ? true : c === 'pipe' ? false : /^\s*$/.test(a));
export const WG = (via) => [['x25519', 'confidentiality', via], ['chacha20-poly1305', 'confidentiality', via], ['blake2', 'integrity', via]];
export const P256 = (via) => [['ecdsa', 'identity', via], ['p-256', 'identity', via]];
/** signer(a, via) → a code or package signing tool: a classic certificate, and the digest and key it names */
export const signer = (a, via) => [['x509-classic', 'identity', via], ...weak(a.replace(/(?:^|\s)\/fd\s+/gi, ' -md '), via), ...[...a.matchAll(/(?:^|\s)-sigalg\s+['"]?\w+?with(rsa|ecdsa|dsa)\b/gi)].map((m) => [ALGS[m[1].toLowerCase()], 'identity', via + ' ' + m[1].toLowerCase()])];
/** keytool(a) → what a Java keytool command makes or loads */
export function keytool(a) {
  const alg = opt(a, flag('keyalg')), size = opt(a, flag('keysize')), k = keyAlg(alg) || 'unknown', sig = opt(a, flag('sigalg'));
  const sigs = [...weak(sig ? ' -md ' + sig.replace(/with.*$/i, '') : '', 'keytool sigalg'), ...(/rsassa-pss/i.test(sig) ? [['rsa-pss', 'identity', 'keytool sigalg rsassa-pss']] : [])];
  if (/(?:^|\s)-genseckey\b/i.test(a)) { const s = /^aes$/i.test(alg) ? aesOf(size) : SECKEY[alg.toLowerCase()] || 'unknown'; return [[s, axisOf(s), 'keytool secret key ' + clean(alg).toLowerCase()]]; }
  if (/(?:^|\s)-gen(?:keypair|key)\b/i.test(a)) return [['x509-classic', 'identity', 'keytool genkeypair'], [k, axisOf(k), 'keytool keyalg ' + clean(alg).toLowerCase()], ...(k === 'ecdsa' ? curveHit(opt(a, flag('groupname')) || (size ? 'p-' + size : ''), 'identity', 'keytool') : []), ...sigs];
  return /(?:^|\s)-(?:certreq|gencert|importcert|import|selfcert|exportcert|export|printcert|importkeystore)\b/i.test(a) ? [['x509-classic', 'identity', 'keytool certificate'], ...sigs] : [];
}
/** gpg(a) → what a gpg command signs, verifies, imports, encrypts or makes */
export function gpg(a) {
  const f = ' ' + [...a.matchAll(/(?:^|\s)(--?[\w-]+)/g)].map((m) => (/^--/.test(m[1]) ? m[1] : m[1].slice(1).replace(/\w/g, ' -$&'))).join(' ') + ' ';
  const ci = opt(a, flag('cipher-algo|s2k-cipher-algo')).toLowerCase(), dg = opt(a, flag('digest-algo|s2k-digest-algo|cert-digest-algo|personal-digest-preferences'));
  return [...(GPGID.test(f) ? [['pgp', 'identity', 'gpg sign, verify or key']] : []), ...(GPGENC.test(f) ? [['pgp', 'confidentiality', 'gpg encrypt']] : []),
    ...(GPGGEN.test(f) ? [...a.matchAll(GPGALG)].map((m) => { const p = GPGALGS[m[1].toLowerCase().replace(/^(rsa|dsa|elg)\d*$/, '$1')] || 'ecdsa'; return [p, axisOf(p), 'gpg key ' + m[1].toLowerCase()]; }) : []),
    ...(/ (?:-c|--symmetric) /.test(f) ? [[GPGCIPH[ci] || 'aes-unknown', 'confidentiality', 'gpg symmetric ' + (ci || 'default cipher')]] : ci ? [[GPGCIPH[ci] || 'unknown', 'confidentiality', 'gpg cipher ' + ci]] : []),
    ...(dg ? [[hashOf(dg) || 'unknown', 'identity', 'gpg digest ' + clean(dg).toLowerCase()]] : [])];
}
/** cloud(name, a) → a cloud key service command: the key spec or algorithm each flag names, the default where none is */
export function cloud(name, a) {
  const m = /^\s+(kms|acm|acm-pca|keyvault)\s+([\w-]+)(?:\s+([\w-]+))?/.exec(a);
  if (!m || /^(?:list|describe|get|tag|untag|schedule|cancel|enable|disable|put|update|delete|create-alias|create-grant|retire|revoke)/.test(m[2])) return [];
  const vals = [...a.matchAll(/(?:^|\s)--(?:key-spec|customer-master-key-spec|key-pair-spec|signing-algorithm|encryption-algorithm|mac-algorithm|key-algorithm|default-algorithm|algorithm|kty|curve)(?:\s+|=)['"]?([\w-]+)/gi)].map((x) => x[1]);
  const certs = /^(?:acm|acm-pca)$/.test(m[1]) ? true : m[2] === 'certificate', ps = vals.length ? vals.map(kmsName) : [certs ? 'rsa' : 'aes-256'];
  const conf = /encrypt|decrypt|agreement|data-key/i.test(a);
  return [...(certs ? [['x509-classic', 'identity', name + ' ' + m[1] + ' certificate']] : []), ...ps.map((p) => [p, INTEG.test(p) ? 'integrity' : conf ? 'confidentiality' : axisOf(p), name + ' ' + m[1] + ' ' + m[2]])];
}
/** ipsecTokens(v, via) → the algorithms of a strongSwan or libreswan proposal string (aes256gcm16-prfsha384-ecp384, …) */
export function ipsecTokens(v, via) {
  return v.toLowerCase().split(/[-,;!+\s]+/).flatMap((x) => {
    const aes = /^aes(?:_?(?:gcm|ccm|ctr|cbc)\w*?)?_?(128|192|256)?(?:gcm|ccm)?\d*$/.exec(x), p = IPSEC[x.replace(/^(?:prf|ke\d_)/, '')] || '';
    return aes ? [[aes[1] ? aesOf(aes[1]) : 'aes-128', 'confidentiality', via + ' ' + x]] : p ? [].concat(p).map((q) => [q, INTEG.test(q) ? 'integrity' : 'confidentiality', via + ' ' + x]) : [];
  });
}
export const IPSEC = table('3des:3des des:des chacha20poly1305:chacha20-poly1305 sha1:hmac-sha1 sha:hmac-sha1 md5:hmac-md5 sha256:hmac-sha256 sha2_256:hmac-sha256 sha256_96:hmac-sha256 sha384:hmac-sha384 sha2_384:hmac-sha384 sha512:hmac-sha512 sha2_512:hmac-sha512 sha2:hmac-sha256 modp768:dh modp1024:dh modp1536:dh modp2048:dh modp3072:dh modp4096:dh modp6144:dh modp8192:dh modp2048s256:dh modp1024s160:dh dh2:dh dh5:dh dh14:dh dh15:dh dh16:dh dh19:ecdh:p-256 dh20:ecdh:p-384 dh21:ecdh:p-521 dh31:x25519 ecp192:ecdh ecp224:ecdh ecp256:ecdh:p-256 ecp384:ecdh:p-384 ecp521:ecdh:p-521 ecp256bp:ecdh ecp384bp:ecdh curve25519:x25519 x25519:x25519 curve448:x448 x448:x448 mlkem512:ml-kem mlkem768:ml-kem mlkem1024:ml-kem');
/** TOOLS: tool name (lower case, letters and digits only) → (arguments, 'cmd' | 'pipe', name) → hits */
export const TOOLS = {
  openssl: (a) => { const m = /^\s+([a-z][\w-]*)([^]*)$/i.exec(a); return m ? openssl(m[1], m[2]) : []; },
  sshkeygen: (a) => {
    if (/(?:^|\s)-[RFHkQL]\b/.test(a)) return [];
    if (/(?:^|\s)-A\b/.test(a)) return ['ssh-rsa', 'ssh-ecdsa', 'ssh-ed25519'].map((k) => [k, 'identity', 'ssh-keygen all host keys']);
    const t = opt(a, /(?:^|\s)-t\s*['"]?([\w@.-]+)/).toLowerCase(), k = t ? SSHT[t] || 'unknown' : sshKeyIn(opt(a, /(?:^|\s)-[a-zA-Z]*[fs]\s+['"]?([^\s'"]+)/)), b = opt(a, /(?:^|\s)-b\s*(256|384|521)\b/);
    return [[k, 'identity', 'ssh-keygen ' + (clean(t) || 'key file')], ...(/^ecdsa/.test(t) ? [['p-' + (b || '256'), 'identity', 'ssh-keygen ecdsa curve']] : []), ...(/(?:^|\s)-E\s*['"]?md5\b/i.test(a) ? [['md5', 'integrity', 'ssh-keygen fingerprint md5']] : [])];
  },
  sshkeyscan: (a) => { const t = opt(a, /(?:^|\s)-t\s*['"]?([\w,@.-]+)/); return (t ? t.split(',') : ['rsa', 'ecdsa', 'ed25519']).map((x) => [SSHT[x.toLowerCase()] || 'unknown', 'identity', 'ssh-keyscan ' + clean(x)]); },
  ssh: (a, c, n) => [...a.matchAll(/(?:^|\s)-([cmi])\s*['"]?([^\s'"]+)/g)].flatMap((m) => sshConf({ c: 'Ciphers', m: 'MACs', i: 'IdentityFile' }[m[1]], m[2])).concat(n === 'ssh' ? inside(a) : []),
  sshadd: (a) => [[sshKeyIn(a), 'identity', 'ssh-add key']].filter((h) => h[0] !== 'unknown'),
  gpg, gpgv: (a, c) => (noArgs(a, c) ? [] : [['pgp', 'identity', 'gpgv verify']]),
  sum: (a, c, n) => (noArgs(a, c) ? [] : [[SUMS[n], 'integrity', n]]),
  shasum: (a, c) => (noArgs(a, c) ? [] : [[SHASUM[opt(a, /(?:^|\s)(?:-a|--algorithm)[\s=]*(\d+)/)] || (/(?:^|\s)(?:-a|--algorithm)\b/.test(a) ? 'unknown' : 'sha1'), 'integrity', 'shasum']]),
  cksum: (a) => { const x = opt(a, /(?:^|\s)(?:-a|--algorithm)[\s=]*['"]?([\w-]+)/).toLowerCase(), h = hashOf(x) || (/^blake2/.test(x) ? 'blake2' : ''); return h ? [[h, 'integrity', 'cksum ' + x]] : []; },
  getfilehash: (a) => { const x = opt(a, /(?:^|\s)-A(?:lg(?:orithm)?)?(?:\s+|:)['"]?([\w$]+)/i).toLowerCase(); return [[x ? FILEHASH[x] || 'unknown' : 'sha-256', 'integrity', 'Get-FileHash ' + (clean(x) || 'sha256')]]; },
  certutil: (a) => { const h = /(?:^|\s)-hashfile\s+(?:"[^"]*"|'[^']*'|\S+)(?:\s+(\w+))?/i.exec(a); return h ? [[hashOf(h[1] || 'sha1') || 'unknown', 'integrity', 'certutil hashfile ' + (h[1] || 'sha1').toLowerCase()]] : /(?:^|\s)-(?:addstore|importpfx|installcert|verifystore|verify|repairstore)\b/i.test(a) ? [['x509-classic', 'identity', 'certutil certificate']] : []; },
  minisign: (a, c) => (noArgs(a, c) ? [] : [['ed25519', 'identity', 'minisign']]),
  signify: (a, c) => (noArgs(a, c) ? [] : [['ed25519', 'identity', 'signify']]),
  age: (a) => {
    const p = /(?:^|\s)(?:-p|--passphrase)(?![\w-])/.test(a), ks = [...a.matchAll(/(?:^|\s)(?:-r|--recipient)(?:\s+|=)['"]?([\w-]+)/g)].map((m) => (/^age1pq/i.test(m[1]) ? 'ml-kem' : /^ssh-rsa/i.test(m[1]) ? 'rsa-oaep' : 'x25519'));
    const k = ks.length ? ks : /(?:^|\s)(?:-[RiEde]|--recipients-file|--identity|--decrypt|--encrypt)(?![\w-])/.test(a) ? ['x25519'] : [];
    return p || k.length ? [...(p ? [['scrypt', 'confidentiality', 'age passphrase']] : []), ...k.map((x) => [x, 'confidentiality', 'age recipient']), ['chacha20-poly1305', 'confidentiality', 'age payload']] : [];
  },
  agekeygen: (a) => [[/(?:^|\s)-pq\b/.test(a) ? 'ml-kem' : 'x25519', 'confidentiality', 'age-keygen']],
  // signing with no --key is keyless: Fulcio issues a short-lived classic X.509 certificate for the signature
  cosign: (a) => (/^\s+(?:sign|verify|sign-blob|verify-blob|attest|attest-blob|verify-attestation|verify-blob-attestation|generate-key-pair|import-key-pair)\b/.test(a) ? [...P256('cosign'), ...(/^\s+(?:sign|sign-blob|attest|attest-blob)\b/.test(a) && !/\s--key\b/.test(a) ? [['x509-classic', 'identity', 'cosign keyless certificate']] : [])] : []),
  notation: (a) => (/^\s+(?:sign|verify|cert|key)\b/.test(a) ? [['x509-classic', 'identity', 'notation']] : []),
  docker: (a) => (/^\s+trust\s+(?:sign|key|signer)\b/.test(a) ? P256('docker trust') : /^\s+(?:compose\s+|container\s+)?(?:run|exec)\b/.test(a) ? inside(a) : []),
  certbot: (a, c) => (noArgs(a, c) || /^\s+(?:certificates|plugins|delete|unregister|register|show_account)\b/.test(a) ? [] : [['x509-classic', 'identity', 'certbot certificate'], ...(/--key-type[\s=]+['"]?rsa\b|--rsa-key-size/.test(a) ? [['rsa', 'identity', 'certbot rsa key']] : [['ecdsa', 'identity', 'certbot ecdsa key'], ...curveHit(opt(a, flag('elliptic-curve')) || 'secp256r1', 'identity', 'certbot')])]),
  acme: (a) => { const k = opt(a, flag('keylength|key-type|k')) || 'ec256', ec = /^ec-?(256|384|521)/i.exec(k); return /(?:^|\s)(?:--issue|--renew|--signcsr|run|renew)\b/.test(a) ? [['x509-classic', 'identity', 'ACME certificate'], ...(ec ? [['ecdsa', 'identity', 'ACME ec key'], ['p-' + ec[1], 'identity', 'ACME ec key']] : [['rsa', 'identity', 'ACME rsa key']])] : []; },
  mkcert: (a, c) => (noArgs(a, c) || /^\s+-(?:CAROOT|uninstall)\b/.test(a) ? [] : [['x509-classic', 'identity', 'mkcert'], ...(/(?:^|\s)-ecdsa\b/.test(a) ? P256('mkcert ecdsa') : [['rsa', 'identity', 'mkcert rsa']])]),
  step: (a) => {
    const m = /^\s+(certificate|ca|crypto|ssh)\s+([\w-]+)/.exec(a);
    if (!m) return [];
    const kty = opt(a, flag('kty')).toUpperCase(), crv = opt(a, flag('curve|crv'));
    const key = kty === 'RSA' ? [['rsa', 'identity', 'step rsa key']] : kty === 'OKP' ? [[keyAlg(crv) || 'ed25519', 'identity', 'step okp key']] : [['ecdsa', 'identity', 'step ec key'], ...curveHit(crv || 'P-256', 'identity', 'step')];
    return [...(/^(?:certificate|ca)$/.test(m[1]) ? [['x509-classic', 'identity', 'step ' + m[1] + ' ' + m[2]]] : []), ...(/^(?:create|keypair|init|certificate|sign|jwk|key|renew)$/.test(m[2]) ? key : [])];
  },
  keytool,
  signer: (a, c, n) => (noArgs(a, c) ? [] : signer(a, n)),
  htpasswd: (a) => { const f = [...a.matchAll(/(?:^|\s)-([a-zA-Z0-9]+)(?=\s|$)/g)].map((m) => m[1]).join(''); return [[/B/.test(f) ? 'bcrypt' : /s/.test(f) ? 'sha1' : /d/.test(f) ? 'des' : /2/.test(f) ? 'sha-256' : /5/.test(f) ? 'sha-512' : /p/.test(f) ? '' : 'md5', 'confidentiality', 'htpasswd']].filter((h) => h[0]); },
  mkpasswd: (a) => { const x = opt(a, /(?:^|\s)(?:-m|--method)(?:\s+|=)['"]?([\w-]+)/).toLowerCase(); return [[MKPASSWD[x] || 'unknown', 'confidentiality', 'mkpasswd ' + (clean(x) || 'default')]]; },
  wg: (a) => (/^\s+(?:genkey|pubkey|set|setconf|addconf|syncconf)\b/.test(a) ? [['x25519', 'confidentiality', 'wg key']] : []),
  wgquick: (a) => (/^\s+(?:up|down|save|strip)\b/.test(a) ? WG('wg-quick') : []),
  curl: (a, c, n) => [...tlsFlags(a, n), ...(/--pinnedpubkey[\s=]+['"]?sha256\/\//.test(a) ? [['sha-256', 'integrity', n + ' pinned public key']] : [])],
  cloud: (a, c, n) => cloud(n, a),
  gcloud: (a) => (/^\s+kms\s+keys\s+(?:create|versions\s+create)\b/.test(a) ? [...a.matchAll(/--(?:default-algorithm|algorithm)[\s=]+['"]?([\w-]+)/g)].map((m) => kmsName(m[1])).concat(/--purpose[\s=]+['"]?encryption\b/.test(a) ? ['aes-256'] : []).map((p) => [p, axisOf(p), 'gcloud kms key']) : []),
  git: (a) => {
    const s = opt(a, /^\s+(?:-c\s+\S+\s+)*([\w-]+)/), sign = s === 'tag' ? /(?:^|\s)(?:-s|-u|--sign|--local-user)(?![\w-])/ : /(?:^|\s)(?:-S\w*|--gpg-sign)(?![\w-])/;
    const fmt = opt(a, /\bgpg\.format\s+['"]?(\w+)/), sk = opt(a, /\buser\.signingkey\s+['"]?(\S*(?:ed25519|ecdsa|rsa|dsa)\S*)/i);
    return [...(/^verify-(?:commit|tag)$/.test(s) || sign.test(a) || /\b(?:commit|tag|push)\.gpg[Ss]ign\s+['"]?true\b/.test(a) ? [['pgp', 'identity', 'git signature']] : []),
      ...(fmt ? [[fmt === 'ssh' ? 'unknown' : fmt === 'x509' ? 'x509-classic' : 'pgp', 'identity', 'git gpg.format ' + clean(fmt)]] : []),
      ...(sk ? [[sshKeyIn(sk), 'identity', 'git ssh signing key']] : []),
      ...(/^(?:checkout|reset|switch|fetch|merge|cherry-pick|revert|pull|worktree)$/.test(s) && /(?:^|\s)[0-9a-f]{40}(?![\w-])/.test(a) ? [['git-sha1', 'integrity', 'git ' + s + ' by commit id']] : []),
      ...(/--object-format[\s=]+sha256\b/.test(a) ? [['sha-256', 'integrity', 'git sha256 object format']] : [])];
  },
  pgpkey: (a, c, n) => (/(?:^|\s)(?:add|adv|--import|-K\w*|--checksig)\b/.test(a) ? [['pgp', 'identity', n + ' signing key']] : []),
  chpasswd: (a) => { const x = opt(a, /(?:^|\s)(?:-c|--crypt-method)(?:\s+|=)['"]?(\w+)/); return x ? crypt(x, 'chpasswd') : []; },
  updatecryptopolicies: (a) => { const x = opt(a, /--set(?:\s+|=)['"]?([\w:-]+)/).toUpperCase(), v = 'crypto policy ' + clean(x).toLowerCase(); return x ? [...(/^LEGACY/.test(x) ? [['sha1', 'identity', v]] : []), ['tls-classic', 'confidentiality', v], ...(/PQ/.test(x) ? [['tls-pq-hybrid', 'confidentiality', v]] : [])] : []; },
  ansiblevault: (a) => (/^\s+(?:encrypt|encrypt_string|create|rekey|edit|decrypt|view)\b/.test(a) ? [['aes-256', 'confidentiality', 'ansible-vault AES256'], ['hmac-sha256', 'integrity', 'ansible-vault'], ['pbkdf2-sha256', 'confidentiality', 'ansible-vault key derivation']] : []),
  cryptsetup: (a) => {
    if (!/\b(?:luksFormat|reencrypt)\b/.test(a)) return [];
    const c = opt(a, flag('cipher|c')) || 'aes-xts-plain64', ks = opt(a, flag('key-size|s')), pb = opt(a, flag('pbkdf')), h = opt(a, flag('hash|h'));
    const bits = /xts/i.test(c) ? String((Number(ks) || 512) / 2) : ks || '256', kdf = /^argon/i.test(pb) ? 'argon2' : pb || /--type[\s=]+luks1\b/.test(a) ? (/^sha-?1$/i.test(h) ? 'pbkdf2-sha1' : 'pbkdf2-sha256') : 'argon2';
    return [[/^aes/i.test(c) ? aesOf(bits) : 'unknown', 'confidentiality', 'cryptsetup ' + clean(c)], [kdf, 'confidentiality', 'cryptsetup key derivation']];
  },
  vault: (a) => {
    const tr = /\btransit\/keys\//.test(a), pki = /\bpki[\w-]*\/(?:root|intermediate|issue|sign|roles)\b/.test(a), ty = opt(a, /\b(?:type|key_type)=['"]?([\w-]+)/).toLowerCase(), bits = opt(a, /\bkey_bits=['"]?(\d+)/);
    const k = VAULT[ty || (tr ? 'aes256-gcm96' : 'rsa')] || 'unknown', p = k === 'ecdsa' ? curveOf('p-' + (bits || '256')) || 'ecdsa' : k;
    return [...(pki ? [['x509-classic', 'identity', 'vault pki']] : []), ...(tr || pki ? [[p, axisOf(p), 'vault key ' + (clean(ty) || 'default')]] : [])];
  },
  kubectl: (a) => (/^\s+create\s+secret\s+tls\b/.test(a) ? [['x509-classic', 'identity', 'kubectl tls secret']] : /^\s+(?:exec|run|debug)\b/.test(a) ? inside(a.slice(Math.max(0, a.search(/\s--\s/)))) : []),
  kubeadm: (a) => (/^\s+(?:init|certs\s+(?:renew|generate-csr))\b/.test(a) ? [['x509-classic', 'identity', 'kubeadm certificates']] : []),
  dnskey: (a, c, n) => { const x = opt(a, /(?:^|\s)-a\s*['"]?([\w-]+)/); return x ? dnsAlg(x, n) : /tsig|ddns/.test(n) ? dnsAlg('hmac-sha256', n) : []; },
  sops: (a) => (/(?:^|\s)(?:-e|-d|-i|-r|--encrypt|--decrypt|--in-place|--rotate|edit|encrypt|decrypt|updatekeys|rotate)(?![\w-])/.test(a) ? [['aes-256', 'confidentiality', 'sops data key'], ...(/--age\b/.test(a) ? [['x25519', 'confidentiality', 'sops age recipient']] : []), ...(/--pgp\b/.test(a) ? [['pgp', 'confidentiality', 'sops pgp recipient']] : [])] : []),
  newselfsignedcertificate: (a) => { const k = opt(a, flag('KeyAlgorithm')), e = /^ECDSA_nistP(\d{3})$/i.exec(k); return [['x509-classic', 'identity', 'New-SelfSignedCertificate'], ...(e ? [['ecdsa', 'identity', 'New-SelfSignedCertificate ecdsa'], ['p-' + e[1], 'identity', 'New-SelfSignedCertificate ecdsa']] : [[/^ECDH/i.test(k) ? 'ecdh' : 'rsa', 'identity', 'New-SelfSignedCertificate key']]), ...weak(' -md ' + opt(a, flag('HashAlgorithm')), 'New-SelfSignedCertificate')]; },
  pscert: (a, c, n) => [['x509-classic', /cms/i.test(n) ? 'confidentiality' : 'identity', n], ...weak(' -md ' + opt(a, flag('HashAlgorithm')), n), ...(/TripleDES/i.test(opt(a, flag('CryptoAlgorithmOption'))) ? [['3des', 'confidentiality', n + ' TripleDES']] : [])],
  winvpn: (a, c, n) => [...a.matchAll(/(?:^|\s)-(?:EncryptionMethod|IntegrityCheckMethod|DHGroup|PfsGroup|CipherTransformConstants|AuthenticationTransformConstants)\s+['"]?(\w+)/gi)].flatMap((m) => { const p = WINVPN[m[1].toLowerCase()]; return p ? [[p, INTEG.test(p) ? 'integrity' : 'confidentiality', n + ' ' + m[1]], ...(/^p-/.test(p) ? [['ecdh', 'confidentiality', n + ' ' + m[1]]] : [])] : []; }),
  wintls: (a, c, n) => [[/mlkem/i.test(a) ? 'tls-pq-hybrid' : 'tls-classic', 'confidentiality', n]],
  adkrb: (a, c, n) => krb(opt(a, /-KerberosEncryptionType[\s:]+['"]?([\w ,]+)/i).split(/[\s,]+/).map((x) => ADKRB[x.toLowerCase()] || '').join(' ') + ' ' + encBits(opt(a, /msDS-SupportedEncryptionTypes['"]?\s*=\s*(0x[0-9a-f]+|\d+)/i)), n),
  openvpn: (a) => [...a.matchAll(/(?:^|\s)--(cipher|data-ciphers|ncp-ciphers|data-ciphers-fallback|auth|tls-cipher|tls-ciphersuites|tls-version-min|tls-version-max|tls-groups|ecdh-curve|dh|tls-crypt|tls-crypt-v2|tls-auth|secret|ca|cert|key|pkcs12)\s+['"]?([^\s'"]+)/g)].flatMap((m) => OVPN[OVPNKEY[m[1]]](m[2], a)),
};

// ── configuration: SSH, OpenVPN, WireGuard, IPsec, Kerberos, package signing, content pins ───────────────────────
export const SSHALG = table('curve25519-sha256:x25519 curve448-sha512:x448 ecdh-sha2-nistp256:ecdh:p-256 ecdh-sha2-nistp384:ecdh:p-384 ecdh-sha2-nistp521:ecdh:p-521 diffie-hellman-group1-sha1:dh:sha1 diffie-hellman-group14-sha1:dh:sha1 diffie-hellman-group14-sha256:dh diffie-hellman-group15-sha512:dh diffie-hellman-group16-sha512:dh diffie-hellman-group17-sha512:dh diffie-hellman-group18-sha512:dh diffie-hellman-group-exchange-sha1:dh:sha1 diffie-hellman-group-exchange-sha256:dh sntrup761x25519-sha512:ml-kem mlkem768x25519-sha256:ml-kem mlkem768nistp256-sha256:ml-kem mlkem1024nistp384-sha384:ml-kem aes128-ctr:aes-128 aes192-ctr:aes-192 aes256-ctr:aes-256 aes128-gcm:aes-128 aes256-gcm:aes-256 aes128-cbc:aes-128 aes192-cbc:aes-192 aes256-cbc:aes-256 rijndael-cbc:aes-256 chacha20-poly1305:chacha20-poly1305 3des-cbc:3des des-cbc:des arcfour:rc4 arcfour128:rc4 arcfour256:rc4 blowfish-cbc:unknown cast128-cbc:unknown hmac-sha2-256:hmac-sha256 hmac-sha2-512:hmac-sha512 hmac-sha1:hmac-sha1 hmac-sha1-96:hmac-sha1 hmac-md5:hmac-md5 hmac-md5-96:hmac-md5 umac-64:unknown umac-128:unknown hmac-ripemd160:unknown ssh-ed25519:ssh-ed25519 ssh-ed448:unknown rsa-sha2-256:ssh-rsa rsa-sha2-512:ssh-rsa ssh-rsa:ssh-rsa ecdsa-sha2-nistp256:ssh-ecdsa ecdsa-sha2-nistp384:ssh-ecdsa ecdsa-sha2-nistp521:ssh-ecdsa ssh-dss:dsa');
/** sshTok(x) → an SSH algorithm name without its @domain, -etm, -cert-v01 and sk- decorations */
export const sshTok = (x) => String(x).toLowerCase().replace(/@.*$/, '').replace(/-etm$/, '').replace(/-cert-v01$/, '').replace(/^sk-/, '');
/** sshConf(name, value) → what an SSH configuration keyword and its value use (an option, a -o, an -c, -m or -i flag) */
export function sshConf(name, v) {
  const n = String(name).toLowerCase(), via = 'ssh ' + n;
  if (/^(?:hostkey|identityfile|hostcertificate|certificatefile)$/.test(n)) return [[sshKeyIn(v), 'identity', via]];
  if (n === 'fingerprinthash') return [[hashOf(v) || 'unknown', 'integrity', via]];
  const ax = /kex|ciphers/.test(n) ? 'confidentiality' : /^macs$/.test(n) ? 'integrity' : 'identity';
  return /^-/.test(v) ? [] : v.replace(/^[+^]/, '').split(',').flatMap((x) => [].concat(SSHALG[sshTok(x)] || []).map((p) => [p, ax, via + ' ' + clean(x).toLowerCase()]));
}
/** sshCtx(t, i) → an SSH keyword at i configures SSH: at the start of a line, after -o, or written by echo or an Ansible line */
export const sshCtx = (t, i) => { const pre = before(t, i); return /^\s*(?:-\s+)?['"]?$|-o\s*['"]?$/.test(pre) ? true : /\b(?:echo|printf|line|regexp|value|content)\b/i.test(pre) && /ssh/i.test(t.slice(Math.max(0, i - 400), i + 400)); };
export const OVPNMARK = /^[ \t]*(?:client|tls-client|tls-server|persist-key|persist-tun|dev[ \t]+t(?:un|ap)\w*|remote[ \t]+[\w.:-]+(?:[ \t]+\d+)?(?:[ \t]+(?:udp|tcp)\w*)?|proto[ \t]+(?:udp|tcp)\w*|<ca>)[ \t]*$/m;
/** ovpn(t, i, path) → the file is an OpenVPN configuration (.ovpn, or OpenVPN directives near i) */
export const ovpn = (t, i, path) => /\.ovpn$/i.test(String(path)) || OVPNMARK.test(t.slice(Math.max(0, i - 20000), i + 2000));
export const OVPNKEY = table('cipher:cipher data-ciphers:cipher ncp-ciphers:cipher data-ciphers-fallback:cipher auth:auth tls-cipher:tls tls-ciphersuites:tls tls-version-min:tls tls-version-max:tls tls-groups:groups ecdh-curve:ecdh dh:dh tls-crypt:crypt tls-crypt-v2:crypt tls-auth:tlsauth ca:cert cert:cert pkcs12:cert key:key secret:key');
export const OVPN = {
  cipher: (v) => v.split(':').filter((x) => !/^none$/i.test(x)).map((x) => [cipherOf(x), 'confidentiality', 'openvpn cipher ' + clean(x).toLowerCase()]),
  auth: (v) => (/^none$/i.test(v) ? [] : [[HMACS[v.toLowerCase()] || 'unknown', 'integrity', 'openvpn auth ' + clean(v).toLowerCase()]]),
  tls: () => [['tls-classic', 'confidentiality', 'openvpn tls settings']],
  groups: (v) => tlsFlags(' -groups ' + v, 'openvpn tls-groups'),
  ecdh: (v) => [['ecdh', 'confidentiality', 'openvpn ecdh-curve'], ...curveHit(v, 'confidentiality', 'openvpn')],
  dh: (v) => (/^none$/i.test(v) ? [] : [['dh', 'confidentiality', 'openvpn dh']]),
  crypt: () => [['aes-256', 'confidentiality', 'openvpn tls-crypt'], ['hmac-sha256', 'integrity', 'openvpn tls-crypt']],
  tlsauth: (v, t) => [[HMACS[opt(t, /^[ \t]*auth[ \t]+([\w-]+)/m).toLowerCase()] || 'hmac-sha1', 'integrity', 'openvpn tls-auth']],
  cert: () => [['x509-classic', 'identity', 'openvpn certificate']],
  // a key named by an absolute path lives on the server, not in the repository
  key: (v) => (/^(?:[\\/~]|[a-z]:[\\/])/i.test(String(v).trim()) ? [] : [['private-key-file', 'confidentiality', 'openvpn key file']]),
};
export const KRB = table('aes256-cts-hmac-sha1-96:aes-256:hmac-sha1 aes256-cts:aes-256:hmac-sha1 aes256-cts-hmac-sha384-192:aes-256:hmac-sha384 aes128-cts-hmac-sha1-96:aes-128:hmac-sha1 aes128-cts:aes-128:hmac-sha1 aes128-cts-hmac-sha256-128:aes-128:hmac-sha256 aes:aes-256:aes-128:hmac-sha1 aes-sha1:aes-256:aes-128:hmac-sha1 aes-sha2:aes-256:aes-128:hmac-sha256:hmac-sha384 aes256-sha1:aes-256:hmac-sha1 aes128-sha1:aes-128:hmac-sha1 rc4-hmac:rc4:hmac-md5 rc4-hmac-nt:rc4:hmac-md5 arcfour-hmac:rc4:hmac-md5 arcfour-hmac-md5:rc4:hmac-md5 rc4:rc4:hmac-md5 rc4-hmac-exp:rc4 arcfour-hmac-exp:rc4 des3-cbc-sha1:3des:hmac-sha1 des3-hmac-sha1:3des:hmac-sha1 des3-cbc-sha1-kd:3des:hmac-sha1 des3-cbc-raw:3des des3:3des:hmac-sha1 des-cbc-crc:des des-cbc-md5:des:md5 des-cbc-md4:des des-cbc-raw:des des-hmac-sha1:des:hmac-sha1 des:des camellia256-cts-cmac:unknown camellia128-cts-cmac:unknown camellia:unknown all:aes-256:aes-128:rc4:des');
/** krb(v, via) → the ciphers and MACs of Kerberos encryption types (aes256-cts-hmac-sha1-96:normal, rc4-hmac, des3-cbc-sha1…) */
export const krb = (v, via) => v.trim().split(/[\s,]+/).flatMap((x) => [].concat(KRB[x.toLowerCase().replace(/:\w+$/, '')] || []).map((p) => [p, INTEG.test(p) ? 'integrity' : 'confidentiality', via + ' ' + clean(x).toLowerCase()]));
/** ADKRB: the Kerberos encryption types an Active Directory cmdlet names (-KerberosEncryptionType AES256,RC4), as krb5 names */
export const ADKRB = table('aes256:aes256-cts aes128:aes128-cts rc4:rc4-hmac des:des-cbc-md5');
/** encBits(v) → the krb5 names of a Windows SupportedEncryptionTypes bit mask (0x18 → aes128-cts aes256-cts; bit 0x20 and up
 *  name no cipher) */
export const encBits = (v) => ['des-cbc-crc', 'des-cbc-md5', 'rc4-hmac', 'aes128-cts', 'aes256-cts'].filter((x, b) => Number(v) & (1 << b)).join(' ');
/** SAMBA: what smb.conf's kerberos encryption types setting allows */
export const SAMBA = { all: 'aes256-cts aes128-cts rc4-hmac', strong: 'aes256-cts aes128-cts', legacy: 'rc4-hmac' };
/** VPNTOK: the algorithms of Cisco IOS/ASA and Juniper IKE and IPsec settings, decorations taken off (esp-, ah-, -hmac) */
export const VPNTOK = table('aes:aes-128 aes-128:aes-128 aes-192:aes-192 aes-256:aes-256 aes-cbc-128:aes-128 aes-cbc-192:aes-192 aes-cbc-256:aes-256 aes-gcm-128:aes-128 aes-gcm-192:aes-192 aes-gcm-256:aes-256 aes-128-cbc:aes-128 aes-192-cbc:aes-192 aes-256-cbc:aes-256 aes-128-gcm:aes-128 aes-192-gcm:aes-192 aes-256-gcm:aes-256 gcm:aes-128 gcm-128:aes-128 gcm-192:aes-192 gcm-256:aes-256 3des:3des 3des-cbc:3des des:des des-cbc:des sha:hmac-sha1 sha1:hmac-sha1 sha-1:hmac-sha1 sha256:hmac-sha256 sha-256:hmac-sha256 sha384:hmac-sha384 sha-384:hmac-sha384 sha512:hmac-sha512 sha-512:hmac-sha512 md5:hmac-md5 hmac-sha1-96:hmac-sha1 hmac-md5-96:hmac-md5 hmac-sha-256-128:hmac-sha256 hmac-sha-256-96:hmac-sha256 hmac-sha-384:hmac-sha384 hmac-sha-512:hmac-sha512 1:dh 2:dh 5:dh 14:dh 15:dh 16:dh 24:dh 19:ecdh:p-256 20:ecdh:p-384 21:ecdh:p-521 group1:dh group2:dh group5:dh group14:dh group15:dh group16:dh group24:dh group19:ecdh:p-256 group20:ecdh:p-384 group21:ecdh:p-521 rsa-sig:rsa:x509-classic rsa-signatures:rsa:x509-classic ecdsa-sig:ecdsa:x509-classic ecdsa-signatures-256:p-256:x509-classic ecdsa-signatures-384:p-384:x509-classic');
/** vpn(v, via) → the algorithms a Cisco or Juniper IKE/IPsec value names (aes 256, esp-sha-hmac, group14, sha-256…) */
export const vpn = (v, via) => v.toLowerCase().replace(/\b(aes|gcm)\s+(128|192|256)\b/g, '$1-$2').trim().split(/\s+/).flatMap((x) => {
  const k = x.replace(/^(?:esp|ah)-/, '').replace(/-hmac$/, '');
  return [].concat(VPNTOK[k] || []).map((p) => [p, /sig/.test(k) ? 'identity' : INTEG.test(p) ? 'integrity' : 'confidentiality', via + ' ' + clean(x)]);
});
/** CISCO: the block a Cisco IOS or ASA IKE setting sits in (crypto isakmp policy, crypto ikev2 proposal…) */
export const CISCO = /^crypto (?:isakmp policy|ikev[12] (?:policy|proposal)|ipsec ikev2 ipsec-proposal)\b/;
/** ciscoBlock(t, i) → the line at i sits in a Cisco IKE policy or proposal block (the nearest unindented line above opens one) */
export const ciscoBlock = (t, i) => CISCO.test(t.slice(Math.max(0, i - 2000), i).split('\n').reverse().find((l) => /^\S/.test(l)) || '');
/** CODE: program sources read as #-comment files; a configuration directive at the start of their lines is a variable */
export const CODE = /\.(?:py|pyi|rb|pl|r|ex|exs)$/i;
/** PROSE: YAML keys whose text is words for people (a description, a note, help), never configuration */
export const PROSE = /^(?:desc\w*|summary|notes?|help|message|msg|comments?|text|labels?|title|docs?|documentation|usage|examples?|explanation|info|details|hint|tooltip|readme|changelog|body)$/i;
/** cfg(fn) → a configuration rule that reads nothing in program sources, nor in the prose of a YAML file */
export const cfg = (fn) => (m, t, i, path) => (CODE.test(String(path)) || (/\.ya?ml$/i.test(String(path)) && PROSE.test(yamlKey(t, i))) ? [] : fn(m, t, i, path));
/** ipsecAuth(key, value) → an IPsec authentication or certificate setting: a classic certificate, and the key it names */
export function ipsecAuth(k, v) {
  const key = k.toLowerCase(), val = v.toLowerCase(), alg = keyAlg(opt(val, /^(rsa|ecdsa|ed25519|ed448)/));
  if (/rsasigkey$/.test(key)) return [['rsa', 'identity', 'ipsec ' + key]];
  return /auth\w*$/.test(key) && !/^(?:pubkey|rsa|ecdsa|ed25519|ed448)/.test(val) ? [] : [['x509-classic', 'identity', 'ipsec ' + key], ...(alg ? [[alg, 'identity', 'ipsec ' + key + ' ' + clean(val)]] : [])];
}
export const GPGBATCH = table('rsa:rsa 1:rsa dsa:dsa 17:dsa elg-e:dh elg:dh 16:dh eddsa:ed25519 22:ed25519 ecdh:ecdh 18:ecdh ecdsa:ecdsa 19:ecdsa ed25519:ed25519 cv25519:x25519 curve25519:x25519 nistp256:p-256 nistp384:p-384 nistp521:p-521 secp256k1:secp256k1 ed448:ed448 cv448:x448');
export const PGAUTH = table('md5:md5 on:md5 cert:x509-classic scram-sha-256:pbkdf2-sha256');
export const NET = table('md5:md5 md5cryptoserviceprovider:md5 sha1:sha1 sha1managed:sha1 sha1cryptoserviceprovider:sha1 sha256:sha-256 sha256managed:sha-256 sha256cryptoserviceprovider:sha-256 sha384:sha-384 sha384managed:sha-384 sha512:sha-512 sha512managed:sha-512 hmacsha256:hmac-sha256 hmacsha1:hmac-sha1 hmacmd5:hmac-md5 hmacsha384:hmac-sha384 hmacsha512:hmac-sha512 tripledes:3des tripledescryptoserviceprovider:3des des:des descryptoserviceprovider:des rsa:rsa rsacryptoserviceprovider:rsa rsacng:rsa ecdsa:ecdsa ecdsacng:ecdsa ecdiffiehellman:ecdh ecdiffiehellmancng:ecdh dsa:dsa dsacryptoserviceprovider:dsa x509certificates:x509-classic');
/** dotnet(m, t, i, path) → a .NET cryptography class used from PowerShell ([Security.Cryptography.SHA256]::Create, New-Object) */
export function dotnet(m, t, i, path) {
  const s = before(t, i), q = openQuote(s), w = t.slice(i, i + 400), n = m[1].toLowerCase();
  if (!/\.psm?1$/i.test(String(path)) || (q && !/New-Object(?:\s+-TypeName)?\s*$/i.test(s.slice(0, q - 1)))) return [];
  const p = n === 'rfc2898derivebytes' ? (/HashAlgorithmName\]?::SHA(?:256|384|512)/i.test(w.split('\n')[0]) ? 'pbkdf2-sha256' : 'pbkdf2-sha1') : /^(?:aes|rijndael)/.test(n) ? aesOf(opt(w, /KeySize\s*=\s*(\d+)/i)) : NET[n];
  return p ? [[p, axisOf(p), '.NET ' + m[1]]] : [];
}
export const ALIAS = table('scp:ssh sftp:ssh autossh:ssh sshcopyid:sshadd gpg2:gpg gpgv2:gpgv sha1sum:sum sha224sum:sum sha256sum:sum sha384sum:sum sha512sum:sum md5sum:sum b2sum:sum b3sum:sum sha3sum:sum md5:sum sha1:sum sha256:sum sha512:sum signifyopenbsd:signify rage:age ragekeygen:agekeygen acmesh:acme lego:acme stepcli:step jarsigner:signer apksigner:signer signtool:signer osslsigncode:signer codesign:signer productsign:signer podman:docker wget:curl aws:cloud az:cloud aptkey:pgpkey rpm:pgpkey rpmkeys:pgpkey dnsseckeygen:dnskey ldnskeygen:dnskey tsigkeygen:dnskey ddnsconfgen:dnskey setauthenticodesignature:pscert exportpfxcertificate:pscert importpfxcertificate:pscert protectcmsmessage:pscert unprotectcmsmessage:pscert setvpnconnectionipsecconfiguration:winvpn addvpnconnection:winvpn setvpnserverconfiguration:winvpn enabletlsciphersuite:wintls enabletlsecccurve:wintls setaduser:adkrb newaduser:adkrb setadcomputer:adkrb newadcomputer:adkrb setadserviceaccount:adkrb newadserviceaccount:adkrb');
export const TOOLRE = new RegExp(`(?<![\\w.$/\\\\-])(?:(?:[\\w.~:@-]*|Program Files(?: \\(x86\\))?)[/\\\\]){0,6}(${W('open[s]sl ssh-keygen ssh-keyscan ssh-add ssh-copy-id autossh ssh scp sftp gpg2? gpgv2? g?sha(?:1|224|256|384|512)sum g?md5sum b[23]sum sha3sum shasum cksum md5 sha1 sha256 sha512 Get-FileHash certutil minisign signify(?:-openbsd)? r?age(?:-keygen)? cosign notation docker podman certbot acme\\.sh lego mkcert step(?:-cli)? keytool jarsigner apksigner signtool osslsigncode codesign productsign htpasswd mkpasswd chpasswd update-crypto-policies ansible-vault wg(?:-quick)? openvpn curl wget aws az gcloud git apt-key rpm(?:keys)? cryptsetup vault kubectl kubeadm dnssec-keygen ldns-keygen tsig-keygen ddns-confgen sops New-SelfSignedCertificate Set-AuthenticodeSignature Export-PfxCertificate Import-PfxCertificate (?:Un)?Protect-CmsMessage Set-VpnConnectionIPsecConfiguration Add-VpnConnection Set-VpnServerConfiguration Enable-TlsCipherSuite Enable-TlsEccCurve (?:Set|New)-AD(?:User|Computer|ServiceAccount)')})(?:\\.exe)?(?![\\w.:=-])`, 'gi');

// ── keys and certificates in PEM: what the DER inside says ─────────────────────────────────────────────────────────
export const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
/** hexOf(s) → the bytes a base64 text holds, as lower-case hex (characters outside base64 are skipped) */
export const hexOf = (s) => { let acc = 0, n = 0, out = ''; for (const ch of String(s)) { const v = B64.indexOf(ch); if (v < 0) continue; acc = ((acc << 6) | v) & 0xffff; n += 6; if (n >= 8) { n -= 8; out += ((acc >> n) & 255).toString(16).padStart(2, '0'); } } return out; };
/** OIDS: DER object identifiers (tag, length, value) and the names inside OpenSSH keys, each with what it stands for */
export const OIDS = table(`06092a864886f70d010101:rsa:identity 06092a864886f70d01010a:rsa-pss:identity 06092a864886f70d010105:sha1:identity:rsa-pkcs1:identity 06092a864886f70d010104:md5:identity:rsa-pkcs1:identity
  06092a864886f70d01010b:rsa-pkcs1:identity 06092a864886f70d01010c:rsa-pkcs1:identity 06092a864886f70d01010d:rsa-pkcs1:identity 06072a8648ce3d0201:ecdsa:identity 06082a8648ce3d030107:p-256:identity
  06052b81040022:p-384:identity 06052b81040023:p-521:identity 06052b8104000a:secp256k1:identity 06032b6570:ed25519:identity 06032b656e:x25519:confidentiality 06032b6571:ed448:identity 06032b656f:x448:confidentiality
  06072a8648ce380401:dsa:identity 06072a8648ce3d0401:sha1:identity:ecdsa:identity 06082a8648ce3d040302:ecdsa:identity 06082a8648ce3d040303:ecdsa:identity 06092a864886f70d010301:dh:confidentiality
  0609608648016503040311:ml-dsa:identity 0609608648016503040312:ml-dsa:identity 0609608648016503040313:ml-dsa:identity 0609608648016503040401:ml-kem:confidentiality 0609608648016503040402:ml-kem:confidentiality
  0609608648016503040403:ml-kem:confidentiality 060960864801650304012a:aes-256:confidentiality 0609608648016503040116:aes-192:confidentiality 0609608648016503040102:aes-128:confidentiality 06082a864886f70d0307:3des:confidentiality
  06082a864886f70d0209:pbkdf2-sha256:confidentiality 06082a864886f70d0207:pbkdf2-sha1:confidentiality 7373682d65643235353139:ssh-ed25519:identity 7373682d727361:ssh-rsa:identity 65636473612d736861322d6e69737470:ssh-ecdsa:identity`);
/** pemTypes(body, label) → what the key or certificate a PEM body holds is: its key algorithm, curve, signature and, for an
 *  encrypted key, its cipher and key derivation */
export const pemTypes = (b, label) => { const h = hexOf(b); return Object.keys(OIDS).filter((k) => h.includes(k)).flatMap((k) => [0, 2].filter((j) => OIDS[k][j]).map((j) => [OIDS[k][j], OIDS[k][j + 1], 'pem ' + label.toLowerCase() + ' ' + OIDS[k][j]])); };
/** VARTOOL: a tool held in a variable and run through it ("$OPENSSL" req, $(GPG) --sign, ${SSH_KEYGEN_BIN} -t rsa) */
export const VARTOOL = /\$[{(]?(open[s]sl|gpg2?|ssh_keygen|sha(?:1|256|384|512)sum|md5sum|shasum|b2sum|keytool|cosign|minisign|certbot)(?:_(?:bin|cmd|exe|path))?[})]?(?![\w(])/gi;
/** inside(a) → the command a container runs (docker run --rm alpine/openssl req …, docker exec web sha256sum f): the first
 *  tool standing as a word of its own, read with the words after it */
export function inside(a) {
  const re = new RegExp(TOOLRE.source, 'gi');
  for (let m = re.exec(a); m; m = re.exec(a)) if (/[\s'"]/.test(a[m.index - 1])) return runAt(m, a, m.index + m[0].length, 'cmd');
  return [];
}
/** runAt(m, t, end, c) → the hits of the tool m[1], its arguments read from end, run as c ('cmd' or 'pipe') */
export const runAt = (m, t, end, c) => { const k = m[1].toLowerCase().replace(/^g(?=sha|md5)/, '').replace(/[^a-z0-9]/g, ''); return TOOLS[ALIAS[k] || k](tail(t, end), c, k); };
/** runTool(m, t, i, path) → what the tool m[1] does, when a command starts at i */
export function runTool(m, t, i, path) {
  const c = cmdAt(t, i, path);
  return c ? runAt(m, t, i + m[0].length, c) : [];
}

export const RULES = [
  // a command-line tool, where a command runs, named or held in a variable
  [TOOLRE, runTool],
  [VARTOOL, runTool],
  // SSH configuration: sshd_config, ssh_config, ~/.ssh/config, ssh -o, and the same lines written by a script
  [new RegExp(`(?:(?<=(?:^|\\s)-o)|(?<![\\w-]))(${W('Kex[A]lgorithms Ciphers MACs HostKeyAlgorithms PubkeyAcceptedAlgorithms PubkeyAcceptedKeyTypes HostbasedAcceptedAlgorithms HostbasedAcceptedKeyTypes HostbasedKeyTypes CASignatureAlgorithms GSSAPIKexAlgorithms HostKey IdentityFile HostCertificate CertificateFile FingerprintHash')})(?:[ \\t]*=[ \\t]*|[ \\t]+)['"]?([^\\s'"]+)`, 'g'), cfg((m, t, i) => (sshCtx(t, i) ? sshConf(m[1], m[2]) : []))],
  // SSH keys beyond the plain ones: certificates (-cert-v01) and security keys (sk-)
  [/(?<![\w-])((?:sk-)?(?:ssh-ed25519|ssh[-]rsa|rsa-sha2-(?:256|512)|ecdsa-sha2-nistp(?:256|384|521)|ssh-dss))(?:-cert-v01)?@openssh\.com\s+AAAA/g, (m) => [[SSHALG[sshTok(m[1])], 'identity', 'SSH key ' + m[1]]]],
  // OpenVPN directives, in a file that is OpenVPN's
  [/^[ \t]*(cipher|data-ciphers|ncp-ciphers|data-ciphers-fallback|auth|tls-cipher|tls-ciphersuites|tls-version-min|tls-version-max|tls-groups|ecdh-curve|dh|tls-crypt|tls-crypt-v2|tls-auth|secret|ca|cert|key|pkcs12)[ \t]+['"]?([^\s'"=][^\s'"]*)/gm, cfg((m, t, i, path) => (ovpn(t, i, path) ? OVPN[OVPNKEY[m[1]]](m[2], t) : []))],
  [/^[ \t]*<(tls-crypt(?:-v2)?|tls-auth)>/gm, cfg((m, t) => OVPN[OVPNKEY[m[1]]]('', t))],
  [/-----BEGIN Open[V]PN Static key V1-----/g, () => [['private-key-file', 'confidentiality', 'an OpenVPN static key']]],
  // keys and certificates written as PEM: the algorithm the DER inside names; sigstore, minisign, signify and age keys
  [/-----BEGIN ([A-Z0-9 ]{3,40})-----[ \t]*(?:\r?\n|(?:\\r)?\\n)([A-Za-z0-9+/=\s\\]{16,6000}?)-----END /g, (m) => (/PGP|SIGNATURE|MESSAGE/.test(m[1]) ? [] : pemTypes(m[2].replace(/\\[rn]/g, ''), m[1]))],
  [/-----BEGIN (?:ENCRYPTED )?(?:SIGSTORE|COSIGN) PRIVATE KEY-----/g, () => [['private-key-file', 'confidentiality', 'a sigstore private key'], ...P256('sigstore key')]],
  [/^untrusted comment: (?:minisign|signify) (?:encrypted )?(secret|public) key/gm, (m) => [['ed25519', 'identity', m[1] + ' key (minisign or signify)'], ...(m[1] === 'secret' ? [['private-key-file', 'confidentiality', 'a minisign or signify secret key']] : [])]],
  [/\bAGE-SECRET-KEY-(PQ-)?1[0-9A-Z]{20,}/g, (m) => [['private-key-file', 'confidentiality', 'an age secret key'], [m[1] ? 'ml-kem' : 'x25519', 'confidentiality', 'age identity']]],
  // WireGuard: the protocol is fixed (Curve25519, ChaCha20-Poly1305, BLAKE2s); a real private key in the file is a key in the repository
  [/^[ \t]*(PrivateKey|PublicKey|PresharedKey|PrivateKeyFile)[ \t]*=[ \t]*(\S*)/gm, cfg((m, t, i) => (/^[ \t]*\[(?:Interface|Peer|WireGuard\w*)\][ \t]*$/m.test(t.slice(Math.max(0, i - 4000), i)) ? [...WG('wireguard ' + m[1]), ...(m[1] === 'PrivateKey' && /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(m[2]) ? [['private-key-file', 'confidentiality', 'a WireGuard private key in the file']] : [])] : []))],
  [/\bmode:[ \t]*['"]?wireguard\b/g, () => WG('netplan wireguard')],
  // IPsec: strongSwan ipsec.conf and swanctl.conf, libreswan
  [/^[ \t]*(ike|esp|ah|phase1alg|phase2alg|proposals|esp_proposals|ah_proposals|ike_proposals)[ \t]*=[ \t]*['"]?([^\s'"]+)/gim, cfg((m) => ipsecTokens(m[2], 'ipsec ' + m[1].toLowerCase()))],
  [/^[ \t]*((?:left|right)(?:cert|certs|sigkey|rsasigkey|cacert|ca|auth\d?)|authby|auth|certs|cacerts|pubkeys)[ \t]*=[ \t]*['"]?([^\s'"]+)/gim, cfg((m) => ipsecAuth(m[1], m[2]))],
  // Kerberos on Windows (the SupportedEncryptionTypes bit mask set in the registry) and in Samba
  [/\b(?:reg(?:\.exe)?[ \t]+add|(?:Set|New)-ItemProperty)\b[^\n]{0,300}?\bSupportedEncryptionTypes\b['"]?[^\n]{0,120}?(?:\/d|-Value)[ \t:]+['"]?(0x[0-9a-f]+|\d+)/gi, (m, t, i, path) => (cmdAt(t, i, path) ? krb(encBits(m[1]), 'windows kerberos') : [])],
  [/^[ \t]*kerberos encryption types[ \t]*=[ \t]*(all|strong|legacy)\b/gim, cfg((m) => krb(SAMBA[m[1].toLowerCase()], 'samba kerberos'))],
  // Cisco IOS and ASA, Juniper: IKE policies and proposals, transform sets, device keys
  [/^[ \t]+(?:protocol[ \t]+esp[ \t]+)?(encr(?:yption)?|hash|integrity|prf|group|authentication)[ \t]+([^\n]+)/gm, cfg((m, t, i) => (ciscoBlock(t, i) ? vpn(m[2], 'ike ' + m[1]) : []))],
  [/^[ \t]*crypto ipsec (?:ikev1 )?transform-set[ \t]+\S+[ \t]+([^\n]+)/gm, cfg((m) => vpn(m[1], 'ipsec transform-set'))],
  [/^[ \t]*crypto key generate (rsa|ec)\b([^\n]{0,120})/gm, cfg((m) => (m[1] === 'rsa' ? [['rsa', 'identity', 'crypto key generate rsa']] : [['ecdsa', 'identity', 'crypto key generate ec'], ...curveHit(opt(m[2], /keysize[ \t]+(256|384|521)\b/).replace(/^\d/, 'p-$&'), 'identity', 'crypto key generate ec')]))],
  [/^[ \t]*(?:set security (?:ike|ipsec) proposal[ \t]+\S+[ \t]+)?(encryption-algorithm|authentication-algorithm|dh-group|authentication-method)[ \t]+([\w-]+)[ \t]*;?[ \t]*$/gm, cfg((m) => vpn(m[2], 'junos ' + m[1]))],
  // Kerberos: krb5.conf and kdc.conf encryption types, and the keytab tools
  [/^[ \t]*(?:permitted_enctypes|default_tkt_enctypes|default_tgs_enctypes|default_enctypes|supported_enctypes|master_key_type)[ \t]*=[ \t]*([^\n;]+)/gim, cfg((m) => krb(m[1], 'kerberos'))],
  [/\b(?:kadmin(?:\.local)?|ktutil|ktpass(?:\.exe)?|addprinc|ktadd|xst|addent|cpw|change_password)\b[^\n]{0,200}?\s(?:-e|-crypto|-enctypes?)\s+['"]?([\w:,.-]+)/gi, (m, t, i, path) => (cmdAt(t, i, path) ? krb(m[1].replace(/,/g, ' '), 'kerberos keytab') : [])],
  // content pinned by its hash: an image digest, ADD --checksum, a checksum key with its hex value
  [/(?<![\w-])['"]?(sha1|sha256|sha384|sha512|md5|sha256sum|checksum|digest|hash)['"]?[ \t]*[:=]?[ \t]*['"]?(?:(?:sha1|sha256|sha384|sha512|md5):)?([0-9a-f]{128}|[0-9a-f]{96}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])/gi, (m) => [[PINLEN[m[2].length], 'integrity', 'content pinned by ' + m[1].toLowerCase()]]],
  [/(?<![\w-])(?:ref|rev|revision|commit|sha)['"]?[ \t]*[:=][ \t]*['"]?[0-9a-f]{40}(?![0-9a-z])|[?&]ref=[0-9a-f]{40}(?![0-9a-z])/g, (m, t, i, path) => (/\.json$/i.test(String(path)) ? [] : [['git-sha1', 'integrity', 'pinned by git commit id']])],
  // CI actions and Jenkins steps that sign or hold a key
  [/^[ \t]*(?:-[ \t]+)?uses:[ \t]*['"]?crazy-max\/ghaction-import-gpg@/gm, () => [['pgp', 'identity', 'ghaction-import-gpg']]],
  [/^[ \t]*(?:-[ \t]+)?uses:[ \t]*['"]?(?:actions\/attest(?:-build-provenance|-sbom)?|sigstore\/(?!cosign-installer)[\w-]+|slsa-framework\/slsa-github-generator[\w/.-]*)@/gm, () => [...P256('sigstore signing'), ['x509-classic', 'identity', 'sigstore keyless certificate']]],
  [/^[ \t]*(?:-[ \t]+)?uses:[ \t]*['"]?(?:webfactory\/ssh-agent|shimataro\/ssh-key-action|appleboy\/(?:ssh|scp)-action)@/gm, () => [['unknown', 'identity', 'SSH key from a CI secret']]],
  [/\b(?:sshagent|sshUserPrivateKey)\s*\(/g, () => [['unknown', 'identity', 'Jenkins SSH credential']]],
  // package signing: apt signed-by, deb822 Signed-By, yum gpgcheck, gpg batch key parameters, Docker content trust
  [/\bdeb(?:-src)?[ \t]+\[[^\]\n]*\bsigned-by=|^[ \t]*Signed-By:[ \t]*\S|^[ \t]*(?:repo_)?gpgcheck[ \t]*=[ \t]*(?:1|true|yes)\b/gim, cfg(() => [['pgp', 'identity', 'package repository signing key']])],
  [/^[ \t]*(?:Key|Subkey)-(?:Type|Curve):[ \t]*['"]?([\w-]+)/gim, cfg((m) => { const p = GPGBATCH[m[1].toLowerCase()] || 'pgp'; return [['pgp', 'identity', 'gpg key parameters'], [p, axisOf(p), 'gpg key parameters ' + clean(m[1]).toLowerCase()]]; })],
  [/\bDOCKER_CONTENT_TRUST[ \t]*[:=][ \t]*['"]?1\b/g, () => P256('docker content trust')],
  [/(?<![\w-])age1(pq1)?[02-9ac-hj-np-z]{50,}/g, (m) => [[m[1] ? 'ml-kem' : 'x25519', 'confidentiality', 'age recipient key'], ['chacha20-poly1305', 'confidentiality', 'age payload']]],
  // databases and services: PostgreSQL, MySQL, BIND/TSIG and DNSSEC, OpenSSL config, rclone crypt
  [/\bpassword_encryption[ \t]*=[ \t]*['"]?(md5|scram-sha-256|on)\b/gi, cfg((m) => { const p = PGAUTH[m[1].toLowerCase()]; return [[p, axisOf(p), 'postgres password_encryption']]; })],
  [/^[ \t]*(?:host|hostssl|hostnossl|hostgssenc|hostnogssenc|local)[ \t]+\S+[ \t]+\S+(?:[ \t]+\S+){0,2}?[ \t]+(md5|scram-sha-256|cert)\b/gim, cfg((m) => { const p = PGAUTH[m[1].toLowerCase()]; return [[p, axisOf(p), 'pg_hba ' + m[1].toLowerCase()]]; })],
  [/\b(?:default[_-]authentication[_-]plugin|authentication[_-]policy)[ \t]*=[ \t]*['"]?\*?,?[ \t]*(mysql_native_password|caching_sha2_password|sha256_password)\b/gi, cfg((m) => [[/native/.test(m[1]) ? 'sha1' : 'sha-256', 'confidentiality', 'mysql ' + m[1]]])],
  [/\balgorithm[ \t]+"?([\w-]+)"?[ \t]*;/gi, (m) => (Object.hasOwn(DNSALG, m[1].toLowerCase()) ? dnsAlg(m[1], 'dns algorithm') : [])],
  [/^[ \t]*default_(md|bits)[ \t]*=[ \t]*(\w+)/gm, cfg((m, t, i) => (/^[ \t]*\[[ \t]*(?:req|CA_default|ca)[ \t]*\]/m.test(t.slice(Math.max(0, i - 4000), i)) ? (m[1] === 'bits' ? [['rsa', 'identity', 'openssl config default_bits'], ['x509-classic', 'identity', 'openssl config req']] : weak(' -md ' + m[2], 'openssl config default_md')) : []))],
  [/^[ \t]*type[ \t]*=[ \t]*crypt[ \t]*$/gm, cfg(() => [['xsalsa20-poly1305', 'confidentiality', 'rclone crypt'], ['scrypt', 'confidentiality', 'rclone crypt key']])],
  // system password hashing (login.defs, PAM) and sops-encrypted values
  [/\bENCRYPT_METHOD[ \t]+['"]?(\w+)/g, cfg((m) => crypt(m[1], 'login.defs ENCRYPT_METHOD'))],
  [/\bpam_unix\.so\b[^\n]{0,200}?[ \t](md5|bigcrypt|sha256|sha512|blowfish|yescrypt|gost_yescrypt)\b/g, cfg((m) => crypt(m[1], 'pam_unix'))],
  [/\bENC\[AES256_GCM,/g, () => [['aes-256', 'confidentiality', 'sops AES256_GCM value']]],
  // .NET cryptography from PowerShell
  [/\bSecurity\.Cryptography\.(\w+)/g, dotnet],
];
/** PINLEN: the digest a pinned hex value is, told by its length (the length decides, whatever the key is called) */
export const PINLEN = { 32: 'md5', 40: 'sha1', 64: 'sha-256', 96: 'sha-384', 128: 'sha-512' };

export default Object.freeze({ NAME, applies, RULES });
