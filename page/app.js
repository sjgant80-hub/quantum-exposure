// app.js — the page. The kernels above it are this build's gated code, inlined byte for byte; the house kit draws.
// Every number it writes is worked out here from data/run.json by the kernels: the headline by MAP.summary and
// MAP.headline, the verdicts by CLAIMS.verdicts, the record by MAP.ledger. With no run, it says "sealing now".
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const getJSON = async (p) => { try { const r = await fetch(p); return r.ok ? await r.json() : null; } catch { return null; } };
const SEALING = '<span class="tag gd">sealing now</span>';
const RECEIPTS_SEALING = '<div class="stat"><div class="n"><span class="tag gd">sealing now</span></div><div class="lab">The four numbers appear here once the sealed run is made.</div></div>';
const S = { run: null, verdicts: [], crystal: null };
const pill = (b) => `<span class="pill b-${esc(b)}">${esc(b)}</span>`;
const NAME = { 'tls-classic': 'handshake on an old lock', 'tls-pq-hybrid': 'handshake with the post-quantum mix', 'x509-classic': 'certificate signed with an old lock', 'aes-128': 'AES-128', 'aes-256': 'AES-256', 'aes-unknown': 'AES, size not shown', 'pbkdf2-sha256': 'PBKDF2 with SHA-256', unknown: 'not identified' };
const named = (id) => NAME[id] || id;

function render() {
  const run = S.run, rows = run && run.map && Array.isArray(run.map.rows) ? run.map.rows : [];
  S.verdicts = CLAIMS.verdicts(run);
  const rc = CLAIMS.receipts(run);
  $('receipts').innerHTML = rc.length ? rc.map((r) => `<div class="stat reveal"><div class="n"><span class="was">${esc(r.was)}</span><span class="arrow">→</span><span class="now">${esc(r.now)}</span></div><div class="lab">${esc(r.label)}</div><a class="src" href="data/run.json">receipt</a></div>`).join('') : RECEIPTS_SEALING;
  $('headline').innerHTML = rows.length ? esc(MAP.headline(MAP.summary(rows))) : SEALING;
  const red = rows.filter((r) => r.bucket === 'RED');
  $('firstThree').innerHTML = red.length ? red.slice(0, 3).map((r, i) => `<div class="srow red"><div class="d">0${i + 1}</div><div class="nm"><b>${esc(named(r.primitive))} · ${esc(r.location)}</b><span>${r.hndl > 0 ? 'Can be recorded today, and must stay secret ' + esc(r.hndl) + ' years.' : 'Cannot be recorded for later, but must move before 2030.'} ${esc(r.action)}</span><span class="tag rd">${esc(r.axis)}</span></div></div>`).join('') : rows.length ? '<div class="srow"><div class="d">00</div><div class="nm"><b>Nothing RED.</b><span>Every lock found survives.</span></div></div>' : SEALING;
  const probes = run && Array.isArray(run.probes) ? run.probes : [];
  $('boundaryTable').innerHTML = probes.length ? `<table class="tbl"><thead><tr><th>Service</th><th>Key agreement</th><th>Cipher</th><th>Certificate</th></tr></thead><tbody>${probes.map((p) => { const g = BOUNDARY.groupPrimitive(p.group), b = PRIMITIVES.classify(p.ok ? g : 'unknown').bucket; return `<tr><td><b>${esc(p.host)}</b></td><td>${pill(b)} ${esc(p.ok ? p.group : 'not reached')}</td><td>${esc(p.cipher || '')}</td><td>${esc(p.certSig || '')}</td></tr>`; }).join('')}</tbody></table>` : SEALING;
  const past = Array.isArray(run && run.history) ? run.history : [];
  $('claimStack').innerHTML = past.map((h) => { const failed = (h.verdicts || []).filter((v) => v.pass === false).map((v) => v.id); return `<div class="srow ${failed.length ? 'red' : ''}"><div class="d">R${esc(h.round)}</div><div class="nm"><b>Round ${esc(h.round)}, kept as it came out</b><span>${esc((h.verdicts || []).filter((v) => v.pass === true).length)} of ${esc((h.verdicts || []).length)} claims passed${failed.length ? '; failed: ' + esc(failed.join(', ')) : ''}. The scanner found ${esc(h.found)} of ${esc(h.planted)} planted uses, ${esc(h.falseGreen)} reported GREEN that were not, ${esc(h.decoysClean)} of ${esc(h.decoys)} decoys clean.</span><span class="tag ${failed.length ? 'rd' : 'cy'}">${failed.length ? 'fail · kept' : 'pass'}</span></div></div>`; }).join('') + S.verdicts.map((v) => `<div class="srow ${v.pass === false ? 'red' : v.pass === null ? 'gold' : ''}"><div class="d">${v.id}</div><div class="nm"><b>${esc(v.name)}</b><span>${esc(v.pass === null ? v.bar : v.result)}</span><span class="tag ${v.pass === true ? 'cy' : v.pass === false ? 'rd' : 'gd'}">${v.pass === true ? 'pass' : v.pass === false ? 'fail · kept' : 'sealing now'}</span></div></div>`).join('');
  const n = (p) => S.verdicts.filter((v) => v.pass === p).length;
  $('facet').innerHTML = run ? `${n(true)} claims passed · ${n(false)} failed and kept · point at a face` : 'Sealing now · the gold faces are its claims';
  if (S.crystal) S.crystal.setFaces(Array.from({ length: 32 }, (_, i) => (S.verdicts[i] ? (S.verdicts[i].pass === true ? 1 : S.verdicts[i].pass === false ? 3 : 2) : 0)));
}

// the glass: the same gated code, run on what the visitor gives it
const EXAMPLE = "import crypto from 'node:crypto';\nconst { publicKey } = crypto.generateKeyPairSync('ed25519');\nconst h = crypto.createHash('md5').update(file).digest('hex');\nconst key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);\nconst pq = crypto.generateKeyPairSync('ml-kem-768');\nfetch('https://api.example-ai.com/v1/chat', { method: 'POST' });";
function scanPaste() {
  const text = $('paste').value;
  if (!text.trim()) { $('scanOut').innerHTML = 'Paste some code first.'; return; }
  const hits = DETECT.scan($('pasteKind').value, text), hosts = DETECT.endpoints($('pasteKind').value, text);
  if (!hits.length && !hosts.length) { $('scanOut').innerHTML = 'No lock found. That means no crypto call this scanner knows; it does not mean the code is safe.'; return; }
  const lines = hits.map((h) => { const c = PRIMITIVES.classify(h.primitive); return `${pill(c.bucket)} line ${h.line}: <b>${esc(h.via)}</b> (${esc(h.axis)}). ${esc(c.why)}${c.migrate ? ' Move to ' + esc(c.migrate) + '.' : ''}`; });
  for (const e of hosts) lines.push(`${pill('AMBER')} calls <b>${esc(e.host)}</b>: what its handshake agrees can only be measured from a machine, so the map probes it.`);
  $('scanOut').innerHTML = lines.join('<br>');
}
async function ledgerCheck() {
  const run = S.run;
  if (!run || !run.map || !Array.isArray(run.map.rows)) { $('rejudgeOut').innerHTML = 'The run is not on file yet.'; return; }
  $('rejudgeOut').innerHTML = 'Rebuilding…';
  const entries = await MAP.ledger(run.map.rows), head = entries.length ? entries[entries.length - 1].hash : '', v = await MAP.verify(entries, run.map.head);
  $('rejudgeOut').innerHTML = v.ok && head === run.map.head ? `<span class="pass">The record rebuilds.</span> ${entries.length} rows, each fingerprinted with the one before; the last fingerprint is ${esc(head.slice(0, 16))}…, the one the run recorded.` : `<span class="fail">The record does not rebuild.</span> It breaks at row ${esc(v.at)}.`;
}
function rejudge() {
  const again = CLAIMS.verdicts(S.run);
  $('rejudgeOut').innerHTML = S.run ? `<span class="pass">Judged again here.</span> ${again.map((v) => `${v.id} ${v.pass === true ? 'pass' : v.pass === false ? 'FAIL' : 'pending'}`).join(', ')}` : 'The run is not on file yet: every claim is pending.';
}
// the brochure's saving: worked out by COSTCASE from the inputs on the page (any left blank or wrong take the defaults)
const CC = [['ccRepos', 'repos'], ['ccLines', 'linesPerRepo'], ['ccMinutes', 'minutesPerRow'], ['ccChecks', 'rechecksPerYear'], ['ccYears', 'years'], ['ccRate', 'dayRate']];
function cost() {
  const input = Object.fromEntries(CC.map(([id, k]) => { const e = $(id), v = e && typeof e.value === 'string' && e.value.trim() !== '' ? Number(e.value) : NaN; return [k, v]; }));
  const r = COSTCASE.costCase(input), n = (x) => Math.round(x).toLocaleString('en-GB'), gbp = (x) => '£' + n(x);
  const row = (label, s) => `<tr><td>${label}</td><td>${n(s.hours)}</td><td>${n(s.days)}</td><td>${gbp(s.pounds)}</td></tr>`;
  $('costOut').innerHTML = `<table class="tbl"><thead><tr><th>Over ${n(r.inputs.years)} years, checked ${n(r.inputs.rechecksPerYear)} times a year</th><th>Hours</th><th>Staff days</th><th>Cost</th></tr></thead><tbody>${row('<b>By hand</b>: every line read', r.manual)}${row('<b>With the map</b>: every row checked by a person', r.mapped)}<tr><td><b>Saved</b></td><td>${n(r.saving.hours)}</td><td>${n(r.saving.days)}</td><td>${gbp(r.saving.pounds)} (${r.saving.share}%)</td></tr></tbody></table>`;
  $('costSources').innerHTML = '<ul>' + Object.values(COSTCASE.SOURCES).map((s) => `<li>${esc(s)}</li>`).join('') + '</ul>';
}
const ready = (async () => {
  const published = await getJSON('data/published.json');
  S.run = published && published.run ? await getJSON('data/run.json') : null;   // asked for only when it is on file
  render();
  $('rejudge').addEventListener('click', rejudge);
  $('ledgerCheck').addEventListener('click', ledgerCheck);
  $('scanPaste').addEventListener('click', scanPaste);
  $('tryExample').addEventListener('click', () => { $('paste').value = EXAMPLE; $('pasteKind').value = 'code.js'; scanPaste(); });
  cost();
  for (const [id] of CC) $(id).addEventListener('input', cost);
  S.crystal = CRYSTAL.mount($('crystal'), { energy: 0.9 });
  if (S.crystal) { render(); S.crystal.onHover((i) => { const v = S.verdicts[i]; if (v) $('facet').innerHTML = `<b>${v.id} ${esc(v.name)}</b> · ${v.pass === true ? 'pass' : v.pass === false ? 'FAIL, kept' : 'sealing now'}`; }); }
  HOUSE.reveal(document); HOUSE.light(document);
})();
window.__build = { ready, S, render, rejudge, scanPaste, ledgerCheck };
