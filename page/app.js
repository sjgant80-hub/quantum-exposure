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

const isHost = (r) => String(r.location).startsWith('host ');
const count = (rows, f) => rows.filter(f).length;
// split(rows, run) → what the rows are made of: code against services, our reds against the vendors', and the
// sessions whose strong cipher does not help because their key agreement can be recorded
function split(rows, run) {
  const code = rows.filter((r) => !isHost(r)), host = rows.filter(isHost), red = host.filter((r) => r.bucket === 'RED');
  const certs = count(red, (r) => r.primitive === 'x509-classic'), kx = red.filter((r) => r.primitive === 'tls-classic');
  const s = run && run.smallest ? run.smallest : {};
  return `${count(code, () => true)} rows come from the repository's own code, ${count(code, (r) => r.bucket === 'RED')} of them RED; ${host.length} from its ${esc(s.hosts ?? '?')} services. Of the ${red.length} RED there, ${certs} are certificates, which cannot be recorded for later; ${kx.length} ${kx.length === 1 ? 'is a key agreement' : 'are key agreements'} that can, whatever cipher the session uses. Run ${esc(String(run && run.at || '').slice(0, 10))}.`;
}
// firstNote(top) → when the first fixes are other companies' servers, what a buyer can actually do
function firstNote(top) {
  const theirs = count(top, isHost);
  return theirs ? `${theirs === top.length ? 'All' : theirs} of these are other companies' servers, which you cannot change. You can ask the vendor for a date, put it in the contract, or choose a provider that already offers the mix.` : 'These are in code you control.';
}
// mapTable(rows) → every row of the map, in its fix order
const VENDOR = 'The vendor\u2019s change: ask for a date, put it in the contract, or choose another provider.';
function doThis(r, weak) {
  if (!isHost(r)) return r.action || '';
  if (r.primitive === 'unknown') return 'Not reached on the day: probe it again, or check the code still calls it.';
  if (r.bucket !== 'GREEN') return VENDOR;
  return weak.has(r.location) && /^aes|^chacha/.test(r.primitive) ? 'The cipher holds, but this session\u2019s key agreement can be recorded: see that row.' : r.action || '';
}
function mapTable(rows) {
  const weak = new Set(rows.filter((r) => isHost(r) && r.primitive === 'tls-classic').map((r) => r.location));
  return `<table class="tbl"><thead><tr><th>Where</th><th>Lock</th><th>Question</th><th>Colour</th><th>Years secret</th><th>What to do</th></tr></thead><tbody>${rows.map((r) => `<tr><td>${esc(isHost(r) ? String(r.location).slice(5) : r.location)}</td><td>${esc(named(r.primitive))}</td><td>${esc(r.axis)}</td><td>${pill(r.bucket)}</td><td>${esc(r.hndl > 0 ? r.hndl : '')}</td><td>${esc(doThis(r, weak))}</td></tr>`).join('')}</tbody></table>`;
}

function render() {
  const run = S.run, rows = run && run.map && Array.isArray(run.map.rows) ? run.map.rows : [];
  S.verdicts = CLAIMS.verdicts(run);
  const rc = CLAIMS.receipts(run);
  const q2 = S.verdicts.find((v) => v.id === 'Q2'), q2failed = !!q2 && q2.pass === false;
  $('receipts').innerHTML = rc.length ? rc.map((r) => `<div class="stat reveal"><div class="n"><span class="now">${esc(r.now)}</span><span class="arrow"> of </span><span class="was">${esc(r.was)}</span></div><div class="lab">${esc(r.label)}${q2failed && /planted/.test(r.label) ? ' · <b>Q2 failed, kept</b>' : ''}</div><a class="src" href="data/run.json">receipt</a></div>`).join('') : RECEIPTS_SEALING;
  $('headline').innerHTML = rows.length ? esc(MAP.headline(MAP.summary(rows))) : SEALING;
  $('split').innerHTML = rows.length ? split(rows, run) : SEALING;
  $('mapTable').innerHTML = rows.length ? mapTable(rows) : SEALING;
  const red = rows.filter((r) => r.bucket === 'RED');
  $('firstThree').innerHTML = red.length ? red.slice(0, 3).map((r, i) => `<div class="srow red"><div class="d">0${i + 1}</div><div class="nm"><b>${esc(named(r.primitive))} · ${esc(r.location)}</b><span>${r.hndl > 0 ? 'Can be recorded today, and must stay secret ' + esc(r.hndl) + ' years.' : 'Cannot be recorded for later, but must move before 2030.'} ${esc(r.action)}</span><span class="tag rd">${esc(r.axis)}</span></div></div>`).join('') : rows.length ? '<div class="srow"><div class="d">00</div><div class="nm"><b>Nothing RED.</b><span>Every lock found survives.</span></div></div>' : SEALING;
  $('firstNote').innerHTML = red.length ? firstNote(red.slice(0, 3)) : rows.length ? '' : SEALING;
  const probes = run && Array.isArray(run.probes) ? run.probes : [];
  $('boundaryTable').innerHTML = probes.length ? `<table class="tbl"><thead><tr><th>Service</th><th>Key agreement</th><th>Cipher</th><th>Certificate</th></tr></thead><tbody>${probes.map((p) => { const g = BOUNDARY.groupPrimitive(p.group), b = PRIMITIVES.classify(p.ok ? g : 'unknown').bucket; return `<tr><td><b>${esc(p.host)}</b></td><td>${pill(b)} ${esc(p.ok ? p.group : 'not reached')}</td><td>${esc(p.cipher || '')}</td><td>${esc(p.certSig || '')}</td></tr>`; }).join('')}</tbody></table>` : SEALING;
  const past = Array.isArray(run && run.history) ? run.history : [];
  $('claimStack').innerHTML = past.map((h) => { const failed = (h.verdicts || []).filter((v) => v.pass === false).map((v) => v.id); return `<div class="srow ${failed.length ? 'red' : ''}"><div class="d">R${esc(h.round)}</div><div class="nm"><b>Round ${esc(h.round)}, kept as it came out</b><span>${esc((h.verdicts || []).filter((v) => v.pass === true).length)} of ${esc((h.verdicts || []).length)} claims passed${failed.length ? '; failed: ' + esc(failed.join(', ')) : ''}. The scanner found ${esc(h.found)} of ${esc(h.planted)} planted uses, ${esc(h.falseGreen)} reported GREEN that were not, ${esc(h.decoysClean)} of ${esc(h.decoys)} decoys clean. <a href="data/rounds/round-${esc(h.round)}.json">The record</a>.</span><span class="tag ${failed.length ? 'rd' : 'cy'}">${failed.length ? 'fail · kept' : 'pass'}</span></div></div>`; }).join('') + S.verdicts.map((v) => `<div class="srow ${v.pass === false ? 'red' : v.pass === null ? 'gold' : ''}"><div class="d">${v.id}</div><div class="nm"><b>${esc(v.name)}</b><span>${esc(v.pass === null ? v.bar : v.result)}</span><span class="tag ${v.pass === true ? 'cy' : v.pass === false ? 'rd' : 'gd'}">${v.pass === true ? 'pass' : v.pass === false ? 'fail · kept' : 'sealing now'}</span></div></div>`).join('');
  const n = (p) => S.verdicts.filter((v) => v.pass === p).length;
  const failedNow = S.verdicts.filter((v) => v.pass === false).map((v) => v.id);
  $('facet').innerHTML = run ? `${n(true)} claims passed · ${n(false)} failed and kept${failedNow.length ? ' (' + esc(failedNow.join(', ')) + ')' : ''} · each lit face of the crystal is one claim: hover or tap it` : 'Sealing now · the gold faces are its claims';
  const sl = S.slices && Array.isArray(S.slices.slices) && run && S.slices.seal === run.seal ? S.slices.slices : [];
  $('sliceScores').innerHTML = sl.length ? `<p><b>Each slice, reported, not judged.</b> ${sl.map((x) => `${esc(x.slice)}: ${esc(x.found)} of ${esc(x.planted)} found, ${esc(x.decoysClean)} of ${esc(x.decoys)} decoys clean${x.falseGreen ? ', ' + esc(x.falseGreen) + ' read as safe' : ''}`).join('; ')}. Scored again from the sealed files: <a href="data/slices.json">the record</a>.</p>` : run ? '' : SEALING;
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
const CC = [['ccRepos', 'repos'], ['ccLines', 'linesPerRepo'], ['ccRows', 'rowsPerRepo'], ['ccMinutes', 'minutesPerRow'], ['ccChecks', 'checksPerYear'], ['ccYears', 'years'], ['ccChange', 'changeShare'], ['ccRate', 'dayRate']];
function cost() {
  const input = Object.fromEntries(CC.map(([id, k]) => { const e = $(id), v = e && typeof e.value === 'string' && e.value.trim() !== '' ? Number(e.value) : NaN; return [k, v]; }));
  const r = COSTCASE.costCase(input), n = (x) => Math.round(x).toLocaleString('en-GB'), gbp = (x) => (x < 0 ? '\u2212£' : '£') + n(Math.abs(x));
  const row = (label, s) => `<tr><td>${label}</td><td>${n(s.hours)}</td><td>${n(s.days)}</td><td>${gbp(s.pounds)}</td></tr>`;
  $('costOut').innerHTML = `<table class="tbl"><thead><tr><th>${r.inputs.checksPerYear * r.inputs.years > 1 ? n(r.inputs.checksPerYear * r.inputs.years) + ' checks, the later ones on the changed code' : 'One inventory'}</th><th>Hours</th><th>Staff days</th><th>Cost</th></tr></thead><tbody>${row('<b>By hand</b>: every line read', r.manual)}${row('<b>With the map</b>: every row checked by a person', r.mapped)}<tr><td><b>${r.saving.hours < 0 ? 'Costs more with the map' : 'Saved'}</b></td><td>${n(Math.abs(r.saving.hours))}</td><td>${n(Math.abs(r.saving.days))}</td><td>${gbp(Math.abs(r.saving.pounds))} (${Math.abs(r.saving.share)}%)</td></tr></tbody></table><p>${r.inputs.checksPerYear * r.inputs.years > 1 ? 'Of which the first inventory: ' + n(r.manual.hoursFirst) + ' hours by hand, ' + n(r.mapped.hoursFirst) + ' with the map. ' : ''}${r.breakEvenMinutes === null ? 'With no rows to check, the map costs no checking time.' : 'The map stops saving time if one row takes longer than ' + n(r.breakEvenMinutes) + ' minutes to check'}${r.breakEvenRows === null ? '.' : ', or if a repository reports more than ' + n(r.breakEvenRows) + ' rows at ' + n(r.inputs.minutesPerRow) + ' minutes each.'}</p><p>Worked out with: ${n(r.inputs.repos)} repositories, ${n(r.inputs.linesPerRepo)} lines and ${n(r.inputs.rowsPerRepo)} rows each, ${n(r.inputs.minutesPerRow)} minutes a row, ${n(r.inputs.checksPerYear * r.inputs.years)} check${r.inputs.checksPerYear * r.inputs.years === 1 ? '' : 's'}, ${n(r.inputs.changeShare)}% changing between checks, £${n(r.inputs.dayRate)} a day. A blank or impossible entry takes its starting number.</p>`;
  $('costSources').innerHTML = '<ul>' + Object.values(COSTCASE.SOURCES).map((s) => `<li>${esc(s)}</li>`).join('') + '</ul>';
}
const ready = (async () => {
  const published = await getJSON('data/published.json');
  S.run = published && published.run ? await getJSON('data/run.json') : null;   // asked for only when it is on file
  S.slices = S.run ? await getJSON('data/slices.json') : null;   // each slice of the judged corpus, scored again from the sealed files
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
