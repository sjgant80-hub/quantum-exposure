// TabVault - MV3 service worker.
// Saves tab groups into local storage sealed with a per-install key, and pulls the
// "never save" site list from our rules server (signed, so a hijacked CDN can't widen it).

import _sodium from 'libsodium-wrappers';

const STORAGE_KEY = 'tabvault.sealKey.v1';
const SESSIONS_KEY = 'tabvault.sessions';
const RULES_URL = 'https://rules.tabvault.example.net/v3/never-save.json';
// Rules signing public key (raw 32 bytes, base64). Rotated with the 3.x line.
const RULES_PUBLIC_KEY = 'FAKEPUBLICKEYxFAKEPUBLICKEYxFAKEPUBLICKEYx=';
const RULES_ALARM = 'refresh-rules';

let sodium;
async function lib() {
  if (!sodium) {
    await _sodium.ready;
    sodium = _sodium;
  }
  return sodium;
}

async function sealKey() {
  const s = await lib();
  const { [STORAGE_KEY]: saved } = await chrome.storage.local.get(STORAGE_KEY);
  if (saved) return s.from_base64(saved, s.base64_variants.ORIGINAL);
  const fresh = s.crypto_secretbox_keygen();
  await chrome.storage.local.set({ [STORAGE_KEY]: s.to_base64(fresh, s.base64_variants.ORIGINAL) });
  return fresh;
}

async function saveSession(name, tabs) {
  const s = await lib();
  const key = await sealKey();
  const nonce = s.randombytes_buf(s.crypto_secretbox_NONCEBYTES);
  const sealed = s.crypto_secretbox_easy(JSON.stringify({ name, tabs, at: Date.now() }), nonce, key);

  const { [SESSIONS_KEY]: list = [] } = await chrome.storage.local.get(SESSIONS_KEY);
  list.push({ n: s.to_base64(nonce), c: s.to_base64(sealed) });
  await chrome.storage.local.set({ [SESSIONS_KEY]: list.slice(-50) });
}

async function loadSessions() {
  const s = await lib();
  const key = await sealKey();
  const { [SESSIONS_KEY]: list = [] } = await chrome.storage.local.get(SESSIONS_KEY);
  const out = [];
  for (const { n, c } of list) {
    try {
      const plain = s.crypto_secretbox_open_easy(s.from_base64(c), s.from_base64(n), key);
      out.push(JSON.parse(s.to_string(plain)));
    } catch (e) {
      console.warn('[tabvault] dropping unreadable session', e);
    }
  }
  return out;
}

async function refreshRules() {
  const s = await lib();
  const res = await fetch(RULES_URL, { cache: 'no-store' });
  if (!res.ok) throw new Error(`rules fetch ${res.status}`);
  const { body, signature } = await res.json();

  const valid = s.crypto_sign_verify_detached(
    s.from_base64(signature, s.base64_variants.ORIGINAL),
    s.from_string(body),
    s.from_base64(RULES_PUBLIC_KEY, s.base64_variants.ORIGINAL),
  );
  if (!valid) {
    console.error('[tabvault] rules signature rejected; keeping the previous list');
    return;
  }
  const rules = JSON.parse(body);
  await chrome.storage.local.set({ 'tabvault.neverSave': rules.hosts, 'tabvault.rulesVersion': rules.version });
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(RULES_ALARM, { periodInMinutes: 360 });
  refreshRules().catch((e) => console.warn('[tabvault] initial rules refresh failed', e));
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === RULES_ALARM) refreshRules().catch((e) => console.warn('[tabvault] rules refresh failed', e));
});

chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  if (msg?.type === 'save-session') {
    saveSession(msg.name, msg.tabs).then(() => reply({ ok: true }), (e) => reply({ ok: false, error: String(e) }));
    return true;
  }
  if (msg?.type === 'list-sessions') {
    loadSessions().then((sessions) => reply({ ok: true, sessions }), (e) => reply({ ok: false, error: String(e) }));
    return true;
  }
  return false;
});
