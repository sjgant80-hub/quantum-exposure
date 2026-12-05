/* eslint-env serviceworker */
/**
 * Offline shell for the vault client. On install we fetch every file listed in
 * the build's asset manifest and refuse to cache any whose bytes do not match the
 * digest the build recorded, so a tampered CDN edge cannot poison the offline app.
 */

const CACHE_NAME = 'vault-shell-v14';
const MANIFEST_URL = '/asset-manifest.json';

function toHex(buffer) {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function digestOf(response) {
  const body = await response.clone().arrayBuffer();
  return toHex(await crypto.subtle.digest('SHA-256', body));
}

async function fetchVerified(entry) {
  const response = await fetch(entry.url, { cache: 'no-store', credentials: 'same-origin' });
  if (!response.ok) {
    throw new Error(`${entry.url}: HTTP ${response.status}`);
  }
  const actual = await digestOf(response);
  if (actual !== entry.sha256) {
    throw new Error(`${entry.url}: digest mismatch (got ${actual.slice(0, 12)}...)`);
  }
  return response;
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    (async () => {
      const manifest = await (await fetch(MANIFEST_URL, { cache: 'no-store' })).json();
      const cache = await caches.open(CACHE_NAME);
      for (const entry of manifest.files) {
        await cache.put(entry.url, await fetchVerified(entry));
      }
      await self.skipWaiting();
    })(),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    (async () => {
      const names = await caches.keys();
      await Promise.all(names.filter((n) => n !== CACHE_NAME).map((n) => caches.delete(n)));
      await self.clients.claim();
    })(),
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;
  if (new URL(request.url).origin !== self.location.origin) return;
  if (request.url.includes('/api/')) return; // never serve vault data from cache

  event.respondWith(
    caches.match(request).then((hit) => hit || fetch(request)),
  );
});
