/* Saltmarsh tide tables - service worker
 * Shell is cache-first; tide data is network-first with a 6h stale fallback.
 * Bump SHELL_VERSION whenever anything in SHELL_ASSETS or VENDOR changes.
 */
const SHELL_VERSION = 'v23';
const SHELL_CACHE = `saltmarsh-shell-${SHELL_VERSION}`;
const DATA_CACHE = 'saltmarsh-data';

const SHELL_ASSETS = [
  '/',
  '/index.html',
  '/app.css',
  '/app.js',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/manifest.webmanifest',
];

// CDN libraries are fetched with their SRI hash so a swapped file never reaches the cache.
const VENDOR = [
  {
    url: 'https://cdn.example.net/libs/idb-lite/6.2.1/idb-lite.min.js',
    integrity: 'sha384-xW+oXbZlBUe/Gm1LAfaC/6r2RjW3sd3P5SQXCss4fiwuhUIeZ+BbboukFsD5OS1W',
  },
  {
    url: 'https://cdn.example.net/libs/sparkplot/3.0.2/sparkplot.min.js',
    integrity: 'sha384-cZjIN3vciI7sY2TW46oj6dAc8iktbE/mD/ETJ2I9EQSWUxoF7MQ2BmgWqXNDgEyD',
  },
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(SHELL_CACHE);
      await cache.addAll(SHELL_ASSETS);
      await Promise.all(
        VENDOR.map(async ({ url, integrity }) => {
          const res = await fetch(url, { integrity, mode: 'cors', credentials: 'omit' });
          if (!res.ok) throw new Error(`vendor ${url} -> ${res.status}`);
          await cache.put(url, res);
        }),
      );
      await self.skipWaiting();
    })(),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    (async () => {
      const keep = new Set([SHELL_CACHE, DATA_CACHE]);
      for (const name of await caches.keys()) {
        if (!keep.has(name)) await caches.delete(name);
      }
      await self.clients.claim();
    })(),
  );
});

const SIX_HOURS = 6 * 60 * 60 * 1000;

async function networkFirst(request) {
  const cache = await caches.open(DATA_CACHE);
  try {
    const fresh = await fetch(request);
    if (fresh.ok) {
      const copy = fresh.clone();
      const headers = new Headers(copy.headers);
      headers.set('x-sw-fetched-at', String(Date.now()));
      await cache.put(request, new Response(await copy.blob(), { status: copy.status, headers }));
    }
    return fresh;
  } catch (err) {
    const cached = await cache.match(request);
    const fetchedAt = Number(cached?.headers.get('x-sw-fetched-at') ?? 0);
    if (cached && Date.now() - fetchedAt < SIX_HOURS) return cached;
    throw err;
  }
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET') return;

  if (url.pathname.startsWith('/api/tides/')) {
    event.respondWith(networkFirst(event.request));
    return;
  }

  event.respondWith(
    caches.match(event.request).then((hit) => hit || fetch(event.request)),
  );
});
