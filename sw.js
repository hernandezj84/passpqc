// Offline support. The page is network-first; every other file is cache-first.
// VERSION and ASSETS are written by tools/build-sw.mjs (`make build`). Do not edit them by hand.
const VERSION = '02ff8d3d0de8';
const ASSETS = [
  'app.js',
  'authenticator.js',
  'crypto.js',
  'db.js',
  'icons/icon-180.png',
  'icons/icon-192.png',
  'icons/icon-512.png',
  'index.html',
  'manifest.webmanifest',
  'pqc.js',
  'styles.css',
  'vendor/curves-2.5.2/abstract/curve.js',
  'vendor/curves-2.5.2/abstract/edwards.js',
  'vendor/curves-2.5.2/abstract/fft.js',
  'vendor/curves-2.5.2/abstract/frost.js',
  'vendor/curves-2.5.2/abstract/hash-to-curve.js',
  'vendor/curves-2.5.2/abstract/modular.js',
  'vendor/curves-2.5.2/abstract/montgomery.js',
  'vendor/curves-2.5.2/abstract/oprf.js',
  'vendor/curves-2.5.2/ed25519.js',
  'vendor/curves-2.5.2/utils.js',
  'vendor/hashes-2.5.1/_md.js',
  'vendor/hashes-2.5.1/_u64.js',
  'vendor/hashes-2.5.1/sha2.js',
  'vendor/hashes-2.5.1/sha3.js',
  'vendor/hashes-2.5.1/utils.js',
  'vendor/post-quantum-0.8.1/_hashes.js',
  'vendor/post-quantum-0.8.1/ml-kem.js',
  'vendor/post-quantum-0.8.1/utils.js',
];

const PREFIX = 'passjoppy-vault-'; // other apps on the same origin have their own caches
const CACHE = PREFIX + VERSION;
const PAGE_TIMEOUT_MS = 4000;

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    // 'reload' skips the HTTP cache, so a new version never stores old files.
    await cache.addAll(ASSETS.map((url) => new Request(url, { cache: 'reload' })));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) {
      if (key.startsWith(PREFIX) && key !== CACHE) await caches.delete(key);
    }
    await self.clients.claim();
  })());
});

async function page(request) {
  try {
    const response = await fetch(request, { signal: AbortSignal.timeout(PAGE_TIMEOUT_MS) });
    if (response.ok) return response;
  } catch { /* offline or too slow: use the cached page */ }
  return (await caches.match('index.html', { cacheName: CACHE })) ?? Response.error();
}

const asset = async (request) =>
  (await caches.match(request, { cacheName: CACHE })) ?? fetch(request);

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET' || new URL(request.url).origin !== location.origin) return;
  event.respondWith(request.mode === 'navigate' ? page(request) : asset(request));
});
