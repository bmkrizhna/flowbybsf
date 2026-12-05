// Flow — minimal service worker
// Goal: make the app installable and resilient to flaky connections,
// without ever serving a stale copy of the app while online.
// Strategy: network-first for the app page, cache-first for the small
// static icon/manifest assets, and hands-off for everything else
// (Supabase, fonts, analytics, etc. go straight to the network).

const CACHE_NAME = 'flow-shell-v52';
const STATIC_ASSETS = [
  '/manifest.json',
  '/assets/fonts/geomanist-regular.woff2',
  '/assets/fonts/geomanist-regular-italic.woff2',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/icon-192-maskable.png',
  '/icons/icon-512-maskable.png',
  '/icons/apple-touch-icon.png'
];

self.addEventListener('install', (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).catch(() => {})
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((names) =>
      Promise.all(names.filter((n) => n !== CACHE_NAME).map((n) => caches.delete(n)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // never touch cross-origin (Supabase, fonts, APIs)

  // The app shell itself: always prefer a fresh copy when online.
  if (req.mode === 'navigate' || url.pathname === '/' || url.pathname === '/index.html') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put('/index.html', copy)).catch(() => {});
          return res;
        })
        .catch(() => caches.match('/index.html'))
    );
    return;
  }

  // Small static assets: cache-first, they rarely change.
  // /assets/ files are content-hashed, so a cached copy is always correct.
  if (url.pathname.startsWith('/icons/') || url.pathname.startsWith('/assets/') || url.pathname === '/manifest.json') {
    event.respondWith(
      caches.match(req).then((cached) => cached || fetch(req).then((res) => {
        if (res.ok) { const copy = res.clone(); caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => {}); }
        return res;
      }))
    );
  }
});
