const CACHE_NAME = 'rasd-cloud-v4';
const ASSETS = ['./', './index.html', './styles.css', './db.js', './app.js', './manifest.json'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE_NAME).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  if (e.request.url.includes('firebasedatabase.app')) return;
  e.respondWith(
    fetch(e.request).catch(() => caches.match(e.request))
  );
});
