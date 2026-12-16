const CACHE_VERSION = '2026-12-16-v32';
const CACHE_NAME = `rasd-cloud-${CACHE_VERSION}`;
const SHELL_ASSETS = [
  './',
  './index.html',
  './styles.css',
  './db.js',
  './app.js',
  './manifest.json'
];

self.addEventListener('install', e => {
  self.skipWaiting();
  e.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll(SHELL_ASSETS))
  );
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys =>
      Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;

  const url = new URL(e.request.url);
  // استثناء طلبات Firebase Auth و Realtime Database من الكاش نهائياً
  if (
    url.hostname.includes('firebasedatabase.app') ||
    url.hostname.includes('firebaseio.com') ||
    url.hostname.includes('googleapis.com')
  ) {
    return;
  }

  const isNavigation = e.request.mode === 'navigate' || (e.request.headers.get('accept') || '').includes('text/html');

  e.respondWith(
    fetch(e.request)
      .then(res => {
        if (res && res.status === 200 && url.origin === self.location.origin) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then(cache => cache.put(e.request, clone));
        }
        return res;
      })
      .catch(async () => {
        // الملاحظة ٢٣: الاحتياطي عند انقطاع الشبكة لصفحة HTML فقط مع حقن شريط تنبيه واضح
        if (isNavigation) {
          const cachedHtml = await caches.match('./index.html') || await caches.match(e.request);
          if (cachedHtml) {
            const htmlText = await cachedHtml.text();
            const noticeBar = '<div style="background:#8a5300;color:#fff;text-align:center;padding:8px 12px;font-weight:700;font-family:sans-serif;font-size:14px;">⚠️ أنت تعمل على نسخة محفوظة دون اتصال بالإنترنت — قد لا تعكس آخر التحديثات</div>';
            const injected = htmlText.replace(/<body[^>]*>/i, match => `${match}${noticeBar}`);
            return new Response(injected, {
              status: 200,
              headers: { 'Content-Type': 'text/html; charset=utf-8' }
            });
          }
        }
        return new Response('Offline', { status: 503, statusText: 'Service Unavailable' });
      })
  );
});


