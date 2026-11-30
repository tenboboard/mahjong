// 電波がなくても、入り口の画面を開けるようにする。本体（暗号化済み）とキーは loader.js が IndexedDB に持つ。
'use strict';
const CACHE = 'mj-shell-c7a5e9ea7d3dc309', FILES = {"icon-512.png": "sha256-omT715TouT+k8nJxdRECcsfACVoE+4FCx5QJzZ7EPv8=", "icon.png": "sha256-EuWdouS5n7KGmT0/gk90F5gu9RZZPzAWGMgShkB6GWw=", "index.html": "sha256-iwtRsq5TVn4lGMoqQq+9IpP6Qai/0kkJF/bgqGYfn0U=", "loader.js": "sha256-c3nTGzTPNfJPVfcolG6mGqDjJo+WV/1NEVR9ickBzKo=", "manifest.webmanifest": "sha256-u/92DUBHrOFSyxvffsIR5JbRFyJn9nkX4PnKPBp59m4="}; // 名前 → 中身の SHA-256
self.addEventListener('install', e => {
  // 全部を正しい中身で受け取れたときだけ、新しい入り口に替わる（途中の控えに残った古い物を混ぜない）
  e.waitUntil(caches.open(CACHE).then(c => Promise.all(Object.keys(FILES).map(async f => {
    const r = await fetch(`${f}?v=${encodeURIComponent(FILES[f].slice(-12))}`, { cache: 'reload', integrity: FILES[f] });
    if (!r.ok) throw new Error(f);
    await c.put(f, new Response(await r.arrayBuffer(), { headers: { 'Content-Type': r.headers.get('Content-Type') || 'application/octet-stream' } }));
  }))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(l => Promise.all(l.filter(n => n.startsWith('mj-shell-') && n !== CACHE).map(n => caches.delete(n)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url), base = new URL('./', self.location).pathname;
  if (e.request.method !== 'GET' || u.origin !== self.location.origin || !u.pathname.startsWith(base)) return;
  const name = u.pathname.slice(base.length);
  if (name !== '' && !(name in FILES)) return; // keys.json と本体は、いつも通信
  e.respondWith(caches.open(CACHE).then(c => c.match(name || 'index.html')).then(r => r || fetch(e.request)));
});
