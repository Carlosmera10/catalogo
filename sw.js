// Service worker de Catálogo
// - Primero intenta descargar de internet (así siempre ves la última versión);
//   solo si no hay conexión usa la copia guardada.
// - Solo atiende archivos de su propia carpeta (/catalogo/), nunca los de otras apps del dominio.
// - Solo toca sus propias cachés (las que empiezan por «catalogo-») y, sin conexión, solo lee
//   de la suya: nunca de las cachés de otras apps del dominio.
// - Si cambias este archivo, sube antes el número de CACHE.
const CACHE = "catalogo-v4";
const FILES = ["./", "index.html", "app.webmanifest", "icon-192.png", "icon-512.png", "icon-maskable-512.png"];
const SCOPE = new URL(self.registration.scope).pathname;

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES.map(f => new Request(f, { cache: "reload" })))));
  self.skipWaiting();
});

self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(k => k.startsWith("catalogo-") && k !== CACHE).map(k => caches.delete(k))
  )));
  self.clients.claim();
});

self.addEventListener("fetch", e => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== location.origin || !url.pathname.startsWith(SCOPE)) return;
  e.respondWith(
    fetch(req, { cache: "no-store" })
      .then(res => {
        if (res.ok && res.type === "basic") { const copy = res.clone(); caches.open(CACHE).then(c => c.put(req, copy)); }
        return res;
      })
      .catch(() => caches.open(CACHE).then(c => c.match(req, { ignoreSearch: true }).then(r => r || c.match("index.html"))))
  );
});
