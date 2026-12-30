import path from "node:path";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

/**
 * Self-contained offline-first Service Worker emitter (zero external deps).
 * Generates dist/sw.js precaching ONLY local build output assets so the PWA
 * operates 100% offline with connect-src 'self' and zero third-party requests.
 */
function btlOfflineSwPlugin(): Plugin {
  return {
    name: "btl-offline-sw",
    apply: "build",
    generateBundle(_options, bundle) {
      const assets = new Set<string>([
        "/",
        "/index.html",
        "/manifest.webmanifest",
        "/icon.svg",
        "/assets/revenue-cert.svg",
        "/assets/rti-folder.svg",
        "/assets/land-parcel.svg",
      ]);
      for (const fileName of Object.keys(bundle)) {
        if (!fileName.endsWith(".map") && fileName !== "sw.js") {
          assets.add("/" + fileName);
        }
      }
      const cacheName = `btl-verifier-v1-${Date.now().toString(36)}`;
      const precacheList = JSON.stringify(Array.from(assets).sort());
      const swSource = `/* BTL Offline-First Verifier Service Worker — local assets only */
const CACHE_NAME = ${JSON.stringify(cacheName)};
const PRECACHE_URLS = ${precacheList};

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_URLS)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  // Only handle same-origin non-API static assets; never cache API responses.
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;

  event.respondWith(
    caches.match(req).then((cached) => {
      if (cached) return cached;
      return fetch(req)
        .then((res) => {
          if (res.ok && res.type === "basic") {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(req, copy));
          }
          return res;
        })
        .catch(() => {
          if (req.mode === "navigate") {
            return caches.match("/index.html");
          }
          return Response.error();
        });
    })
  );
});
`;
      this.emitFile({
        type: "asset",
        fileName: "sw.js",
        source: swSource,
      });
    },
  };
}

const LOCAL_PROXIES = {
  "/api/btl": {
    target: "http://127.0.0.1:8000",
    changeOrigin: true,
    rewrite: (path: string) => path.replace(/^\/api\/btl/, ""),
  },
  "/api/rev": {
    target: "http://127.0.0.1:8201",
    changeOrigin: true,
    rewrite: (path: string) => path.replace(/^\/api\/rev/, ""),
  },
  "/api/rti": {
    target: "http://127.0.0.1:8202",
    changeOrigin: true,
    rewrite: (path: string) => path.replace(/^\/api\/rti/, ""),
  },
  "/api/land": {
    target: "http://127.0.0.1:8203",
    changeOrigin: true,
    rewrite: (path: string) => path.replace(/^\/api\/land/, ""),
  },
  "/api/rm": {
    target: "http://127.0.0.1:8301",
    changeOrigin: true,
    rewrite: (path: string) => path.replace(/^\/api\/rm/, ""),
  },
  "/api/lm": {
    target: "http://127.0.0.1:8302",
    changeOrigin: true,
    rewrite: (path: string) => path.replace(/^\/api\/lm/, ""),
  },
};

const STRICT_SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy":
    "camera=(), microphone=(), geolocation=(), payment=(), interest-cohort=()",
};

const pinnedKeysOverride = process.env.BTL_PINNED_KEYS_OVERRIDE;

export default defineConfig({
  plugins: [react(), tailwindcss(), btlOfflineSwPlugin()],
  resolve: pinnedKeysOverride
    ? {
        alias: [
          {
            find: /^(?:.*[/\\])?pinnedKeys\.json$/,
            replacement: path.resolve(pinnedKeysOverride),
          },
        ],
      }
    : undefined,
  server: {
    host: "127.0.0.1",
    port: 4173,
    headers: {
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
    },
    proxy: LOCAL_PROXIES,
  },
  preview: {
    host: "127.0.0.1",
    port: 4173,
    headers: STRICT_SECURITY_HEADERS,
    proxy: LOCAL_PROXIES,
  },
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
  },
});
