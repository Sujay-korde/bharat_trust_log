# Bharat Trust Log (BTL) — Offline-First Verifier PWA (`apps/verifier-pwa`)

> **Zone:** `TB-4` (`COMP-11`) · **Mode:** `SYNTHETIC DEMO ONLY — DO NOT SUBMIT REAL PII`
> Never claims legal status, factual accuracy, or immunity to tampering.

## Stack (`ADR-01`)
- React + TypeScript (`strict: true`) + Vite + Tailwind CSS v4 (DigiLocker-inspired civic palette, zero purple)
- `@noble/ed25519` (`3.3.0`) + browser Web Crypto API (`crypto.subtle.digest('SHA-256', ...)`)
- Zero external runtime dependencies: system font stacks, inline civic SVG icon, self-contained Vite-generated `sw.js` precaching only local `dist/` assets
- Strict CSP: `connect-src 'self'` (same-origin Vite proxy paths `/api/btl`, `/api/rev`, `/api/rti`, `/api/land`, `/api/rm`, `/api/lm`)

## Native Non-Docker Local Launch
Since Docker is not required (or installed on some hosts), run directly with Node 24 + npm:

```bash
cd apps/verifier-pwa
npm install        # first time only
npm run dev        # dev server + same-origin proxies on http://127.0.0.1:4173
```

To test the production static offline bundle with Service Worker:

```bash
cd apps/verifier-pwa
npm run build      # tsc --noEmit && vite build -> dist/ (includes sw.js)
npm run preview    # serves dist/ + proxies on http://127.0.0.1:4173
```

> **Security headers note (`vite preview` vs. `nginx.conf`):** Browsers ignore `frame-ancestors 'none'` inside HTML `<meta http-equiv="Content-Security-Policy">` tags. Therefore `vite.config.ts` attaches strict HTTP response headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`) to `preview.headers`, mirroring `nginx.conf` (which also repeats them on `location = /sw.js`). Same-origin Vite proxies (`/api/*`) are dev/preview-only helpers; `dist/sw.js` explicitly bypasses all `/api/*` paths and cross-origin requests so API responses are never cached.

Run tests:

```bash
cd apps/verifier-pwa
npm test           # Vitest: golden vector parity, negative tamper, TEST-05/10, FS-12, monitor DEGRADED
```

## Makefile Shortcuts (from repo root)
- `make web-dev`
- `make web-build`
- `make web-test`

## Offline Verification & Honest Limits (`A02`, `T14`, `T15`, `T17`, `T18`)
- Offline proof bundle verification executes 100% locally with **zero `fetch()` calls** and **never** calls `POST /v1/verify`.
- `TB-1` / `TB-2` / `TB-3` simulated independence runs on a single host (`A02`).
- Every matched offline result displays verbatim:
  > "This record matches an entry in the log as of the saved checkpoint, dated {X}. Offline, it cannot show later corrections or revocations, or that others saw the same log."
