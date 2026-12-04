# Phase 11 — SEO, Analytics, Testing & Hardening

## Delivered
- **SEO:** `sitemap.xml`, `robots.txt` (blocks `/api/`), canonical URLs, Open Graph/Twitter metadata, generated OG image, WebSite JSON-LD, metadata for `/vendors` via a route layout.
- **Analytics:** optional cookie-free Plausible, enabled only when `NEXT_PUBLIC_PLAUSIBLE_DOMAIN` is set. Scan domains and form contents are never sent.
- **Security headers** (`next.config.ts`): CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy.
- **Resilience:** `error.tsx` boundary.
- **Tests (Vitest):** lead validation, hostname validation for the scanner, readiness classification rules (hybrid PQC is never confirmed without an observed group).
- **CI:** GitHub Actions runs lint, typecheck, tests and build.

## Run
```bash
npm install
npm run lint && npm run typecheck && npm test && npm run build
```

## Known limits
- CSP allows `'unsafe-inline'` scripts/styles because Next.js injects inline bootstrap code; move to nonce-based CSP later.
- HSTS has no `preload` directive. Add it only after confirming every subdomain serves HTTPS.
- No end-to-end tests, no tests for the live network scanner or SSRF IP blocklist (unexported); consider exporting and testing it.
- No privacy policy page yet. Add one before enabling analytics or collecting real leads.
- Not run here: install, lint, typecheck, tests, build.
