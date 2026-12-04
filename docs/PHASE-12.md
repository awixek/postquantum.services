# Phase 12 — Final integration and deployment

## Done in this phase
- `/privacy` page, linked from the footer, the consultation consent checkbox and the sitemap.
- Removed the nested `<main>` on `/vendors`.
- Added `src/app/icon.svg` (Next.js serves it as the favicon).
- Vendor CTA no longer promises a non-existent later phase; it links to the consultation form.
- SSRF blocklist: `isPublicAddress` is exported and covered by `tests/ssrf.test.ts`. Added NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, `2001::/23` (includes Teredo `2001::/32`), `::/96` (IPv4-compatible), `3fff::/20` and `192.88.99.0/24`.
- README and roadmap statuses brought up to date.

## Verification status
The SSRF test cases (49) were executed directly with Node 22 against the real `isPublicAddress`; all passed. The Vitest suite, lint, typecheck and build were NOT run (package installs were unavailable).

## Owner checklist before launch
1. `npm install && npm run lint && npm run typecheck && npm test && npm run build`; fix failures; commit `package-lock.json`.
2. Fill in the `TODO(owner)` items in `src/app/privacy/page.tsx` (legal entity, contact email, retention period) and have it reviewed by counsel.
3. In Supabase run `supabase/consultation_leads.sql`, then `supabase/phase10.sql`.
4. Set `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RATE_LIMIT_SECRET` in the host. Optional: Resend variables, `NEXT_PUBLIC_PLAUSIBLE_DOMAIN`.
5. Smoke test on the deployed site: real scan, lead lands in Supabase, rate limit rows appear in `rate_limits` (the limiter silently falls back to per-instance limits).
6. Independent review of the SSRF controls (Phases 04, 11).

## Open decision
Dedicated TLS probe for hybrid key-exchange detection (not in the roadmap). Until built, PQC stays `not_verified`.

## Optional hardening
Nonce-based CSP instead of `'unsafe-inline'`; HSTS preload only once all subdomains serve HTTPS; end-to-end tests.
