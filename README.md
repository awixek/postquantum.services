# postquantum.services

A PQC readiness information and assessment platform.

## Current status

Phases 01–11 are implemented; Phase 12 (final integration and deployment) is in progress. See `docs/ROADMAP.md` and `docs/PHASE-12.md`.

Implemented: homepage, domain scanner (DNS/TLS observation with SSRF controls), evidence-based readiness scoring, JSON/print reports, vendor directory, migration guide, consultation lead capture (Supabase), shared rate limiting, optional Resend notifications, SEO, optional Plausible analytics, privacy policy, tests and CI.

Known limitation: hybrid PQC key exchange cannot be verified from Node's TLS API, so scans report PQC as `not_verified`. See `docs/PHASE-05.md`.

Not yet confirmed: `npm run lint`, `typecheck`, `test` and `build` have not been run in this repository's authoring environment. Run them before deploying (see `docs/PHASE-12.md`).

## Requirements

- Node.js 20.9 or newer
- npm

## Run locally

```bash
npm install
npm run dev
```

Open http://localhost:3000.

## Build check

```bash
npm run build
```

## Project principles

- Do not label a domain quantum-safe based on TLS version alone.
- Distinguish TLS version, negotiated key exchange, certificate/signature algorithms and deployment coverage.
- Treat a public-domain scan as a limited external observation, not a complete cryptographic inventory.
- Keep secrets in server-side environment variables; never commit `.env` files.
- Scanner work in later phases must include SSRF defenses, DNS/IP validation, timeouts, rate limiting and bounded resource use.

## Phases

1. Foundation and design system
2. Landing page
3. Scanner interface
4. TLS/DNS probe service
5. PQC detection and scoring
6. Reports
7. Vendor directory
8. Migration guide
9. Consultation leads
10. Database and integrations
11. SEO, analytics and testing
12. Final integration and deployment

## Timeline wording

Do not claim a universal December 2026 NSA/NIST mandate unless a specific authoritative requirement and scope are verified. Show dated requirements with their issuing organization and source.


## Phase 05 status

Phase 05 adds evidence-based PQC classification and a provisional endpoint signal score. The current Node.js TLS probe cannot directly verify the negotiated hybrid key-exchange group, so hybrid PQC remains `not_verified` until a dedicated TLS probe is integrated. See `docs/PHASE-05.md`.


## Phase 06 status

Successful scans can now be exported as a structured JSON report or printed/saved as PDF through the browser. See `docs/PHASE-06.md`.


## Phase 07 — Vendors directory

The `/vendors` route contains searchable and filterable provider listings. See `docs/PHASE-07.md` for scope and limitations. Listings are discovery entries, not independent endorsements or verification.


## Phase 08 — PQC Migration Guide

The `/guide` route explains NIST FIPS 203/204/205, HNDL risk, a staged migration approach and a starter cryptographic inventory checklist. See `docs/PHASE-08.md` for scope and verification notes.


## Phase 09 — Consultation leads

The `/consultation` route captures leads through `POST /api/consultation`, stored in Supabase. See `docs/PHASE-09.md` for setup (SQL + env vars) and limitations.


## Phase 10 — Database & integrations

Shared Supabase-backed rate limiting and optional Resend lead notifications. See `docs/PHASE-10.md` for SQL and env setup.


## Phase 11 — SEO, analytics, testing & hardening

Sitemap, robots, security headers, optional Plausible analytics, Vitest tests and CI. See `docs/PHASE-11.md`.
