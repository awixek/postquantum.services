# Development roadmap

| Phase | Deliverable |
|---|---|
| 01 | Foundation and design system — implemented |
| 02 | Landing page — implemented |
| 03 | Scanner interface — implemented |
| 04 | TLS/DNS probe service — implemented (SSRF controls; independent review still pending) |
| 05 | PQC detection and transparent scoring — implemented (hybrid PQC reported as `not_verified`; no dedicated TLS probe yet) |
| 06 | Detailed reports — implemented (JSON export, print/PDF) |
| 07 | Vendor directory — implemented (search, category filters, vendor cards) |
| 08 | Migration guide — implemented (standards overview, HNDL, roadmap, inventory checklist) |
| 09 | Consultation lead capture — implemented (form, validated API, Supabase storage) |
| 10 | Database and integrations — implemented (shared rate limiting, lead email notification) |
| 11 | SEO, analytics, testing and hardening — implemented |
| 12 | Final integration and deployment — in progress (see `docs/PHASE-12.md`) |

Each phase should leave the repository in a buildable state.
