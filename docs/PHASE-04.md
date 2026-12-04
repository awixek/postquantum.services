# Phase 04 — DNS and TLS probe engine

Implemented:
- Node.js server-side POST endpoint at `/api/scan`
- Hostname-only validation (rejects URLs, paths, credentials, ports and IP literals)
- DNS A/AAAA lookup and limited CNAME observation
- Fail-closed checks for common private, loopback, link-local, documentation and reserved IP ranges
- Pinned TCP connection to a validated DNS address, with hostname SNI
- TLS 1.2+ negotiation, protocol, cipher, certificate and ephemeral-key observations
- Bounded connect and overall scan timeouts
- Generic error responses and a best-effort process-local request limiter
- Scanner UI now calls the API and displays observations

Important limitations:
- Node's standard TLS API does not reliably expose the negotiated TLS supported-group identifier on all runtimes. This phase therefore never claims hybrid ML-KEM support and reports PQC as `not_verified`.
- The in-memory limiter is not shared across Vercel serverless instances. A distributed limiter must be added before public launch.
- IP-range filtering is conservative but should receive independent security review and additional edge-case testing before production exposure.
- The scanner is not a compliance certification, full CBOM or internal infrastructure audit.
- The UI displays raw observations only; no readiness score is computed in this phase.

API:
`POST /api/scan`
JSON body: `{ "domain": "example.com" }`
