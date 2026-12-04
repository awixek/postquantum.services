# Phase 07 — Vendors Directory & Filters

## Implemented
- Added the `/vendors` route.
- Added 12 initial vendor discovery listings.
- Added six categories: Cloud KMS, TLS / Network, HSM, CBOM / Audit, PKI / Certificates, and PQC Software.
- Added client-side search across vendor, product, category and capability text.
- Added category filters, result count and clear-filters action.
- Added vendor cards with product summary, capability tags, evidence notes and official website links.
- Added a vendor-featured CTA section as a UI placeholder.

## Not implemented in this phase
- No vendor submission backend, authentication, moderation workflow or database.
- No payment provider or paid listing checkout.
- No independent verification badge or paid featured status.
- No vendor detail sub-pages; details are currently displayed in cards.

## Directory data caution
Listings are discovery starting points, not endorsements or certifications. Product support may depend on release, plan, geography, firmware and configuration. Recheck first-party documentation and obtain written confirmation before procurement.

## Validation
The archive structure and ZIP integrity are checked during packaging. Run `npm install`, `npm run lint` and `npm run build` in the project environment before deployment.
