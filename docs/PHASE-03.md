# Phase 03 — Scanner interface

Implemented:
- Interactive hostname input and client-side hostname validation
- Clear invalid-input feedback
- Accepted-domain state that explicitly says no network scan has occurred
- Scanner signal cards for TLS, key exchange, PQC and CDN
- Responsive scanner layout and accessibility labels
- Scanner component separated from the homepage

Not implemented:
- DNS resolution or TLS handshake
- Hybrid key-exchange detection
- Readiness score or real scan report

Those belong to Phase 04 onward. The accepted-domain state is not a scan result.
