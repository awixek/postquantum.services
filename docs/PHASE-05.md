# Phase 05 — PQC detection model and readiness scoring

## What this phase adds

- A typed evidence model with four distinct states: `verified`, `not_observed`, `unsupported`, and `inconclusive`.
- A conservative classifier for directly observed negotiated groups.
- Recognition of hybrid group labels such as `X25519MLKEM768` only when a dedicated probe supplies the negotiated group.
- A transparent 100-point **provisional endpoint signal score**.
- Confidence and unknown-check counts.
- UI evidence breakdown and explicit score limitations.

## Important technical boundary

The current scanner still uses Node.js' standard TLS API. That API does not reliably expose the negotiated TLS supported-group / ServerHello key_share identifier. Therefore this phase deliberately passes no negotiated group to the assessment function. It does **not** infer PQC from TLS 1.3, cipher suites, certificates, or ephemeral-key metadata.

Consequently, the present live scan will normally classify PQC as `not_verified`, award no hybrid-key-exchange points, and show low confidence. This is honest unknown information, not proof that the endpoint is classical-only.

`X25519MLKEM768` is a hybrid group combining classical X25519 with ML-KEM-768. It is not synonymous with a standalone ML-KEM operation.

## Scoring rubric

| Signal | Maximum |
|---|---:|
| Directly verified negotiated hybrid key exchange | 60 |
| TLS 1.3 negotiated | 20 |
| PQ certificate-chain signature posture | 10 |
| Cryptographic inventory coverage | 10 |
| **Total** | **100** |

Unsupported or unknown checks receive zero points and remain explicitly marked unknown. This score is only an endpoint-observation summary, not an organization-wide PQC readiness rating, audit, or compliance certification.

## Next technical dependency

A dedicated TLS probe must be integrated to offer and parse supported hybrid groups and directly inspect the negotiated ServerHello key_share. The probe must be version-pinned, safely invoked, timeout-bounded, output-limited, and tested in the intended deployment runtime. Certificate-chain signature analysis and multi-host inventory are also still outstanding.
