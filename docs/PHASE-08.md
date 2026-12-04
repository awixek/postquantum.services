# Phase 08 — PQC Migration Guide

## Delivered
- Added `/guide` with an overview of NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).
- Clarifies key encapsulation vs digital signatures; ML-KEM is not a general-purpose data-encryption algorithm.
- Added Harvest Now, Decrypt Later (HNDL) risk context.
- Added a six-stage migration sequence: discover, prioritize, design, pilot, migrate, retire/review.
- Added a starter cryptographic inventory checklist and practical implementation considerations.
- Added links to the official NIST publication pages and route-specific metadata.
- Existing scanner, report export and vendor directory are preserved.

## Accuracy and scope
This is educational guidance, not a compliance assessment or certification. Requirements and deadlines vary by jurisdiction, sector, regulator, procurement terms and system classification. Do not state that one universal December 2026 mandate applies to all organizations.

The guide does not prescribe one algorithm for every workload. Selection depends on use case, protocol, implementation maturity, interoperability, validation/certification requirements and the organization's threat model. Hybrid deployment may be appropriate in some transitions, but must be evaluated and tested for the specific protocol and environment.

## Not included in this phase
- User accounts or saved inventories
- Interactive persistence or database-backed checklists
- Automated CBOM discovery
- Organization-specific migration plans
- Legal/compliance determination
- Vendor integrations or procurement workflows

## Verification
The archive structure is checked. A full Next.js install, lint and production build have not been run in this environment. Run `npm install`, `npm run lint` and `npm run build` locally before deployment.
