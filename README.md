# FRONTIER — Provably Correct Software Development OS

**Repository:** `karyaberkah2025/aSelf`  
**Product identity:** FRONTIER  
**Product direction:** Software Development OS / Provably Correct Development OS (Option B)  
**Repository status:** reconstruction foundation; integration not yet accepted

FRONTIER is a research and engineering project exploring a development system that connects specifications, synthesis, execution controls, independent verification, provenance, and auditable evidence. Its long-term ambition is not a claim of present-day completeness or production readiness.

## Product lanes

- **Lane R — Research & Core Engine:** synthesis semantics, search/completeness, formal reasoning, independent verification, identity, evidence, and trust infrastructure.
- **Lane P — Software Development OS:** workspace, specification/contract registry, content-addressed artifacts, synthesis workspace, verification center, engineering workflow, and evidence management.
- **Cross-cutting runtime/security:** isolation, authorization, containment, revocation, recovery, and trusted execution. This is infrastructure shared by both lanes, not a third product lane.

## Current repository posture

This initial commit establishes the reconstructed project map and governance records. It does **not** import or claim integration of historical implementation branches. The source repositories and candidate branches must be reconciled file-by-file before code is promoted here.

The master reconstruction records deliberately distinguish historical reports, recovered documents, source-inspected facts, candidate tests, runtime evidence, independent review, and owner acceptance.

## Important operating constraints

- Treat agents, generated code, worker processes, and supplied payloads as untrusted principals.
- Apply least privilege, bounded authority, minimized blast radius, and control-plane/execution-plane separation.
- Fail closed when strict prerequisites or trustworthy evidence are absent.
- Never equate `NOT_RUN`, `BLOCKED`, `SKIPPED`, or model-only tests with PASS.
- Do not claim complete synthesis, formal proof, strict isolation, production readiness, or novelty without evidence at the corresponding scope.
- Do not trigger GitHub Actions unless the owner separately authorizes it and the account's usage/billing position is confirmed safe.

## Start here

1. [Architecture](ARCHITECTURE.md)
2. [Security model](SECURITY.md)
3. [Reconstruction map](docs/RECONSTRUCTION_MAP.md)
4. [Research and evidence status](docs/RESEARCH_AND_EVIDENCE_STATUS.md)
5. [Integration plan](docs/INTEGRATION_PLAN.md)
6. [Contribution and validation rules](CONTRIBUTING.md)

## Status

**FOUNDATION_COMMITTED / SOURCE_RECONCILIATION_PENDING / NO_ACTIONS_WORKFLOWS**

This status describes the repository documentation only. It is not a system acceptance result.
