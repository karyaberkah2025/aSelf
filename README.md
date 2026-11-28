# FRONTIER — Provably Correct Software Development OS

**Product identity:** FRONTIER  
**Product direction:** Software Development OS / Provably Correct Development OS (Option B)  
**Repository status:** selected green engineering baseline integrated; production-worker acceptance remains pending

FRONTIER is a research and engineering project exploring a development system that connects specifications, synthesis, execution controls, independent verification, provenance, and auditable evidence. Its long-term ambition is not a claim of present-day completeness or production readiness.

## Product lanes

- **Lane R — Research & Core Engine:** synthesis semantics, search/completeness, formal reasoning, independent verification, identity, evidence, and trust infrastructure.
- **Lane P — Software Development OS:** workspace, specification/contract registry, content-addressed artifacts, synthesis workspace, verification center, engineering workflow, and evidence management.
- **Cross-cutting runtime/security:** isolation, authorization, containment, revocation, recovery, and trusted execution. This is infrastructure shared by both product lanes, not a third product lane.

## Integration baseline — 28 November 2026

A selected runtime, sandbox, and TCB baseline has been imported from exact source commit `b9ec88f27aa6a6fde8582061c8364137eac70af8`, which passed GitHub Actions Run #257. That run recorded **824 passed, 1 deselected**, successful static security gates, a passing declared TCB deployment probe, and passing delegated lifecycle checks.

This is scoped engineering evidence, not a blanket security or production-readiness claim. The TCB probe explicitly recorded `worker_execution: NOT_EXERCISED` and a null final attestation bundle. See [the baseline integration evidence](docs/GREEN_BASELINE_INTEGRATION_2026-11-28.md) for exact run IDs, results, and remaining limits.

