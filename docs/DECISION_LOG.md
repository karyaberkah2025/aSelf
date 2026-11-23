# FRONTIER Decision Log

This is a working decision record. Entries distinguish current operating decisions from historical design candidates. It is not a substitute for owner-ratified specifications.

## D-REPO-001 — Unified repository target

- **Decision:** `karyaberkah2025/aSelf` is the new consolidation target for FRONTIER.
- **Status:** ACTIVE.
- **Rationale:** owner created this repository after the prior GitHub Actions billing issue.
- **Constraint:** historical repositories remain source/provenance references; no blind merge.

## D-REPO-002 — Protected historical baseline

- **Decision:** `endoweers-dotcom/dongOw` remains protected/read-only.
- **Status:** ACTIVE.
- **Constraint:** do not push, merge, rebase, or rewrite its branches as part of consolidation.

## D-ROLE-001 — GPT/Qwen authority split

- **Decision:** GPT is engineering lead and integrator; Qwen is independent adversarial reviewer; owner is final approver.
- **Status:** ACTIVE.
- **Required loop:** inspect → implement → test → adversarial review → adjudicate/fix → rerun → owner approval.

## D-OPS-001 — GitHub-only operating environment

- **Decision:** keep the workflow centered on GitHub; do not introduce VS Code or extra local environments unless owner requests it.
- **Status:** ACTIVE.
- **Constraint:** GitHub-hosted Linux VM execution is not free by assumption; account quota/budget must be checked before use.

## D-COST-001 — Actions pause

- **Decision:** no GitHub Actions workflow creation, dispatch, rerun, or trigger in the current bootstrap/reconciliation phase.
- **Status:** ACTIVE until owner explicitly clears it and account quota/budget is confirmed safe.
- **Rationale:** historical Actions minutes were exhausted and the owner explicitly requested no Actions.
- **Consequence:** pushes that could trigger existing workflows are prohibited on historical repos; new `aSelf` currently has no workflow YAML.

## D-B0-001 — Source reconciliation before code migration

- **Decision:** reconcile exact historical source identities, APIs/imports, tests, and evidence before importing implementation.
- **Status:** ACTIVE.
- **Exit condition:** source-backed migration manifest and Qwen adversarial review.

## D-PHASEB-001 — Supervisor Durable Admission Registry

- **Decision:** owner previously approved Phase B as a future workstream on 20 Nov 2026.
- **Status:** APPROVED_AS_FUTURE_WORKSTREAM / IMPLEMENTATION_BLOCKED_PENDING_B0_B1_B2.
- **Constraint:** SQLite WAL, synchronous FULL, BEGIN IMMEDIATE, expected-version CAS, event chain, and external monotonic anchor remain provisional until source topology and contracts are reconciled and ratified.
- **No exactly-once claim:** database transactions cannot atomically include kernel/cgroup/process side effects.

## D-SEC-001 — Fail-closed evidence semantics

- **Decision:** PASS, FAIL, BLOCKED, NOT_RUN, SKIPPED, CANDIDATE, MODEL_ONLY, and OWNER_ACCEPTED remain distinct.
- **Status:** ACTIVE.
- **Constraint:** no promotion of a blocked/skipped/model-only result to PASS.

## D-DATA-001 — Qwen source confidentiality

- **Decision:** treat unpublished FRONTIER source, methods, threat models, and raw experimental data as confidential until the exact Qwen product terms and data controls have been verified.
- **Status:** ACTIVE.
- **Consequence:** first review may use repository documentation and non-sensitive metadata only; source sharing requires owner confirmation.

## D-BASELINE-001 — Candidate baseline is not final baseline

- **Decision:** `8e05037b04dc96827fdf19ad36a89e59760a4ef4` remains a historical strict-lifecycle candidate reference, not owner-ratified final baseline.
- **Status:** ACTIVE.
- **Constraint:** verify exact object, ancestry, source tree, and run/artifact binding before using it as integration base.
