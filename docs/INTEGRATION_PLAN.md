# Unified Repository Integration Plan

**Current phase:** W0 — repository foundation and source reconciliation.  
**Execution mode:** GitHub repository operations only. No Actions runs or workflow files in this phase.

## Phase W0 — Freeze lineage and inspect exact source

1. Inventory the new `karyaberkah2025/aSelf` repository and record its HEAD.
2. Read-only inspect historical `endoweers-dotcom/aSELF-` and protected `endoweers-dotcom/dongOw`.
3. Record all relevant branch heads, merge bases, commit SHAs, file trees, source hashes, workflows, dependencies, import graphs, tests, and evidence artifacts.
4. Keep the historical repositories unchanged.
5. Reconcile the candidate baseline `8e05037b04dc96827fdf19ad36a89e59760a4ef4` against the actual branches; do not assume it is the final canonical baseline.

**Exit:** source inventory and lineage table are complete, with conflicts and missing files explicitly listed.

## Phase W1 — Map architecture and API contracts

Map the existing implementations for:
- synthesis, identity, contract registry, evidence store;
- execution backend, cgroup, seccomp, Bubblewrap, worker lifecycle;
- TCB daemon, supervisor, systemd, lease/WAL, revocation, recovery;
- workspace, artifact store, verification and engineering workflow;
- test harnesses, JUnit verifier, preflight, CI and evidence reports.

Identify duplicate modules, API mismatches, dependency cycles, stale implementations, untracked source, and test coverage gaps.

**Exit:** file-level source map, import/API graph, test-to-requirement traceability, and proposed integration order.

## Phase W2 — Establish integration branch and import in stages

Only after W0/W1:
- create one clearly named integration branch in this repository;
- import one coherent subsystem at a time;
- preserve original commit/source provenance in a migration manifest;
- avoid blind cherry-picks and avoid combining unrelated candidate branches;
- keep strict gates fail-closed and retain all negative controls.

**Exit:** source compiles/tests at the available scope, exact migration manifest, no unreviewed conflict.

## Phase W3 — Adversarial review and validation

GPT implements and runs the scoped tests. Qwen attacks the exact candidate. GPT adjudicates findings, patches valid issues, and reruns. Record every test as PASS/FAIL/SKIPPED/BLOCKED/NOT_RUN and preserve raw logs.

Linux OS behavior requires a Linux VM with the necessary kernel features. If unavailable, report BLOCKED/NOT_RUN; do not substitute a local simulation and call it runtime validation.

**Actions are not authorized in the current phase.** Before any future Actions use, owner must explicitly authorize and confirm account plan/quota/budget.

## Phase W4 — Owner acceptance and product reconnection

- Owner reviews evidence and approves integration.
- Connect verified execution and evidence contracts to Lane R synthesis outputs and Lane P workflows.
- Promote only scoped, reproducible claims.
- Production readiness remains a separate future acceptance gate.