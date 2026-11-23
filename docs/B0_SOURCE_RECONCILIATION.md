# B0 — Source Reconciliation Record

**Snapshot date:** 23 November 2026  
**Target repository:** `karyaberkah2025/aSelf`  
**Target HEAD before this record:** `3c735e8a636b029ab27aad96531246364bfd6f89`  
**Phase:** W0 / B0 intake and source reconciliation  
**Status:** `PARTIAL_INVENTORY / HISTORICAL_SOURCE_PRESENT / LIVE_OLD_REPO_ACCESS_BLOCKED`

## 1. Purpose

This record defines the evidence currently available to reconcile historical FRONTIER engineering into the new unified repository. It deliberately separates:

- current live GitHub state;
- recovered source archives;
- historical branch/commit reports;
- prior test and runtime evidence;
- unknown or unverified facts.

A file reported in an archive is not assumed to exist in a live repository. A historical SHA is not assumed to exist in the new repository. No source migration is approved by this record.

## 2. Current target repository — directly inspected

| Field | Observed value |
|---|---|
| Repository | `karyaberkah2025/aSelf` |
| Visibility | Private |
| Default branch | `main` |
| Bootstrap commit | `57ebbd41288c50b809dac4050dd4dc58e15d917d` |
| Latest commit at start of B0 | `3c735e8a636b029ab27aad96531246364bfd6f89` |
| Latest tree | `aacc8e659eaaf5726a82f352ace2807e183fe2aa` |
| Files in tree | 15 |
| Workflow YAML files | 0 |
| Source implementation imported | No |

The tree and key documentation paths were read back from GitHub after commit. This repository currently contains documentation and tracked README placeholders only; no FRONTIER implementation source has been migrated.

## 3. Historical repository identities

| Historical repository | Intended role in prior project governance | Current live inspection |
|---|---|---|
| `endoweers-dotcom/aSELF-` | Expanded engineering/integration repository | GitHub connector REST reads returned 404 on 23 Nov 2026 |
| `endoweers-dotcom/dongOw` | Protected historical GREEN baseline; experimental PRs must not be merged blindly | GitHub connector REST reads returned 404 on 23 Nov 2026 |

Earlier project records state the connector had admin access to both historical repositories. That is historical evidence only. In the current session, direct GET requests to each repository and their branch endpoints returned 404. This may indicate that the active GitHub connection/account no longer has access; it does not prove the repositories were deleted or made public/private differently.

**Operational consequence:** do not claim a fresh live source inventory of either historical repository. Do not attempt writes, branch creation, PRs, or Actions there. Obtain read-only access through the current GitHub connection or an exact source export before any source migration.

## 4. Historical source evidence available in the Library

### 4.1 Recovered 65-file FP02 reference snapshot

Artifact: `FRONTIER_ASELF_GITHUB_GREEN_REFERENCE_SNAPSHOT_2026-11-20.zip`  
SHA-256: `ae4234ba6dfc69372a96e06dbb287d4a41fef9986040eca61482f18c4fd0feb1`  
Origin: `FRONTIER_team_candidate_fp02_fix_2026-11-18.zip`  
Base archive SHA-256: `4c87d3b54c38abe52facf05105c3d0ce4dfaaaa96cabcef93c3494ac6d4c3f96`

This is a recovered reference snapshot, **not** a verified export of the latest live `aSELF-` HEAD. Its reported validation was compileall PASS and pytest 87 passed, 3 skipped, 30 subtests; strict lifecycle integration was not established in that runtime.

Key paths reported in the 65-file snapshot:

- CI: `.github/workflows/frontier-linux-lifecycle.yml`, `ci/gha_sandbox_preflight.py`, `ci/verify_lifecycle_junit.py`
- Engine: `engine/__init__.py`, `engine/artifact_store.py`
- Verification: `verification/__init__.py`, `verification/independent_report_verifier.py`, `verification/linux_sandbox_evidence_verifier.py`
- Sandbox: `sandbox/__init__.py`, `sandbox/cgroup_exec.py`, `sandbox/execution_backend.py`, `sandbox/lifecycle_bootstrap.py`, `sandbox/lifecycle_harness.py`, `sandbox/preflight_contract.py`, `sandbox/seccomp_policy.py`, `sandbox/supervisor_ipc.py`, `sandbox/worker_bootstrap.py`
- Tests: `tests/test_frontier_foundations.py`, `tests/test_lifecycle_full.py`, `tests/test_lifecycle_primitive.py`, `tests/test_preflight_contract.py`, `tests/test_resource_usage.py`, `tests/test_sandbox_cleanup.py`, `tests/test_sandbox_harness.py`

The recovered inventory reported no separate:
- `requirements.txt`, `pyproject.toml`, or `setup.py`;
- `sandbox/binding_contract.py`, `sandbox/binding_service.py`, or `sandbox/source_seal.py`;
- separately identifiable M2 authorization manager;
- separately identifiable M4 snapshot/lease manager;
- `admission_registry.py`, `supervisor_registry.py`, or durable SQLite Admission Journal;
- dedicated M1/M2/M4 registry/binding test suite.

Absence from this archive is not proof of absence from a later live repository.

### 4.2 Earlier live reconciliation report

A progress record reports a live reconciliation workflow against:
- repository: `endoweers-dotcom/aSELF-`;
- branch: `main`;
- commit: `d4ff33bdfc2f2ea8a4fb1e4033b8c4780c65b7b5`;
- tree: `64acba7579429d6785551f977313118d8866f5d7`;
- tracked files: 19;
- tracked Python files checked: 17;
- syntax errors: 0;
- 28 tests collected, not executed.

The report listed missing live paths at that revision:
- `sandbox/preflight_contract.py`;
- `tests/test_preflight_contract.py`;
- `tests/test_frontier_foundations.py`;
- `tests/test_resource_usage.py`;
- `tests/test_sandbox_harness.py`;
- `verification/linux_sandbox_evidence_verifier.py`.

This conflicts with the recovered 65-file reference snapshot, where several of those paths are present. The conflict is explained by different source snapshots/revisions; it must not be resolved by assuming either inventory is the current source of truth.

### 4.3 Later historical branch inventory (23 Nov recap)

Reported `aSELF-` branches:
- `main`
- `baseline/strict-lifecycle-green-2026-11-20`
- `integration/ci-junit-001`
- `integration/preflight-g1g2`
- `integration/g1g2-r2-hardening`
- `integration/r5-adversarial`
- `engineering/rt33-rt31-run-envelope`
- `engineering/rt64-rt67-hardening-2026-11-22`
- `engineering/rt89-sandbox-closure-2026-11-22`
- `engineering/rt90-aeda-kill-closure-2026-11-22`
- `redteam/production-tcb-hardening`
- `redteam/qwen-rt40-rt48-hardening`
- `redteam/rt30-rt35-probes`
- `redteam/rt84-88-lifecycle-hardening-2026-11-22`
- `trusted/aeda-verifier-v1-2026-11-23`
- `trusted/aeda-5vm-verifier-v2`

Reported `dongOw` branches:
- `main`
- `redteam/rt75-live-escape-2026-11-22`
- `claude/tcb-post-stop-hardening-2026-11-23`

Important reported SHAs:
- `aSELF-/main`: `766edf769e2184e4764667fe20d0a9751478b8d7`
- candidate strict-lifecycle baseline: `8e05037b04dc96827fdf19ad36a89e59760a4ef4`
- `dongOw/main`: conflicting SHA values appear in historical recap records; exact object ID is intentionally unresolved pending live GitHub lookup.
- RT90 branch tip: `46d70f2ecd70ca17333926235b58449089773fdc`

These are source-recovery pointers only. They are not objects in the new `aSelf` repository.

## 5. Key source/evidence distinctions

- `engine/artifact_store.py` is not a durable admission registry.
- `sandbox/supervisor_ipc.py` is not a durable SQLite admission journal or rollback-resistant state store.
- Independent report/evidence verifiers do not by themselves implement M1 binding or M2/M4 managers.
- `tests/test_frontier_foundations.py` does not prove a complete M4 snapshot/lease lifecycle.
- The reported SQLite prototype 12/12 result has no recovered source and raw test artifact in the cited inventory; treat it as unavailable historical work.
- Gate 2D/2E/2F source binding/sealing is distinct from Gate 2R descriptor-relative `SealedSourceGrant`.
- RT-75 valid false-clean reproduction is run `44999220852`; run `44995964002` has conflicting raw metrics and must not be used as proof.
- RT-90 run `45091386168` failed post-StopUnit InvocationID validation. Do not weaken this fail-closed check.
- TCB prototype live probes reported 5 PASS, 2 FAIL, 1 BLOCKED; not accepted.

## 6. Immediate B0 actions

1. Restore read-only access to the two historical repositories using the currently authorized GitHub connection, or obtain an exact commit export.
2. Fetch current branch lists, default branch heads, recursive trees, PR state, and exact commit metadata.
3. Export the exact source at each relevant SHA; hash every file and record the source commit.
4. Compare the live source tree with the FP02 archive and the earlier 19-file live reconciliation report.
5. Map imports, public APIs, state ownership, tests, workflows, and evidence to requirements.
6. Identify all conflicts, duplicated components, missing modules, and stale branches.
7. Produce a source-backed migration manifest before importing code into `aSelf`.

## 7. B0 exit gate

B0 is complete only when:
- exact live source identities are available;
- each candidate source file has path, commit, blob SHA, and content hash;
- import/API/call-site relationships are mapped;
- test ownership and execution evidence are mapped;
- historical/candidate/accepted source states are distinguished;
- all source conflicts have an explicit disposition;
- Qwen has independently challenged the inventory and integration boundaries.

Until then: `B0 = PARTIAL / SOURCE_MIGRATION = NOT_AUTHORIZED_BY_EVIDENCE`.
