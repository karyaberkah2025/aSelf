# FRONTIER Master Reconstruction Map

**Snapshot:** 23 November 2026  
**State:** reconstruction candidate; not owner-ratified  
**Purpose:** define what belongs in the unified `aSelf` repository and preserve lineage without pretending that historical candidates are already integrated.

## 1. Repository mission

The repository is the unified engineering home for FRONTIER. It will ultimately contain the research core, software-development product platform, cross-cutting sandbox/TCB, tests, contracts, evidence, and reproducible research records.

The first commit series establishes documentation and traceability. It is not a source-code merge.

## 2. Target repository map

```text
aSelf/
├── README.md
├── ARCHITECTURE.md
├── SECURITY.md
├── CONTRIBUTING.md
├── core/
│   ├── identity/
│   ├── contracts/
│   ├── synthesis/
│   ├── verification/
│   └── evidence/
├── sandbox/
│   ├── execution/
│   ├── cgroup/
│   ├── seccomp/
│   ├── bubblewrap/
│   ├── worker/
│   └── lifecycle/
├── tcb/
│   ├── daemon/
│   ├── supervisor/
│   ├── systemd/
│   ├── lease/
│   ├── revocation/
│   └── recovery/
├── platform/
│   ├── workspace/
│   ├── specification/
│   ├── artifact_store/
│   ├── synthesis_workspace/
│   ├── verification_center/
│   ├── engineering_workflow/
│   └── evidence_center/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── lifecycle/
│   ├── security/
│   ├── adversarial/
│   └── regression/
├── research/
│   ├── E1-E6/
│   ├── RT-findings/
│   ├── architecture-decisions/
│   ├── experiment-reports/
│   └── registry/
├── docs/
│   ├── RECONSTRUCTION_MAP.md
│   ├── RESEARCH_AND_EVIDENCE_STATUS.md
│   └── INTEGRATION_PLAN.md
└── ci/
    ├── preflight/
    ├── junit/
    └── verification/
```

Directories are created only as source is reconciled or an explicit tracked README is needed. No empty or speculative implementation modules are implied by this target map.

## 3. Product architecture lanes

### Lane R — Research & Core Engine
- E1–E6 synthesis and formal research.
- A2/A2.1 canonical identity and semantic/source descriptors.
- Search completeness, behavioral coverage, specification conformance.
- Independent evaluator and evidence/certificate checking.
- Research experiment harnesses and prior-art tracking.

### Lane P — Software Development OS
- Workspace and project lifecycle.
- Specification/contract registry.
- Content-addressed artifact store.
- Synthesis workspace and candidate lifecycle.
- Verification center and evidence management.
- Engineering workflow, approvals, and delivery.

### Cross-cutting runtime/security
- Linux execution backend, cgroup v2, seccomp, Bubblewrap, namespaces, worker bootstrap.
- TCB daemon/supervisor, systemd integration, lease/WAL, revocation, recovery.
- Source binding/sealing, trusted binary provenance, JUnit/evidence verification.

## 4. Recovered source and branch lineages

Historical sources include two prior engineering repositories:
- `endoweers-dotcom/aSELF-`: expanded engineering repository with multiple integration, engineering, trusted, and red-team branches.
- `endoweers-dotcom/dongOw`: protected historical baseline and later unmerged adversarial/TCB PR work.

The new `karyaberkah2025/aSelf` repository is the consolidation target. It is not automatically equivalent to either historical repository.

Known lineage facts from the 23 Nov recap:
- aSELF- main: `766edf769e2184e4764667fe20d0a9751478b8d7`.
- candidate strict-lifecycle baseline: `8e05037b04dc96827fdf19ad36a89e59760a4ef4`.
- dongOw main: `ba8049e413ebdc92b73ba0e1fcf8d0441848dec`.
- RT90 branch tip: `46d70f2ecd70ca17333926235b58449089773fdc`.
- RT90 runtime run `45091386168` tested an earlier commit and failed post-StopUnit InvocationID verification.
- dongOw PR #1 RT-75 was closed unmerged; PR #2 TCB post-stop hardening remained draft/open and unmerged at the snapshot.

These SHAs are historical references, not commits in this new repository. Do not cherry-pick or merge until exact source trees, ancestry, dependencies, tests, and branch-specific evidence are inspected.

## 5. Research lineage E1–E6

| Work | Reconstructed position | Critical qualification |
|---|---|---|
| E1 | Beam-search baseline; historical 60/60 invoice-code result | Historical report, not standardized benchmark |
| E2 | Cross-example output-offset DP and observational reduction; historical 60/60 and ~92x report | Canonical engine/harness not recovered; completeness claim later falsified |
| E3 | DSL capability gap; predeclared Pad operator enabled reported 80/80 candidate | Pad was predeclared, not autonomously invented |
| E4 | Completeness audit found DP reduction/dormant-atom defects | Earlier DP completeness claim disproved on P/Q/R reference counts |
| E5 | Bounded formalization and invariant package | Reconstructed model, not canonical engine source; proof/source correspondence open |
| E6 | Synchronized reachability and relational obstruction; OPEN-1 finite witness closed | PARTIAL_SUCCESS; finite checks are not machine-checked proofs |

## 6. Identity, architecture and security records

- A2/A2.1: FRONTIER-CANON-1, canonical JSON, domain-separated SHA-256, semantic/source identity and behavior fingerprints. Candidate source exists; all cross-version/golden gates not closed.
- X-01…X-03: exact runtime/version, nonzero test execution, and tool/suite identity binding; not passed in the 17 Nov snapshot.
- P0-01…P0-06: durable transaction; witness/BFT semantics; journal semantic validation; multi-agent containment; distributed revocation; external receiver contract. P0-01/P0-02 specified; P0-03…06 open; none implementation-closed.
- TP-01 v0.1.0 and WS-01 v0.1.0: recovered specifications, not implementation acceptance.
- 14 architecture rules, 30 finding assessments, and 64 test specifications were imported into the registry; the 64 were SPECIFIED_NOT_EXECUTED / NOT_RUN.

## 7. Sandbox / TCB reconstruction

Relevant source areas previously reported:
- `sandbox/execution_backend.py`, `cgroup_exec.py`, `seccomp_policy.py`;
- lifecycle harness/bootstrap, supervisor IPC, worker bootstrap;
- artifact store and independent report verifier;
- systemd TCB daemon, supervisor, leases/WAL, AEDA verifier.

Important distinctions:
- Gate 2D/2E/2F source binding/sealing is not the same as Gate 2R descriptor-relative `SealedSourceGrant`.
- M1 Gate 2F has reconstructed candidate hardening; live integration unverified.
- M2 has interfaces/test doubles; production key custody, revocation, rotation, and replay protection are not established.
- M3 authoritative definition/API is unknown.
- M4 has mock harnesses; Round12 recorded four adversarial failures.
- SR-10…SR-85, SAM, and full F-series registers are incomplete.
- AC-01…AC-24, Gate 2P/2J/2K, and T0 are unresolved identifiers. Do not invent their meanings.

## 8. Adversarial findings that must remain visible

- RT2-02: sibling-cgroup migration false-clean/false-termination reproduced.
- RT-75: process-group escape false-clean reproduced in run 44999220852. Do not cite run 44995964002 as the reproduction; its raw metrics conflict with its label.
- RT-74: process-group oracle unsound in both directions.
- RT-90: systemd post-StopUnit InvocationID check failed; preserve fail-closed behavior.
- TCB prototype probes: 5 PASS, 2 FAIL, 1 BLOCKED; not accepted.
- Withdrawn Qwen findings stay recorded as withdrawn, not active bugs.

## 9. Evidence discipline

Every claim must have a scope and provenance. Required labels include:
- HISTORICAL_REPORT
- SOURCE_RECOVERED
- SOURCE_INSPECTED
- CANDIDATE_IMPLEMENTATION
- TEST_EXECUTED
- RUNTIME_KERNEL_EVIDENCE
- MODEL_ONLY
- INDEPENDENTLY_REVIEWED
- OWNER_ACCEPTED

No inference from branch existence to merge, from tests to production readiness, or from a candidate file to live integration.

## 10. Unresolved recovery items

1. Recover AC-01…AC-24 original definitions.
2. Recover Gate 2P, 2J, 2K source/specification.
3. Recover T0 exact definition.
4. Restore full SR-10…SR-85, SAM and F-series registers.
5. Resolve M1 Gate 2F/Gate 2R lineage and recover M3 definition.
6. Add exact RT-series source/branch/run links and investigate R-family lineage.
7. Freeze identifier map and create traceability edges, each marked SOURCE_PROVEN or HYPOTHESIS.