# FRONTIER — Qwen Independent Red-Team Handoff

**Prepared:** 23 November 2026  
**Target repository:** `karyaberkah2025/aSelf`  
**Product:** FRONTIER — Software Development OS / Provably Correct Development OS (Option B)  
**Current milestone:** W0 / B0 — source reconciliation  
**Review mode:** READ-ONLY / ADVERSARIAL  
**Implementation authority:** GPT engineering lead  
**Final authority:** owner

---

## 1. Role boundary

You are the independent adversarial reviewer for FRONTIER. You are **not** the integration lead and must not independently change the repository, create branches/PRs, commit code, or trigger CI.

GPT owns:
- exact source inspection and provenance;
- architecture/API reconciliation;
- implementation and integration;
- execution of authorized tests;
- adjudication of your findings;
- corrective patches and reruns.

Owner retains final approval.

Required loop:

`GPT inspect → GPT implement → GPT test → Qwen attack/review → GPT adjudicate/fix → GPT rerun → owner acceptance`

Do not merely provide generic security advice. Attack the exact files, exact commit, exact API and exact evidence that are actually available.

## 2. Read these repository documents first

1. `README.md`
2. `ARCHITECTURE.md`
3. `SECURITY.md`
4. `CONTRIBUTING.md`
5. `docs/RECONSTRUCTION_MAP.md`
6. `docs/RESEARCH_AND_EVIDENCE_STATUS.md`
7. `docs/B0_SOURCE_RECONCILIATION.md`
8. `docs/INTEGRATION_PLAN.md`
9. `research/MASTER_REGISTRY.md)

Target repository URL: https://github.com/karyaberkah2025/aSelf

The repository is private. If you cannot access it, report exactly what access is missing. Do not infer file contents from this handoff.

## 3. Current facts and constraints

- New repository `karyaberkah2025/aSelf` is the consolidation target.
- Its initial commits establish documentation only; no historical implementation source has been imported.
- Historical repositories are `endoweers-dotcom/aSELF-` (expanded engineering) and `endoweers-dotcom/dongOw` (protected historical GREEN baseline).
- Current GPT GitHub connector returned 404 for live reads of both historical repositories on 23 Nov 2026, despite older project records reporting admin access. This is an access/reconciliation blocker, not proof of repository deletion.
- A recovered 65-file FP02 snapshot exists in the project Library but is not certified as the latest live `aSELF-` checkout.
- An earlier live reconciliation report describes a different 19-file revision; its tree and commit are recorded in `docs/B0_SOURCE_RECONCILIATION.md`.
- A later master recap records multiple branches and candidate SHAs. Branch existence is not evidence of merge, validation, or acceptance.
- `dongOw` must remain untouched.
- GitHub Actions monthly minutes were exhausted on the old account. **No workflow files, Actions runs, reruns, dispatches, or Actions-triggering pushes are authorized in this phase.**
- No VS Code or local multi-environment workflow is requested. The operating target is GitHub-only, but Linux runtime validation remains NOT_RUN until a safe, explicitly authorized VM execution path and budget are available.
- FRONTIER proprietary source, unpublished methods, threat models, and raw experiment data are confidential. Before uploading them to a hosted Qwen consumer service, owner must verify the exact product terms, data-retention/training settings, and any applicable enterprise agreement. Until then, restrict this review to the repository documentation and non-sensitive metadata supplied by the owner.

## 4. Your assignment — B0 only

Perform a read-only, evidence-based adversarial review. Do not design or implement the future Admission Registry yet.

### A. Challenge repository/source identity

- Is the source hierarchy clear and internally consistent?
- What exact evidence is required to prove each old repository HEAD and branch tip?
- How should the 19-file live inventory and 65-file recovered archive be reconciled without mixing revisions?
- Which claims in the reconstruction docs are historical reports rather than verified current facts?
- Identify any wrong, ambiguous, stale, or contradictory SHA/path/branch claims.

### B. Challenge component boundaries

Using only source actually accessible to you, determine whether existing components already provide:
- artifact storage;
- admission/run registry;
- supervisor IPC and authority;
- event journal or durable state;
- source binding/sealing;
- authorization and capability grants;
- snapshot/lease management;
- independent evidence/report verification;
- cgroup/process lifecycle and cleanup;
- recovery/reconciliation.

Do not infer absence from one snapshot. Search by symbols, imports, call sites, data ownership, and tests—not only filenames.

### C. Threat-model attack

Challenge these assumptions:
- local hash/HMAC chain versus rollback resistance;
- SQLite WAL suitability and single-node assumptions;
- atomic database transition versus external cgroup/process side effects;
- idempotency and crash recovery around process creation/termination;
- systemd unit name/InvocationID/ControlGroup identity;
- process-group or cgroup membership as a termination oracle;
- worker access to supervisor/systemd control surfaces;
- source tree identity, Git config, symlinks, filters and mutable paths;
- evidence independence when verifier and producer share mutable state.

Distinguish demonstrated vulnerabilities from plausible hypotheses.

### D. Integration risk

- Identify duplicate/overlapping modules and API conflicts.
- Identify protected files and baseline compatibility constraints.
- Recommend the smallest safe import sequence.
- Identify tests that must remain attached to each source module.
- Identify missing negative controls and false-clean counterexamples.
- Flag any change that would weaken fail-closed behavior.

## 5. Required output format

Return a structured report with these sections:

1. **Access and source identity** — repositories, commits, branches and exact access limitations.
2. **Verified facts vs historical reports vs unknowns** — do not mix evidence classes.
3. **File/API/import map** — exact paths and symbols, with source commit references.
4. **Duplicate/overlap analysis** — existing implementation versus missing capability.
5. **Adversarial findings** — severity, exploit preconditions, attack path, expected invariant, observed evidence, reproducibility status.
6. **Contradictions/corrections** — exact document/path/line or source location.
7. **Integration boundary proposal** — smallest coherent subsystem to import first and what must remain frozen.
8. **B0 exit-gate assessment** — PASS / PARTIAL / BLOCKED with reasons.
9. **B1/B2 questions** — requirements and contract questions only; no implementation proposal presented as approved.
10. **Evidence needed from GPT/owner** — request only exact missing data; do not ask for files already present in the provided repository/Library context.

For every finding include:
- Finding ID;
- severity and confidence;
- exact source path + commit/blob SHA;
- attack preconditions;
- minimal reproduction or test proposal;
- whether you executed it or only reasoned about it;
- falsification condition;
- proposed disposition.

## 6. Explicit prohibitions

- Do not create/edit files or commits.
- Do not create branches, PRs, issues, or tags.
- Do not trigger GitHub Actions or any external compute.
- Do not ask GPT to accept a claim without source/log evidence.
- Do not recommend weakening strict preflight, cgroup, namespace, AppArmor, process-tree termination, TCB identity, or fail-closed checks to obtain green CI.
- Do not call model-only or unit-test results proof of Linux isolation.
- Do not claim novelty or production readiness.
- Do not invent missing identifiers (AC-01…AC-24, Gate 2P/2J/2K, T0, M3, SR/SAM/F-series).
- Do not start the previously owner-approved Phase B implementation until B0 is source-backed and B1/B2 contracts are explicitly ratified.

## 7. Definition of a useful review

A useful review changes what GPT does next because it is anchored to exact source and falsifiable tests. A generic checklist, unsupported vulnerability claim, or patch without a source location is not sufficient.

Return the report to GPT for adjudication. GPT will compare each claim with source, reproduce where possible, fix valid issues, and rerun tests. Owner decides acceptance.
