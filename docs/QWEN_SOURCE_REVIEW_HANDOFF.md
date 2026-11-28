# Qwen Red-Team Handoff — Consolidated Source Candidate

Review target:
- Repository: `karyaberkah2025/aSelf`
- Branch: `integration/source-reconciliation-2026-11-23`
- Source import manifest: `docs/SOURCE_IMPORT_MANIFEST.md`
- Integration status: `docs/INTEGRATION_STATUS.md`

Pinned source snapshots:
- aSELF RT89: `endoweers-dotcom/aSELF-@354b128ff674d9fda1c6b7399db4ad027d425dbb`
- aSELF RT90: `endoweers-dotcom/aSELF-@46d70f2ecd70ca17333926235b58449089773fdc`
- dongOw Claude post-stop: `endoweers-dotcom/dongOw@5ad803fa8981bb325053f90d22dccff35f0bfede`

## Assignment

Act only as an independent adversarial reviewer. Do not implement, edit files, create branches, commit, open PRs, run Actions, or use external compute.

Review the consolidated branch for:
1. API/import compatibility across `engine/`, `sandbox/`, `ci/`, and `verification/`.
2. Security boundary correctness: agent authority, supervisor/worker trust separation, seccomp, cgroup lifecycle, mount namespace, descriptor pinning, cleanup and fail-closed behavior.
3. Evidence integrity: supervisor report provenance, independent verification, TCB claims, trust roots, replay/rollback, InvocationID and post-StopUnit validation.
4. Duplicate or conflicting implementations and stale interfaces.
5. Tests that are missing, weak, skipped, or fail to exercise the advertised security properties.
6. RT89-vs-RT90 conflicts. Do not assume the later branch is safer. RT90 has a recorded post-StopUnit InvocationID validation failure and its changed core files were deliberately not promoted over RT89.
7. dongOw legacy files under `legacy/dongOw/`. Assess whether any are worth migrating; do not recommend direct overwrite without evidence.

## Required finding format

For every finding provide:
- Finding ID and severity (CRITICAL/HIGH/MEDIUM/LOW/INFO)
- Exact path and line range
- Exact source commit/blob SHA where available
- Preconditions and attacker capability
- Concrete failure/security impact
- Minimal reproduction or test proposal
- Whether you executed it or only reasoned about it
- Falsification condition
- Recommended disposition: FIX / RETEST / ACCEPT_WITH_LIMITS / REJECT / NEEDS_EVIDENCE

Separate verified facts from hypotheses. Do not claim a test passed unless you actually ran it and can provide the command, environment and output.

## Constraints

- The integration branch is a candidate import, not a ratified baseline.
- No GitHub Actions workflows were imported. Do not add or trigger workflows.
- No Actions, cloud runners, paid compute, network probes, or destructive host operations.
- Preserve fail-closed checks; never weaken them just to turn a test green.
- Treat `legacy/dongOw/` as historical reference, not active production code.
- Do not make repository changes. Return a review report only.

## Confidentiality

Do not ask for or transmit proprietary source, secrets, unpublished research, credentials, or private threat-model material to external services. Review only material the owner has explicitly approved for sharing and only after the owner has checked the applicable data-retention/training terms.

## Expected output

Return a concise but technically deep adversarial report, ordered by severity, followed by:
- top 5 integration blockers,
- exact files/lines to inspect,
- tests needed to falsify the highest-risk claims,
- whether this branch is safe to proceed to local/offline validation (not whether it is production-ready).
