# Source Import Manifest

Snapshot date: 2026-11-23  
Target repository: `karyaberkah2025/aSelf`  
Target branch: `integration/source-reconciliation-2026-11-23`

## Purpose

This branch consolidates recoverable source from the historical `aSELF-` and `dongOw` repositories into the new `aSelf` repository. It is an integration candidate, not a release or a ratified correctness baseline.

## Pinned source identities

| Source | Branch/ref | Commit | Treatment |
|---|---|---|---|
| `endoweers-dotcom/aSELF-` | `engineering/rt89-sandbox-closure-2026-11-22` | `354b128ff674d9fda1c6b7399db4ad027d425dbb` | Primary source for active candidate modules and tests |
| `endoweers-dotcom/aSELF-` | `engineering/rt90-aeda-kill-closure-2026-11-22` | `46d70f2ecd70ca17333926235b58449089773fdc` | Additive-only supplement for modules/tests not present in RT89; changed core files are not silently promoted |
| `endoweers-dotcom/dongOw` | `claude/tcb-post-stop-hardening-2026-11-23` | `5ad803fa8981bb325053f90d22dccff35f0bfede` | Preserved under `legacy/dongOw/`; not merged into active import paths |

## Imported content

- 73 files from the RT89 source snapshot into active repository paths.
- 20 additive files from RT90 into active repository paths. These are candidate supplements and have not been independently validated here.
- 8 files from the dongOw Claude post-stop branch preserved under `legacy/dongOw/` to retain provenance and avoid overwriting the newer aSELF implementation.
- Total imported files: 101.

The active import covers the artifact store, sandbox execution and lifecycle modules, seccomp and supervisor IPC, run-envelope and TCB modules, CI probes/verifiers, tests, systemd examples, policy and polkit material.

## Deliberate exclusions

1. No `.github/workflows/` files were imported. The target repository must not unexpectedly start GitHub Actions or consume Actions minutes.
2. RT90 replacements for RT89 core files were not promoted over RT89. In particular, changed lifecycle, run-envelope, worker-bootstrap, controller and related code remain subject to a separate source-level adjudication because the RT90 line has a recorded post-StopUnit InvocationID validation failure.
3. The legacy dongOw execution backend was not promoted over the larger aSELF implementation.
4. No source is labeled production-ready, proven, or fully integrated merely because it has been copied.

## Validation state

- Source identity: pinned to the commit SHAs above.
- File transfer: create-file operations returned successful commit SHAs for the listed imported files.
- Destination integration branch: created from the existing `main`; `main` was not changed.
- Automated tests in the target branch: NOT_RUN in this import operation.
- Strict Linux lifecycle / TCB host probes: NOT_RUN.
- GitHub Actions: NOT_CREATED, NOT_TRIGGERED, NOT_RERUN.
- Qwen adversarial review: pending; source confidentiality and hosted-model data controls must be checked before uploading proprietary source.

## Next engineering gates

1. Verify destination tree and imported file inventory against pinned source trees.
2. Build import/API/dependency map and resolve missing modules, dependencies, and conflicting revisions.
3. Run offline syntax/import/unit tests in the sandbox; record exact environment and results.
4. Have Qwen review the exact pinned diffs and source hashes after the owner clears the data-handling boundary.
5. GPT adjudicates findings, patches defects, and reruns the affected tests before proposing any merge to `main`.
