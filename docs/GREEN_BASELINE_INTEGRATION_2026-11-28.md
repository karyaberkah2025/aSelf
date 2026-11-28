# Green baseline integration evidence — 28 November 2026

## Integration decision

Import the source snapshot that was tested by GitHub Actions Run #257 into `main`, while preserving the existing repository contribution policy and root governance files.

- Repository: `karyaberkah2025/aSelf`
- Source branch: `frontier/true-line-integration`
- Exact tested source commit: `b9ec88f27aa6a6fde8582061c8364137eac70af8`
- Parent / code baseline: `d9357d2d101a48ff623e491b9ae8b775a2a38722`
- Run #257: https://github.com/karyaberkah2025/aSelf/actions/runs/46022014383
- Run #209 corroboration: https://github.com/karyaberkah2025/aSelf/actions/runs/45860751147
- Runner environment: Ubuntu 24.04.5, Python 3.13.5, GitHub-hosted runner 2.338.2.

The imported application, sandbox, TCB, lifecycle, CI helper, policy, systemd, verifier, test, and research/documentation files are from this tested source snapshot. The two workflow YAML files are intentionally not imported: the existing `CONTRIBUTING.md` in `main` explicitly prohibits adding Actions workflows or triggering Actions during this setup phase. The existing `CONTRIBUTING.md` is preserved; the root README status is updated to accurately describe the bounded integration.

## Exact evidence from Run #257

Both jobs completed with conclusion `success`:

1. `Static security gates` — PASS.
2. `Cleanup regressions and full pytest suite` — PASS.

Recorded evidence:

- Full repository pytest: **824 passed, 1 deselected**.
- Focused cleanup regression: **5 passed**.
- Worker bootstrap / PIDFD / seccomp test group: **38 passed**.
- Worker process identity and Bubblewrap identity tests: **17 passed**.
- TCB peer PIDFD identity tests: **8 passed**.
- Delegated Linux systemd/cgroup-v2 lifecycle test group: **11 passed**.
- `FULL_PYTEST_STATUS=PASS` and `STRICT_LIFECYCLE_STATUS=PASS`.
- Static job completed source compilation, supplemental undefined-global guard, Pyflakes gate, and F821/F823 negative controls successfully.

The Run #257 artifact `frontier-cleanup-regression-evidence` (artifact ID `15207639590`, SHA-256 `41419206af3ca9ae85e457c4f3be6c2730637ea8f9e88fc8a41aba9416ad5fa4`) contains the full pytest log, focused cleanup log, JUnit output, lifecycle logs, syscall inventory, clone3 build manifest, and TCB runtime JSON.

## TCB runtime result and limits

The exact Run #257 TCB runtime JSON recorded:

- Top-level declared probe status: `PASS`.
- Backend enrollment prelaunch check: `verified=true`, with resource limits and systemd unit policy matching the requested ceiling.
- Worker DAC checks: denied for cgroup control files, resource controls, proc-fd access, sibling cgroup creation, and pidfd_getfd.
- TCB daemon restart health: `ok=true`; startup recovery complete.
- Restart capability revoked: `true`.
- Autonomous cleanup state: `UNIT_INACTIVE_DEAD`.
- Cleanup complete: `true`; cleanup errors: empty.

**Explicit limitations retained from the same evidence:**

- `worker_execution` was `NOT_EXERCISED`.
- `final_attestation_bundle` was `null`; final observation and verdict were empty.
- The probe validates enrollment, delegation, denial boundaries, restart/revocation, and cleanup under its declared test contract. It does not validate an actual production worker payload execution or complete final attestation.
- The lifecycle migration diagnostic recorded `cgroupns_probe=ERROR` while the tested migration attempt was classified fail-closed. Do not upgrade this diagnostic to a general proof of all cgroup migration scenarios.

Therefore this is a **validated engineering baseline for the tested surface**, not a production security acceptance, global safety proof, or completed TCB worker-execution path.

## Excluded failures and later changes

These later states are not part of the imported source snapshot:

- Run #210 (commit `9e842aaac0bd8958edbb5e47d82b905ae0b11192`) failed during `compileall` with a SyntaxError in `ci/tcb_runtime_deployment_probe.py:650`. That failure is not attributed to the Run #257 snapshot.
- The later broad consolidation PR #4 produced failed runs #330, #331, and #332. Their TCB runtime probe failed when `setup-worker-cgroup` reported that `ExecStartPost` was not running in the expected run-unit `.control` subgroup; the systemd StartUnit job then returned `failed`. Those later changes are deliberately excluded from this baseline.
- Do not merge the later PR #4 candidate as a whole on the strength of Run #257. It is a different source state and did not pass its declared TCB runtime probe.

## Integration rules

- Preserve the existing `main` contribution policy and repository governance files.
- Do not add the source branch's two workflow YAML files or trigger GitHub Actions from this integration.
- Keep the exact source SHA and original run/artifact references attached to the integration record.
- Keep `worker_execution: NOT_EXERCISED`, null final attestation, and failed later runtime runs visible.
- Any change after this snapshot requires its own exact-source tests and evidence before it is promoted.
