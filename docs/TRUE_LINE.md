# TRUE LINE — FRONTIER canonical engineering record

**Repository:** `karyaberkah2025/aSelf`  
**Official working line:** `integration/v27-run173-round14-identity-fixes-2026-11-26`  
**Policy:** this Git ref is the permanent TRUE LINE. Do not create replacement work branches or switch the canonical line. Advance this ref only through reviewed, tested commits. Keep `main` untouched.

## Identity and continuity

- The first observed cleanup-regression workflow run is run #1 at commit `64c7ffab585f9686c70d2653c6acbdfc5f90cda1`, on `integration/actions-cleanup-regression-2026-11-25`.
- Run #209 is commit `d9357d2d101a48ff623e491b9ae8b775a2a38722`, on the current TRUE LINE ref.
- GitHub commit comparison confirms run #1's commit is an ancestor of #209 (227 commits ahead, 0 behind).
- The current pre-fix TRUE LINE HEAD was `814619ed08e54cabc78cc33d8c72cd286d7689b1`, exactly 10 commits after #209 (0 behind). Thus the current line is a direct continuation of the #209 baseline, not a diverged project line.
- Run #219 tested that HEAD and failed in the delegated systemd cgroup-v2 lifecycle stage.

## Actions history snapshot

Queried all available pages of repository workflow runs through run #219 (snapshot: 2026-11-27).

There are two separate workflow names; their run numbers overlap:
- `FRONTIER cleanup regression (isolated CI)`: 219 runs total — 27 success, 146 failure, 46 cancelled.
- `FRONTIER Linux lifecycle policy preflight`: 10 runs total — 10 success.

Cleanup-regression branch distribution:
| Branch | Runs | Success | Failure | Cancelled |
|---|---:|---:|---:|---:|
| `integration/actions-cleanup-regression-2026-11-25` | 79 | 21 | 58 | 0 |
| `integration/v26-receipt-model-fault-injection-2026-11-26` | 106 | 5 | 63 | 38 |
| `integration/v26-adversarial-hardening-2026-11-26` | 15 | 0 | 7 | 8 |
| `integration/v27-run173-round14-identity-fixes-2026-11-26` | 18 | 1 | 17 | 0 |
| `integration/worker-pidfd-identity-2026-11-25` | 1 | 0 | 1 | 0 |

The preflight workflow ran 9 times on `integration/actions-cleanup-regression-2026-11-25` and once on `integration/worker-pidfd-identity-2026-11-25`; all 10 passed.

## Baseline #209 — precise interpretation

Actions #209 (commit `d9357d2...`) completed successfully:
- 824 passed, 1 deselected in the full pytest suite.
- Bubblewrap/AppArmor provisioning, native clone3 launcher verification, syscall inventory, worker PID namespace/PIDFD identity, delegated systemd cgroup-v2 lifecycle, TCB restart/capability-recovery probes, and static security gates reported success.
- Runtime deployment evidence included resource ceilings and negative authorization probes.

This is a **CI/lifecycle PASS for the tested commit and declared probes**. It is not blanket production security acceptance and does not prove resistance to every internal/external cyber or agentic-AI attack. In particular, the runtime report recorded `worker_execution: NOT_EXERCISED` in the restart/adoption probe and a null final attestation bundle. Never label #209 as global `PRODUCTION PASS`.

## Run #219 defect and correction

Run #219 (commit `814619e...`) reported 851 passed, 1 failed, 1 deselected before the full-suite stage was skipped. Failure:
`TypeError: StopRecoveryResult.__init__() missing 1 required positional argument: 'unit_pin'`.

Root cause was present in the same `sandbox/tcb_stop_recovery.py` blob at #209 and #219:
- `StopRecoveryResult` has eight fields.
- The `VERIFIED_GC` return supplied seven positional values.
- The GC path intentionally has no pre-stop restart count and no live UnitPin after verified release.

Fix contract:
- `pre_stop_n_restarts` is `int | None`.
- `VERIFIED_GC` returns both `pre_stop_n_restarts=None` and `unit_pin=None`.
- The focused regression test asserts both values.

This was a latent defect in the #209 baseline that its test coverage did not exercise; it was not introduced by run #219.

## Qwen / Claude R17 review adjudication

Target donor checkpoint: `b919b84cb413d66c9db76def1bf4ae2974fa4bfb` (12 commits ahead of TRUE LINE HEAD at the time of review). It is not canonical and must not be fast-forwarded wholesale.

Confirmed / accepted:
- The daemon's pending-reap attempt maps are initialized empty on each process start. The retry bound is per process, not durable across restarts. This is a liveness/resource-exhaustion concern, not evidence of a trust bypass. Durable retry accounting remains open.
- `_wait_for_unit_gc` in the donor uses a boolean loaded/unloaded result. A same-name replacement invocation can be confused with the original Unit; a tri-state or richer identity observation is required before claiming exact GC.
- `loaded is False` is a strict fail-closed guard; only exact NoSuchUnit evidence may establish absence.
- The injected clock defaults to `time.monotonic`; tests and callers must not replace it with wall-clock time.
- One transient observation exception currently blocks recovery. Any retry tolerance must remain bounded and must never turn a generic D-Bus error into GC evidence.

Not yet validated:
- Re-closing a D-Bus connection after an ambiguous close exception may be unsafe if the underlying library has partially closed/released the FD. Do not retry blindly until Jeepney 0.9.0 close semantics and FD ownership are verified.
- Full UnitPin acquisition/ownership and fallback/admission behavior require source-level and runtime review on one identical SHA.
- WAL crash windows, concurrent recovery serialization, and durable retry budget require dedicated tests.

## Branch policy and cleanup

- TRUE LINE is the only canonical engineering line.
- `main` is protected by project policy and must remain untouched.
- The R17 review branch is a donor only; cherry-pick/reconcile selected fixes, never merge blindly.
- Branches previously compared as ancestors with zero unique commits against TRUE LINE and therefore safe deletion candidates:
  - `integration/actions-cleanup-regression-2026-11-25`
  - `integration/source-reconciliation-2026-11-23`
  - `integration/v26-adversarial-hardening-2026-11-26`
  - `integration/worker-credential-boundary-2026-11-25`
- Deletion is pending because the available GitHub connector exposes no branch-delete operation. Do not claim deletion until verified.
- Retain branches with unique history until their changes are reconciled. No new branch may be created without explicit owner direction.

## Acceptance labels

Use only:
- `PASS`: exact test/probe completed successfully at the stated SHA.
- `FAIL`: exact test/probe completed and failed.
- `BLOCKED`: execution or review cannot proceed due to a named blocker.
- `NOT RUN`: no execution evidence.
- `NOT VALIDATED`: insufficient evidence for the claim.

Never infer production security acceptance from a green CI workflow. Require threat-model coverage, adversarial tests, independent review, and runtime evidence for each security boundary.

## Runtime cgroup placement — correction after run #220

Run #209 did **not** exercise the production worker launch (`worker_execution: NOT_EXERCISED`). Run #220 added that missing execution path and exposed a real cgroup-v2 containment rule, not a TCB capability-token defect.

Linux cgroup-v2 requires a non-root writer to have write access to both the destination `cgroup.procs` and the `cgroup.procs` of the nearest common ancestor of source and destination. The #220 backend ran in `hosted-compute-agent.service`, while the worker target was under `/system.slice/frontier-run@…service/init`; the common ancestor was `/sys/fs/cgroup/system.slice`, whose `cgroup.procs` was not writable by the backend. The kernel correctly returned `clone3(CLONE_INTO_CGROUP) = EACCES`.

The corrected topology uses one dedicated slice, e.g. `frontier-runtime.slice`:
- The backend service and every `frontier-run@…service` are sibling units inside that slice.
- The TCB verifies the authenticated backend PID is already below the configured delegated parent before enrollment and again immediately before prelaunch.
- The slice directory remains root-owned and not writable by backend/worker. Only the slice root's `cgroup.procs` is delegated to the trusted backend UID/GID (owner-write only); this is the exact common-ancestor permission required by cgroup-v2.
- The per-run unit's `init/cgroup.procs` remains backend-owned; worker UID remains unable to write any cgroup directory or `cgroup.procs`.
- TCB and WAL-anchor services remain outside the delegated runtime slice.

The TCB daemon configuration must contain an explicit dedicated cgroup path such as `/system.slice/frontier-runtime.slice`. Its corresponding systemd slice unit name is `system-frontier-runtime.slice` (systemd encodes `system.slice` as the parent in the unit name). Do not use `/system.slice` as the production delegated parent. The backend hosting service must also be placed in a child unit of the same slice. A deployment upgrade must drain/reconcile existing runs before moving the delegated parent; legacy run records outside the configured slice are not silently adopted.

This topology is a proposed source-level correction until the real Linux lifecycle workflow passes. Do not call it runtime-validated before a new Actions run demonstrates successful clone3 worker execution and verified cleanup.
