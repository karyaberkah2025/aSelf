# Source Reconciliation Integration Status

**As of:** 25 November 2026  
**Repository:** `karyaberkah2025/aSelf` (private)  
**Branch:** `integration/source-reconciliation-2026-11-23`  
**Current branch HEAD before this status update:** `6537d37e9529b05d589fe31cab6b833e29f14ce2`  
**main HEAD:** `f1ee0fa975531f7044e6805f8c71c95ff5b88f8a` (unchanged)  
**Phase 11.1:** `PARTIAL / BLOCKED`

## Repository identity and protected boundaries

The new `karyaberkah2025/aSelf` repository is separate from historical `endoweers-dotcom/aSELF-`. Read-only historical refs remain:

- old `aSELF-/main`: `766edf769e2184e4764667fe20d0a9751478b8d7`;
- old `aSELF-/engineering/rt90-aeda-kill-closure-2026-11-22`: `46d70f2ecd70ca17333926235b58449089773fdc`;
- RT90 historical TCB controller blob: `066041f76a301c39811a8274e7c7be3f220cce59`.

No write was made to old `aSELF-` or `dongOw`. `main` remains unchanged. Branch protection is **UNKNOWN** because the connected integration cannot read the private branch-protection endpoint (403); do not infer that protection is enabled from the fact that the branch was not modified.

## Engineering changes now committed

### Systemd identity and job observation

The branch contains the earlier UnitPin work: LoadUnit/Ref before StartUnit, sender-pinned and job-path-bound JobRemoved matching, bounded signal buffering, owner revalidation, and properties read through the pinned Unit object.

### Anchored Stop recovery and WAL

The branch contains the StartUnit-to-Stop recovery chain, including:

- root-owned external high-water WAL anchor broker;
- durable single-use start intent and controller nonce;
- RUN_START_INTENT and exact START_JOB_DONE evidence before STOP_INTENT;
- per-record hash chain, monotonic sequence, fsync and external anchor compare-and-swap;
- exact STOP_JOB_DONE correlation, persisted post-stop property snapshot and cleanup record;
- replay checks for the anchored head, legal transitions, missing records and unanchored tails;
- reuse of the original STOP_INTENT OOM counter provenance on retry;
- pinned cgroup proof descriptors and signed identity checks.

### Latest narrow fixes (24–25 November)

| Commit | Change | Evidence |
|---|---|---|
| `34adb6c8de7e3620a32b34adc3b457a2adde97ce` | StopRecoveryBlocked returns the still-live UnitPin instead of closing it. | Source committed; pytest NOT_RUN |
| `a18ecfeb362096c423d088fda05ab79f6b2536ab`, `0c407e16af2973899c82f7697e652c3a428e9945`, `c03b9f057dfd48a56f3cfd5d555be1542cdd277b` | Stop recovery regression assertions require the exact pin to remain open on ambiguous/error exits. | Source committed; pytest NOT_RUN |
| `b7f46c4317a948acc9d68642db7cca5d2c118049` | Anchor broker closes received SCM_RIGHTS descriptors before rejecting unexpected or truncated ancillary data. | Source committed; focused equivalent local harness PASS |
| `6900dbcb1496087ccf589261bbf81609447e088d` | Handler-level descriptor-close tests for normal and MSG_CTRUNC packets. | Source committed; pytest NOT_RUN |
| `a4f3d6a72a5f9cbf62097b3e6a073f0dc4c1faee` | TCB controller accepts the UnitPin returned by blocked Stop recovery and retains it in pending recovery. | Source committed; pytest NOT_RUN |
| `62ebe7368826e7f905482269d1dc17c657e7f405` | Qwen/Claude handoff refreshed with latest fixes and adversarial questions. | Documentation committed |
| `6537d37e9529b05d589fe31cab6b833e29f14ce2` | Stop/WAL review report records completed changes, remaining crash windows and qualification boundary. | Documentation committed |

## Remaining P0 engineering blockers

1. **Failed enrollment after StartUnit bypasses the durable Stop WAL.** The current `begin_run()` exception handler still attempts a direct compensating `UnitPin.stop_and_wait()`, then checks only ActiveState/SubState and cgroup-path absence. That path does not write and verify the complete STOP_INTENT → STOP_JOB_DONE → POST_STOP_PROPERTIES → CLEANUP_VERIFIED chain. It must be replaced by anchored recovery for cases with a fully bound identity; cases without sufficient identity must be retained and quarantined, not declared clean.
2. **Start reply/JobRemoved ambiguity.** A crash after StartUnit may have taken effect but before START_JOB_DONE is anchored leaves RUN_START_INTENT only. Recovery must not infer “not started” or kill a unit by name prefix. It must expose an explicit ambiguous/quarantined state.
3. **Startup recovery does not yet fully account for every start-intent-only or name-matching unit.** The recovery scan must reconcile the union of start-intent records, enrollment records and matching systemd cgroup roots. Missing enrollment or foreign/mismatched unit must be visibly quarantined; never adopt or kill based on a prefix.
4. **Crash after STOP_JOB_DONE but before POST_STOP_PROPERTIES.** If the Unit object is garbage-collected after the UnitPin connection is lost, current recovery requires the missing anchored property snapshot and will remain BLOCKED. Do not synthesize missing properties. Assess whether a distinct GC proof can prove all acceptance conditions from the prior signed identity, exact Start/Stop jobs, restart policy, OOM provenance, NoSuchUnit, pinned parent identity and cgroup path/inode evidence. Otherwise remain blocked.
5. **WAL event body schemas need stronger validation.** The hash chain and transition table are present, but several event bodies (STOP_INTENT, STOP_RETRY_INTENT, STOP_JOB_FAILED, STOP_JOB_DONE, POST_STOP_PROPERTIES, CLEANUP_VERIFIED and UNIT_GC_VERIFIED) still rely on coordinator-side checks rather than uniform append-and-replay structural validation. Tighten event schema validation and mutation tests without silently invalidating real existing WAL format.

## Remaining P1 security and integration work

- Complete descriptor inventory across launcher, worker, daemon, sockets, SCM_RIGHTS and inherited FDs; current broker/client improvements cover only selected transfer boundaries.
- Audit all probe cleanup paths and guarantee disposable cgroup teardown on every exception.
- Close deterministic parent-path/symlink TOCTOU race testing.
- Complete real polkit UID/account/verb/unit precedence tests and Jeepney 0.9.0 wheel authenticity/import-isolation checks.
- Verify systemd owner restart, NameOwnerChanged, Unit ABA, lost Start/Stop replies, timeout, AccessDenied and exact NoSuchUnit behavior in a disposable Ubuntu 24.04/systemd255 environment.
- Preserve RT2-02 sibling migration and RT-75 process-group escape as separate attack controls; rerun both on the reconciled source in a qualified disposable environment.

## Qualification evidence and limitations

| Check | Status for the latest integration source |
|---|---|
| Latest incremental source/doc commits verified on GitHub branch | PASS |
| Focused standalone SCM_RIGHTS cleanup reproduction | PASS (equivalent harness only, not repository pytest) |
| Repository tests added/modified in this pass | NOT_RUN |
| Full pytest and exact historical/current node-ID delta | NOT_RUN |
| Pyflakes/static gates | NOT_RUN for latest source |
| Jeepney 0.9.0 real D-Bus integration | NOT_RUN |
| Disposable Ubuntu 24.04/systemd255 runtime tests | NOT_RUN |
| RT2-02 sibling migration negative control | NOT_RUN |
| RT-75 process-group escape negative control | NOT_RUN |
| GitHub Actions | NOT RUN by instruction |

The earlier 59 passed/15 skipped, 436 passed/29 skipped, and 467 passed/30 skipped figures are historical local-candidate results from different source snapshots. They are **not** results for this latest branch HEAD. The 468/35 security-branch snapshot is also not current integration qualification.

## Governance and readiness

- `main` remains unchanged.
- Old `endoweers-dotcom/aSELF-` and `dongOw` remain read-only.
- No GitHub Actions were run, no workflow dispatch occurred, and no deployment or merge was performed.
- Branch protection status remains UNKNOWN.
- No full lifecycle qualification or production-readiness claim is made.

**Disposition:** targeted engineering changes and reviewer artifacts are committed. Phase 11.1 remains **PARTIAL / BLOCKED** and the branch is **not yet ready for overall Actions or systemd255 lifecycle qualification**.
