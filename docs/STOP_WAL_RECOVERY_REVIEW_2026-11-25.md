# FRONTIER — Stop Recovery and WAL Verification Review

Date: 25 November 2026  
Repository: `karyaberkah2025/aSelf`  
Branch: `integration/source-reconciliation-2026-11-23`  
Review baseline before this report: `62ebe7368826e7f905482269d1dc17c657e7f405`  
`main`: `f1ee0fa975531f7044e6805f8c71c95ff5b88f8a` (unchanged)

## 1. Changes committed in this pass

| Commit | Scope | Evidence status |
|---|---|---|
| `34adb6c8de7e3620a32b34adc3b457a2adde97ce` | Stop coordinator returns a live UnitPin on blocked exit instead of closing it. | Source committed; repository tests not run |
| `a18ecfeb362096c423d088fda05ab79f6b2536ab` | Tests assert pin ownership is preserved for blocked recovery. | Source committed; tests not run |
| `0c407e16af2973899c82f7697e652c3a428e9945` | Sender mismatch, non-done result and incomplete OOM evidence tests preserve/close the pin explicitly. | Source committed; tests not run |
| `b7f46c4317a948acc9d68642db7cca5d2c118049` | Root WAL anchor broker closes received SCM_RIGHTS descriptors before rejecting the packet. | Source committed; focused equivalent local harness PASS |
| `6900dbcb1496087ccf589261bbf81609447e088d` | Handler regression tests cover ordinary and MSG_CTRUNC descriptor receipt. | Source committed; tests not run |
| `c03b9f057dfd48a56f3cfd5d555be1542cdd277b` | Test correction for non-done Stop result pin retention. | Source committed; tests not run |
| `a4f3d6a72a5f9cbf62097b3e6a073f0dc4c1faee` | Controller explicitly accepts the returned UnitPin and retains it in pending recovery. | Source committed; tests not run |
| `62ebe7368826e7f905482269d1dc17c657e7f405` | Qwen/Claude handoff refreshed to the updated source/risks. | Documentation committed |

### Why the UnitPin fix matters

The controller's UnitPin factory stores the created object on the run handle, and the controller already has a pending-pin table for ambiguous Stop outcomes. The previous coordinator exception path nevertheless closed the object before the controller could preserve it. The new exception carries the object, the controller stores that exact object, and it remains open until retry succeeds or the controller closes/quarantines the run.

This is an ownership fix, not proof that the systemd Unit will survive a process or host restart. A D-Bus reference is process-connection scoped.

### Why the SCM_RIGHTS fix matters

`recvmsg()` can install received file descriptors even when the broker rejects the message. The previous handler rejected unexpected ancillary data but did not close descriptors installed from an SCM_RIGHTS control message. The new handler closes every delivered descriptor before selecting the rejection response. The new regression test covers both a normal unexpected-rights message and a truncated ancillary message.

A focused local reproduction of the close primitive passed for two descriptors and confirmed they were closed. This was not the repository's pytest module and is not a substitute for running it.

## 2. WAL properties confirmed by source inspection

The current code has the following intended controls:

- Each per-run journal requires an independent monotonic anchor; there is no local-file fallback.
- Records use canonical JSON, per-record SHA-256, a previous-record digest, monotonically increasing sequence, exclusive file creation, file fsync, directory fsync, and anchor compare-and-swap.
- Replay compares every record through the anchored head, enforces allowed event transitions, checks for missing or malformed records and rejects unanchored tail files.
- The first record binds canonical run ID, exact unit name, start-intent digest and controller nonce.
- StartUnit and StopUnit completion events require exact job path/unit/result fields. The live Stop path also compares the signal sender to the pinned systemd owner before writing STOP_JOB_DONE.
- The retry path reuses the single original STOP_INTENT and its OOM pre-stop baseline rather than replacing that historical value with a later counter read.

These properties are source-level observations. They have not yet been independently validated against the current exact source by the full test suite or runtime crash injection.

## 3. Remaining material risks

### P0 — Crash after STOP_JOB_DONE but before POST_STOP_PROPERTIES

The current Unit-GC recovery path requires the anchored StopUnit completion, post-stop property snapshot and cleanup proof. A crash after STOP_JOB_DONE but before the property snapshot, followed by systemd Unit garbage collection when the D-Bus reference disappears, can leave the run permanently BLOCKED because the properties can no longer be re-read.

Do not fill missing properties with guessed values. Evaluate a separately classified GC proof based on the original signed identity, single-use start intent, exact anchored StopUnit job, exact NoSuchUnit, pinned parent identity, and cgroup inode/path evidence. Keep it BLOCKED unless that alternative is shown to prove every acceptance invariant, including restart policy and OOM provenance.

### P0 — Failed enrollment after StartUnit

The active controller has a compensating Stop path when enrollment fails after StartUnit. That compensation path must be reconciled with the durable Stop WAL. Review every crash point between StartUnit, START_JOB_DONE, first cgroup pin, signed enrollment and STOP_INTENT. A direct Stop call without a corresponding anchored Stop intent/job/snapshot/cleanup chain is not an accepted final proof.

### P0 — StartUnit reply / JobRemoved loss

RUN_START_INTENT is durable before StartUnit, but a crash after the systemd side effect and before START_JOB_DONE leaves incomplete evidence. Recovery must not infer that the unit was never started or kill it based only on a name prefix. Define explicit states for no side effect proven, start job positively observed, start outcome ambiguous, and foreign/ambiguous unit. Unowned units remain quarantined.

### P1 — UnitPin lifetime and systemd owner restart

Retaining UnitPin handles within a live TCB daemon now works by explicit ownership transfer. It does not persist across a daemon or host restart. Verify NameOwnerChanged/systemd restart, lost method reply, duplicate job events, and exact NoSuchUnit behavior. A fresh connection must not be treated as continuity of the prior systemd owner.

### P1 — Anchor broker trust boundary

The root-owned file-backed anchor can prevent a process without broker authority from silently rolling back the WAL directory. It is not TPM-grade anti-rollback, does not protect against root compromise or whole-host snapshot rollback, and does not independently attest that a TCB process wrote truthful event content. Those limits must remain explicit in the threat model.

## 4. Qualification status

| Check | Status |
|---|---|
| Source changes committed to integration branch | PASS (commit objects present; see table) |
| Focused descriptor-close reproduction | PASS (equivalent local harness only) |
| Updated repository pytest modules | NOT_RUN |
| Full pytest and historical node-ID delta | NOT_RUN |
| Pyflakes / static gates | NOT_RUN for this post-change tree |
| Jeepney 0.9.0 real D-Bus integration | NOT_RUN |
| Ubuntu 24.04 / systemd255 disposable VM | NOT_RUN |
| RT2-02 sibling migration negative control | NOT_RUN |
| RT-75 process-group escape negative control | NOT_RUN |
| GitHub Actions | NOT RUN by instruction |
| `main` and old `endoweers-dotcom/aSELF-` | Not modified |

## 5. Reviewer requests

Qwen and Claude should review the exact current branch, especially the new exception handoff and descriptor closure, then attack the three P0 crash windows above. Return findings with exact path/line, a concrete adversarial sequence, and a test that distinguishes the expected accept case from the expected reject case.

**Disposition:** additional fixes are committed, but Phase 11.1 remains PARTIAL / BLOCKED. The branch is not ready for overall Actions or systemd255 lifecycle qualification.


## 6. Resource-close hardening addendum (25 November 2026)

The following defects and cleanup paths were addressed after the initial Stop/WAL review:

- `CgroupDirectoryPin.close()` invalidates its stored descriptor (`fd=-1`, `_closed=True`) before calling `os.close()`. This prevents a second close from acting on an unrelated descriptor if a late close error is reported after the original FD number was released.
- The cgroup proof-FD registry is snapshotted and cleared before close attempts. Duplicate references to the same integer are attempted once; failures are returned to the caller rather than silently swallowed.
- `close_run()` independently attempts proof FDs, leaf FD, root cgroup pin, parent cgroup pin, and UnitPin. It aggregates cleanup errors only after all resources receive a close attempt. UnitPins whose closed state is not proven are retained in `_pending_unit_pins`.
- Partial cleanup in `begin_run()` and startup recovery now attempts leaf/root/parent/proof-FD cleanup independently. Startup recovery status is changed to an incomplete cleanup status if resource closure fails after an otherwise positive termination result.
- Controller shutdown independently attempts all active run handles, pending UnitPins, launcher FD and private-key FD. It preserves uncertain pending pins, invalidates launcher/key FD fields before close, and reports aggregated failures only after all close attempts.

Relevant commits:
- `797832844c9d86c022811823cfcb7e907727430d` — safe CgroupDirectoryPin close state
- `67c77539a9498cb03086c09a6961e89a6d0536c8` — exhaustive close_run
- `b51fd81e565f43f50c9593f43e45bdb9a138b20a` — close_run fault-injection tests
- `cc2dee863f76d8107226248297d5496a5a3e03cf` — descriptor-number reuse regression
- `d40767da3dae05233aaa6c529135f290bb1e60e1` and `444bb43c78d9b3444b311ebbe935705e9dc44f35` — proof-FD registry handling and fault-injection coverage
- `f33fa2a64e20d7bc01739a34b5bc1e7dbfc59fa9` — partial cleanup exhaustiveness
- `2e9fe5555a67faafdb1d9c91d302af8fe95abaca` — malformed registry entries reported without skipping other descriptors
- `131deb5cdef65cc2f2fb188009389386ba5350a9` and `23c79a578f3ec91fa87ec9fd05809e93926a56e5` — controller shutdown hardening and tests

A focused local Python harness returned `FOCUSED_RESOURCE_CLOSE_HARNESS=PASS` for late-close descriptor reuse, proof-FD close iteration and multi-resource cleanup ordering. This is not the repository pytest run.

Qualification remains unchanged:
- Repository pytest for changed modules: **NOT_RUN**
- Full pytest/node-ID continuity: **NOT_RUN**
- Static/Pyflakes: **NOT_RUN**
- Jeepney/real D-Bus and Ubuntu 24.04/systemd255 VM: **NOT_RUN**
- RT2-02 and RT-75 on current source: **NOT_RUN**
- GitHub Actions: **NOT RUN**
