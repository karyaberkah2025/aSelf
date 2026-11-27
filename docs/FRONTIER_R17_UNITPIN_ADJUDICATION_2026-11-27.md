# FRONTIER V27 — R17 UnitPin lifecycle adjudication

Date: 2026-11-27 (Asia/Jakarta)

## 1. Source lineage

- Repository: `karyaberkah2025/aSelf`
- Base V27 review commit: `814619ed08e54cabc78cc33d8c72cd286d7689b1`
- Review branch: `integration/v27-r17-review-2026-11-27`
- Current branch head at report creation: `80fd2166f6634ffeda9b941cd38ac5a2b2343131`
- This is a follow-on branch from V27, not a modification of `main`.
- The follow-on branch is intentionally not in the push-trigger list for `.github/workflows/frontier-cleanup-regression.yml`; no workflow was dispatched.

## 2. Adjudication

### Qwen R17-1 — ownership assertions absent

Accepted. The earlier R16.4 tests asserted the fake pin state, result field, and WAL sequence, but did not assert the controller's active/pending ownership transfer.

Changes:
- Added `_acquire_unit_pin()` in `sandbox/systemd_tcb_controller.py`.
- The helper clears a confirmed-closed handle pointer before replacement, transfers a live pending pin into the handle, removes the same-object pending alias, and fails closed on unknown state or two distinct live owners.
- A pin in `GC_UNPROVEN` is asked to complete close before it can be reused for D-Bus reads.
- `stop_exact_invocation()` clears a closed handle pointer on blocked exits and reconciles the pending map after success.
- Added tests for stale closed pointer replacement, alias transfer, duplicate live-owner rejection, and retrying uncertain close.

### Qwen R17-2 — inverted/ambiguous test fixture

Accepted. The old fixture parameter `loaded` was confusing: it returned `not loaded` from `unit_is_loaded`.

Changes:
- Renamed it to `unit_is_loaded_result`.
- The fake now returns that exact boolean without inversion.
- Tests use `False` to model exact NoSuchUnit and `True` to model a still-loaded Unit.

### Claude 1 — one-shot NoSuchUnit check races asynchronous systemd GC

Accepted. systemd documents that an active IPC client reference prevents Unit GC; removing the reference can make the Unit eligible for later garbage collection. A single immediate GetUnit check can therefore report a transient still-loaded object.

Changes:
- Added bounded polling in `StopRecoveryCoordinator._wait_for_unit_gc()`.
- Only exact `unit_is_loaded(...) is False` is accepted as NoSuchUnit.
- Exceptions and non-boolean observations remain blocked.
- A Unit that remains loaded beyond the deadline stays unproven.

### Claude 2 / Qwen R17-3 — retry after pin release

Partially accepted; a concrete recovery gap was found.

Before this patch, if the first attempt closed UnitPin, then timed out while systemd still reported the Unit loaded, a later retry could observe exact NoSuchUnit but fail because no `CLEANUP_VERIFIED` event had yet been written. The retry could not progress even when the WAL Stop job, post-stop properties, enrolled cgroup identity, dead cgroup state, absent path, and exact NoSuchUnit all agreed.

Changes:
- On this retry-only path, the coordinator may append the missing `CLEANUP_VERIFIED` with `mode=VERIFIED_GC` and `oom_kill_count=None`.
- Preconditions: anchored `STOP_JOB_DONE`, verified `POST_STOP_PROPERTIES`, matching root/parent device+inode, `state == dead`, absent enrolled cgroup path, and exact NoSuchUnit.
- It then appends `UNIT_GC_VERIFIED`.
- A pre-GC integer counter is never promoted to final OOM evidence.

### Claude 3 — UnitPin close state

Accepted. The old implementation set `_closed=True` before `connection.close()` returned. If the connection close raised, the controller could treat an uncertain resource as released.

Changes:
- Added explicit `_close_state`: `HELD`, `RELEASING`, `GC_UNPROVEN`, `RELEASED`.
- `_closed=True` is set only after `connection.close()` succeeds.
- A failed close leaves `GC_UNPROVEN`; the owner keeps the object and can retry close.
- Added a test that injects one connection-close failure and proves the pin is not marked released until a successful retry.

### Qwen R17-3 / F-5 — UNIT_GC without CLEANUP

The WAL transition table already rejects this sequence: `POST_STOP_PROPERTIES` may transition only to `CLEANUP_VERIFIED`, then `UNIT_GC_VERIFIED`. The coordinator also verifies the WAL before indexing the terminal entry. No production StopIteration defect is confirmed from the supplied evidence.

Added an explicit regression test:
- `test_unit_gc_without_cleanup_verified_is_rejected_before_recovery`

### Qwen R17-4 — reaper/admission evidence

The V27 base already has:
- `_MAX_PENDING_REAP_ATTEMPTS = 5`
- terminal `CAPABILITY_REBIND_BLOCKED`
- critical log `TCB_PENDING_REAP_EXHAUSTED`
- constructor-state fail-loud checks
- tests `test_reaper_fails_loudly_when_constructor_state_is_missing` and `test_reaper_exhausted_retry_budget_blocks_and_alerts`

These were inherited from the nine commits after Qwen's R16 target; they were not rewritten in this R17 branch. This remains static/source evidence until tests are executed.

**New cross-restart gap (source-confirmed):** daemon construction sets `_pending_reap_attempts = {}` and then reconstructs `startup_recovery` from durable controller state. `_restore_recovered_operation_capabilities()` assigns `CAPABILITY_REBIND_PENDING` again for recovered live owners. Therefore the maximum of five attempts is enforced per daemon process, not durably across repeated daemon restarts. It does not restore bearer capabilities or grant admission, but it means the claim "bounded retry" must be qualified to one daemon lifetime. Cross-restart attempt/deadline persistence and the interaction with the independent systemd `RuntimeMaxSec` boundary remain OPEN and must be attacked by Qwen/Claude. Do not mark R16-3 globally closed.

## 3. Changed files

Production:
- `sandbox/tcb_stop_recovery.py`
- `sandbox/systemd_unit_pin.py`
- `sandbox/systemd_tcb_controller.py`

Tests:
- `tests/test_tcb_stop_recovery.py`
- `tests/test_systemd_unit_pin.py`
- `tests/test_systemd_tcb_controller.py`
- `tests/test_tcb_state_wal.py`

New/expanded regression coverage on this review branch:
- asynchronous GC polling
- retry after first GC check timed out, with no UnitPin reopen when NoSuchUnit is later observed
- Unit existence observation exception remains blocked and does not fabricate cleanup
- replacement InvocationID is rejected
- pin close error remains GC_UNPROVEN and can be retried
- handle/pending pin ownership transfer and duplicate-owner rejection
- UNIT_GC without CLEANUP is rejected by the WAL

## 4. Validation status

| Evidence | Status |
|---|---|
| Branch and commits fetched from GitHub | PASS |
| Seven changed file blobs re-fetched from GitHub | PASS |
| Compare base to review branch | PASS — 10 commits ahead, 0 behind |
| Local pytest | NOT RUN |
| Local compileall | NOT RUN |
| GitHub Actions | NOT RUN |
| systemd 255 / Jeepney real D-Bus integration | NOT RUN |
| Production worker identity / FD/socket isolation | NOT VALIDATED |
| Full OOM baseline/freeze/final-snapshot lifecycle | NOT VALIDATED |
| FRONTIER security acceptance | NOT ESTABLISHED |

The container could not clone GitHub because DNS resolution for `github.com` failed. The repository's Actions monthly allowance is recorded as paused, so no workflow was triggered. Do not read an empty combined-status response as a green check.

## 5. Required independent review

Qwen:
1. Attack the new NoSuchUnit retry route. Try to make a different invocation or path identity pass as the enrolled run.
2. Attack `_acquire_unit_pin()` with current/pending alias permutations, failed close retry, unknown `_closed` values, and two distinct live objects.
3. Challenge whether `GC_UNPROVEN` close retries can accidentally double-close or lose the D-Bus reference.
4. Return concrete reproducer and corrected source/diff for confirmed issues. Mark unexecuted tests NOT RUN.

Claude:
1. Review the state machine HELD → RELEASING → RELEASED / GC_UNPROVEN and controller ownership transitions.
2. Review whether the NoSuchUnit + dead cgroup + absent path + anchored WAL evidence is sufficient to write `CLEANUP_VERIFIED`.
3. Challenge replacement InvocationID and systemd Unit object reuse assumptions.
4. Propose a crash/restart state-transition matrix and systemd 255 integration tests.

STOP further implementation after this handoff until the two reviews are received and adjudicated. The owner remains the final acceptance authority.
