# FRONTIER — Adversarial Review Addendum

**Date:** 25 November 2026  
**Repository:** `karyaberkah2025/aSelf`  
**Branch:** `integration/source-reconciliation-2026-11-23`  
**Source commit reviewed:** `8d4599487a3a7f6ad4728c9cfb2f1f654650c756`

This document preserves the latest Qwen and Claude findings, their adjudication, and the current commit-relative disposition. It supplements the 24 November adversarial register; it does not silently promote inferred findings to confirmed vulnerabilities or source fixes to runtime proof.

## Qwen findings Q-1001 through Q-1011

| ID | Finding | Disposition |
|---|---|---|
| Q-1001 | Fast exit before Unit.Ref means post-start identity observation can race Unit GC. | PARTIALLY IMPLEMENTED. Active `begin_run()` now LoadUnit+Ref's the unit before StartUnit and waits for the exact start job. Whether InvocationID/ControlGroup remain readable after a fast exit while Ref is held is still UNKNOWN; systemd255 probe NOT_RUN. |
| Q-1002 | JobRemoved sender must be pinned to systemd's unique bus owner. | PARTIALLY IMPLEMENTED. Active controller uses UnitPin for StartUnit and StopUnit; sender, unit, job path and result are bound. Live D-Bus tests NOT_RUN. |
| Q-1003 | JobRemoved can arrive before method reply exposes job path. | PARTIAL. A bounded capacity-32 queue preserves early events and fails closed on overflow. Live D-Bus behavior remains NOT_RUN. |
| Q-1004 | Zombie accounting may invalidate cgroup-empty predicates. | Qwen's original claim is corrected by official kernel documentation: zombies do not appear in cgroup.procs and zombie-only cgroups are considered empty for removal. Exact target-kernel measurements remain NOT_RUN. |
| Q-1005 | cgroup.kill once may lose a fork race; suggested userspace loop. | Corrected against the kernel contract: cgroup.kill handles concurrent forks/migrations in its subtree. It is unsupported for threaded cgroups and unavailable at hierarchy root; those boundaries need runtime checks. |
| Q-1006 | DAC does not revoke already-open cgroup FDs inherited by worker. | PARTIAL. SCM_RIGHTS receive path uses MSG_CMSG_CLOEXEC, exact descriptor count and leak-safe rejection. Full FD inventory across launcher, exec and worker remains OPEN. |
| Q-1007 | Positive-control sibling cgroup may remain writable after probe failure. | OPEN. Require probe-owned disposable hierarchy, finally teardown, startup residue sweep and explicit production-cgroup exclusion. |
| Q-1008 | Orphan adoption is an authorization decision, not a prefix heuristic. | PARTIAL. Enrolled-run recovery verifies signed enrollment, start-intent file/digest/nonce, anchored WAL, backend owner and pinned cgroup/parent inode before adoption/stop. Unit-shaped cgroups without enrollment remain quarantined; failed-enrollment compensation still lacks a complete Stop WAL/recovery transaction. |
| Q-1009 | Per-record hashes do not prevent WAL tail truncation/reordering/rollback. | PARTIAL / BLOCKED. A root-owned AnchorBroker, SocketMonotonicAnchor client, systemd service and separate root-owned state directory are implemented and wired to the TCB daemon. This protects against TCB-UID rollback, not root compromise or whole-host snapshot rollback. Runtime qualification NOT_RUN. |
| Q-1010 | Main untouched is not the same as main protected. | UNKNOWN. Protection endpoint was inaccessible through the integration. Main was not modified. |
| Q-1011 | Historical attack runs do not prove current patch handles attacks. | ACCEPTED. RT2-02 and RT-75 negative controls must be rerun against the final reconciled source. NOT_RUN. |

## Claude's sequencing and engineering points

- The standalone systemd255 InvocationID/Unit.Ref experiment remains required to validate fast-exit property retention. The controller now uses pre-start LoadUnit+Ref and exact StartUnit job correlation, but the probe is NOT_RUN; GitHub Actions remains disabled by Owner instruction.
- Historical Actions runners provide prior evidence of test capability, but do not authorize a new run. A new run requires Owner authorization and must use the exact frozen source/criteria.
- Because source changed, both RT2-02 sibling migration and RT-75 process-group escape negative controls are required again later.
- Buffer JobRemoved events from before method reply; the existing bounded queue partially implements this.
- Quarantine orphan units by default. Adoption requires complete identity/provenance proof, not a unit-name prefix or a live-looking owner alone.
- Completed concerns are committed separately. This is applied to the Stop/WAL change.

## Stop/WAL source commit

Commit `8d4599487a3a7f6ad4728c9cfb2f1f654650c756`:

1. Calls `_journal_state(before)` so a fresh stop transaction creates its first durable STOP_INTENT before StopUnit.
2. Enforces RUN_START_INTENT as the only first WAL event and validates its schema/run/unit/digest/nonce binding.
3. Requires valid pinned OOM counter evidence before persisting direct or Unit-GC cleanup.
4. Closes internally created UnitPin resources on exceptional exit.
5. Adds/updates regression tests, but those tests are **NOT_RUN**.

## Current decision

Phase 11.1 remains **PARTIAL / BLOCKED**. This branch is not ready for full lifecycle qualification. The next engineering focus is production monotonic-anchor integration and controller-level stop/recovery wiring, followed by crash/fault injection and then the full negative-control and Ubuntu 24.04/systemd255 qualification matrix. No GitHub Actions, merge, deployment, or legacy-repository writes were performed.


## Additional source corrections — 25 November 2026

- Commit `55e02c080c23c11174d74116db9f4537dc0ef1a7` preserves the original `STOP_INTENT.oom_kill_count_before` value across retry and startup recovery. It also makes the no-cgroup-path startup GC path verify the full STOP_INTENT identity and require parent inode, absent path, matching job path, cleanup mode and OOM counter evidence.
- Commits `9f347cc7b2d28f0b843fbfd51c7fd6e3c50937d2` and `a8315ca42dac154f20cba45d9f32c632db601e65` harden the root WAL anchor broker against a connected UNIX socket FD being passed to another process. The broker now enables `SO_PASSCRED` before accept and checks exactly one per-message `SCM_CREDENTIALS` tuple against `SO_PEERCRED`; unexpected ancillary data is rejected. Regression tests were added but are NOT_RUN.
- Anchor broker runtime, root/TCB service startup, crash recovery, FD-passing adversarial test, and whole-host rollback behavior remain NOT_RUN. The broker is a separate root authority on the same host, not a TPM/remote monotonic witness.
- Active TCB controller integration exists for pre-start LoadUnit+Ref/StartUnit and coordinated StopUnit/WAL. Remaining lifecycle gap: failed enrollment after StartUnit still uses a compensating UnitPin stop path outside the durable STOP WAL; units without signed enrollment are quarantined at startup. This must be reconciled without killing ambiguous units.
