# FRONTIER — Adversarial Review Addendum

**Date:** 25 November 2026  
**Repository:** `karyaberkah2025/aSelf`  
**Branch:** `integration/source-reconciliation-2026-11-23`  
**Source commit reviewed:** `8d4599487a3a7f6ad4728c9cfb2f1f654650c756`

This document preserves the latest Qwen and Claude findings, their adjudication, and the current commit-relative disposition. It supplements the 24 November adversarial register; it does not silently promote inferred findings to confirmed vulnerabilities or source fixes to runtime proof.

## Qwen findings Q-1001 through Q-1011

| ID | Finding | Disposition |
|---|---|---|
| Q-1001 | Fast exit before Unit.Ref means post-start identity observation can race Unit GC. | OPEN. UnitPin exposes LoadUnit/Ref/StartUnit helpers, but the active TCB controller does not yet use them end-to-end. The systemd255 probe remains NOT_RUN. |
| Q-1002 | JobRemoved sender must be pinned to systemd's unique bus owner. | PARTIAL. UnitPin and signal validation bind sender, unit, job path and result; full controller integration and live D-Bus tests remain NOT_RUN. |
| Q-1003 | JobRemoved can arrive before method reply exposes job path. | PARTIAL. A bounded capacity-32 queue preserves early events and fails closed on overflow. Live D-Bus behavior remains NOT_RUN. |
| Q-1004 | Zombie accounting may invalidate cgroup-empty predicates. | Qwen's original claim is corrected by official kernel documentation: zombies do not appear in cgroup.procs and zombie-only cgroups are considered empty for removal. Exact target-kernel measurements remain NOT_RUN. |
| Q-1005 | cgroup.kill once may lose a fork race; suggested userspace loop. | Corrected against the kernel contract: cgroup.kill handles concurrent forks/migrations in its subtree. It is unsupported for threaded cgroups and unavailable at hierarchy root; those boundaries need runtime checks. |
| Q-1006 | DAC does not revoke already-open cgroup FDs inherited by worker. | PARTIAL. SCM_RIGHTS receive path uses MSG_CMSG_CLOEXEC, exact descriptor count and leak-safe rejection. Full FD inventory across launcher, exec and worker remains OPEN. |
| Q-1007 | Positive-control sibling cgroup may remain writable after probe failure. | OPEN. Require probe-owned disposable hierarchy, finally teardown, startup residue sweep and explicit production-cgroup exclusion. |
| Q-1008 | Orphan adoption is an authorization decision, not a prefix heuristic. | OPEN. Adopt only with a complete verified chain: durable intent, controller nonce, signed identity, backend owner identity, and pinned cgroup/parent inode chain. Otherwise quarantine; do not kill/adopt on ambiguity. |
| Q-1009 | Per-record hashes do not prevent WAL tail truncation/reordering/rollback. | PARTIAL / BLOCKED. Hash chain, sequence, CAS anchor protocol and unanchored-tail detection exist; no production independent monotonic anchor implementation is present. A same-domain rollback can still roll back both WAL and anchor. |
| Q-1010 | Main untouched is not the same as main protected. | UNKNOWN. Protection endpoint was inaccessible through the integration. Main was not modified. |
| Q-1011 | Historical attack runs do not prove current patch handles attacks. | ACCEPTED. RT2-02 and RT-75 negative controls must be rerun against the final reconciled source. NOT_RUN. |

## Claude's sequencing and engineering points

- The standalone systemd255 InvocationID/Unit.Ref experiment is useful before locking the final post-stop algorithm. It remains NOT_RUN because no authorized runtime probe has been executed; GitHub Actions remains disabled by Owner instruction.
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
