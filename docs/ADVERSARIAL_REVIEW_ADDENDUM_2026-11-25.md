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


## Branch reconciliation update — 25 November 2026, HEAD 70077c99fcc812497e94fe1d4c54348418ad4caf

The isolated security/sandbox-hardening-2026-11-25 branch is diverged, not a child of the current integration HEAD. Its P4 evidence is branch-specific and must not be attributed to the integration branch. The integration branch retains the newer anchored tcb_state_wal, tcb_stop_recovery, root-owned anchor broker/client and TCB daemon wiring. To avoid losing that work, only reviewed, non-conflicting source and test components were ported from security branch commit e09f23ec9247d25ff303cf0d0f55c53ec15411fe.

### Ported into integration

- Guarded disposable-VM and systemd255 InvocationID probe, with explicit confirmations and GitHub Actions refusal.
- Guarded delegated-cgroup migration probe and security-branch AEDA supervisor gate implementation.
- Independent stdlib undefined-global checker and hash-pinned Pyflakes gate.
- Hash-locked Jeepney 0.9.0 and Pyflakes 4.1.0 requirements.
- Polkit contract and AppArmor reference contract.
- Runtime deployment, systemd run-envelope, and DynamicUser/AEDA probes.
- SCM_RIGHTS hygiene module; clone3 enrollment and native launcher hardening; lifecycle/worker bootstrap changes.
- Regression tests for disposable-VM guard, invocation probe, static checker, polkit, FD hygiene, clone3, AEDA and runtime cleanup.
- Original Qwen/Claude review text and security evidence report copied to review-artifacts/.

Concern-level commits:
- de1799230ce5cc5eff0118f6140ebaf1dd75fb46 — guarded probes and static gates.
- 68f1f9afed6a9cdba1300743d75d50a65fa0815d — requirements and probe/policy tests.
- ff100f4261e27d0d681d03e3b139272cd4209e1f — reviewer text and security evidence artifacts.
- e359910609aaaa962b153e59dcc7aa86e2616f89 — cgroup and descriptor hardening primitives.
- 70077c99fcc812497e94fe1d4c54348418ad4caf — FD, clone3 and runtime cleanup regression tests.

### Deliberately not copied wholesale

- sandbox/systemd_tcb_controller.py, sandbox/systemd_unit_pin.py, and sandbox/run_envelope.py: security branch has more lease/terminal-receipt and cgroup-state logic, while integration has the anchored event WAL and StopRecoveryCoordinator. These must be reconciled semantically; wholesale replacement would discard one side's security properties.
- sandbox/systemd_tcb_daemon.py: integration version already includes the WAL anchor socket and bounded FD-safe request receive; replacing it with the security-branch file would remove the anchor wiring.
- tests/collection_node_ids.json and the 503-node ratchet: not copied as the integration branch has additional WAL tests and a different source tree. Freeze a new exact node-ID baseline after source reconciliation, not by reusing the security branch baseline.

### Readiness and evidence boundary

- The security branch's 468 passed / 35 skipped / 503 node IDs is a local evidence snapshot for its own P4 source tree and disjoint pytest selections. It is not a test result for integration HEAD 70077c99.
- No tests have been run against the newly ported integration HEAD. Static gates and probes are committed but NOT_RUN here.
- Current integration and security branches remain separate; no merge to main. Both new-repo and old-repo branch listings report main.protected=false. Main branch protection is not enabled.
- Old endoweers-dotcom/aSELF- remains read-only. Its historical RT90 source branch is retained for provenance; no writes were made there.
- No GitHub Actions were run.

### Remaining P0 reconciliation

1. Merge the RT90 single-use lease, start-job receipt and terminal-receipt semantics into the anchored WAL controller without dropping the external high-water anchor.
2. Record StartUnit JobRemoved in the anchored WAL; make start-outcome uncertainty explicit and recoverable.
3. Route failed-enrollment compensation through a durable stop/recovery transaction where identity proof exists; quarantine ambiguous units rather than killing them.
4. Merge the richer RunEnvelopeObservation evidence (InvocationID read status, cgroup FD state, child-cgroup emptiness, exact systemd job identity) with the integration branch's WAL evidence.
5. Add the deterministic OwnedPath parent-directory/symlink TOCTOU interleaving test and verify the worker FD allowlist across every exec/SCM_RIGHTS boundary.
6. Re-freeze collection node IDs on the reconciled source and execute static/unit tests locally before any Owner-authorized runtime qualification.


## StartUnit WAL and closed-FD evidence — 25 November 2026

Commit 9ab17dd91c140fc4e3f129420f5505cdeaa076d9 adds a START_JOB_DONE event between RUN_START_INTENT and STOP_INTENT. The event binds the systemd unique sender, canonical job object path, canonical unit name and result=done. The active controller appends it immediately after UnitPin.start_and_wait() and before reading InvocationID/ControlGroup. WAL verification validates the event on append and read-back; StopRecoveryCoordinator refuses to create or replay STOP_INTENT without exactly one matching StartUnit event. This closes the previous evidence gap where start completion was only held in memory.

The same commit updates WAL and stop-recovery test fixtures for the new transition. Tests are NOT_RUN.

Commit f49491dce7bcd9e7aa81f6b1278ed3417a6921ed (see source history) also corrected cgroup proof FD handling: EBADF and ESTALE now produce UNKNOWN rather than DEAD. A closed local descriptor is not kernel evidence that the cgroup was removed. The adversarial regression test is committed but NOT_RUN.

Remaining: StartUnit timeout/lost reply still leaves only RUN_START_INTENT and is quarantined; failed-enrollment compensation still uses a direct UnitPin stop outside the anchored STOP WAL. Do not mark these paths closed.


## Final observation binds StartUnit event — 25 November 2026

Commit 755d46e766c844c4a955e9ed324188f90353597a updates SystemdTcbController.observe_after_stop(): final stop-WAL verification now requires exactly one START_JOB_DONE record for the enrolled unit, in addition to STOP_INTENT, STOP_JOB_DONE, POST_STOP_PROPERTIES and CLEANUP_VERIFIED. The minimum WAL sequence is now six records for the direct-cleanup lifecycle (RUN_START_INTENT, START_JOB_DONE, STOP_INTENT, STOP_JOB_DONE, POST_STOP_PROPERTIES, CLEANUP_VERIFIED). This prevents a final observation from being treated as complete when StartUnit completion was never durably recorded. Tests remain NOT_RUN.

Current integration branch head at this update: 755d46e766c844c4a955e9ed324188f90353597a. No Actions were run.
