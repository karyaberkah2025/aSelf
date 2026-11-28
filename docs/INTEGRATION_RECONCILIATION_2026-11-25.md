# FRONTIER — Integration vs Security Branch Reconciliation

Current integration HEAD: 70077c99fcc812497e94fe1d4c54348418ad4caf
Security review branch HEAD: e09f23ec9247d25ff303cf0d0f55c53ec15411fe
Target repository: karyaberkah2025/aSelf (private)

## Decision

Do not merge or replace either branch wholesale. They contain complementary work and have diverged. Integration contains the newer anchored stop-event WAL and root-owned anchor broker. Security contains a richer RT90/AEDA probe and FD/clone3 hardening candidate with a local 503-node validation snapshot. The integration branch now contains the reviewed non-conflicting security components listed below; shared core files remain subject to semantic reconciliation.

## Imported components

- Guarded systemd255 InvocationID probe and disposable-VM guard.
- Guarded delegated migration probe, AEDA supervisor gate, DynamicUser cell probe and run-envelope/deployment probes.
- Supplemental undefined-global scanner and independent hash-pinned Pyflakes gate.
- Jeepney 0.9.0 and Pyflakes 4.1.0 hash-locked requirements.
- Polkit and AppArmor reference contracts.
- SCM_RIGHTS FD hygiene, clone3 enrollment/native launcher hardening, worker/lifecycle bootstrap changes.
- Regression tests for the imported components.
- Original Qwen/Claude review text and security evidence report preserved in review-artifacts/.

## Files intentionally not replaced

The security branch's controller, UnitPin and run-envelope files contain useful lease, start-job, terminal receipt and cgroup-child evidence. The integration versions contain pre-start Unit.Ref, anchored RUN_START_INTENT/STOP_INTENT WAL, root-owned high-water broker and StopRecoveryCoordinator. Replacing either set would lose important properties. These files require a deliberate three-way merge. The integration daemon also retains anchor-socket wiring and must not be replaced wholesale.

## Evidence discipline

The security branch's local result (468 passed, 35 skipped across disjoint runs, 503 node IDs) belongs only to its exact P4 tree. It does not qualify integration HEAD. Newly imported tests have not been executed. The new integration branch has not been run through Actions or the disposable VM probe.

## Governance

Both the new repo and the old private endoweers-dotcom/aSELF- repo report main.protected=false in their branch listings. Neither main was changed. The old repository remains read-only. No GitHub Actions, merge to main, or deployment was performed.

## P0 next steps

1. Add StartUnit JobRemoved to the anchored WAL and preserve start uncertainty.
2. Reconcile RT90 single-use lease and terminal receipt with the root-owned high-water anchor.
3. Route failed-enrollment compensation through durable stop recovery; keep ambiguous orphan units quarantined.
4. Merge richer post-stop InvocationID/cgroup child/FD evidence into the WAL-based RunEnvelopeObservation.
5. Complete TOCTOU parent/symlink swap and FD allowlist adversarial tests.
6. Freeze the exact integration node-ID set only after this source merge, then run local static/unit tests. Runtime tests remain gated by Owner authorization.


## StartUnit WAL and closed-FD evidence — 25 November 2026

Commit 9ab17dd91c140fc4e3f129420f5505cdeaa076d9 adds a START_JOB_DONE event between RUN_START_INTENT and STOP_INTENT. The event binds the systemd unique sender, canonical job object path, canonical unit name and result=done. The active controller appends it immediately after UnitPin.start_and_wait() and before reading InvocationID/ControlGroup. WAL verification validates the event on append and read-back; StopRecoveryCoordinator refuses to create or replay STOP_INTENT without exactly one matching StartUnit event. This closes the previous evidence gap where start completion was only held in memory.

The same commit updates WAL and stop-recovery test fixtures for the new transition. Tests are NOT_RUN.

Commit f49491dce7bcd9e7aa81f6b1278ed3417a6921ed (see source history) also corrected cgroup proof FD handling: EBADF and ESTALE now produce UNKNOWN rather than DEAD. A closed local descriptor is not kernel evidence that the cgroup was removed. The adversarial regression test is committed but NOT_RUN.

Remaining: StartUnit timeout/lost reply still leaves only RUN_START_INTENT and is quarantined; failed-enrollment compensation still uses a direct UnitPin stop outside the anchored STOP WAL. Do not mark these paths closed.


## Final observation binds StartUnit event — 25 November 2026

Commit 755d46e766c844c4a955e9ed324188f90353597a updates SystemdTcbController.observe_after_stop(): final stop-WAL verification now requires exactly one START_JOB_DONE record for the enrolled unit, in addition to STOP_INTENT, STOP_JOB_DONE, POST_STOP_PROPERTIES and CLEANUP_VERIFIED. The minimum WAL sequence is now six records for the direct-cleanup lifecycle (RUN_START_INTENT, START_JOB_DONE, STOP_INTENT, STOP_JOB_DONE, POST_STOP_PROPERTIES, CLEANUP_VERIFIED). This prevents a final observation from being treated as complete when StartUnit completion was never durably recorded. Tests remain NOT_RUN.

Current integration branch head at this update: 755d46e766c844c4a955e9ed324188f90353597a. No Actions were run.


## WAL anchor per-message credential correction

The active broker source was rechecked after the previous commit series. The effective source fix is commit bf624fba0c75b3855488fac8e9bd21607fadd88c: it enables SO_PASSCRED, validates exactly one SCM_CREDENTIALS record against SO_PEERCRED for each request, rejects SCM_RIGHTS/unknown ancillary data and sender mismatch, and sets the listener option before accept. The adversarial fork/pass-connected-FD test is committed but NOT_RUN. Do not credit earlier commit messages 9f347cc7... or a8315ca4... as the effective source fix.
