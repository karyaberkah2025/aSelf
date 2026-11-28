# FRONTIER — Adversarial Review Register
Date: 2026-11-24
Target: `karyaberkah2025/aSelf`
Branch: `integration/source-reconciliation-2026-11-23`
Base commit: `9c99994ea565fd441df24924ba4b60e0e7c9769d`
Base tree: `a0e4f08c8b51c5d1967f660abc7fe658e3a2f522`

## Evidence rules

This register separates source inspection, local test evidence, inferred risks, and runtime proof. Claude's review was report/narrative-only. Qwen explicitly classified its pass as `METADATA_AND_NARRATIVE_ONLY`; it did not receive or execute the source patch. Their findings are therefore not described as code-review verdicts unless independently verified against source in the local candidate.

Qualification states are distinct: `PASS`, `FAIL`, `SKIP`, `NOT_COLLECTED`, `NOT_RUN`, and `BLOCKED`. Any skipped/not-run critical test blocks the qualification profile. Green counts do not imply runtime qualification.

## Current local validation snapshot

- `compileall -q -f ci sandbox tests`: PASS.
- `ci/check_undefined_globals.py ci sandbox tests`: PASS (custom supplemental checker only).
- `pytest -q -rs`: 436 passed, 29 skipped, 0 failed (Python 3.13.5 / pytest 9.0.2).
- `tests/test_systemd_unit_pin.py`: 14 collected and individually skipped because the real Jeepney dependency is absent; NOT_RUN, not PASS. No shim was used.
- Remaining 15 skips are due to unavailable clone3/cgroup delegation/bubblewrap/systemd slice/strict runtime prerequisites; NOT_RUN for runtime qualification.
- `ci/pyflakes_gate.py ci sandbox tests`: BLOCKED (Pyflakes 4.1.0 unavailable; package index/DNS unavailable). It did not pass.
- Systemd255 disposable-VM probe: NOT_RUN; current container is not Ubuntu 24.04 with systemd255 as PID 1, system D-Bus, delegated cgroup v2, Bubblewrap, and AppArmor.

Raw logs and local artifact hashes are indexed in `REVIEW_ARTIFACT_INDEX_2026-11-24.md`.

## Claude findings and dispositions

| ID | Finding | Current disposition |
|---|---|---|
| C-01 | Start ordering: unit can start before durable enrollment/lease verification completes. Exceptions attempt stop, but stop completion and durable pre-start intent are not proved. Boot recovery quarantines rather than proving orphan stop. | CONFIRMED GAP in active controller. Requires pre-start WAL intent, preflight lease verification, correlated stop/finalize on every post-start exception, and boot reconciliation of un-enrolled prefix units. |
| C-02 | Match JobRemoved before Start/Stop; correlate exact job identity. | PARTIAL. `SystemdUnitPin.stop_and_wait()` subscribes before StopUnit and correlates returned job path/unit/sender/result. Active controller still uses systemctl stop; not wired end-to-end. |
| C-03 | 14 critical SystemdUnitPin tests were hidden by CLI ignore. | COLLECTION FIX APPLIED LOCALLY. Tests now import-skip individually with reasons and all 14 are collected; still NOT_RUN without real Jeepney. |
| C-04 | Independent static checker and frozen qualification criteria. | PARTIAL. Pyflakes gate and F821/F823 canaries exist locally; gate BLOCKED because dependency unavailable. |
| C-05 | Race an attacker swap between path validation and deletion. | PARTIAL. Held parent/object FDs and identity rechecks exist, but deterministic interleaved symlink-swap adversarial test remains missing. |
| C-06 | Prove polkit denial for wrong UID/account/unit/verb on real systemd. | OPEN / NOT_RUN. |
| C-07 | Ref cleanup and bus lifetime. | PARTIAL. UnitPin owns per-run connection and attempts Unref/close in finally; controller integration and runtime leak proof remain open. |
| C-08 | Split patch into reviewable concern-level units. | OPEN. Current candidate is still a monolithic patch. |

## Qwen findings and dispositions

| ID | Finding | Current disposition |
|---|---|---|
| Q-101 | Critical-test exclusion inflated green metric. | PARTIAL FIX. Tests are collected and individually skipped; 14 remain NOT_RUN. Collection ratchet added locally (44 test modules / 392 test functions). |
| Q-201 | D-Bus read failures must not downgrade identity mismatch to EXPECTED_ABSENT. | LOCAL CONTRACT FIX, END-TO-END OPEN. Observation distinguishes PRESENT, EMPTY, UNIT_GONE, UNAVAILABLE, UNRECORDED. Generic transport/permission/unknown failures become BLOCKED. Active controller still hard-fails missing/changed ID; exact D-Bus UNIT_GONE mapping is not wired end-to-end. |
| Q-202 | Empty cgroup is not proof that a process terminated; migration/PID reuse/threaded hierarchy. | OPEN. No pidfd-backed termination proof or migration/threaded cgroup experiment. Cgroup emptiness remains supporting evidence only. |
| Q-203 | Unit name may be reused between observation and pinned-FD proof. | OPEN. FD pins old object but does not establish name exclusivity or prove no new invocation. |
| Q-301..305 | Polkit account-name/UID asymmetry, unit canonicalization, Unref authority, rules.d precedence, exact action IDs. | OPEN / VM REQUIRED. Existing narrow rule is not a substitute for direct adversarial authorization tests. |
| Q-401..404 | Jeepney wheel/RECORD and import trust: RECORD self-consistency, shadow imports, pyc, pip report. | OPEN. External trust anchor, isolated interpreter validation, and pyc/import-shadowing tests not implemented or run. |
| Q-501..502 | AppArmor transition does not authenticate bootstrap bytes; FD inheritance/memfd seals. | OPEN. No verified native wrapper/memfd execution implementation or post-exec FD identity proof. |
| Q-601..606 | WAL fsync ordering, replay idempotency, CSPRNG run IDs, root-only journal, marker trust, UID reuse. | PARTIAL/OPEN. Existing enrollment record fsyncs file+directory but is written post-start; remaining durability/identity invariants are not complete. |
| Q-701 | Symtable checker does not cover unbound locals and must be independently checked. | PARTIAL. Pyflakes gate and F821/F823 canaries added locally, but not executed due missing dependency. Custom checker is supplemental, not independent proof. |
| Q-801 | Environment has only negative guard class; no positive runtime control. | CONFIRMED ENVIRONMENT LIMIT. Runtime allow path cannot be validated in this container. |

## Required proof plan

1. Land review artifacts and candidate patch on an isolated review branch only; keep `main` frozen.
2. Split engineering patch into independently reviewable concern patches: static checks/collection; cleanup/TOCTOU; evaluator/lifecycle; polkit/systemd pinning; controller integration.
3. Fix C-01 before enabling RT90 controller. Write durable intent and verify lease before StartUnit. Every post-start exception must execute correlated StopUnit + cleanup; boot reconciliation must stop or explicitly quarantine un-enrolled units without releasing resources.
4. Treat systemd observation outcomes as a closed enum. Timeouts, access denied, connection lost, unknown errors = BLOCKED. Only explicit NoSuchUnit/object-gone plus independent cleanup proof can produce EXPECTED_ABSENT.
5. Keep cgroup emptiness as supporting evidence. Add pidfd/process identity proof, name-reuse control, and threaded-cgroup probe before a positive termination claim.
6. Install the hash-pinned real Jeepney package in a clean isolated environment and execute all 14 SystemdUnitPin tests without shims.
7. Run independent Pyflakes/Ruff static checking and canary negative controls. Missing tool = BLOCKED, not PASS.
8. Run six original systemd255 cases plus fast-exit-before-Ref, unit-name reuse, bus disconnect, timeout/access-denied, cgroup migration/threaded, and polkit identity/verb adversarial cases in a disposable Ubuntu 24.04/systemd255 VM.
9. No GitHub Actions until the Owner gives explicit workflow-run authorization. This commit is documentation-only and must not trigger workflows.
10. Preserve raw logs, exact source/patch/manifest hashes, skip reasons, and a verifier/criteria hash for every qualification result.

## Qualification decision

Phase 11.1 remains **PARTIAL / BLOCKED**. This register is a record of evidence and open work, not approval to merge, deploy, or claim production readiness.


## Engineering addendum — concern-level commits (24 November 2026)

The following changes are committed on this review branch. They are source changes, not workflow runs and not runtime qualification.

| Commit | Scope | Status |
|---|---|---|
| 2cb4837758485c705219ffd81f0d93ca4e12e690 | TCB client SCM_RIGHTS receipt: MSG_CMSG_CLOEXEC, exactly one FD, explicit non-inheritable state, close descriptors on rejected response paths; five adversarial cases added. | COMMITTED; targeted local tests PASS |
| 44d8acb7fb1ee08ca8eec9d817f442f762952494 | Strict JobRemoved parser, bounded fail-closed signal queue, unique systemd owner, unit/job/result correlation. | COMMITTED; pure helper tests PASS; Jeepney integration NOT_RUN |
| bdb02a12589da90d9abbf9a6f24bd2939c897cc3 | UnitPin fake tests aligned with changed API; D-Bus cases remain visible when Jeepney is absent. | COMMITTED; Jeepney integration NOT_RUN |

The related local candidate test run completed with 59 passed, 15 skipped, 0 failed. The 15 skips are Jeepney-dependent D-Bus integration tests; they are NOT_RUN, not PASS. One full local candidate run completed 467 passed, 30 skipped with plugin autoload disabled; a later repeat timed out. The full-suite results are not attributed to the exact remote branch tree because the local candidate contains additional uncommitted changes.

### Updated dispositions

| Finding | Updated disposition |
|---|---|
| C-02 / Q-1002 | PARTIALLY PATCHED and committed for stop-job flow; start-job flow is not yet wired into the active controller. |
| Q-1003 | PARTIALLY PATCHED: bounded queue preserves signals before StopUnit reply; overflow fails closed rather than evicting. |
| Q-1006 | PARTIALLY PATCHED: response FD receipt is CLOEXEC and exact-cardinality, with leak-safe failure handling. Full launcher/worker/IPC inventory remains open. |
| Q-1001 / C-01 | OPEN. Active controller still starts via systemctl before durable start intent and before Unit object pinning. |
| Q-1008 / Q-1009 | OPEN. Recovery lacks complete pre-start intent/nonce chain; journal tail truncation needs an external high-water anchor. |
| Q-1010 | OPEN / UNKNOWN: branch protection for main was not verified because private API endpoints returned 403. |

The Q-1004/Q-1005 correction is recorded in docs/RESEARCH_ADJUDICATION_2026-11-24.md: kernel documentation states zombie-only cgroups are considered empty for removal and cgroup.kill handles concurrent fork/migration races, but cgroup.kill is unsupported for threaded cgroups and unavailable on the hierarchy root.

## Current branch boundary

Review branch HEAD after these commits: bdb02a12589da90d9abbf9a6f24bd2939c897cc3. Main remains at f1ee0fa975531f7044e6805f8c71c95ff5b88f8a. No Actions, merge, deployment or old-repository writes were performed.


## Engineering addendum — Stop recovery and WAL verification (25 November 2026)

Source commit: `8d4599487a3a7f6ad4728c9cfb2f1f654650c756` (parent `7942caecd2b00ea4be3c99fd12a17e3cbb1392d5`).

| Finding | Disposition at this commit |
|---|---|
| Fresh stop transaction did not create its first STOP_INTENT before calling the verifier that requires it. | FIXED IN SOURCE: `StopRecoveryCoordinator.execute()` now calls `_journal_state(before)`; the first attempt is distinguished from a retry using the WAL state before this call. Tests added/adjusted; NOT_RUN. |
| WAL could begin with STOP_INTENT, without RUN_START_INTENT. | FIXED IN SOURCE: only RUN_START_INTENT is a valid first event; its schema, run ID, canonical unit name, start-intent SHA-256 and controller nonce are validated on append and read-back. Tests added; NOT_RUN. |
| Cleanup WAL could persist missing/invalid OOM counter values. | FIXED IN SOURCE: direct and Unit-GC cleanup refuse to append unless the pinned OOM counter is an exact non-negative integer. Tests added; NOT_RUN. |
| UnitPin reference/connection could leak on coordinator exceptions. | FIXED IN SOURCE: internally created UnitPin is closed on exceptional exit; successful direct cleanup still returns the pin to the caller. Tests added; NOT_RUN. |
| GC cleanup evidence omitted delegated-parent inode in one fixture. | TEST FIXTURE UPDATED to bind parent device/inode. NOT_RUN. |
| Q-1001 fast-exit-before-Ref / pre-start LoadUnit and StartUnit correlation. | OPEN: UnitPin has helper APIs, but active TCB controller integration and systemd255 runtime probe are not complete. |
| Q-1002 sender-pinned JobRemoved. | PARTIAL: unique owner and exact signal correlation exist in UnitPin/helper; end-to-end active-controller and real D-Bus qualification NOT_RUN. |
| Q-1003 early JobRemoved buffering. | PARTIAL: bounded capacity-32 queue fails closed on overflow; integration tests remain NOT_RUN. |
| Q-1004 zombie-only cgroup claim. | CORRECTED / NOT A CONFIRMED BLOCKER: official cgroup-v2 documentation says zombies do not appear in cgroup.procs and zombie-only cgroups are considered empty for removal. Target-kernel counter matrix remains NOT_RUN. |
| Q-1005 cgroup.kill retry-loop claim. | CORRECTED: kernel contract documents cgroup.kill handling concurrent fork/migration races; it is unsupported for threaded cgroups and unavailable at hierarchy root. Target runtime confirmation remains NOT_RUN. |
| Q-1006 FD inheritance and SCM_RIGHTS. | PARTIAL: received ancillary FD is CLOEXEC and cardinality checked; full launcher/exec/worker/SCM_RIGHTS FD inventory remains OPEN. |
| Q-1007 disposable positive-control cgroup teardown. | OPEN: probe-owned disposable hierarchy, finally teardown and startup residue sweep still require source audit and VM validation. |
| Q-1008 orphan adoption authority. | OPEN: adoption must bind valid durable intent, controller nonce, signed identity, backend owner and exact cgroup/parent inode chain. Default remains quarantine where proof is incomplete. |
| Q-1009 WAL tail truncation / rollback. | PARTIAL / BLOCKED: hash chain, sequence, CAS anchor protocol and unanchored-tail detection exist. No production independent monotonic anchor adapter is present; MemoryAnchor is test-only. External anti-rollback remains mandatory. |
| Q-1010 main branch protection. | UNKNOWN: read-only protection endpoint was not accessible through the GitHub integration. Main was not modified. |
| Q-1011 rerun historical negative controls. | REQUIRED / NOT_RUN: RT2-02 sibling migration and RT-75 process-group escape must be rerun against the reconciled candidate after engineering is complete. No Actions were run. |
| Claude: standalone systemd255 InvocationID probe before controller design. | NOT_RUN: probe design exists, but target disposable VM/runtime qualification has not been performed. |
| Claude: re-run RT2-02 and RT-75 after source changes. | ACCEPTED: required in the final qualification matrix, not run now. |
| Claude: quarantine orphan by default; adopt only on complete proof. | ACCEPTED AS DESIGN REQUIREMENT; end-to-end controller recovery still OPEN. |
| Claude: commit each completed concern rather than wait for a monolithic patch. | APPLIED: this Stop/WAL concern is a separate commit; no workflow was triggered. |

### Evidence boundary

The commit above is source + test changes only. The exact tests in the commit have **not been executed**. No GitHub Actions, merge, deployment, or write to the legacy `endoweers-dotcom/aSELF-` repository occurred. The branch is not yet ready for full lifecycle qualification. The production monotonic anchor, full active-controller integration, Q-1001/Q-1008, FD inventory, TOCTOU test, pyflakes/Jeepney dependency execution, RT2-02/RT-75 reruns and Ubuntu 24.04/systemd255 runtime tests remain open or not run.


## Correction addendum — current controller/anchor integration (25 November 2026)

The earlier 24 November register is a historical snapshot. The following later source state supersedes its OPEN/PARTIAL statements where noted:

| Earlier register item | Current correction at branch commit `a8315ca42dac154f20cba45d9f32c632db601e65` |
|---|---|
| C-01 / Q-1001 said active controller still used systemctl start before Unit.Ref. | Superseded: `begin_run()` persists and anchors RUN_START_INTENT, then calls `SystemdUnitPin(load_from_disk=True, hold_ref=True)`, exact StartUnit/JobRemoved, then reads InvocationID/ControlGroup. Fast-exit property retention remains runtime UNKNOWN; systemd255 probe NOT_RUN. |
| C-02 said UnitPin stop/start was not wired end-to-end. | Superseded: active controller uses UnitPin for StartUnit and StopUnit through StopRecoveryCoordinator. Real D-Bus tests remain NOT_RUN. |
| Q-1008/Q-1009 said no production anchor adapter existed. | Superseded: root-owned AnchorBroker + SocketMonotonicAnchor + systemd service + separate root-owned state directory exist and are wired into TCB daemon. This is same-host root separation, not TPM/remote anti-rollback. |
| Q-1009 omitted per-message socket sender binding. | New finding and source fix: commit `bf624fba0c75b3855488fac8e9bd21607fadd88c` enables SO_PASSCRED on listener/connection and requires SCM_CREDENTIALS to match SO_PEERCRED for every packet. Regression tests NOT_RUN. Earlier broker commit attempts did not leave the guard in the active source. |
| OOM provenance was not carried through startup/retry. | Fixed in `55e02c080c23c11174d74116db9f4537dc0ef1a7`: reuse the original anchored STOP_INTENT OOM snapshot and verify full stop identity and cleanup parent inode on GC recovery. Tests NOT_RUN. |

Remaining recovery gap: when StartUnit succeeds but enrollment persistence/verification fails, `begin_run()` compensates with a direct UnitPin Stop flow rather than the durable STOP WAL. At startup, a unit-shaped cgroup without signed enrollment is quarantined. This avoids unsafe kill/adoption but can leave an attributable or partially started unit requiring explicit recovery design. Do not treat this path as closed.

All current source changes and tests are committed, but tests for commits after the prior 436/29 snapshot have not been executed. No GitHub Actions were run. Branch protection for `main` remains UNKNOWN; `main` has not been changed.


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
