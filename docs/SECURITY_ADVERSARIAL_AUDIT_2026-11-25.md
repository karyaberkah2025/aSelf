# FRONTIER — Security Adversarial Audit & Reconciliation
Date: 2026-11-25
Repository: `karyaberkah2025/aSelf` (private)
Target branch: `security/sandbox-hardening-2026-11-25` (current review candidate)
Integration source branch at audit: `integration/source-reconciliation-2026-11-23`
Integration HEAD at audit: `53ae702cf2179561c49db736640b1ab5b8977dbb`
Security branch HEAD before final audit refresh: `a89e0ba7f14c71bd3d810dc2443ebe21ed9ad43b`
Main HEAD at audit: `f1ee0fa975531f7044e6805f8c71c95ff5b88f8a`
GitHub Actions: **NOT RUN**. No workflow dispatch or workflow execution was requested or started.

## 1. Decision and evidence discipline

This is an engineering audit, not a security certification. A code path is not considered proven because a unit test passes; runtime claims require the target Linux/systemd/cgroup/AppArmor environment. Findings are labelled:
- `CONFIRMED`: directly observed in source, Git metadata, or reproduced locally.
- `FIXED_IN_BRANCH`: source change committed, but runtime qualification may still be open.
- `PARTIAL`: a mitigation exists but is not wired end-to-end or independently verified.
- `OPEN`: unresolved engineering work.
- `NOT_RUN` / `BLOCKED`: required environment or dependency is unavailable.

The security branch is isolated from `main`. `main` was not modified. The repository branch listing reports `main.protected=false`; protection is therefore **not enabled** at this audit point. The GitHub protection endpoint is not accessible to this integration, so settings changes are not attempted here. Owner should enable required reviews, status checks, force-push denial, and deletion denial before any merge.

## 2. Committed hardening on the security branch

The security branch now contains the complete 44-path RT90 candidate, applied in concern-level commits rather than one opaque patch. The original 44-file patch is also preserved as a review artifact for byte-level provenance. The branch includes:
- RT90 TCB lifecycle controller with durable single-use lease/start-intent, start/stop JobRemoved correlation through `SystemdUnitPin`, Unit.Ref lifetime, pre-stop WAL, cgroup pinning, and startup recovery.
- RT90 AEDA/cgroup closure and delegated-migration controls, including the disposable-VM guard and fork/migration evidence paths.
- AppArmor and polkit policy candidates, deployment/lifecycle probes, dependency hash locks, collection ratchet, and adversarial regression tests.
- The separate TCB socket/FD hardening below, reconciled manually with the integration branch's newer daemon/client code.

Additional committed hardening:
1. `sandbox/fd_hygiene.py` and `tests/test_fd_hygiene.py` — centralize SCM_RIGHTS extraction, force/read back CLOEXEC, and close every received descriptor on malformed or failed handling.
2. `sandbox/systemd_tcb_daemon.py` — bound the untrusted control-socket receive phase with a configurable finite timeout (default 5 seconds, maximum 60), reject both `MSG_TRUNC` and `MSG_CTRUNC`, and consume/close ancillary descriptors before treating an empty packet as a no-op. This closes a serial-daemon pinning/DoS path and an empty-packet descriptor-leak path.
3. `sandbox/systemd_tcb_client.py` — use the common descriptor hygiene path for TCB responses and verify descriptor ownership/CLOEXEC before handing a cgroup FD to the caller.
4. `sandbox/clone3_enrollment.py` — receive all SCM_RIGHTS descriptors, reject truncated payload/control data, require exactly one pidfd, and transfer ownership only after validation.

All 44 paths from the preserved candidate are present in the security branch tree. The security branch is a review candidate; it has not been merged to `integration` or `main`. No GitHub Actions were run.

## 3. Local validation snapshot

### Local validation of the reconciled candidate
- Environment: Python 3.13.5, pytest 9.0.2.
- `python -m compileall -q -f ci sandbox tests`: PASS.
- `ci/check_undefined_globals.py ci sandbox tests`: PASS (supplemental stdlib checker, not a Pyflakes replacement).
- `ci/verify_test_collection.py`: PASS. Frozen baseline `security-sandbox-hardening-2026-11-25-p4`; **503 expected / 503 actual node IDs; 0 removed / 0 added**.
- Focused adversarial group: **179 passed, 22 skipped** in the earlier focused P3 snapshot. After the P4 fail-closed change, the TCB controller module passed **18 passed, 1 skipped** in 0.20s.
- Broad suite excluding `tests/test_verify_lifecycle_junit.py`: **440 passed, 35 skipped** in 6.78s. This is explicitly a partial-suite result, not a full-suite green.
- `tests/test_verify_lifecycle_junit.py` was split into two disjoint invocations: 27 passed / 1 deselected, then the final case 1 passed. Across the broad suite and the split JUnit module, all 503 frozen node IDs were covered: **468 passed, 35 skipped, 0 failed** across disjoint invocations (not one monolithic run).
- Pyflakes gate: **BLOCKED**, exit 2, `ModuleNotFoundError: No module named 'pyflakes'`. The package is hash-pinned but not present locally and network installation is unavailable.
- The 35 broad-suite skips are not passes. They include 20 D-Bus/Jeepney tests, one controller test requiring system.slice, one native clone3 test, and strict-runtime tests requiring cgroup delegation, Bubblewrap, and trusted bootstrap.
- No Ubuntu 24.04/systemd 255 disposable-VM run was performed.
- No RT-75 or RT2-02 negative-control rerun was performed.
- No GitHub Actions run was started.

Raw evidence:
- Focused pytest log SHA-256 `41b6b87a4c971ebb0a77ac6de8ec980e92fa41dfe7e7022daa11fa5d05338a1e`.
- Broad suite excluding JUnit verifier P4 SHA-256 `d10b1842692f3960b8cb56a857ac51704b3c628061e9cafaf3f2c36d29d72a94`.
- Collection ratchet P4 log SHA-256 `5f47dba00b843c5efb5ff18d411047a263ef32b5fd0e43ef1e7a0a100b2f3db0`.
- Pyflakes blocked log SHA-256 `13476dc2de3ec70d06a5d7c6bc72803bb5356d173567b8542a9857520de0b0b3`.

## 4. RT90 source reconciliation and patch provenance

The historical source is present in private `endoweers-dotcom/aSELF-`, branch `engineering/rt90-aeda-kill-closure-2026-11-22`, commit `46d70f2ecd70ca17333926235b58449089773fdc`. Read-only inspection confirmed:
- `sandbox/systemd_tcb_controller.py` blob `066041f76a301c39811a8274e7c7be3f220cce59`.
- `ci/aeda_supervisor_gate.py` blob `ca50c2fcf2bd9aebcff1fcc2c2968dd81f3befda`.
- `ci/systemd_delegated_migration_probe.py` blob `e1a4454fb08b0e307e731963dfbe671f9f82c14a`.
- Historical Actions runs demonstrate that the old source could reproduce attack/failure modes; they do not prove that the new branch fixes them.

The complete 44-file reconciliation candidate is now preserved in this repository at:
`review-artifacts/FRONTIER_RT90_TCB_RECONCILIATION_CANDIDATE_2026-11-24.patch`
- 44 files, 403,550 bytes.
- SHA-256: `0bdfb4733e7013b87135b0a2354564205b75b73b88bc2df785232aa65d53eaf6`.
- It was checked against the exact source archive tree used to generate it, not by a single `git apply` against the current integration HEAD.
- The patch is now applied to the isolated security branch in concern-level commits; the original monolithic patch remains as provenance. The controller file was reconstructed against the frozen source base and then integrated with the UnitPin implementation. Manual socket/FD changes were layered separately.
- The integration branch itself remains at `53ae702...`; the security branch is the complete review candidate. Do not confuse the two branches.

## 5. Historical source and attack-reproduction references

The previous work was checked in the old private repositories as read-only context. The old `aSELF-` RT90 branch is not the new `karyaberkah2025/aSelf` repository and is not the integration target.

- Old RT90 source: `endoweers-dotcom/aSELF-`, branch `engineering/rt90-aeda-kill-closure-2026-11-22`, commit `46d70f2ecd70ca17333926235b58449089773fdc`.
- RT2-02 sibling-cgroup migration reproduction: [Actions run 44784974364](https://github.com/endoweers-dotcom/aSELF-/actions/runs/44784974364).
- RT-75 process-group escape reproduction: [Actions run 44999220852](https://github.com/endoweers-dotcom/dongOw/actions/runs/44999220852).
- RT90 InvocationID-after-stop failure: [Actions run 45091386168](https://github.com/endoweers-dotcom/aSELF-/actions/runs/45091386168).
- TCB hardening prototype and model-only/blocked matrix: [Actions run 45100918947](https://github.com/endoweers-dotcom/dongOw/actions/runs/45100918947).
- Historical draft PRs: [dongOw PR #1](https://github.com/endoweers-dotcom/dongOw/pull/1) and [dongOw PR #2](https://github.com/endoweers-dotcom/dongOw/pull/2).

These are historical attack reproductions and prior model/runtime evidence only. They are not evidence that the new security branch passes. The full owner-supplied reviewer texts are preserved at `review-artifacts/CLAUDE_QWEN_ADVERSARIAL_REVIEW_2026-11-25.md`; raw local test output is preserved at `review-artifacts/FRONTIER_SECURITY_EVIDENCE_2026-11-25.md`.

## 6. Adjudication of Claude and Qwen

| Finding | Disposition |
|---|---|
| Q-701 broken AST/bytecode snippet | ACCEPTED correction. The proposed module-wide AST assignment subtraction is unsound. The stdlib symtable checker is supplemental; independent Pyflakes with F821/F823 canaries remains required. |
| Q-101 aggregate test counts do not prove node-ID continuity | ACCEPTED. Freeze exact node-ID sets and assert no missing/changed/skipped required case before qualification. |
| Q-905 patch base mismatch | CONFIRMED and RESOLVED FOR THIS BRANCH. The earlier patch did not apply cleanly to the newer integration HEAD. The 44-file candidate was reconstructed against its frozen source base and then applied concern-by-concern to this isolated security branch. Do not replay it blindly on integration. |
| Q-1001 fast exit before Unit.Ref | PARTIAL / VM REQUIRED. The security-branch controller now subscribes to StartUnit before the side effect and holds a stable supervisor unit through enrollment. Verify object retention, CollectMode, and InvocationID behavior on systemd 255, including a failed/fast-exit unit. |
| Q-201 missing D-Bus properties / false absence | FIXED IN P4. The controller now requires the complete systemd property snapshot; missing InvocationID/ControlGroup keys are BLOCKED, not coerced to empty. A closed proof FD (`EBADF`) is UNKNOWN, not cgroup-dead evidence. Exact NoSuchUnit remains required for VERIFIED_GC. |\n| Q-1002 JobRemoved sender spoofing | FIXED IN SECURITY BRANCH CODE. UnitPin pins the systemd unique sender and correlates exact job path/unit/result; the RT90 controller now uses it for StartUnit and StopUnit. Real D-Bus/systemd255 tests remain NOT_RUN. |
| Q-1003 JobRemoved before method reply | FIXED IN SECURITY BRANCH CODE. UnitPin buffers pre-reply signals with a bounded queue and fails closed on overflow; controller wiring is present. Real D-Bus timing qualification remains OPEN. |
| Q-1004 zombie accounting | Qwen's specific premise is rejected. Kernel cgroup-v2 documentation states zombies do not appear in `cgroup.procs`; `cgroup.events:populated` represents live processes. Do not add a false gate based on zombie presence in `cgroup.procs`. |
| Q-1005 cgroup.kill race | Qwen's proposed repeated-write loop is not the right fix. Kernel `cgroup.kill` is designed to handle concurrent forks/migrations; it is unsupported for threaded cgroups. The code must continue requiring a `domain` cgroup and must test this on the target kernel. |
| Q-1006 inherited/SCM_RIGHTS FDs | PARTIAL FIX. Shared FD hygiene, client handling, clone3 pidfd validation, and worker bootstrap closure are committed. Complete audit of every exec boundary, intentional pass-FD list, and SCM_RIGHTS path is still required. |
| Q-1007 disposable migration probe residue | PARTIAL. Disposable-VM guard and migration probe are now in the security branch; it requires explicit VM confirmation, rejects GitHub Actions, and confines the probe to a randomized `frontier-run-<nonce>.service` cgroup. Prove systemd KillMode cleanup under injected failures in the VM. |
| Q-1008 orphan adoption | PARTIAL. The security-branch controller verifies signed enrollment, durable lease/start-intent digests, boot/backend identity, systemd owner/job, and pinned cgroup identity; missing enrollment is quarantined without stop. A controller nonce embedded into the unit identity is not yet implemented. |
| Q-1009 WAL truncation/rollback | OPEN. Per-record hashes and cross-record references detect inconsistency but do not defeat a privileged rollback/truncation attacker. A hash chain alone is not an anti-rollback anchor; define the trusted storage/monotonic external anchor threat boundary. |
| Q-1010 branch protection | CONFIRMED GAP: branch listing says `main.protected=false`. Owner must enable branch protection/rulesets. |
| Q-1011 historical Actions runs | ACCEPTED. Old runs are attack reproductions/negative controls, not proof of the new code. Re-run RT-75, RT2-02, and RT90 controls against the reconciled source only after explicit Owner authorization. |
| Claude: split patch before integration | FIXED IN BRANCH STRUCTURE. The 44-file patch is preserved and applied in concern-level commits; no single monolithic source commit was used. |
| Claude: orphan default kill | REJECTED as unsafe without proof of ownership. Quarantine is safer when the controller cannot prove it created the exact unit. |
| Claude: run systemd probe before controller integration | PARTIAL ACCEPTANCE. Systemd behavior probes are valuable and should precede final lifecycle design, but the current probe is manually gated and forbids GitHub Actions. Run only in a disposable Ubuntu 24.04/systemd255 VM with explicit Owner approval. |

## 7. Security findings still open

### P0 — before full qualification
1. Qualify the now-integrated `SystemdUnitPin` StartUnit/StopUnit path on real systemd 255: fast exit, unit reuse/ABA, manager restart, lost reply, timeout, AccessDenied, and sender spoof controls.
2. Add and validate controller-generated nonce binding if the systemd unit/cgroup can expose a stable authenticated copy; do not add a nonce that is only stored in WAL and never independently observed. Verify durable intent/lease readback before StartUnit and bind enrollment/pre-stop records to their digests.
3. Close InvocationID/ABA handling: distinguish explicit `NoSuchUnit`/object-gone from timeout, AccessDenied, bus disconnect, and unknown errors. Only explicit absence plus independent cleanup proof may produce EXPECTED_ABSENT; all other read failures are BLOCKED.
4. Complete crash recovery: test crash before StartUnit, after StartUnit/before enrollment, during StopUnit, after JobRemoved/before final receipt, and daemon restart. Unknown ownership remains quarantined with resources retained.
5. Qualify the integrated RT90 AEDA/cgroup closure work, including recursive cgroup.kill, fork-storm control, migration denial, pinned directory identity, and pidfd evidence. Keep RT-75 process-group escape and RT2-02 sibling migration as separate negative controls.
6. Run the full target profile on a disposable Ubuntu 24.04/systemd255 VM with real Jeepney 0.9.0, system D-Bus, cgroup v2 delegation, Bubblewrap, AppArmor, and native clone3. Critical skips must be zero.

### P1 — defense-in-depth
1. Add deterministic symlink/directory swap-between-check-and-delete tests for `OwnedPath` cleanup. Current descriptor-relative cleanup is stronger, but the adversarial interleaving test is still missing.
2. Audit ACLs, supplementary groups, capabilities, open cgroup FDs, SCM_RIGHTS, and all exec pass-FD lists; DAC mode-bit scans alone are not enough to prove migration denial.
3. Prove polkit allow/deny matrix for exact UID, GID, canonical unit, verb, Ref/Unref, rules.d precedence, and systemd restart. The current rule keys on the `frontier-tcb` account name; numeric UID binding/immutability must be established by installation policy and adversarial tests.
4. Validate dependency provenance: wheel hash lock, pip report, RECORD verification, import shadowing, pyc behavior, and isolated interpreter.
5. Add an external anti-rollback anchor if the threat model includes TCB UID or host-root state tampering.
6. Enable repository branch protection and required reviews/status checks. GitHub reports `main.protected=false`.\n7. Add a bounded per-peer admission/rate policy for the serial TCB Unix-socket server; the receive timeout bounds a single stalled client but does not itself prevent a compromised authorized backend from repeatedly occupying the server.

## 8. Safe recovery policy

Never kill an orphan solely because its name has the FRONTIER prefix. Never adopt it solely because a backend PID exists. The recovery decision must bind:
- canonical run ID and single-use unit lease;
- durable pre-start intent, single-use lease, correlated StartUnit result, and manager-owner identity; a controller nonce bound into the systemd unit is still an open hardening item;
- boot ID and authenticated backend process identity;
- signed enrollment/attestation record;
- systemd invocation/job identity;
- pinned cgroup device/inode and expected path;
- state transition digests and pre-stop evidence.

If any required link is absent, stale, malformed, or unavailable, quarantine and retain evidence. A cleanup action is permitted only when the TCB proves the exact resource belongs to that run. Until a unit-observable controller nonce is implemented and tested, a missing or ambiguous nonce link must not be treated as proof; quarantine remains the safe default.

## 9. Qualification status

**NOT READY for overall test / merge / production.** The security branch now contains the 44-path RT90 candidate and concern-level hardening commits, and the collection baseline is frozen at 503 node IDs. Local unit/contract evidence is materially stronger, but it does not prove systemd255 lifecycle behavior, AppArmor transition, polkit, cgroup delegation, migration denial, or full cleanup. Critical D-Bus tests are still skipped, Pyflakes is blocked, and the full strict runtime suite has not run. GitHub Actions remain intentionally unrun. Next step: run the guarded probe and full negative/positive control matrix only in a disposable Ubuntu 24.04/systemd255 VM after Owner authorization; then rerun RT-75 and RT2-02 against this exact branch.
