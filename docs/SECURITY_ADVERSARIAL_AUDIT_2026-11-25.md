# FRONTIER — Security Adversarial Audit & Reconciliation
Date: 2026-11-25
Repository: `karyaberkah2025/aSelf` (private)
Target branch: `security/sandbox-hardening-2026-11-25`
Integration source branch at audit: `integration/source-reconciliation-2026-11-23`
Integration HEAD at audit: `53ae702cf2179561c49db736640b1ab5b8977dbb`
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

## 2. New committed hardening on the integration lineage

The following source improvements are committed on the integration lineage and included in this security branch:

1. `sandbox/fd_hygiene.py` and `tests/test_fd_hygiene.py` — centralize SCM_RIGHTS extraction, force/read back CLOEXEC, and close every received descriptor on malformed or failed handling.
2. `sandbox/systemd_tcb_daemon.py` — bound the untrusted control-socket receive phase with a configurable finite timeout (default 5 seconds, maximum 60), reject both `MSG_TRUNC` and `MSG_CTRUNC`, and consume/close ancillary descriptors before treating an empty packet as a no-op. This closes a serial-daemon pinning/DoS path and an empty-packet descriptor-leak path.
3. `sandbox/systemd_tcb_client.py` — use the common descriptor hygiene path for TCB responses and verify descriptor ownership/CLOEXEC before handing a cgroup FD to the caller.
4. `sandbox/clone3_enrollment.py` — receive all SCM_RIGHTS descriptors, reject truncated payload/control data, require exactly one pidfd, and transfer ownership only after validation. This replaces the old behavior that parsed only the first descriptor and did not reject `MSG_TRUNC`.

The source commits are on the integration lineage; the security branch includes them through the integration HEAD listed above. The remote commits have not been run through GitHub Actions.

## 3. Local validation snapshot

### Full candidate before the latest socket/FD edits
- Environment: Python 3.13.5, pytest 9.0.2.
- `python -m compileall -q -f ci sandbox tests`: PASS.
- `ci/check_undefined_globals.py ci sandbox tests`: PASS (supplemental stdlib checker, not a Pyflakes replacement).
- `pytest -q -rs`: **464 passed, 35 skipped, 0 failed** in 36.67s.
- The 35 skips are not passes. They include 20 D-Bus/Jeepney cases and strict-runtime prerequisites such as native clone3, delegated cgroup v2, Bubblewrap, system.slice, and installed trusted bootstrap.

### Focused tests after the TCB socket/FD changes
- Local candidate: **18 passed, 20 skipped** in 0.25s across TCB daemon, FD hygiene, and UnitPin tests.
- The 20 skips are the real Jeepney-dependent D-Bus tests; those paths remain NOT_RUN.
- A subsequent full-suite rerun after the final local edits did not produce a terminal summary in this host. It is not counted as a pass.
- Pyflakes gate remains BLOCKED because the pinned Pyflakes package is not installed and package-network access is unavailable.
- No Ubuntu 24.04/systemd 255 disposable-VM run was performed.
- No RT-75 or RT2-02 negative-control rerun was performed.
- No GitHub Actions run was started.

The raw pre-latest-patch full-suite log is `FRONTIER_SECURITY_FULL_PYTEST_2026-11-25.log`, SHA-256 `100af62a73f47cb559b9b1ddc2e217d9164feda5879caf0ace5e5136449670c1`. The later incomplete log is retained separately and must not be represented as a completed test result.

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
- It was checked against the exact source archive tree used to generate it, not against the current integration HEAD.
- It is stored as a review artifact, **not applied wholesale**. Blind application is unsafe: the current integration branch has later start-intent commits, and the controller hunks conflict around `TcbRunHandle`, durable intent, and `begin_run`. The source must be rebased/reconciled concern-by-concern.

## 5. Adjudication of Claude and Qwen

| Finding | Disposition |
|---|---|
| Q-701 broken AST/bytecode snippet | ACCEPTED correction. The proposed module-wide AST assignment subtraction is unsound. The stdlib symtable checker is supplemental; independent Pyflakes with F821/F823 canaries remains required. |
| Q-101 aggregate test counts do not prove node-ID continuity | ACCEPTED. Freeze exact node-ID sets and assert no missing/changed/skipped required case before qualification. |
| Q-905 patch base mismatch | CONFIRMED. The old patch cannot be applied blindly to the latest branch; the 44-file patch is preserved and must be rebased. |
| Q-1001 fast exit before Unit.Ref | OPEN / VM REQUIRED. Subscribe to StartUnit before the side effect and keep the supervisor unit alive through enrollment, but verify object retention, CollectMode, and InvocationID behavior on systemd 255. |
| Q-1002 JobRemoved sender spoofing | Candidate UnitPin pins the systemd unique sender and correlates exact job path/unit/result. It is not yet wired into the active integration controller end-to-end. |
| Q-1003 JobRemoved before method reply | Candidate UnitPin buffers pre-reply signals with a bounded queue and fails closed on overflow. End-to-end controller wiring and real D-Bus tests remain open. |
| Q-1004 zombie accounting | Qwen's specific premise is rejected. Kernel cgroup-v2 documentation states zombies do not appear in `cgroup.procs`; `cgroup.events:populated` represents live processes. Do not add a false gate based on zombie presence in `cgroup.procs`. |
| Q-1005 cgroup.kill race | Qwen's proposed repeated-write loop is not the right fix. Kernel `cgroup.kill` is designed to handle concurrent forks/migrations; it is unsupported for threaded cgroups. The code must continue requiring a `domain` cgroup and must test this on the target kernel. |
| Q-1006 inherited/SCM_RIGHTS FDs | PARTIAL FIX. Shared FD hygiene, client handling, and clone3 pidfd validation are committed. Complete audit of every exec boundary, intentional pass-FD list, and SCM_RIGHTS path is still required. |
| Q-1007 disposable migration probe residue | PARTIAL. Candidate requires explicit disposable-VM confirmation, rejects GitHub Actions, and confines the probe to a randomized `frontier-run-<nonce>.service` cgroup. Prove systemd KillMode cleanup under injected failures in the VM. |
| Q-1008 orphan adoption | Default must be quarantine, not blind kill or adoption. Adopt only with authenticated intent/enrollment, controller nonce, lease, boot identity, and pinned cgroup identity all matching. |
| Q-1009 WAL truncation/rollback | OPEN. Per-record hashes and cross-record references detect inconsistency but do not defeat a privileged rollback/truncation attacker. A hash chain alone is not an anti-rollback anchor; define the trusted storage/monotonic external anchor threat boundary. |
| Q-1010 branch protection | CONFIRMED GAP: branch listing says `main.protected=false`. Owner must enable branch protection/rulesets. |
| Q-1011 historical Actions runs | ACCEPTED. Old runs are attack reproductions/negative controls, not proof of the new code. Re-run RT-75, RT2-02, and RT90 controls against the reconciled source only after explicit Owner authorization. |
| Claude: split patch before integration | ACCEPTED. The 44-file patch is preserved; split it into independently reviewable concerns before applying. |
| Claude: orphan default kill | REJECTED as unsafe without proof of ownership. Quarantine is safer when the controller cannot prove it created the exact unit. |
| Claude: run systemd probe before controller integration | PARTIAL ACCEPTANCE. Systemd behavior probes are valuable and should precede final lifecycle design, but the current probe is manually gated and forbids GitHub Actions. Run only in a disposable Ubuntu 24.04/systemd255 VM with explicit Owner approval. |

## 6. Security findings still open

### P0 — before full qualification
1. Integrate `SystemdUnitPin` StartUnit/StopUnit job correlation into the active TCB controller. The current integration controller still uses the older systemctl lifecycle path; the richer UnitPin implementation is not yet wired end-to-end.
2. Reconcile durable start intent, single-use lease, and controller nonce into one lifecycle state machine. Verify the intent/lease readback before StartUnit; persist the exact start-job result; bind enrollment and pre-stop records to those digests.
3. Close InvocationID/ABA handling: distinguish explicit `NoSuchUnit`/object-gone from timeout, AccessDenied, bus disconnect, and unknown errors. Only explicit absence plus independent cleanup proof may produce EXPECTED_ABSENT; all other read failures are BLOCKED.
4. Complete crash recovery: test crash before StartUnit, after StartUnit/before enrollment, during StopUnit, after JobRemoved/before final receipt, and daemon restart. Unknown ownership remains quarantined with resources retained.
5. Port the RT90 AEDA/cgroup closure work, including recursive cgroup.kill, fork-storm control, migration denial, pinned directory identity, and pidfd evidence. Keep RT-75 process-group escape and RT2-02 sibling migration as separate negative controls.
6. Run the full target profile on a disposable Ubuntu 24.04/systemd255 VM with real Jeepney 0.9.0, system D-Bus, cgroup v2 delegation, Bubblewrap, AppArmor, and native clone3. Critical skips must be zero.

### P1 — defense-in-depth
1. Add deterministic symlink/directory swap-between-check-and-delete tests for `OwnedPath` cleanup.
2. Audit ACLs, supplementary groups, capabilities, open cgroup FDs, SCM_RIGHTS, and all exec pass-FD lists; DAC mode-bit scans alone are not enough to prove migration denial.
3. Prove polkit allow/deny matrix for exact UID, GID, canonical unit, verb, Ref/Unref, rules.d precedence, and systemd restart.
4. Validate dependency provenance: wheel hash lock, pip report, RECORD verification, import shadowing, pyc behavior, and isolated interpreter.
5. Add an external anti-rollback anchor if the threat model includes TCB UID or host-root state tampering.
6. Enable repository branch protection and required reviews/status checks.

## 7. Safe recovery policy

Never kill an orphan solely because its name has the FRONTIER prefix. Never adopt it solely because a backend PID exists. The recovery decision must bind:
- canonical run ID and single-use unit lease;
- durable pre-start intent and controller-generated nonce;
- boot ID and authenticated backend process identity;
- signed enrollment/attestation record;
- systemd invocation/job identity;
- pinned cgroup device/inode and expected path;
- state transition digests and pre-stop evidence.

If any required link is absent, stale, malformed, or unavailable, quarantine and retain evidence. A cleanup action is permitted only when the TCB proves the exact resource belongs to that run.

## 8. Qualification status

**NOT READY for overall test / merge / production.** The security branch is a work-in-progress evidence package. The local tests do not prove the systemd255 lifecycle, AppArmor transition, polkit, cgroup delegation, migration denial, or full cleanup path. GitHub Actions remain intentionally unrun. Next engineering step is to rebase the preserved 44-file patch into concern-level commits, reconcile the TCB controller with the newer start-intent nonce, then freeze verifier/criteria/node-ID hashes before any authorized runtime qualification.
