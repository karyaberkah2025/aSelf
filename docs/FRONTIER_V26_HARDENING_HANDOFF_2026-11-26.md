# FRONTIER V-26 adversarial hardening handoff

Date: 2026-11-26  
Repository: karyaberkah2025/aSelf  
Branch: integration/v26-adversarial-hardening-2026-11-26  
Base: d2f2699e1caf8842d41c745f7d7ae45df0c4e647  
Review target: current branch HEAD after the fixture correction commit  
Status: candidate patch for Qwen/Claude adversarial review; not production PASS

## Operating constraints

- Do not merge or modify main.
- Do not promote BLOCKED, NOT_VALIDATED, skipped or model-only evidence to PASS.
- Do not infer a missing OOM counter as zero.
- Do not add root, setuid, broad capabilities, or general systemd management authority to solve worker identity.
- Test only on disposable CI/VM environments with exact source SHA and recorded kernel/systemd versions.

## Confirmed source findings

### OOM snapshot defect

In sandbox/systemd_tcb_controller.py, _pin_cgroup_proof_files() opens and pins cgroup.events, cgroup.procs, pids.current and memory.events. Before this patch, _read_cgroup_proof_snapshot() built its read map from only the first three files and then indexed reads["memory.events"]. This is an implementation inconsistency and is now corrected by including memory.events in the read map.

This does not solve the separate systemd-GC case where the cgroup has already become dead/absent and the final OOM counter cannot be read. The current cleanup coordinator still requires an integer OOM counter for CLEANUP_VERIFIED. The recommended next design is a tri-state OOM evidence contract:
- OOM_NONE_PROVEN: valid counter provenance proves no OOM event.
- OOM_OBSERVED: valid counter provenance proves one or more OOM kills.
- OOM_UNKNOWN: final counter unavailable or provenance incomplete.

Cleanup safety and run trust must be separated. OOM_UNKNOWN may permit cleanup only when independent cgroup/Unit/JobRemoved/parent-inode evidence proves closure, but must never produce VERIFIED. Do not substitute 0.

### InvocationID vacuum comparison

The prior recovery path could compare an empty live InvocationID to an empty enrolled identity. The patch now rejects empty, malformed and all-zero enrolled InvocationID before recovery, rejects all-zero 128-bit D-Bus values in normalization, rejects all-zero identity in RunEnvelopeIdentity.validate(), and rejects all-zero identity in STOP_INTENT WAL validation.

A blank post-stop systemd property remains a distinct case: it may be accepted only after the immutable non-empty enrolled identity, exact anchored StopUnit JobRemoved(done), stable post-stop properties and independent cleanup proof have already been established.

### PIDFD target parsing

Additional fdinfo negative cases cover Pid 0, Pid -1 and a non-canonical leading-zero PID. Existing source prefers SO_PEERPIDFD and falls back to pidfd_open bracketed by process start-time checks when the kernel does not support the socket option. Review whether target kernels exercise the SO_PEERPIDFD path or fallback; report the observed source, not just a passing identity test.

### Worker UID separation

Source-confirmed conflict remains:
- systemd/frontier-run@.service runs as frontier-backend.
- sandbox/frontier_clone3_launcher.c requires caller real/effective/saved UID and GID to equal target worker UID/GID.
- The launcher rejects root, supplementary groups and non-empty capability authority.
- ci/tcb_runtime_deployment_probe.py explicitly records clone3_worker_launch as NOT_VALIDATED because backend and worker are distinct principals.

Do not weaken these checks. Propose a root-owned, fixed-property systemd worker launcher or socket-activation design only after proving the exact cgroup/FD/payload handoff and TCB authorization boundary.

### Capability rebind

Current recovery checks boot ID, PID, process start time, effective UID/GID, pidfd liveness and fdinfo PID. The explicit daemon-epoch/token-rotation behavior proposed in review is not present as a distinct mechanism. Determine whether reusing the hash-bound operation capability across daemon restart is intentional and safe under the live-peer pidfd binding, or whether a durable epoch and atomic rotation are required. Do not add a token field without proving the protocol and replay semantics.

## Patch summary

- sandbox/systemd_tcb_controller.py: include pinned memory.events in the cgroup proof snapshot read map; reject all-zero InvocationID in D-Bus normalization.
- sandbox/run_envelope.py: reject all-zero InvocationID in immutable identity validation.
- sandbox/tcb_stop_recovery.py: reject all-zero D-Bus InvocationID values; reject empty/null/malformed enrolled InvocationID before StopUnit recovery.
- sandbox/tcb_state_wal.py: reject all-zero InvocationID in STOP_INTENT.
- tests/test_systemd_tcb_controller.py: add memory.events snapshot and all-zero normalization cases.
- tests/test_tcb_stop_recovery.py: add all-zero normalization and empty enrolled InvocationID cases.
- tests/test_run_envelope_contract.py: add all-zero identity rejection.
- tests/test_tcb_state_wal.py: add all-zero STOP_INTENT rejection.
- tests/test_systemd_tcb_daemon.py: add Pid 0, -1 and leading-zero fdinfo cases.
- .github/workflows/frontier-cleanup-regression.yml: include this isolated branch in the existing workflow trigger.

## Test evidence

Run #183 on commit c14e96f3bd278546c61dbdebed8e76b858790915:
- Static security gates: PASS.
- Delegated lifecycle step: FAIL due the new memory.events fixture encoding in test_cgroup_proof_snapshot_reads_pinned_memory_events.
- Test summary: 807 passed, 1 failed, 1 deselected.
- The real TCB restart/capability-recovery probe and later test steps were skipped after that earlier failure.
- This is a test-fixture defect to correct and rerun; it is not evidence that the OOM GC blocker is solved.

## Required Qwen review

1. Adversarially inspect every changed line and test, including whether all-zero InvocationID should be rejected by the systemd contract and all persistence layers.
2. Verify the cgroup snapshot test reads newline-delimited memory.events and that the pinned FD is the one actually consumed.
3. Propose and test the OOM tri-state WAL/evaluator design. Prove cleanup can finish with OOM_UNKNOWN without ever returning VERIFIED.
4. Exercise crashes after STOP_INTENT fsync, StopUnit effect, JobRemoved, POST_STOP_PROPERTIES, CLEANUP_VERIFIED and UNIT_GC_VERIFIED.
5. Prove PIDFD source on target kernel; test SO_PEERPIDFD and fallback separately.
6. Resolve worker UID separation without relaxing NoNewPrivileges, empty capabilities, no supplementary groups or least authority.
7. Adversarially review capability recovery across daemon restart, process restart, boot change and concurrent rebind.
8. Run the requested mutation matrix M1-M11 and report which test kills each mutant; do not report a score unless actually executed.

## Required Claude review

1. Independently verify the OOM cleanup/trust split and its fail-closed semantics.
2. Challenge the InvocationID empty/all-zero handling and post-stop blank-property allowance.
3. Review the exact origin of the pidfd, peer binding and PID reuse race.
4. Review systemd template/worker execution identity design and all capability/group properties.
5. Review rebind epoch, boot ID, token reuse/rotation and one-winner concurrency semantics.
6. Validate crash interleavings and mutation tests M1-M11.
7. Identify any behavior that could falsely yield VERIFIED after OOM_UNKNOWN, wrong invocation, changed cgroup identity, or incomplete JobRemoved evidence.

## Commands for independent reproduction

Focused tests:
```bash
python -m pytest -q tests/test_systemd_tcb_controller.py tests/test_tcb_stop_recovery.py tests/test_tcb_state_wal.py tests/test_run_envelope_contract.py tests/test_systemd_tcb_daemon.py
```

Full suite:
```bash
python -m pytest -q
```

Runtime qualification must run the existing disposable-host workflow on the exact candidate SHA. Do not claim production PASS from pytest alone.

## Reviewer response format

For every finding, label it SOURCE-CONFIRMED, RUNTIME-CONFIRMED, HYPOTHESIS or NOT-VALIDATED. Include file/line, minimal reproducer, expected/observed result, and a proposed patch or test. Qwen and Claude should review the same exact commit SHA and must not modify main.
