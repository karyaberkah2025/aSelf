# TRUE LINE Security Handoff — TCB cgroup termination

**Date:** 2026-11-27  
**Project:** FRONTIER  
**Branch:** `integration/v27-run173-round14-identity-fixes-2026-11-26`  
**Source parent:** `e0684a0dd63a7dcd20053d7b9e0a9783d1dcbb76`  
**Scope:** Diagnose and fix the real production-worker stop/cleanup path. This handoff is evidence, not a security acceptance claim.

## Executive status

**BLOCKED — production-worker termination is not proven.**

The current implementation deliberately fails closed. The production worker reached the sandboxed execution path, but the TCB could not prove termination and cgroup cleanup. Do not mark this as a production-ready or security-accepted sandbox.

## Verified root-cause evidence

GitHub Actions **#251**, run ID `45997922424`, tested source SHA `e0684a0dd63a7dcd20053d7b9e0a9783d1dcbb76`.

- Static security gates: **PASS 11/11**.
- Delegated systemd cgroup-v2 / strict sandbox lifecycle step: **PASS**.
- Real TCB systemd restart and capability-recovery probe: **FAIL**.
- Subsequent compile/model/focused/full pytest workflow steps were skipped after the runtime probe failed.
- Runner: Ubuntu 24.04, Python 3.13.5 for CI; worker runtime reported Python 3.12.3, Linux kernel `7.0.0-1020-azure`.

The production run was `run-1185c61e7fe942ddacf53fde`. The TCB diagnostic captured:

```text
cgroup.kill:
  present=true
  owner uid=62001 gid=62001
  mode=0200
  TCB O_WRONLY open: EACCES (errno=13)
  write_performed=false

cgroup:
  root dev=31 ino=11862
  delegated leaf dev=31 ino=11924
  populated=1
  pids_current=3
  direct PIDs=[3383, 3385, 3386]

systemd:
  ActiveState=failed
  SubState=failed
  Result=timeout
  StopUnit JobRemoved result=done
  journal: "Failed to kill control group ... Permission denied"

backend result:
  execution_status=CONTAINMENT_FAILED
  isolation_status=TCB_INCOMPLETE:NO_VERDICT
  termination_verified=false
  cgroup_removed=false
```

The TCB's direct no-write access probe is strong evidence for a DAC mismatch: the control file is owner-write-only for UID 62001. The TCB service runs as `frontier-tcb` and has `frontier-backend` as a supplementary group, but the file has no group-write bit. Group membership therefore does not grant write access. The TCB service also has `ProtectControlGroups=yes`, an independent read-only cgroup-mount restriction; even after solving DAC, that mount policy must be reviewed. No process wrote to `cgroup.kill` during this probe.

Systemd PID 1 also logged `Permission denied` while trying to kill the unit cgroup in this CI environment. The post-stop `ControlGroup=` property later became empty, but the TCB's earlier pinned snapshot still showed a populated cgroup. Neither an empty property nor `JobRemoved=done` is cleanup proof.

**Important:** the second request using the already-consumed operation capability returned `TCB_OPERATION_CAPABILITY_DENIED`. That is not the primary failure; it is the correct denial of a replayed/used capability.

## Relevant source and changes

All changes remain on TRUE LINE. No other branch was modified.

| Commit | Files | Purpose / outcome |
|---|---|---|
| `7652e966aaeaf21add6cd35739e25c46bd65def6` | `ci/tcb_runtime_deployment_probe.py`, `tests/test_tcb_runtime_probe_cleanup.py` | Persisted the production worker's actual run ID and failure state so root-only diagnostics do not inspect the earlier enrollment unit. Initial CI attempt failed static analysis because braces in the embedded source template were not escaped. |
| `a1f32395e2514a99536dc6395d4ab7afe5c20c86` | `ci/tcb_runtime_deployment_probe.py` | Corrected escaped braces in the generated worker script. Actions #248 passed static 11/11 and delegated lifecycle tests, but the actual TCB runtime probe failed. |
| `495fa81c0e6168623809ee72e776f6f684278901` | `ci/tcb_runtime_deployment_probe.py`, `tests/test_tcb_runtime_probe_cleanup.py` | Added exact run-derived, read-only sampling of orphan cgroup metadata when systemd's `ControlGroup` property becomes empty. Actions #249: static 11/11; 883 passed, 1 deselected; runtime TCB cleanup still failed. |
| `1a9d0387d592646ff2b4c494247e25b699ee22c4` | `sandbox/systemd_tcb_controller.py`, `sandbox/tcb_stop_recovery.py`, `tests/test_systemd_tcb_controller.py` | Added a no-write `O_WRONLY` openability probe of the pinned delegated leaf's `cgroup.kill`, captured before StopUnit, plus regression tests for allowed/denied opens. This is diagnostic only; it does not issue a kill. |
| `e0684a0dd63a7dcd20053d7b9e0a9783d1dcbb76` | `sandbox/systemd_tcb_controller.py` | Made the snapshot backward-compatible with tests/legacy handles lacking the new optional diagnostic field. |

Current key files:
- `sandbox/systemd_tcb_controller.py` — pinned cgroup identity, leaf diagnostic and pre-stop no-write access check.
- `sandbox/tcb_stop_recovery.py` — fail-closed StopUnit, property and WAL verification.
- `systemd/frontier-tcb.service` — dedicated TCB identity; `ProtectControlGroups=yes`; no ambient/bounding capabilities.
- `systemd/frontier-run@.service` — `Delegate=yes`, `DelegateSubgroup=init`, `KillMode=control-group`, 5s stop timeout, resource caps.
- `ci/tcb_runtime_deployment_probe.py` — production execution probe and root-only diagnostics.
- `tests/test_systemd_tcb_controller.py`, `tests/test_tcb_runtime_probe_cleanup.py` — regressions.

## Actions and raw evidence

| Run | Result | Evidence |
|---|---|---|
| #247 `45996262282` | FAIL — static embedded-template undefined-global error | [Run #247](https://github.com/karyaberkah2025/aSelf/actions/runs/45996262282) |
| #248 `45996522294` | Static 11/11 PASS; delegated lifecycle PASS; runtime cleanup FAIL | [Run #248](https://github.com/karyaberkah2025/aSelf/actions/runs/45996522294) |
| #249 `45997064867` | Static 11/11 PASS; 883 passed, 1 deselected; runtime cleanup FAIL | [Run #249](https://github.com/karyaberkah2025/aSelf/actions/runs/45997064867) |
| #250 `45997646101` | Static 11/11 PASS; lifecycle test had 884 passed / 1 failed due new optional field accessed on a SimpleNamespace test handle | [Run #250](https://github.com/karyaberkah2025/aSelf/actions/runs/45997646101) |
| #251 `45997922424` | Static 11/11 PASS; delegated lifecycle PASS; actual TCB probe FAIL with cgroup.kill EACCES | [Run #251](https://github.com/karyaberkah2025/aSelf/actions/runs/45997922424) |

Actions #251 evidence artifact:
- Name: `frontier-cleanup-regression-evidence`
- Artifact ID: `15197076958`
- Size: 41,413 bytes
- SHA-256: `832a66a1bf59de9a02e6dfd32ab0cd838d3ec58da902a6a5e25126c24170329e`
- [Download artifact ZIP](https://api.github.com/repos/karyaberkah2025/aSelf/actions/artifacts/15197076958/zip)

## Engineering decision required — do not widen privileges yet

The next repair should give exactly one trusted component the ability to write `1` to the already pinned, exact-run `init/cgroup.kill`, while keeping the TCB's independent proof and final attestation gate. Do not simply remove `ProtectControlGroups=yes`, reuse a consumed capability, add broad `CAP_SYS_ADMIN`/`CAP_KILL`, or trust systemd unit inactivity.

Candidate approaches for reviewers to compare:

1. **Backend-owned kill operation:** the existing trusted backend owns the delegated cgroup control file. Add an explicit TCB-authorized, single-use, run-bound termination request; backend opens the file through its already enrolled handle, verifies the pinned device/inode and canonical run identity, writes exactly `1`, and returns a signed/anchored receipt. TCB independently checks PIDFD, `cgroup.events populated=0`, `cgroup.procs`, `pids.current`, cgroup path/inode removal, and WAL before any success verdict.
2. **Dedicated one-shot reaper broker:** a small root-installed helper or systemd service with no shell/network, no broad capabilities, exact run-scoped authorization, and a pinned directory FD transferred over a local authenticated channel. It writes only to the validated leaf control file and returns an auditable receipt. Review whether the broker can be restricted to the exact delegated subtree without giving it broad cgroup authority.

The kernel's cgroup-v2 `cgroup.kill` operation is designed to kill a cgroup and its descendants and handle concurrent forks/migrations. It is a promising primitive, not a substitute for post-kill proof. See https://docs.kernel.org/admin-guide/cgroup-v2.html#cgroup-kill.

## Required adversarial validation

- Prove the selected writer's real UID/GID, mount namespace and open/write behavior in the same deployment profile used by the TCB.
- Race: fork during kill; migrate to a descendant; try sibling migration; re-fork after first kill.
- Replaced unit name / InvocationID; stale FD and inode replacement; reused PID; TCB crash before/after kill and before WAL receipt.
- Kill broker restart, duplicate request, stale/consumed capability, bad signature, wrong run ID, wrong cgroup inode, invalid path.
- Prove no untrusted worker can reach the broker socket or write to `cgroup.kill`.
- Keep failure behavior fail-closed: no termination/cleanup receipt unless independent TCB evidence is complete.

## Review handoff for Qwen and Claude

Please review **the exact source SHA** `e0684a0dd63a7dcd20053d7b9e0a9783d1dcbb76` on TRUE LINE and Actions #251. Do not review a different branch or infer from prose.

1. Confirm the DAC diagnosis: `cgroup.kill` is UID/GID 62001, mode `0200`; TCB's write-open returned EACCES. Explain whether `ProtectControlGroups=yes` introduces a second independent denial and how to prove it.
2. Compare the backend-owned one-use kill path versus a dedicated one-shot broker. Select the least-privilege option and give exact file-level changes.
3. Specify the request authentication, single-use state transition, cgroup FD/inode binding, and replay/race protections.
4. Identify any risk that the backend process or worker could access the broker/control socket, forge an authorization or kill another run.
5. Define falsifiable tests and expected evidence. Do not treat `JobRemoved=done`, an empty `ControlGroup` property, or unit inactive as cleanup proof.
6. Return an actual patch/diff, tests, assumptions, and a clear PASS/FAIL/BLOCKED verdict. No privilege broadening without justification.

**Review status:** this file is a handoff for the team. Qwen/Claude have not been contacted by this GitHub operation; their reviews remain pending.


## Latest confirmation — Actions #252

Run **#252**, ID `45998419513`, tested the documentation-only head `a283141089f6907844426fbf016bba854c0bfa66`.

- Static security gates: **PASS 11/11**.
- Delegated systemd cgroup-v2 / strict lifecycle: **PASS**.
- Real TCB systemd restart and capability-recovery probe: **FAIL**.
- Full pytest and follow-on focused/model tests: **SKIPPED** after the runtime probe failure.

The real worker was `run-762d21ba57744c0b9b301689`. Its pre-stop pinned diagnostic repeated the exact denial:
- `cgroup.kill` owner UID/GID `62001:62001`, mode `0200`.
- TCB no-write `O_WRONLY` open: `EACCES (errno=13)`; `write_performed=false`.
- Cgroup `populated=1`, three direct PIDs; worker result `CONTAINMENT_FAILED`, `TCB_INCOMPLETE:NO_VERDICT`, `termination_verified=false`, `cgroup_removed=false`.
- systemd again logged `Failed to kill control group ... Permission denied` and StopUnit timed out.

Actions #252 evidence artifact:
- Artifact ID: `15197580533`
- Size: 41,412 bytes
- SHA-256: `78fbcd8dfcbdb51bc6f7589932b5caecaa58c32decae241685ec7391d6a44901`
- [Download artifact ZIP](https://api.github.com/repos/karyaberkah2025/aSelf/actions/artifacts/15197580533/zip)

This second runtime observation strengthens the finding that the current TCB identity cannot write this delegated leaf's `cgroup.kill` in the tested deployment profile. It still does not prove whether the same DAC/mount restriction applies to every production host. The next code change must solve authorization narrowly and then prove kill completion independently.
