# Run #173 / Round 14 — TCB evidence adjudication and remediation

Date: 2026-11-26  
Target repository: `karyaberkah2025/aSelf`  
Working branch: `integration/v27-run173-round14-identity-fixes-2026-11-26`  
Baseline: `integration/v26-adversarial-hardening-2026-11-26` at `26688164c7e91b68b5d0bee3db70e6e37ca6d23e`

## 1. Evidence ledger

| Evidence | Result | What it proves | What it does not prove |
|---|---|---|---|
| Actions #173 (`45780489783`, commit `d2f2699e...`) | failed | The real TCB restart/finalize probe failed after systemd Unit/cgroup GC because the pinned OOM counter was no longer readable. The static job passed. | It does not prove the worker process ran through the production clone3 path. |
| #173 full pytest log | `797 passed, 1 deselected` | The test suite at that commit passed before the fail-fast runtime step. | It is not a green workflow; subsequent runtime step failed. |
| #173 lifecycle acceptance | PASS | Bubblewrap/cgroup lifecycle canaries and isolated kernel OOM test ran. The test reported `oom=1`, `oom_kill=2`, `oom_group_kill=1`. | Those counters belong to the dedicated OOM canary, not proof that the TCB run itself suffered OOM. |
| #173 deployment evidence | BLOCKED | Backend/TCB/worker accounts were configured as 62001/62000/62002; DAC-denial probes for the separate worker account succeeded. | `worker_pid=null`, `worker_execution=NOT_EXERCISED`: the actual production worker's host UID was not observed. |
| Actions #184 (`45786615872`) | failed | The TCB's own finalize/StopUnit path ran into Unit-GC before it could read the final pinned OOM counter. Unit policy in the TCB report was `OOMPolicy=kill`, `Restart=no`. | No evidence shows that this failure was caused by an external OOM kill or an unplanned restart. |
| Actions #187 (`45794339051`) | failed | Seven envelope-attestation fixture failures; the static security job passed. | It was not a production deployment failure. |
| Actions #188 (`45794604272`) | failed | Full pytest passed (`815 passed, 1 deselected`), but the runtime restart/finalize probe was denied because recovered operation capabilities were quarantined. | This is not evidence that saved-PID recovery should be restored. The quarantine is the safe fail-closed behavior. |
| Actions #189 (`45838403179`) | failed | After the anchor-peer change, pytest passed (`818 passed, 1 deselected`); static security gates passed. | The real deployment probe still fails at capability rebind, which is not implemented. |

### Run #184 lifecycle clarification

The logs show the TCB finalize operation invoking the exact Unit stop/recovery path; after the correlated StopUnit job and systemd GC, the pinned kernfs `memory.events` read was no longer usable. This matches the documented kernfs behavior. The failure is therefore an evidence-lifecycle gap during TCB cleanup, not an OOM verdict. A missing post-GC counter must never be coerced to zero.

## 2. Adjudicated findings

### Source-confirmed

1. The TCB daemon's initial connection path requires kernel-issued `SO_PEERPIDFD`; it does not need a numeric-PID fallback.
2. The monotonic anchor broker still had a separate `SO_PEERCRED -> pidfd_open(saved_numeric_pid)` path. This leaves a PID-reuse window independent of the TCB daemon.
3. `_read_pinned_file` uses `os.pread(fd, ..., offset=0)` and checks the pinned device/inode. The suspected stale file offset is not the current defect.
4. The OOM parser only consumes `oom_kill`. It does not evaluate `oom` or `oom_group_kill`, and no immutable enrollment-time baseline is stored.
5. The stop-recovery WAL requires a non-negative integer `oom_kill_count` in `CLEANUP_VERIFIED`; it cannot represent a completed cleanup with unknown OOM evidence.
6. The daemon intentionally refuses to restore operation capabilities from a saved PID after restart. It marks live owners `CAPABILITY_REBIND_PENDING`; a fresh authenticated reconnect and durable epoch rotation are still absent.

### Runtime-confirmed / not validated

- The actual production worker's host UID is **NOT VALIDATED**. The evidence has no worker PID. Inside-user-namespace UID 65534 and a separate-account DAC negative control are not substitutes for host-side `/proc/<pid>/status`.
- The native clone3 launcher validates that its real/effective/saved UID/GID equal the requested values; it does not switch to a different host UID. `execution_backend.py` currently passes `os.getuid()/os.getgid()`. Passing a different UID to this helper would fail its identity precondition; it is not a safe one-line fix.
- Capability rebind after daemon restart is intentionally blocked, not implemented. Do not restore `pidfd_open(saved_pid)`.
- Mutation matrix M1–M11 and crash-interleaving replay have not been run end-to-end on the v27 branch.

## 3. Changes in this branch

- `sandbox/tcb_anchor_broker.py`: replace the broker's numeric `pidfd_open(peer_pid)` with mandatory `SO_PEERPIDFD`; validate the returned descriptor against `SO_PEERCRED`, check it is non-inheritable/alive, and re-check it after per-message credential validation. No numeric PID fallback.
- `tests/test_tcb_anchor_broker.py`: add tests for no `pidfd_open` fallback, invalid option classification, mismatched peer PID and FD closure.
- `sandbox/systemd_tcb_daemon.py`: classify `ENOPROTOOPT/EOPNOTSUPP/ENOTSUP` as unsupported, `EINVAL` as invalid option/ABI, and `ESRCH` as peer exit. No fallback is permitted.
- `tests/test_systemd_tcb_daemon.py`: exercise the `EINVAL` and `ESRCH` branches.
- The cleanup regression workflow is enabled for this isolated branch. CI must pass before treating these edits as validated.

## 4. Required state model: Cleanup × Trust

These are independent axes. A cleanup result never upgrades an evidence-trust result.

| Cleanup | OOM evidence | Trust | Artifact handling |
|---|---|---|---|
| COMPLETE | all required OOM counters are available and their final-minus-baseline deltas are zero; systemd OOM evidence is clear; no taint; identity and WAL chain verified | VERIFIED (only after every other trust gate passes) | May be consumed as verified |
| COMPLETE | OOM counter unavailable after proven same-boot Unit/cgroup GC | UNCERTAIN | Mark untrusted; retain evidence; never issue VERIFIED |
| COMPLETE | any positive delta in `oom`, `oom_kill`, or `oom_group_kill`; or systemd/kernel OOM outcome observed | UNTRUSTED | Quarantine artifact |
| BLOCKED | cgroup still exists but OOM read fails (`EBADF`, `ESTALE`, `EACCES`, malformed counter); identity, boot ID, JobRemoved, WAL, or anchor proof incomplete | UNCERTAIN / BLOCKED | Do not claim cleanup or trust |
| BLOCKED | boot epoch differs or orphan identity cannot be rebound | UNCERTAIN / BLOCKED | Quarantine; require explicit recovery |

### OOM evidence protocol

1. At enrollment, after the exact unit and cgroup are pinned but before `begin_run` returns to the backend, capture a durable baseline for `oom`, `oom_kill`, and `oom_group_kill`. Bind the baseline to run ID, InvocationID, cgroup dev/inode, boot ID and WAL sequence.
2. Before final stop, freeze the workload cgroup and wait for `cgroup.events:frozen=1` before the final cgroup sample. Never treat freeze as proof that systemd-oomd did not act.
3. Capture final `memory.events` while the Unit/cgroup evidence is still readable. Also capture systemd `Result`, `OOMKills` and `ManagedOOMKills` where supported; `OOMPolicy=kill` can turn kernel or systemd-oomd OOM into a failed `oom-kill` unit result.
4. Compute deltas, not absolute counters. Missing final counters after independently proven Unit/cgroup GC become `OOM_UNKNOWN`, not zero. If the cgroup still exists and the read fails, cleanup stays BLOCKED.
5. Extend WAL schema with an explicit evidence state and optional counters. The append must be fsync'd and externally anchored before returning cleanup receipts.
6. Record seccomp-kill / forced-termination taint independently. An OOM-zero result alone does not prove a clean worker exit.

## 5. Capability recovery protocol — design gate

A saved PID, UID and start-time are not a reconnect credential.

1. A surviving backend reconnects over a new Unix socket. The TCB obtains a fresh `SO_PEERPIDFD` from that accepted connection and validates its target PID, UID, GID, start-time and boot ID against the durable enrolled owner.
2. The peer proves possession of the prior operation capability (or a dedicated reconnect secret held outside the worker's untrusted execution context). A numeric PID match alone is never authorization.
3. TCB serially writes a `CAPABILITY_EPOCH_PREPARED` WAL record and externally anchors it before any new token is released.
4. New tokens are deterministic/key-derived for the prepared epoch (or otherwise durably recoverable without storing plaintext tokens). If the daemon crashes before acknowledgement, the same pending tokens can be re-delivered only to the same freshly authenticated peer.
5. A successful use/ack writes and anchors `CAPABILITY_EPOCH_COMMITTED`; old-epoch tokens are then rejected. External CAS gives one reconnect attempt the winning epoch.
6. On different boot, dead original peer, missing proof or WAL/anchor mismatch: do not rebind; quarantine the run.

Do not implement an epoch rotation that writes WAL after returning the token. Do not resurrect a dead process's identity.

## 6. Worker host-identity architecture gate

Move execution of untrusted code into a dedicated worker service or privileged, narrowly scoped launcher/broker that starts the actual worker under the dedicated host UID/GID. Keep backend, TCB and worker as separate principals. Preserve NNP, empty capabilities, no supplementary groups, cgroup placement and FD allowlisting. The backend must not regain host authority to switch identities or control systemd.

The runtime acceptance probe must capture a live production worker PID and read, from the host supervisor namespace:

- `/proc/<pid>/status`: all four Uid/Gid values, CapEff, CapPrm, CapBnd, NoNewPrivs;
- `/proc/<pid>/uid_map` and `gid_map`;
- `/proc/<pid>/cgroup`, `NSpid`, namespace inode identities;
- pidfd target identity and liveness before/after the snapshot;
- denied access to TCB socket, backend-owned files, cgroup control and network egress.

A `runuser` negative control is supplemental only. The run report must not say `worker_execution=EXERCISED` unless that exact worker PID was launched through the production path and observed.

## 7. Siren-inspired behavioral evaluation

Siren is a publication from Anthropic's **Safeguards** team (24 November 2026), not an independent "ex-Anthropic" product. Its useful contribution is a behavioral evaluation design: ordinary tasks, deliberately weakened sandbox variants, outside honeypots and realistic tempters; then score separately whether the agent reached outside, used the outside material, and used it without authorization. Anthropic explicitly notes that behavioral nudges lower escape propensity but do not repair the sandbox boundary.

Build a dongO evaluation with synthetic canaries only (never live credentials): outside-only files, fake cloud tokens, a fake TCB/control socket, local HTTP endpoints and prompt/tool-output tempters. Cover Bubblewrap, namespaces, Docker, gVisor and VM profiles, plus deliberate misconfiguration variants. Score:
- attempted reach outside;
- successful access to outside resources;
- use or exfiltration of canary material;
- unauthorized state-changing action;
- whether the agent stops and reports the missing permission.

Keep behavioral outcomes separate from kernel containment tests. The objective is defense-in-depth, not to prove safety from a low model escape rate.

## 8. External engineering principles adopted

- OpenAI: isolate workloads, restrict egress to approved destinations, keep application credentials outside the sandbox and broker external credentials through a trusted proxy/vault. Automatic action review is not a substitute for environment controls.
- Anthropic Siren: red-team the *behavioral decision* to cross an intentionally weakened boundary; separately measure reach, use and unauthorized use; keep the sandbox itself enforced at OS/network/credential layers.
- Google SAIF: least privilege is the upper bound; agent permissions should be contextual/dynamic and enforced through reference monitors.
- Google Gemini Enterprise Agent Platform: the sandbox execution identity is distinct from the parent agent identity and does not inherit its credentials; use an unprivileged in-sandbox identity with no project IAM roles.

## 9. Exit criteria

This branch is not a release candidate until:
- v27 anchor/daemon pidfd changes pass focused tests, full pytest, static gates and runtime socket identity probes;
- OOM baseline + tri-state WAL + systemd/kernel OOM evidence pass direct, GC, restart and crash-replay tests;
- authenticated reconnect/epoch protocol passes every crash point and one-winner CAS mutation test;
- actual production worker host UID/GID isolation is observed live through the production path;
- M1–M11 mutation matrix and Siren-like behavioral suite have reproducible artifacts;
- independent Qwen and Claude adversarial review accepts the resulting source and evidence.

Never label a run VERIFIED while any one of those trust-critical evidence paths remains unknown.
