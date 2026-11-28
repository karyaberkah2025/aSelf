# FRONTIER — adversarial engineering handoff (2026-11-26)

## Purpose

This handoff gives the team the exact source areas, deterministic test names, commands and remaining falsification gaps. It is not a production security certification.

Work is on branch integration/actions-cleanup-regression-2026-11-25. Main remains unchanged at f1ee0fa975531f7044e6805f8c71c95ff5b88f8a.

Security PASS comes only from deterministic enforcement tests with observable kernel outcomes and negative controls. LLM-agent behavior and Siren-style inducement scenarios are exploratory only: they help generate attack cases, but cannot prove the sandbox blocked an attack. Keep UNKNOWN / NOT VALIDATED as non-pass.

Anthropic Siren: https://safeguards.anthropic.com/2026/siren/

## Implemented source

### P0 — Worker seccomp default-deny

Files:
- sandbox/seccomp_policy.py
- tests/test_worker_seccomp_bpf.py
- sandbox/worker_bootstrap.py

The untrusted worker's second seccomp filter now defaults to SCMP_ACT_ERRNO and allows an explicit set of reviewed syscalls. The earlier Bubblewrap setup filter remains a separate trusted setup filter, not the worker payload policy.

W^X is expressed as positive allow rules: mmap/mprotect/pkey_mprotect are allowed only when PROT_EXEC is absent. ioctl is not generally allowed; only FIOCLEX and FIONCLEX argument values are allowlisted for descriptor CLOEXEC handling. Arbitrary ioctl requests must hit the default action.

Existing required denials remain, including network, namespace/mount, ptrace/process-memory, pidfd inspection, BPF/perf/keyring, userfaultfd, io_uring, module/kexec and worker process-creation/exec surfaces.

Tests:
- test_worker_filter_is_supervisor_compiled_and_sealed
- test_bwrap_bootstrap_installs_filter_before_first_payload_instruction
- test_worker_bootstrap_installs_bpf_and_denies_fork_and_exec
- test_worker_lockdown_denies_executable_memory_transitions_at_runtime (now covers mmap, mprotect, pkey_mprotect and shmat(SHM_EXEC))
- test_worker_lockdown_denies_io_uring_and_kernel_escape_syscalls_at_runtime
- test_worker_lockdown_denies_inherited_io_uring_ring_fd
- test_worker_allowlist_builder_fails_closed_on_unresolved_syscall_name

Runtime negative control: an unlisted ioctl request must return EPERM. Positive control: descriptor CLOEXEC operations still succeed.

### P0 — TCB per-operation capability binding

Files:
- sandbox/systemd_tcb_daemon.py
- sandbox/systemd_tcb_client.py
- tests/test_systemd_tcb_daemon.py

verify_prelaunch, finalize and abort now use distinct 256-bit random capabilities. The daemon stores token digests, not plaintext, and binds each capability to the operation, connected peer PID/UID/GID, process start time and live pidfd. Authorization uses constant-time digest comparison. Ping only discloses active run IDs bound to the caller.

The daemon prefers SO_PEERPIDFD (socket option 77) where available. If unavailable, it uses pidfd_open bracketed by process-start-time checks. That fallback is not equivalent to a kernel-provided connection pidfd and must be recorded separately.

Tests:
- test_tcb_operation_capabilities_are_bound_to_peer_and_operation
- test_tcb_operation_capability_is_rejected_after_owner_process_exit
- test_tcb_peer_identity_is_pinned_to_noninheritable_pidfd
- test_tcb_handler_denies_same_uid_run_operation_without_capability
- test_tcb_ping_only_discloses_callers_own_active_run_ids
- test_remote_tcb_run_never_renders_operation_secrets_in_repr

### P1 — V-24 bounded admission and partial fairness

Files:
- sandbox/systemd_tcb_daemon.py
- tests/test_systemd_tcb_daemon.py

Defaults: first-record timeout 500 ms (bounded 50 ms–2 s); request frame default 16 KiB, hard maximum 64 KiB; one pending connection per PID by default; two reserved authenticated slots by default. A reserved slot is only available to a peer already holding an operation capability and a live pidfd. No global rate limiter was added.

Tests:
- test_tcb_selector_does_not_let_idle_peers_starve_a_valid_request
- test_tcb_selector_expires_idle_connection_at_absolute_first_record_deadline
- test_tcb_selector_rejects_connections_above_active_limit
- test_tcb_selector_limits_pending_connections_per_process
- test_registered_owner_uses_reserved_slot_when_regular_pool_is_full
- test_tcb_first_record_timeout_and_request_size_are_tightly_bounded
- test_tcb_config_bounds_active_connections_and_request_size

These tests use separate peer processes sharing the same UID to avoid confusing UID-level isolation with process identity. They do not yet cover a large fork/process farm under a shared backend UID.

## Commands for the team

Run focused tests:

    python -m pytest -q tests/test_worker_seccomp_bpf.py tests/test_systemd_tcb_daemon.py

Run full suite:

    python -m pytest -q

CI workflow:
.github/workflows/frontier-cleanup-regression.yml

For target qualification, use a disposable Linux VM with the exact target kernel and systemd versions. Save kernel release, Python, libseccomp, Bubblewrap, AppArmor and systemd versions with every result.

## Round-8 falsification ledger

| ID | Attack | State | Required next proof |
|---|---|---|---|
| F-1 | Fill normal slots with idle peers; owner still gets service | PARTIAL TESTED | Sustained cap/churn test across multiple first-record deadlines |
| F-2 | Same-UID peer floods pending sockets; another process remains served | PARTIAL TESTED | High-rate churn/fork storm under cap pressure |
| F-3 | Global limiter rejects victim after another peer floods | DESIGN AVOIDED | Scale test for fairness with no global limiter |
| F-4 | Same-UID peer without operation token mutates another run | UNIT TESTED | End-to-end client/daemon IPC test for all operations, stolen and expired tokens |
| F-5 | PID exits and numeric PID is reused | PARTIAL | Exit invalidation is tested; force actual PID reuse in a VM with small pid_max |
| F-6 | EPIPE after mutation, failed stop compensation, daemon restart | OPEN | Durable request ID, receipt replay/query and fault injection at every mutation/reply boundary; outcome must be UNCERTAIN/BLOCKED until closure is proved |
| F-7 | cgroup leaf directory FD reaches worker | SOURCE PATH AUDIT ONLY | Execute real TCB → native clone3 → Bubblewrap → worker, enumerate /proc/worker/fd and prove cgroup dirfd, TCB socket, launcher, pidfd and UnitPin FDs absent |

## Explicit residuals — do not mark PASS

1. V-26 durable idempotency/receipt recovery is not implemented. Operation capability state is currently daemon-memory state and is lost on restart. Reply-loss and compensation-failure recovery remains open.
2. H-1 on target kernel 6.18.57 is not qualified. The green CI kernel was Linux 7.0.0-1020-azure; the current peer-pidfd test permits the pidfd_open fallback. Record the actual source path on target.
3. F-7 source path: the native launcher closes descriptors not in its explicit keep list before exec, but the exact TCB cgroup-FD path has not yet been observed through a production-like runtime.
4. Systemd 255 D-Bus UnitPin semantics and unit-property allowlisting still need their own adversarial matrix and target run.
5. Egress remains NOT VALIDATED: IPv4/IPv6, link-local metadata, DNS policy, VSOCK, Unix socket targets, proxy bypass and covert channels.
6. Host controls remain NOT VALIDATED: sysctl profile, nested user namespace denial, Landlock, tmpfs noexec/nosuid/nodev and inode limits, complete resource/FD quota readback.
7. Shared-kernel risk remains. gVisor and Firecracker microVM are production-tier candidates, not currently deployed or qualified by this patch.
8. Orchestrator prompt injection and supply-chain governance remain separate tasks. Worker output, CI logs, test names, commit metadata and other tool output must remain untrusted data. CODEOWNERS, branch rules and the full workflow/secret audit are not certified here.

## Design principles

Keep the defense-in-depth model: Bubblewrap/namespaces, seccomp, AppArmor, cgroup v2, native clone3 and the external TCB are distinct controls.

Use small, bounded control messages and capability-scoped management operations. The worker must not receive the TCB control plane as an agent API.

The OpenAI Codex sandbox describes the comparable pattern of layered Linux isolation and supervisor-mediated network policy: https://openai.com/index/inside-the-codex-sandbox/. Google Cloud Run security guidance is a useful benchmark for read-only filesystems, avoiding inherited secrets/metadata credentials and default-deny egress; it is not proof of FRONTIER behavior: https://docs.cloud.google.com/run/docs/securing/security.

## Round-9 falsification status (canonical)

| ID | Question | Current state | Evidence / remaining work |
|---|---|---|---|
| S-01 | Default-deny behavior on unlisted syscall | PASS on CI x86_64 runner | Runtime negative control returns EPERM; x32 compatibility probe separately records SIGSYS/EPERM/ENOSYS |
| S-02 | Real trusted bootstrap and payload positive control | PARTIAL | Worker bootstrap/lifecycle integration is exercised; still need target-kernel production TCB path and representative workload matrix |
| S-03 | Observed syscalls become an allowlist ratchet | OPEN | Current workflow stores aggregate strace inventory only; it does not yet compare per-worker syscall sets to the reviewed allowlist or fail on drift |
| S-04 | x32 / compat ABI syscall dispatch | PARTIAL | x32 negative probe now isolated and tested; i386 int80 and alternate-architecture matrix remain open |
| S-05 | pkey_mprotect and shmat(SHM_EXEC) | PASS on CI x86_64 runner | Runtime tests verify EPERM; tests use libseccomp name resolution, not hard-coded syscall numbers |
| S-06 | mmap/mprotect executable transitions | PASS on CI x86_64 runner | RW positive control; executable mmap, mprotect and pkey_mprotect negative controls |
| S-07 | Bootstrap single-thread filter installation | PARTIAL TESTED | /proc/self/status Threads must equal 1 before prctl lockdown; a multithread negative control is added. A TSYNC implementation/forced concurrent-thread race test remains an alternative stronger qualification |
| S-08 | Denial attribution to AppArmor/mountns rather than seccomp | PARTIAL | Existing AppArmor canary and mount/network namespace tests exist; dedicated layer ablation/audit attribution is still required |
| S-09 | Default-ERRNO probing observability | DESIGN DECISION | EPERM is retained until ENOSYS fallback compatibility is measured; x32 may be killed by libseccomp architecture guard |
| S-10 | CPython/libc ENOSYS vs EPERM fallback | OPEN | Need target runtime probes for getrandom/statx/clone3 and documented equivalence |
| S-11 | No payload bytes before strict filter | SOURCE + TESTED ORDER | Worker installs/verifies BPF, announces readiness, then reads the payload frame; supervisor releases payload only after admission evidence. Add explicit trace-level proof on target VM |
| S-12 | Filter cannot be loosened after install | STRUCTURAL / PARTIAL | Seccomp filters are additive and NNP is set/read back; add a direct runtime attempt to install a permissive second filter |
| S-13 | Unknown worker allowlist syscall name fails hard | PASS | _add_allow_rules now raises SeccompUnavailable instead of silently skipping unresolved entries; a negative test covers it |
| S-14 | NNP required before filter | PASS IN CURRENT TEST PATH | Worker reads back NoNewPrivs=1 and Seccomp=2 from /proc/self/status; no-NNP failure mode still needs a direct isolated negative test |
| S-15 | Child/fork/exec escape | PARTIAL | clone/fork/exec syscalls absent from worker allowlist and denied by default; inherited-filter test and full child ABI matrix remain |
| S-16 | FD allowlist at actual TCB worker boundary | PARTIAL | C launcher close_range allowlist + worker descriptor hygiene test exist; need live /proc/<worker>/fd capture on real TCB → clone3 → bwrap run |
| S-17 | Resource/process interfaces | PARTIAL | cgroup CPU/memory/pids limits are kernel-tested; decisions/tests for sched_setattr, mlock, membarrier, unbounded prlimit64 and broader syscall set remain |
| S-18 | Supervisor signaling | PARTIAL | pidfd_send_signal absent from worker policy; add a live supervisor-target negative probe and same-process positive control |
| S-19 | Reproducibility across kernels | OPEN | Need repeat the S set on target kernel 6.18.57 and another LTS |
| S-20 | Mutation test catches weakened W^X | PASS on CI x86_64 runner | A mutant filter that unconditionally allows mmap/mprotect(PROT_EXEC) is exercised; the negative control proves the harness detects the weakness |

### TCB adversarial status

| ID | Attack | State | Required next proof |
|---|---|---|---|
| T1(a) | Idle peers occupy connection cap | PARTIAL TESTED | Sustained attack/churn with p99 owner latency |
| T1(b) | 100-process same-UID process farm | OPEN | Per-cgroup/per-principal quota design and VM process-farm run |
| T1(c) | Legitimate capability holders monopolize reserved slots | OPEN | Per-capability concurrency quota, reserved-lane fairness and p99 latency |
| T2 | Slowloris / slow partial frame | PARTIAL | Absolute first-record deadline is tested; one-byte-per-second streaming test remains |
| T3 | Adversarial JSON and oversize frame parser | PARTIAL | Size/deadline bounded; duplicate keys, deep nesting, invalid UTF-8 and integer extremes need fuzz/property tests |
| T4 | Operation/run/PID capability confusion | UNIT TESTED | End-to-end IPC matrix for cross-run, child-process, stolen, replayed and expired capabilities |
| T5 | SCM_RIGHTS type/count/truncation abuse | PARTIAL | Sealed payload memfd rejects non-regular/unsealed input; more FD type/count/MSG_CTRUNC fault injection |
| T6 | Actual PID reuse | OPEN | Force PID reuse in disposable VM with small pid_max and prove old capability remains invalid |
| T7 | Connected socket transferred or inherited | TESTED FOR INHERITED FD | Per-message credentials reject different sender; more multi-hop transfer/fork tests |
| T8 | EPIPE / daemon crash / response lost / restart | OPEN — V-26 | Durable request-ID receipt/replay and injected crash at every mutation/reply/fsync edge; never VERIFIED without closure evidence |
| T9 | WAL rollback/corruption | PARTIAL | Hash-chain and anchor tests exist; exhaustive truncation/byte-flip/clock/boot rollback campaign remains |
| T10 | finalize/abort/double-enroll races | OPEN | Concurrent state-machine tests, exactly-one terminal transition and monotonic-state proof |

## S-13 / S-07 / S-20 source excerpt for independent reviewers

The worker allowlist resolver is intentionally fail-closed:

```python
def _add_allow_rules(lib, context, syscall_names):
    installed = []
    for name in syscall_names:
        number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
        if number < 0:
            raise SeccompUnavailable(
                f"worker allowlist syscall cannot be resolved for native ABI: {name}"
            )
        result = lib.seccomp_rule_add(context, SCMP_ACT_ALLOW, number, 0)
        if result != 0:
            raise SeccompUnavailable(
                f"libseccomp failed to add allow rule for {name}: {result}"
            )
        installed.append(name)
    return tuple(installed)
```

W^X argument rules permit only calls whose PROT_EXEC bit is clear; ioctl has command-specific rules for FIOCLEX and FIONCLEX only. The current runtime tests also positively exercise the permitted commands and deny FIONREAD.

Before prctl-based worker filter installation, bootstrap checks /proc/self/status and aborts unless Threads is exactly 1. This narrows the per-thread seccomp installation risk, but the separate race/TSYNC question remains in S-07.

The S-20 mutant deliberately compiles a weakened filter with unconditional mmap/mprotect allowance and proves that mprotect(PROT_EXEC) succeeds under the mutant. The regular production filter rejects that path. This is a test-validity negative control, not a production bypass.

## Current source permalinks (source-bearing commit 805bd6cc)

- Seccomp policy: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/sandbox/seccomp_policy.py
- Worker bootstrap/order: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/sandbox/worker_bootstrap.py
- TCB daemon: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/sandbox/systemd_tcb_daemon.py
- TCB client: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/sandbox/systemd_tcb_client.py
- Native clone3 / FD allowlist: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/sandbox/frontier_clone3_launcher.c
- Seccomp adversarial tests: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/tests/test_worker_seccomp_bpf.py
- Bootstrap timing tests: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/tests/test_worker_bootstrap_gate.py
- TCB adversarial tests: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/tests/test_systemd_tcb_daemon.py
- AppArmor contract tests: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/tests/test_sandbox_security_contracts.py
- AppArmor policy: https://github.com/karyaberkah2025/aSelf/blob/805bd6cc4aa0ca3e786808f84ae344570062cbf2/policy/frontier-ci-userns.apparmor

## Evidence baseline — latest source run

Run #79:
- Commit: 805bd6cc4aa0ca3e786808f84ae344570062cbf2
- Static security gates: SUCCESS
- Full pytest: 715 passed, 1 deselected, 0 failed
- STRICT_LIFECYCLE_STATUS=PASS
- FULL_PYTEST_STATUS=PASS
- Worker bootstrap/seccomp/PID focused inventory group: 38 passed
- Root-only workspace ownership: 1 passed
- Worker PID identity: 17 passed
- Strict Linux lifecycle: 11 passed
- Focused cleanup regressions: 5 passed
- Runtime: Ubuntu 24.04, Linux 7.0.0-1017-azure; CI Python 3.13.5; Bubblewrap runtime Python 3.12.3
- Artifact: frontier-cleanup-regression-evidence, ID 15091775256, SHA-256 32d32453579034651089595b8854a2f4abec2dbeb3ea64f05f1a3188428c710e, expires 2026-12-03
- Run: https://github.com/karyaberkah2025/aSelf/actions/runs/45764425345

Earlier failed harness runs are preserved in GitHub Actions history. Run #75 and #76 had one harness-only failure each; Run #78's x32 probe correctly generated SIGSYS but was incorrectly placed in the main test subprocess. The x32 test is now isolated so SIGSYS can be accepted as an expected outcome. Run #79 is the latest GREEN source qualification.

## Canonical residual status

V-26 remains OPEN. No durable RPC receipt/replay/query implementation exists yet. This is the canonical status, not PASS.

H-1 target qualification remains OPEN: CI used Linux 7.0.0-1017-azure; the team's target kernel 6.18.57 and actual SO_PEERPIDFD support/fallback path have not been tested. Actual PID reuse has not been forced.

V-24 is PARTIAL: current first-record deadline/per-PID admission/owner-reserved slots are tested, but process-farm and capability-slot monopolization are not closed.

Egress, metadata, Landlock, host sysctls, full /tmp policy, production systemd 255 D-Bus UnitPin semantics, gVisor/Firecracker deployment, and orchestration prompt-injection controls remain NOT VALIDATED.
