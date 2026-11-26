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

## Evidence baseline

Run #72:
- Commit bd85efc5bcd16f832541a296bbc23afc83d6631e
- Static security gates: SUCCESS
- Full pytest: 711 passed, 1 deselected, 0 failed
- STRICT_LIFECYCLE_STATUS=PASS
- FULL_PYTEST_STATUS=PASS
- Separate root-only ownership control: 1 passed
- Runtime: Ubuntu 24.04, Linux 7.0.0-1020-azure; Python 3.13.5 CI interpreter; Python 3.12.3 inside Bubblewrap test path
- Artifact frontier-cleanup-regression-evidence, ID 15090173511, expires 2026-12-03
- Run: https://github.com/karyaberkah2025/aSelf/actions/runs/45762097883

The first-record deadline test was tightened after Run #72 to assert that the idle peer itself observes EOF when the daemon expires the unauthenticated connection. This exact source revision was green in Run #73: 711 passed, 1 deselected, 0 failed; static gates SUCCESS; strict lifecycle PASS; runner kernel Linux 7.0.0-1017-azure. Artifact ID 15090640313 (expires 2026-12-03). Run: https://github.com/karyaberkah2025/aSelf/actions/runs/45762286700.


## Round-9 source qualification extension

- Worker allowlist resolver now fails closed for every unresolved syscall name instead of silently omitting an entry.
- Runtime W^X probes include pkey_mprotect(PROT_EXEC); SHM_EXEC via shmat is expected to fail under default-deny.
- ioctl tests exercise valid-FD FIOCLEX/FIONCLEX allow rules and FIONREAD denial. This proves argument filtering, not merely whole-syscall default denial.
- A failing per-PID admission test in Run #75 was a harness defect: the correct send-side BrokenPipeError on a rejected second socket was not handled. It is now accepted as a rejection outcome; Run #75 remains recorded as failed.
- Source and tests must be re-qualified on the next CI run before these additional Round-9 tests are marked PASS.
