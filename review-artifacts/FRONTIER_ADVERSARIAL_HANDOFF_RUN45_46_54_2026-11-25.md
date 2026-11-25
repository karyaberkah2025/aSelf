# FRONTIER — Independent Adversarial Test Handoff (Run #45–#54)

Date: 2026-11-25
Repository: karyaberkah2025/aSelf
Single active validation branch: integration/actions-cleanup-regression-2026-11-25
Run #54 commit: 01f78cb4afbf41961810b08bd6ec1bcc5a770029
Run #54 tree: c781b7338bed5e2eb7df767b97d395c3db56088f
Run #54: https://github.com/karyaberkah2025/aSelf/actions/runs/45593647357
Run #45: https://github.com/karyaberkah2025/aSelf/actions/runs/45591813027
Run #46: https://github.com/karyaberkah2025/aSelf/actions/runs/45592289438

## Reviewer instruction

Please independently test the exact commit and tree above in a disposable isolated environment. Do not modify the repository. Do not use production secrets. Return each finding as REPRODUCED, NOT_REPRODUCED, PLAUSIBLE_NEEDS_SOURCE, BLOCKED, or NOT_RUN. Include exact commands, raw output, environment and commit/tree. Unit fixtures are not proof of kernel behavior. If Bubblewrap, AppArmor, systemd, cgroup v2 or required privileges are absent, state the limitation and do not claim isolation.

## 1. Run #45–#54 analysis

### Run #45 — PASS
- Static security gates: PASS.
- Strict lifecycle: LIFECYCLE_ACCEPTANCE=PASS and STRICT_LIFECYCLE_STATUS=PASS.
- Full pytest: 683 passed, 1 skipped, 0 failed (5.83 s).
- Live Bubblewrap identity distinguished status process (PID namespace init, NSpid ending 1) from actual application worker (NSpid ending 2). Actual worker pidfd, process-tree, PID namespace inode, exact run cgroup and cgroup.procs checks passed.
- Runtime evidence: worker UID/GID 65534, CapEff zero, no visible mounts counted by the isolation probe, no control-path FD, worker pidfd exit observed.
- One skip: tests/test_tcb_runtime_probe_cleanup.py::test_cleanup_refuses_parent_owner_change_when_root_can_chown (requires root to adversarially change pinned parent ownership).

### Run #46 — FAIL, stale test contract; lifecycle itself passed
- Commit: 93b75316bd15269a1c1da736db78b650e27b4128.
- Static security gates and strict lifecycle acceptance: PASS.
- Actual Bubblewrap PIDFD identity probe: PASS.
- Pytest: 682 passed, 1 failed, 1 skipped.
- Exact failure: tests.test_sandbox_security_contracts::test_apparmor_worker_layer_is_stacked_and_path_limited.
- The test still expected /workspace/worker.py r, while the intended hardening removed host-workspace payload access and delivers source/input only through the supervisor-controlled one-shot payload pipe. This is a stale assertion, not evidence of a runtime escape. The test contract was corrected in the following commit. Run #46 remains FAIL.

### Intermediate Runs #47–#53
- #47 and #48 passed after the AppArmor contract assertion was updated and dumpability hardening landed.
- #49–#53 exposed test/harness integration defects: missing test imports (Path, subprocess, sys); a test querying PR_GET_NO_NEW_PRIVS after the filter intentionally denied prctl; and a single-filter test fixture incorrectly requiring both outer and worker filter layers. Later commits corrected these.
- These intermediate failures are not evidence of a production exploit, but demonstrate why the tests must model filter layering and test order correctly.

### Run #54 — CURRENT GREEN VALIDATION
- Commit 01f78cb4afbf41961810b08bd6ec1bcc5a770029; tree c781b7338bed5e2eb7df767b97d395c3db56088f.
- Static security gates: PASS.
- Strict lifecycle: PASS.
- Full pytest/JUnit: 686 passed, 1 skipped, 0 failed (6.234 s; 687 JUnit cases).
- Live Bubblewrap identity: PASS; status process is identified separately from actual worker PID 2 in the private namespace, with pidfd and exact cgroup binding.
- Worker evidence: UID/GID 65534, CapEff=0, cgroup-v2 CPU/memory/pids delegation, private network namespace, private PID namespace/proc, readonly-bind negative control, NoNewPrivs=1.
- Bubblewrap package: 0.9.0-1ubuntu0.3; SHA-256 e318903862396f96de3df57264e0158682b952fd3fb53ac23d876413e7b30f71.
- Seccomp preflight: 54 outer/Bubblewrap rules and 61 worker rules. IMPORTANT: the policy remains default-ALLOW deny-list, not default-deny allowlist.
- Lifecycle probe reports MIGRATION_ESCAPE_FAIL_CLOSED. The cgroup-namespace mount probe returned ERROR because host denied access to /proc/sys/user/max_user_namespaces; that sub-probe is BLOCKED, not PASS.
- Critical qualification boundary: preflight explicitly says "fixed repository-owned lifecycle canaries only; no user payload". Run #54 validates CI lifecycle and gate contracts, not production qualification of arbitrary user payload execution.

## 2. Full passing test inventory — Run #54

The JUnit artifact contains 687 cases: 686 passed and 1 skipped. Counts below are per module; parameterized cases included.

| Module | Cases |
|---|---:|
| tests.test_aeda_aggregate | 24 |
| tests.test_aeda_gate_c_variants | 9 |
| tests.test_aeda_security_contracts | 26 |
| tests.test_aeda_supervisor_gate | 15 |
| tests.test_bubblewrap_detector | 38 |
| tests.test_capture_bubblewrap_identity | 7 |
| tests.test_cgroup_finalization | 8 |
| tests.test_cgroup_migration | 11 |
| tests.test_check_dup_defs | 5 |
| tests.test_clone3_enrollment | 22 |
| tests.test_clone3_native_build | 1 |
| tests.test_disposable_vm_guard | 9 |
| tests.test_env_fingerprint | 3 |
| tests.test_execution_backend_host_probes | 6 |
| tests.test_execution_status_evidence_failure | 8 |
| tests.test_fd_hygiene | 3 |
| tests.test_gha_delegated_lifecycle | 21 |
| tests.test_gha_sandbox_preflight | 9 |
| tests.test_interpreter_identity | 5 |
| tests.test_lifecycle_exit_signal | 3 |
| tests.test_lifecycle_fd_pinning | 3 |
| tests.test_lifecycle_full | 1 |
| tests.test_lifecycle_primitive | 1 |
| tests.test_lifecycle_resource_enforcement | 3 |
| tests.test_policy_manifest | 8 |
| tests.test_polkit_tcb_contract | 1 |
| tests.test_process_hardening | 2 |
| tests.test_rt84_termination_classifier | 4 |
| tests.test_rt86_memory_events_evidence | 10 |
| tests.test_run_envelope_contract | 40 |
| tests.test_safe_probe_dir | 12 |
| tests.test_sandbox_cleanup.TestSandboxCleanupContract | 19 |
| tests.test_sandbox_security_contracts | 6 |
| tests.test_systemd_invocation_lifetime_probe | 3 |
| tests.test_systemd_job_events | 18 |
| tests.test_systemd_run_envelope_probe | 7 |
| tests.test_systemd_tcb_controller | 20 |
| tests.test_systemd_tcb_daemon | 20 |
| tests.test_systemd_tcb_startup_recovery | 23 |
| tests.test_systemd_unit_pin | 22 |
| tests.test_tcb_anchor_broker | 23 |
| tests.test_tcb_attestation | 8 |
| tests.test_tcb_ed25519 | 11 |
| tests.test_tcb_payload_binding | 4 |
| tests.test_tcb_runtime_probe_cleanup | 17 |
| tests.test_tcb_state_wal | 29 |
| tests.test_tcb_stop_recovery | 9 |
| tests.test_trusted_aeda_5vm_verify.TrustedVerifierTests | 7 |
| tests.test_undefined_global_guard | 4 |
| tests.test_verify_junit_no_skips | 4 |
| tests.test_verify_lifecycle_junit | 28 |
| tests.test_verify_release_journals | 5 |
| tests.test_worker_bootstrap_gate | 14 |
| tests.test_worker_credential_evidence | 32 |
| tests.test_worker_pidfd_backend_integration | 5 |
| tests.test_worker_process_identity | 10 |
| tests.test_worker_seccomp_bpf | 20 |
| tests.test_workspace_permissions | 1 |
| TOTAL | 687 |

Only skipped case: tests.test_tcb_runtime_probe_cleanup::test_cleanup_refuses_parent_owner_change_when_root_can_chown. It requires root to change pinned parent ownership. A skip is not a pass.

## 3. High-value adversarial tests already passing

### AppArmor / supervisor gate
- tests.test_aeda_security_contracts::test_nt01_apparmor_mismatch_blocks_and_exact_profile_passes
- tests.test_aeda_security_contracts::test_nt03_cgroup_bind_and_visible_mount_are_blocked
- tests.test_aeda_security_contracts::test_nt04_reparented_worker_is_detected_without_ppid_link
- Parameterized test_aeda_worker_requires_exact_stacked_enforce_profile (enforce accepted; complain/kill/unconfined/wrong labels rejected).
- tests.test_aeda_supervisor_gate::test_host_supervisor_requires_exact_stacked_label_nnp_caps_and_unit_cgroup
- tests.test_aeda_supervisor_gate::test_host_supervisor_rejects_parent_and_sibling_cgroups
- tests.test_aeda_supervisor_gate::test_worker_missing_classification_requires_exact_kernel_exec_evidence_and_supervisor_hold
- tests.test_aeda_supervisor_gate::test_cleanup_requires_no_remaining_unit_processes_and_no_observed_pid_alive

### Worker identity / pidfd / namespace confusion
- tests.test_worker_process_identity::test_maps_bwrap_status_pid_to_procfs_and_actual_worker_pidfd
- tests.test_worker_process_identity::test_accepts_status_pid_when_bubblewrap_reports_application_worker
- tests.test_worker_process_identity::test_rejects_ambiguous_multiple_direct_application_children
- tests.test_worker_process_identity::test_rejects_worker_outside_exact_run_cgroup
- tests.test_worker_process_identity::test_rejects_worker_in_another_pid_namespace
- tests.test_worker_process_identity::test_rejects_status_pidfd_nspid_that_does_not_match_bwrap_status_pid
- tests.test_worker_process_identity::test_rejects_pidfd_for_different_worker_process
- tests.test_worker_process_identity::test_rejects_pid_reuse_during_worker_pidfd_open
- tests.test_worker_process_identity::test_rejects_empty_run_cgroup_procs
- Fixture uses adversarial comm="a) (S 0 0 0"; parser uses final closing parenthesis before reading stat field 22. Accepted identity asserts starttime 12345. Independently test longer/malformed comm and PID reuse races.

### Payload admission gate
- tests.test_worker_bootstrap_gate::test_worker_payload_channel_requires_read_only_pipe
- tests.test_worker_bootstrap_gate::test_worker_payload_channel_rejects_regular_file
- tests.test_worker_bootstrap_gate::test_worker_payload_frame_rejects_digest_mismatch
- tests.test_worker_bootstrap_gate::test_worker_payload_frame_rejects_truncation
- tests.test_worker_bootstrap_gate::test_worker_payload_frame_rejects_trailing_bytes
- tests.test_worker_bootstrap_gate::test_worker_ready_is_announced_only_after_channel_and_fd_checks
- tests.test_worker_bootstrap_gate::test_supervisor_does_not_release_payload_before_worker_ready
- tests.test_worker_bootstrap_gate::test_supervisor_does_not_release_payload_when_evidence_is_incomplete
- tests.test_worker_bootstrap_gate::test_supervisor_does_not_release_payload_to_exited_worker
- tests.test_worker_bootstrap_gate::test_supervisor_releases_payload_only_through_write_only_pipe
- tests.test_worker_bootstrap_gate::test_worker_bootstrap_sets_dumpable_for_external_prelaunch_evidence

### Dumpability / memory / descriptor boundary
- tests.test_process_hardening::test_dumpability_can_be_set_and_read_back_in_isolated_process
- tests.test_process_hardening::test_dumpable_zero_blocks_same_uid_parent_from_reading_memory_and_fds
- Worker is dumpable=1 during trusted bootstrap evidence collection; backend supervisor and TCB are set dumpable=0. Verify the asymmetry under actual UID, Yama, procfs mount options and capabilities.

### Seccomp / BPF
- tests.test_worker_seccomp_bpf::test_worker_filter_is_supervisor_compiled_and_sealed
- tests.test_worker_seccomp_bpf::test_complete_memfd_seals_block_truncation_and_are_read_back
- tests.test_worker_seccomp_bpf::test_bwrap_bootstrap_installs_filter_before_first_payload_instruction
- tests.test_worker_seccomp_bpf::test_worker_bootstrap_installs_bpf_and_denies_fork_and_exec
- tests.test_worker_seccomp_bpf::test_worker_lockdown_denies_io_uring_and_kernel_escape_syscalls_at_runtime
- tests.test_worker_seccomp_bpf::test_worker_lockdown_denies_inherited_io_uring_ring_fd
- tests.test_worker_seccomp_bpf::test_worker_bootstrap_closes_all_non_stdio_descriptors

### cgroup / resource / TCB lifecycle
- tests.test_cgroup_finalization (8 cases): pinned cgroup inode/parent identity and replacement rejection.
- tests.test_cgroup_migration (11 cases): canonical paths, sibling migration policy, outside-move fail-closed.
- tests.test_clone3_enrollment (22 cases) and tests.test_clone3_native_build (1 case): strict FD contract, no unsafe fallback, clone3 cgroup placement.
- tests.test_lifecycle_full::test_full_sandbox_lifecycle_via_bubblewrap
- tests.test_lifecycle_resource_enforcement (3 cases): CPU, memory and pids limits.
- tests.test_systemd_tcb_controller, tests.test_systemd_tcb_daemon, tests.test_systemd_tcb_startup_recovery, tests.test_systemd_unit_pin, tests.test_tcb_anchor_broker and tests.test_tcb_state_wal: lifecycle, single-use authority, recovery and durable evidence.

## 4. Open security blockers

1. Seccomp remains default-ALLOW. sandbox/seccomp_policy.py initializes libseccomp with SCMP_ACT_ALLOW and adds deny rules. It denies pidfd_open/getfd/send_signal, process_vm_readv/writev, ptrace, io_uring_*, bpf, userfaultfd, namespace/mount operations and worker fork/exec/prctl. This is NOT a default-deny allowlist.
2. Default-deny requires syscall tracing of actual Python/bootstrap behavior on target Ubuntu/kernel/libc, a minimal allowlist, explicit audit-architecture and compat/x32 validation, then proof that interpreter startup and required payload behavior still work. Linux seccomp docs warn that architecture must be checked before syscall numbers.
3. Run #54 did not execute arbitrary user payload. Preflight says fixed repository-owned lifecycle canaries only. Unit tests cover payload framing/release contracts but do not prove the full production arbitrary-payload path.
4. Worker dumpability is 1 during trusted prelaunch evidence collection. Verify worker cannot inspect backend/TCB memory or descriptors while supervisor can still gather evidence.
5. TCB daemon has peer credential checks and finite request timeout, but no confirmed per-peer UID/GID rate limiter. Add bounded rate policy and starvation tests.
6. WAL anti-rollback uses an external root-broker socket. Test old-snapshot restore, replay, stale response, broker restart/loss and fail-closed behavior.
7. Cgroup namespace mount probe was blocked by host permission in Run #54. Repeat in disposable VM; do not treat ERROR as PASS.
8. CI environment is Linux 7.0.0-1017-azure, Python 3.13.5, Ubuntu 24.04 runner, Bubblewrap 0.9.0. This does not replace qualification on the deployment kernel/systemd target.

## 5. Required independent attack matrix

- Qwen F11: adversarial comm and PID reuse race; verify parsed starttime and pidfd remain tied to same worker.
- F12/F12b: worker attempts pidfd_getfd, pidfd_send_signal, process_vm_readv/writev, ptrace, /proc/<supervisor>/mem and FD theft. All denied; supervisor stays alive; supervisor death must not cause payload execution.
- F13: nested PID namespaces and NSpid arrays of different lengths; verify namespace inode, cgroup membership, parent relation, pidfd fdinfo and starttime. Never assume worker PID 1 or use NSpid[-1] as identity.
- F14: create io_uring ring before lockdown, then attempt forbidden operations through inherited ring after lockdown; test ring setup/enter/register and compat ABI.
- Race admission: supervisor crash, EOF, partial frame, trailing byte, digest mismatch, worker exit, PID reuse, cgroup migration, AppArmor label change, seccomp state/filter count change, NNP absent, unexpected FD, supplementary group/capability drift. Every ambiguous state must DENY before first payload instruction.
- Confirm source/input absent from host workspace; attempt access via mount namespace, procfs, /tmp, inherited descriptors and path races.
- Cleanup attacks: descendant fork/setsid/reparent, sibling cgroup migration, cgroup directory replacement, systemd job races, daemon restart and supervisor termination.
- TCB socket: slow client, repeated authenticated requests, UID/GID spoof attempts, malformed/truncated SCM_RIGHTS, FD flood, duplicate/replay run IDs, rate-limit exhaustion and starvation.
- Anti-rollback: restore old state/WAL snapshot and prove external monotonic anchor rejects it.
- Default-deny profiling only in disposable VM. Capture syscall trace, derive allowlist and prove interpreter/bootstrap/payload behavior.

## 6. Required reviewer report format

1. Exact commit and tree SHA.
2. Environment: distro, kernel, systemd, Bubblewrap version/hash, AppArmor features/status, cgroup v2 controllers/delegation, Python/libc, UID/GID, CapEff, Yama and seccomp state.
3. Commands and unedited raw output.
4. Matrix: test ID, verdict, impact, preconditions, source path/line and proposed fix.
5. Separate unit-fixture evidence from runtime integration evidence.
6. Explicit skipped/blocked/not-run tests; never count them as passing.
7. Highest-priority findings first: pre-payload admission, worker identity, supervisor memory/FD theft, seccomp/ABI bypass, cgroup escape, rollback.

## 7. Primary references

- OpenAI Sandbox Agents: separate trusted control plane/harness from compute execution plane; keep auth, audit, approvals and run state outside sandbox.
  https://developers.openai.com/api/docs/guides/agents/sandboxes
- OpenAI Sandbox Security: isolate workloads, restrict network egress, keep application credentials outside execution environments.
  https://developers.openai.com/api/docs/guides/agents-api/environments/security
- Anthropic self-hosted sandbox security: operator-owned runtime hardening, non-root, drop capabilities, read-only root filesystem and egress policy.
  https://platform.claude.com/docs/en/managed-agents/self-hosted-sandboxes-security
- Google Agent Sandbox on GKE: gVisor/microVM isolation, non-root, drop all capabilities, no service-account token, resource limits, prohibit host network/PID/IPC and HostPath.
  https://docs.cloud.google.com/kubernetes-engine/docs/how-to/how-install-agent-sandbox
- Linux seccomp: check audit architecture before syscall number; ABI syscall numbers can overlap.
  https://kernel.org/doc/html/latest/userspace-api/seccomp_filter.html
- Bubblewrap json-status-fd: child-pid is in the PID namespace from which bwrap was invoked; namespace IDs may be included.
  https://github.com/containers/bubblewrap/blob/main/bwrap.xml

These references inform architecture; they are not proof that FRONTIER is secure.
