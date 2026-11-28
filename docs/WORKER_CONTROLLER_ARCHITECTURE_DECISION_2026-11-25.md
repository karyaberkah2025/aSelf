# Controller / Worker Trust Boundary — Owner Decision and Implementation Contract

**Date:** 2026-11-25  
**Branch:** `integration/worker-credential-boundary-2026-11-25`  
**Decision basis:** Owner approval in conversation, Claude review, Qwen adversarial review  
**Baseline:** `1dd7390d3dd3ac35cd3dd1dca2982e8ed7042a11`  
**Status at this record:** `DIRECTION_APPROVED`; implementation `NOT_STARTED`; runtime validation `NOT_RUN`.

## 1. Owner decision

The Owner approves the direction of a controller/worker split, subject to this governing principle:

> **No run-specific secret or admission authority is placed inside the sandbox.**

Two address spaces are not, by themselves, a trust boundary. The architecture must enforce authority separation through process provenance, credentials, dumpability, procfs visibility, seccomp, AppArmor, namespaces, cgroups, descriptor ownership, and external observation.

The FIFO-in-workspace design and same-interpreter admission design remain rejected. The historical primitive probe is evidence only and is not production code.

## 2. Corrected trust model

### 2.1 Authority

- The external supervisor/backend is the authority for admission, policy verification, run identity, deadlines, and termination.
- No admission token, nonce, signing key, verifier secret, or other run-specific secret is copied into the sandbox.
- Admission is represented by the supervisor-controlled availability of a private IPC channel or payload bytes, not by a bearer token delivered to the worker.
- Worker-originated status, output, and reports are untrusted data. The supervisor must not deserialize worker-controlled data with pickle, marshal, eval, or unsafe YAML loaders.
- The supervisor must independently observe kernel state. Worker self-reports are not isolation evidence.

### 2.2 Pristine sandbox entrypoint and worker provenance

- Bubblewrap's existing exec transition starts a trusted, immutable, digest-pinned entrypoint. This entrypoint must start with a clean environment and isolated Python startup (`-I -S -B`) where Python is used.
- The entrypoint/spawner must never receive run-specific secrets. A long-lived secret-bearing backend must not fork a worker directly.
- The spawner creates the worker before it receives payload bytes or run-specific data. This is a structural provenance property, not a timing convention.
- The worker may inherit memory only from this pristine spawner. The spawner must not contain prior-run secrets or payload data.
- The worker receives only the minimum payload/input channel needed for execution. It must not inherit the supervisor's control channel, secret-bearing descriptors, or unrelated FDs.
- The exact descriptor path through Bubblewrap must be tested against the deployed Bubblewrap binary and command line; do not assume arbitrary FD inheritance.

### 2.3 Payload execution and confinement

- The worker may execute Python source in its own interpreter only after the supervisor has independently admitted the worker's kernel state and released payload bytes.
- There must be no run-specific secret or trusted verifier in the worker address space. Therefore payload co-residency with the worker bootstrap is not used as a secret-isolation boundary.
- Security enforcement after payload start is external and kernel-enforced: NNP, seccomp, AppArmor, namespaces, cgroups, filesystem/mount restrictions, and process-tree lifecycle controls.
- The worker policy denies further `execve`, `execveat`, `fork`, `vfork`, `clone`, and `clone3` after the trusted worker has completed required startup. The existing policy already includes these names; implementation must preserve and test the actual filter installation order.
- Do not introduce a one-shot `execveat` design unless a concrete, independently tested enforcement mechanism is specified. It is not required by this architecture.
- Compile and execution limits must be enforced with explicit source-size, memory, CPU, and wall-clock bounds. Avoid compiling untrusted source in the external secret-bearing supervisor.

## 3. Mandatory safeguards C1–C7

| ID | Requirement | Verification obligation |
|---|---|---|
| C1 | Controller/supervisor uses `PR_SET_DUMPABLE=0`; worker blocks `ptrace`, `process_vm_readv`, `process_vm_writev`, and prohibited proc-mem access. Worker dumpability is selected to preserve external evidence collection, not assumed. | Test cross-UID and same-UID access, controller `/proc/<pid>/mem`, worker `/proc/<pid>/mem`, and supervisor reads of worker evidence. |
| C2 | Worker is spawned only by a pristine entrypoint that never receives run-specific secrets or prior-run data. | Canary test: write a secret canary into the external supervisor after spawn; payload cannot find it in `/proc/self/mem`, `/proc/<controller>/mem`, argv, environ, or inherited FDs. Repeat across sequential runs. |
| C3 | Gate is placed after Bubblewrap's existing trusted exec entrypoint. No attempt is made to avoid the existing exec transition. | Verify actual deployed command and runtime process tree; establish that no payload instruction runs before supervisor admission. |
| C4 | Verifier and admission authority remain outside the payload worker. No Python security verifier runs in the payload address space after payload start. | Payload attempts to mutate worker globals or reports; external admission decision and OS evidence remain unaffected. |
| C5 | IPC uses a bounded, fixed-layout binary protocol. No pickle, marshal, eval, or unsafe YAML on worker-to-supervisor data. Compile work is bounded and does not occur in the secret-bearing supervisor. | Malformed/truncated/oversized frame tests, parser fuzzing, size/deadline enforcement, and explicit forbidden-deserializer tests. |
| C6 | Startup process/thread model is explicit. Do not fork from a multithreaded process. Prefer a single-threaded pristine spawner before threads, or a native `posix_spawn`/launcher design with reviewed FD semantics. | Harness asserts single-threaded state before fork, or tests the native spawn path. Exercise a held-lock regression to prevent unsafe fork-after-threads. |
| C7 | Worker identity is kernel-derived, not accepted from self-report. Use pidfd for the actual worker where namespace topology permits, and explicitly handle PID namespace translation/FD transfer. | Prove pidfd refers to worker rather than Bubblewrap/helper; test exit, PID reuse, supervisor death, and cleanup. |

## 4. Additional mandatory constraints

- Set `RLIMIT_CORE=0` for controller and worker.
- Controller/supervisor uses `PR_SET_DUMPABLE=0`; test effects on procfs ownership and the external evidence collector. Do not assume the collector retains access.
- Worker must not be able to read controller memory. Test `/proc/<pid>/mem`, `ptrace`, `process_vm_readv/writev`, and relevant procfs handles under the exact UID/user-namespace topology.
- Worker must not see the host controller in its PID namespace. Do not expose controller PID, secret values, or capability-bearing FDs in argv or environment.
- Worker must not inherit the admission/control socket. The supervisor retains the only authority-bearing endpoint; worker gets a separate payload-only endpoint or a capability with equivalent constrained semantics.
- All descriptor inventories must be captured from outside the worker. At admission, the worker FD set must match an explicit allowlist.
- AppArmor label must be read by the external supervisor from `/proc/<pid>/attr/current`; worker self-inspection is not authoritative.
- Process and thread creation order must be designed with seccomp installation. Existing worker seccomp rules are default-ALLOW with deny rules, not a syscall allowlist. Do not describe them as an allowlist.
- No weakening of host sysctls, no assumption that Yama exists, and no assumption that `CAP_SYS_PTRACE` is absent without observation.
- The status channel must be bounded and nonblocking from the supervisor's perspective. Deadlines and cleanup are supervisor-owned.

## 5. Test-first plan

T1–T18 remain the required adversarial matrix in `WORKER_ADMISSION_GATE_ADVERSARIAL_REVIEW_2026-11-25.md`. The following additions are mandatory:

| ID | Test | Expected result |
|---|---|---|
| T19 | Controller secret canary is created only after worker spawn; payload scans self and controller memory | Canary absent from worker-visible memory |
| T20 | Repeat T19 over multiple sequential runs with a long-lived external supervisor | No prior-run secret is inherited by a new worker |
| T21 | Worker attempts `ptrace`, `process_vm_readv`, `process_vm_writev`, and proc-mem reads against controller | Every path denied |
| T22 | Supervisor reads worker procfs evidence when controller is dumpable=0 and worker has selected dumpability | Required evidence remains available; otherwise admission fails closed |
| T23 | Inspect argv, environ, and FD tables from worker namespace | No secrets, controller control channel, or unexpected FDs |
| T24 | Fork/spawn with another thread holding a lock | Unsafe fork path is not used; child cannot deadlock |
| T25 | Worker PID/pidfd identity across nested PID namespace | pidfd is proven to refer to the actual worker, not bwrap/helper |
| T26 | Worker sends malformed or hostile IPC frames | External supervisor rejects safely; no unsafe deserialization or verifier execution |

Tests must first be committed in a strict red state (`xfail(strict=True)` or an equivalent explicit expected-failure contract), then implemented until they pass. An XPASS must fail the suite so the test state cannot silently drift. Red tests are not evidence of protection; passing runtime tests must report observed kernel behavior.

## 6. Implementation sequence

1. Map the current bwrap/helper/bootstrap process tree and every inherited descriptor from actual source and existing tests.
2. Define the external supervisor, pristine entrypoint/spawner, controller, and worker roles precisely. Resolve whether the in-sandbox controller is necessary; prefer the smallest TCB.
3. Specify payload-only IPC, status IPC, FD ownership, pidfd acquisition/transfer, PID namespace mapping, deadlines, and cleanup.
4. Add T1–T26 as strict red tests before production changes.
5. Implement the minimal source changes on this feature branch only.
6. Run targeted local tests and the existing regression suite; report exact commands and results.
7. Validate on a disposable non-root Linux VM with the actual Bubblewrap, AppArmor, systemd/cgroup v2, and target kernel versions.
8. Only then request a feature-branch GitHub Actions run if billing is eligible and a supported trigger/dispatch path is available.

## 7. Current source observations (commit-relative)

At baseline `1dd7390d3dd3ac35cd3dd1dca2982e8ed7042a11`:

- `sandbox/worker_bootstrap.py` runs with isolated startup flags in the bwrap command, installs the worker seccomp filter before reading the worker source, and then executes payload code in the same interpreter via `exec(payload_code, ...)`. It contains no pristine child-spawner/worker split.
- `sandbox/execution_backend.py` materializes `worker.py` and `input.json` in the workspace and starts Bubblewrap through the helper/native clone3 path. The existing status flow and FD passing must be mapped before changing it.
- `sandbox/seccomp_policy.py` already includes `ptrace`, `process_vm_readv`, `process_vm_writev`, `execve`, `execveat`, `clone`, `clone3`, `fork`, and `vfork` in its deny rules. This is a default-ALLOW deny policy, not an allowlist.
- The current source does not establish the controller's `PR_SET_DUMPABLE=0`, the pristine-spawner invariant, post-spawn secret-canary isolation, or pidfd identity for the actual worker process.
- Existing startup flags `-I -S -B` and `--clearenv` are useful controls and must be retained; they do not solve the memory/authority boundary by themselves.

## 8. Status and non-claims

- Direction: `DIRECTION_APPROVED`.
- Production implementation: `NOT_STARTED`.
- T1–T26: `NOT_RUN` for the new architecture.
- Bubblewrap/AppArmor/systemd/cgroup integration: `NOT_RUN`.
- Phase 11.1: `PARTIAL / BLOCKED` until the dedicated runtime evidence exists.
- GitHub Actions: previous observed total was 18 run entries, with the owner-imposed ceiling of 30. Billing was last reported as `Usage blocked`; no dispatch capability was available in the current GitHub tool surface. Re-check both before any run.
- Do not create a public repository, alter workflows, add a wildcard push trigger, raise budgets, add payment methods, or touch `main` without separate Owner approval.
- No green result from the cleanup branch validates this feature branch.
