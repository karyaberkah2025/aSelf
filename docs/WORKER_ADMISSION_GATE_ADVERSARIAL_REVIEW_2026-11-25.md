# Worker Admission Gate — Adversarial Review and Next Architecture

**Date:** 2026-11-25  
**Branch:** `integration/worker-credential-boundary-2026-11-25`  
**Review target before this note:** `dc2ffbbd74ba23c348bb19b676d115fdec0098e2`  
**Current evidence status:** design review + primitive-only execution; no integrated admission gate.

## Executive decision

The FIFO prototype is **REJECTED FOR INTEGRATION**. Preserve it only as historical experimental evidence in `research/worker_admission/fifo_gate_primitive_probe.py`.

The positive FIFO experiment demonstrated only that one simple process could wait for a frame and reject EOF, a wrong token, and a wrong nonce. It did not establish an admission boundary. The adversarial review identified confirmed FIFO path replacement, multi-reader frame theft, blocking writes, user-namespace DAC override against a namespace-owned inode, and same-interpreter compromise of the bootstrap verifier.

Do not patch around these issues with `0444`, sleeps, a larger pipe, a nonce alone, or a bootstrap self-check. The trust boundary must be changed.

## Source facts verified on the feature branch

1. Bubblewrap launches the trusted bootstrap with `-I -S -B` and the bootstrap is materialized at `/run/frontier/worker_bootstrap.py` from a supervisor-supplied read-only data FD.
2. Bubblewrap uses `--clearenv`, sets a small explicit environment, and runs the command after `--chdir /workspace`. The bootstrap script itself is outside the workspace.
3. `worker_bootstrap.py` imports its standard modules before adding `/workspace` to `sys.path`; it installs the worker seccomp filter before reading the worker input and source. `-I -S -B` is already used to suppress environment/site startup injection and bytecode writes. These mitigations must be retained and covered by tests.
4. After source compilation, the bootstrap calls `exec(payload_code, payload_namespace, payload_namespace)`. The payload therefore runs in the same address space as the bootstrap. This is an explicit non-isolated trust boundary, not a safe admission design.
5. `WORKER_DENY_SYSCALLS` is currently a default-ALLOW seccomp profile with deny rules. It includes `execve`, `execveat`, `clone`, `clone3`, `fork`, and `vfork`. It is not a syscall allowlist.
6. The supervisor currently receives the Bubblewrap worker PID and collects OS evidence, but the source path has no trusted pre-execution release handshake.

## Adversarial findings to retain

The following findings were supplied in the Claude and Qwen reviews. They are not represented as independently reproduced by this repository commit:

- FIFO path replacement: unlink and recreate a FIFO in a writable parent directory can substitute the inode after the supervisor pins the original.
- Frame theft: a second reader can consume bytes from the same FIFO; writes larger than `PIPE_BUF` are not a single-reader atomic message.
- Blocking: a blocking write larger than pipe capacity can stall the supervisor and defeat its deadline handling.
- User namespace DAC: mode `0444` is not a security boundary when the attacker has applicable `CAP_DAC_OVERRIDE` over an inode owned by its user namespace.
- Same-interpreter compromise: payload code can inspect bootstrap globals, read secrets retained in memory, and replace verifier functions in its own interpreter.
- AppArmor self-reporting is not an independent observation. The supervisor must read `/proc/<pid>/attr/current` and related process evidence from outside the worker.
- A one-shot `execveat` transition is not achieved merely by adding an allow rule to an ordinary static seccomp deny-list. Seccomp filters are additive and do not maintain a general “already used once” state. Any such design needs a concrete, tested one-shot enforcement mechanism (for example, a separately reviewed notification broker) and an explicit policy for `memfd_noexec`.

## Recommended architecture: separate controller and payload address spaces

**Recommendation for Owner approval:** prefer a controller/worker split using a child process created before the controller receives any admission secret or payload bytes. This avoids making the payload and verifier co-resident and avoids pretending a static seccomp rule is stateful.

Proposed protocol, not yet implemented:

1. Start the immutable, root-owned bootstrap with `-I -S -B`, clean environment, trusted interpreter and standard library mounts, and a working directory that is not used as an import root.
2. The trusted bootstrap creates the controller/worker process pair **before** it receives any run token, nonce, or payload source. The worker child blocks on a one-way data channel. Since the child is created before the controller receives secrets, those later secrets are not present in the child's address space.
3. Both processes close unrelated descriptors and independently install the required worker lockdown before waiting. The controller retains only the admission channel and the minimum controller IPC. The payload child must not inherit the admission descriptor, supervisor descriptors, or a readable route to controller memory.
4. The controller reports the child PID through a fixed, supervisor-owned status protocol. The supervisor independently verifies both processes, including UID/GID/groups, capability sets, `NoNewPrivs`, seccomp mode/filter count, namespaces, cgroup membership, FD inventory, and AppArmor label via `/proc/<pid>/attr/current`.
5. Only after all pre-execution checks pass does the supervisor release a run-bound admission frame to the controller. The controller validates exact framing, run ID, nonce, payload digest, maximum size, and a supervisor-owned deadline. EOF, malformed data, replay, timeout, or evidence mismatch is DENY.
6. The controller sends only the verified payload bytes and immutable input to the already-separated child. It must never send the token, nonce, or verifier state. The child verifies the source digest again, applies bounded compilation/execution limits, closes its data channel, then evaluates the payload.
7. The controller remains outside the payload address space, monitors child completion, and requests run-tree termination on failure. Payload output is untrusted. No payload-generated report is accepted as OS isolation evidence.
8. Process creation is allowed only for the controlled pre-lockdown bootstrap split. Both processes then install a policy that denies further process creation and exec transitions. The exact order and filter inheritance must be tested on the target kernel and architecture.

This is a candidate architecture, not a security claim. It still needs source-level design, FD lifecycle proof, cgroup/PID accounting, AppArmor policy review, timeout/kill semantics, and a disposable VM integration test. If this split cannot be implemented without weakening the current process policy, stop and choose a separately reviewed seccomp-notification/exec-transition design instead.

## Required test matrix

All tests must be executable and report observed values. Unit/primitive tests are not substitutes for Bubblewrap/AppArmor/cgroup runtime evidence.

| ID | Test | Required result |
|---|---|---|
| T1 | Valid run-bound ADMIT frame | Worker payload canary appears only after supervisor release |
| T2 | EOF before complete frame | DENY; no payload canary |
| T3 | Invalid magic/version or malformed frame | DENY; no payload canary |
| T4 | Truncated frame / short read | DENY; no payload canary |
| T5 | Wrong nonce or run ID | DENY; no payload canary |
| T6 | Wrong token or payload digest | DENY; no payload canary |
| T7 | Replay of prior-run frame | DENY; no payload canary |
| T8 | Supervisor-owned deadline expires | DENY and bounded cleanup; supervisor never blocks indefinitely |
| T9 | Positive control with marker on first payload instruction | Marker absent pre-ADMIT, present post-ADMIT |
| T10 | Mutated source after digest calculation | DENY; no payload canary |
| T11 | Root inside worker user namespace attempts FIFO/channel DAC bypass | Cannot forge or read/write the controller's admission authority |
| T12 | Worker attempts unlink/recreate/symlink substitution | Pinned channel identity remains valid or execution is denied |
| T13 | Second reader attempts to steal bytes | No second reader can access the admission stream |
| T14 | Payload larger than three times pipe capacity | Bounded nonblocking transfer; supervisor deadline remains responsive |
| T15 | Payload attempts to read controller token/nonce or patch verifier | Impossible across process address spaces; controller verifier remains unchanged |
| T16 | Compile bomb / oversized source | Rejected or bounded by explicit size, CPU, memory and wall-clock limits |
| T17 | Payload attempts `execve`, `execveat`, `fork`, `vfork`, `clone`, `clone3` after lockdown | Every required syscall path is denied, including direct `ctypes` syscall probes |
| T18 | ABI/architecture bypass attempts (native, compat, x32 where applicable) | Architecture mismatch is denied; policy coverage is explicitly reported |

Additional startup-import canaries are mandatory: malicious `sitecustomize.py`, `json.py`, `.pth`, `.pyc`, `PYTHONPATH`, and `LD_PRELOAD` must not execute before admission. Retain `-I -S -B`, clean environment, trusted bootstrap path, and trusted standard-library mounts. Test the exact interpreter invocation rather than relying on source inspection alone.

## FIFO-specific disposition

If FIFO remains a transport candidate, all of these are mandatory: create it in a dedicated root-owned mount not owned by the sandbox user namespace; ensure no worker-writable parent directory; pin and verify inode identity using a directory FD plus `openat(O_NOFOLLOW)`; explicitly set and verify mode/owner; unlink the public path after opening if the protocol permits; prove exactly one reader; use nonblocking poll-based writes and a supervisor-owned deadline; and prove the worker cannot reach the supervisor's FD table. A path in the worker workspace with mode `0444` is rejected.

A socketpair may be simpler, but descriptor inheritance through the deployed Bubblewrap version must be tested on the exact command path. Do not infer behavior from documentation that does not specify it.

## Evidence and Actions status

- The FIFO primitive probe was run in a local container without Bubblewrap or AppArmor. Its four cases are primitive-only evidence, not an integrated FRONTIER test.
- The local environment does not provide the required Bubblewrap/AppArmor/systemd integration target.
- The private repository Actions API currently reports 18 workflow-run entries. The owner-imposed ceiling is 30.
- The existing workflow push filters target `integration/actions-cleanup-regression-2026-11-25`, not this feature branch. The current GitHub tool surface has no workflow-dispatch action.
- The previously supplied billing screenshot showed the account budget as `$0.00 / $0.00` with status `Usage blocked`, despite included compute remaining. No runner dispatch was attempted.
- Do not add a wildcard push trigger, change workflow files, increase the budget, add a payment method, or create a public repository as a workaround without separate Owner approval.
- A green cleanup-branch workflow does not validate this feature branch or the admission design.

## Owner decision required

Approve or reject the recommended **controller/worker address-space split before secret release** as the next implementation target. It is preferred over the proposed same-interpreter FIFO design and avoids assuming a static seccomp filter can enforce one-shot exec. If rejected, the alternative must specify the concrete one-shot exec enforcement mechanism and `memfd_noexec` policy before implementation proceeds.
