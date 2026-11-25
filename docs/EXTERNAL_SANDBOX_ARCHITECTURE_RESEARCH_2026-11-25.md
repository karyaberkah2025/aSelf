# FRONTIER — External sandbox architecture research

Date: 2026-11-25
Project: FRONTIER — Software Development OS / Provably Correct Development OS
Architecture target: Option B
Repository: karyaberkah2025/aSelf
Research class: SOURCE_INSPECTED / DESIGN_INPUT
This note records design patterns from official vendor documentation. It is not a claim
that FRONTIER has implemented or independently validated equivalent controls.

## Executive conclusion

The most transferable pattern is not a single sandbox technology. It is the separation
of a trusted orchestration/control plane from an untrusted execution plane, with explicit
filesystem, network, identity, credential, resource, and lifecycle boundaries. The host
must retain authority over admission, termination, evidence, and policy. The worker should
receive only the exact inputs and short-lived authority needed for one task.

No vendor design should be copied as an undifferentiated feature list. Their execution
surfaces and threat models differ: local coding sandboxes, hosted ephemeral code runners,
and managed multi-tenant gVisor environments are not interchangeable.

## Official source findings

### OpenAI

1. **Codex sandbox is defense in depth, not an absolute trust boundary.** OpenAI describes
   filesystem and network restrictions, with network access disabled by default in the
   documented local sandbox. The article also calls out a supply-chain path where malicious
   code can be placed in ignored local dependencies such as `node_modules`, then executed
   by a developer tool outside the agent sandbox. This means repository status alone is not
   a sufficient integrity check for the full toolchain.
   Source: https://openai.com/index/inside-the-codex-sandbox/ (published 2026-11-18)

2. **Control plane and compute plane are separate concerns.** OpenAI's Agents sandbox
   architecture places the harness (agent loop, model calls, tool routing, approvals,
   tracing, recovery and run state) separately from sandbox compute, which runs commands
   and manipulates files. Sensitive application credentials, billing, audit logs, and
   human review can remain outside the execution container.
   Source: https://developers.openai.com/api/docs/guides/agents/sandboxes

3. **Organization-level controls include more than the kernel sandbox.** OpenAI describes
   combining sandbox boundaries with network policies, identity/credential controls,
   approvals, managed configuration, and agent-native telemetry/audit trails.
   Source: https://openai.com/index/running-codex-safely/

### Anthropic

1. **The isolation mechanism changes with the product threat model.** Anthropic describes
   gVisor-backed ephemeral containers for hosted code execution, and OS-level sandboxing
   for local Claude Code (Seatbelt on macOS, Bubblewrap on Linux). For the local workflow,
   filesystem writes are scoped to the workspace and network is denied by default.
   Source: https://www.anthropic.com/research/how-we-contain-claude

2. **Approval prompts are not a substitute for technical containment.** Anthropic describes
   approval fatigue and the shift toward OS-enforced sandbox boundaries. It also notes that
   its custom proxy became a consequential failure point. The design lesson for FRONTIER is
   to minimize bespoke security-critical code, keep proxies small, and independently test
   every custom protocol boundary.
   Source: https://www.anthropic.com/research/how-we-contain-claude

### Google Cloud

1. **Do not inherit the parent agent identity inside untrusted execution.** Google describes
   untrusted code running under an unprivileged tenant identity in a gVisor-isolated
   environment, without parent-agent credentials, ambient project IAM permissions, or
   metadata-server token access. Authenticated work should preferably be performed by the
   parent control plane, passing only task-scoped inputs into the sandbox.
   Source: https://docs.cloud.google.com/gemini-enterprise-agent-platform/scale/sandbox

2. **Network egress and observability are separate enforcement layers.** Google's code
   execution sandboxes run without outbound internet/VPC access by default. More advanced
   egress allowlisting uses VPC controls and dedicated firewall/proxy/DNS policy. Google
   also distinguishes control-plane audit logs from child-process activity inside a
   sandbox; child-process and socket activity needs additional parent-side and network
   telemetry.
   Source: https://docs.cloud.google.com/gemini-enterprise-agent-platform/scale/sandbox

## FRONTIER design decisions derived from the sources

| Domain | FRONTIER target | Acceptance evidence required |
|---|---|---|
| Control plane | Agent orchestration, credentials, policy, approval, and audit remain outside worker namespace | Process/service identity review; no secret mounts or ambient tokens in worker |
| Execution plane | One isolated worker envelope per run; immutable task inputs; no shared writable state | Namespace/cgroup identity, mount table, FD inventory, cleanup proof |
| Filesystem | Workspace is the only intended writable project surface; trusted helper/runtime inputs are pinned and read-only | RO-write negative test; root-owned helper digest and inode stability; ignored-dependency integrity policy |
| Network | Worker egress denied by default; any exception is a narrow, separately enforced allowlist | Network namespace proof, route/interface checks, external egress negative tests, proxy allowlist tests |
| Identity | Worker is non-root, has no supplementary groups, and receives no parent-agent credentials | UID/GID and `Groups` inspection; five Linux capability sets zero; metadata/credential access negative tests |
| Process lifecycle | Host supervisor owns admission, pidfd observation, cgroup kill, termination proof, and cleanup | pidfd/cgroup lifecycle integration tests; no orphaned populated cgroup |
| Resource control | Per-run CPU, memory, process-count, file-size, time, and output limits | Kernel cgroup files read back and matched to policy |
| Supply chain | Pin tools, interpreters, helpers, package versions and digests; include ignored local dependencies in integrity inventory | Provenance records, immutable toolchain identity, no mutable PATH lookup |
| Telemetry | Supervisor captures process/run evidence and egress logs; control-plane logs alone are insufficient | Correlated run ID, process tree, cgroup, syscall/security and network evidence |
| Human authority | Approval governs actions outside the technical sandbox boundary; it does not replace kernel enforcement | Explicit action policy, auditable approval decision, denied-action tests |

## Current repository evidence versus target

The current implementation already contains substantial pieces: Bubblewrap namespaces,
read-only worker workspace, seccomp filters, AppArmor profile transitions in the CI
preflight, cgroup v2 management, pidfd-based lifecycle handling, immutable artifact
bindings, a distinct TCB service model, and a supervisor report with an independent
structural verifier.

The 2026-11-25 worker credential-boundary branch adds stricter group/capability checks,
native launcher descriptor checks, and a rule that TCB verification cannot override
incomplete host-observed worker evidence. Those changes are source committed but have
not yet been executed in a fresh test environment.

The following are explicitly **not yet accepted**:

- A pre-execution admission handshake. The supervisor currently receives the Bubblewrap
  child PID and observes worker state after the process starts. The fail-closed change
  terminates on missing/bad evidence, but it does not yet prove untrusted payload code
  cannot execute before the host observation.
- Runtime proof that the production `frontier-backend` systemd unit has no supplementary
  groups, `NoNewPrivileges=yes`, empty capability bounding set, and empty ambient
  capabilities.
- Verified root-owned deployment of both `worker_bootstrap.py` and `cgroup_exec.py`.
- Apt-signed Bubblewrap package identity, pinned binary/device/inode identity, and the
  dedicated systemd delegated cgroup lifecycle running in the intended disposable VM.
- Actual native clone3 build and runtime tests on the exact feature-branch commit.
- Runtime proof of network egress deny and metadata/credential unreachability.
- Authenticated, tamper-evident OS evidence. The current host observation is useful
  evidence but is not by itself an independent cryptographic isolation certificate.

## Security review rules

1. Never convert `BLOCKED`, `SKIPPED`, or `NOT_RUN` into a pass.
2. A test that only checks configuration syntax does not prove runtime enforcement.
3. A TCB verdict must not override missing worker evidence; conversely, host-observed
   evidence alone must not be represented as authenticated TCB verification.
4. The worker must not receive long-lived agent credentials, control-plane tokens,
   signing keys, or general-purpose cloud identity.
5. Deny network by default. Dependency installation is a separate, trusted setup phase
   whose outputs are pinned and immutable before untrusted execution begins.
6. Every new privileged or kernel-mutating test must require a disposable VM guard and
   prove cleanup even when a test fails or the host API behaves unexpectedly.
7. Use adversarial negative controls: forbidden filesystem write, outbound connection,
   metadata access, inherited descriptor, supplementary group, capability, privilege
   transition, cgroup escape, fork bomb, output flood, timeout, and cleanup failure.

## Source URLs

- OpenAI Codex sandbox: https://openai.com/index/inside-the-codex-sandbox/
- OpenAI Codex safety controls: https://openai.com/index/running-codex-safely/
- OpenAI Agents sandbox architecture: https://developers.openai.com/api/docs/guides/agents/sandboxes
- Anthropic containment research: https://www.anthropic.com/research/how-we-contain-claude
- Google Agent Platform sandbox overview: https://docs.cloud.google.com/gemini-enterprise-agent-platform/scale/sandbox
- systemd execution identity and supplementary groups: https://freedesktop.org/software/systemd/man/latest/systemd.exec.html

