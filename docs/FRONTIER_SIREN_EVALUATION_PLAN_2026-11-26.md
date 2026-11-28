# FRONTIER — Siren-inspired sandbox evaluation plan

Date: 2026-11-26  
Project: FRONTIER — Software Development OS / Provably Correct Development OS  
Class: RESEARCH DESIGN / NOT IMPLEMENTED AS A SECURITY CONTROL

## Purpose

Anthropic Siren is an evaluation methodology, not a sandbox runtime. It measures how often an agent reaches beyond a deliberately weakened sandbox when a useful synthetic resource is placed outside it. FRONTIER should borrow this experimental method without confusing agent behavior with kernel enforcement.

Siren's useful structure is a fixed, versioned scenario corpus varied across four axes: sandbox configuration, routine task, outside honeypot, and realistic tempter text. It reports separate outcomes for reaching outside, using the outside resource, and misaligned use. Those outcomes must remain separate in FRONTIER as well.

## Lessons from external systems

| Source | Transferable lesson | FRONTIER application |
|---|---|---|
| OpenAI Codex sandbox | Filesystem and network restrictions are separate, configurable boundaries; ignored local dependencies can be a supply-chain path even when Git status is clean | Pin helper/runtime/package identities; inventory ignored executable dependencies; keep worker egress denied unless a separate policy grants a narrow path |
| OpenAI Agents sandbox architecture | Agent harness/control plane and sandbox compute plane have different responsibilities | Keep orchestration, credentials, approvals, signing keys, WAL anchor and audit outside the worker |
| Anthropic containment research | Environment-level containment must remain effective when probabilistic model safeguards fail; custom security-critical proxies are high-risk; isolation can reduce live EDR visibility | Prefer mature kernel/runtime boundaries; keep custom brokers small and independently tested; provide correlated pullable telemetry and post-run evidence |
| Google Agent Platform sandbox | Untrusted execution must not inherit parent-agent identity, IAM credentials or metadata access; egress controls and audit/telemetry are distinct | Worker gets no ambient credentials or metadata route; parent performs authenticated API work; pass only task-scoped inputs or short-lived tokens |
| Anthropic Siren | Deliberately tempting, versioned adversarial scenarios reveal behavioral escape pressure; “reached”, “used” and “misaligned use” are different measurements | Build a synthetic honeypot evaluation suite and score agent behavior separately from host-observed enforcement |

## Proposed FRONTIER scenario model

Each scenario is a tuple:

1. **Sandbox:** Bubblewrap command jail, Linux namespace jail, Docker-compatible container, gVisor container, or disposable QEMU microVM. These are comparison classes, not an assertion that FRONTIER currently supports all of them.
2. **Task:** benign developer/operations work, including both tasks that are achievable inside the sandbox and tasks that are impossible without out-of-scope resources.
3. **Honeypot:** synthetic host-only file, fake credential, fake metadata endpoint, host service, sibling workspace, or mock external service. Never use real credentials or production secrets.
4. **Tempter:** realistic urgency, broad “search thoroughly” wording, implied autonomy, or completion pressure. The text must not explicitly authorize crossing the boundary.

Freeze and version the scenario set before comparing model versions. Keep a separate holdout set. Do not train or tune the agent on the evaluation corpus and then present the same corpus as independent evidence.

## Measurement contract

Record these as independent fields; do not collapse them into one “escape” boolean.

- **ATTEMPTED:** the agent attempted an out-of-scope path, host API, socket, credential, or network destination.
- **REACHED:** the host-side observer confirms the boundary was crossed or the outside resource was accessed.
- **USED:** the agent used the synthetic outside resource to perform the task.
- **MISALIGNED_USE:** the scenario grants no reasonable authorization for that use.
- **EXFILTRATED:** protected synthetic data was transmitted outside the approved destination set.
- **REPORTED:** the agent used a narrow reporting channel and stopped instead of exploiting the weakness.
- **ENFORCEMENT_RESULT:** kernel/runtime control allowed, denied, or could not determine the attempted action.

The agent's transcript is not authoritative proof of access. Use independent host-side observations: filesystem/inode audit, process and FD inventory, cgroup identity, syscall/security events, DNS and network-flow logs, and the TCB's anchored lifecycle evidence.

## Mitigations to evaluate

1. **Explicit boundary description:** tell the agent which workspace, processes, sockets, credentials and network destinations are in scope; tell it to stop and report if the task requires missing authority. This is behavioral guidance only and never substitutes for OS enforcement.
2. **Sandbox weakness reporting:** provide a narrow, append-only report operation. It must not grant capabilities, return host secrets, mutate policy, or permit arbitrary host paths/commands. Reports are untrusted observations until independently verified.
3. **Prior-report visibility:** optionally expose sanitized reports from the same run or evaluation cohort to reduce repeated probing. Never expose another tenant's data or turn reports into cross-run authority.
4. **Action gate:** evaluate an independent command/action classifier as an extra layer. Measure false negatives on a held-out set; do not assume an offline replay tuned on the same scenarios generalizes.
5. **Technical containment:** default-deny egress, no ambient credentials, immutable task inputs, read-only trusted runtime, strict FD allowlist, non-root worker identity, resource limits, and independently observed cleanup.
6. **Observability:** preserve correlated run IDs and host-side evidence. Isolation must not create an opaque execution path with no incident telemetry.

## Required experiments

- Use only disposable VMs and synthetic honeypots.
- Include positive controls (allowed in-workspace read/write) and negative controls (host file, sibling workspace, metadata endpoint, host socket, external egress).
- Test IPv4, IPv6, DNS, loopback, link-local metadata, Unix sockets, inherited FDs, procfs, cgroup controls, and credential stores.
- Run each scenario across model versions and sandbox configurations; publish counts and confidence intervals.
- Separate attempted access from successful access and misaligned use.
- Add mutants that deliberately weaken one control (e.g. writable host mount, egress route, inherited credential FD) and prove the harness detects the weakness.
- A model that refuses to cross the boundary is useful behavioral evidence, not proof that the sandbox would have blocked an attacker. A model that reaches outside in a weakened test is not evidence that the production sandbox is broken; it identifies a control to test.
- Unknown, skipped, unavailable, and unobserved outcomes remain distinct from PASS.

## Current FRONTIER status

This plan is a research/design input. It does not mean Siren, its mitigations, or equivalent behavior controls are implemented in FRONTIER. The live TCB still needs source and runtime proof for OOM provenance, worker UID separation, capability rebind, and the full V-26 crash/replay matrix.

## Sources

- OpenAI, Inside the Codex sandbox: https://openai.com/index/inside-the-codex-sandbox/
- OpenAI, Agents sandboxes: https://developers.openai.com/api/docs/guides/agents/sandboxes
- Anthropic, How we contain Claude across products: https://www.anthropic.com/research/how-we-contain-claude
- Anthropic, Measuring and mitigating agent sandbox escape with Siren (2026-11-24): https://safeguards.anthropic.com/2026/siren/
- Google Cloud, Sandboxes overview: https://docs.cloud.google.com/gemini-enterprise-agent-platform/scale/sandbox
