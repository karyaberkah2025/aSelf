# FRONTIER Security Model

**Status:** baseline principles for reconstruction; threat model and implementation acceptance remain incomplete.

## 1. Adversary model

Assume an attacker may control or influence:
- an agent or model response;
- generated source, build scripts, tests, package metadata, or user payloads;
- a worker process and its descendants;
- repository-local configuration and environment variables;
- untrusted artifacts, retrieved documents, plugins, and external inputs;
- timing, crashes, retries, duplicate requests, and partial failures.

Do not assume a compromised worker will follow application-level cleanup instructions.

## 2. Mandatory controls

1. **Least privilege:** every agent and process receives only the capabilities required for its task.
2. **Authority separation:** control plane, policy/signing authority, and execution plane are separate.
3. **OS isolation:** hostile execution requires an appropriately isolated Linux VM/container boundary; ordinary host subprocess is not an acceptable silent fallback.
4. **Resource limits:** enforce CPU, memory, PID, file descriptor, disk, and wall-clock bounds where applicable.
5. **Process-tree closure:** cleanup is VERIFIED only when the complete enrolled process set is proven terminated; process-group leader exit or one cgroup leaf is insufficient.
6. **Fail closed:** missing capability, unknown identity, failed cleanup, or ambiguous evidence yields BLOCKED/FAILED/NOT_RUN as appropriate—not PASS.
7. **Source integrity:** bind execution to a sealed source snapshot and trusted toolchain identity; treat Git config, hooks, filters, symlinks, and mutable paths as attack surface.
8. **Evidence integrity:** preserve raw evidence, provenance, hashes, and independent verification.
9. **Recovery safety:** uncertain work must not be automatically re-admitted after crashes; use durable intent/result transitions and explicit reconciliation.
10. **Network control:** deny egress by default for untrusted workers; add explicit allowlists and provenance for approved sources.

## 3. TCB boundaries

Trusted Computing Base components require explicit inventory and review. A privileged daemon, supervisor, systemd interface, signer, verifier, or recovery controller must not be exposed to worker-controlled inputs without a narrow validated contract.

Systemd unit names alone are not stable identity. InvocationID, ControlGroup, unit object identity, job result, and pinned cgroup identity may need to be considered together. Do not weaken identity checks to turn a failing probe green.

## 4. Evidence status vocabulary

- **PASS:** the exact stated check ran and passed.
- **FAIL:** the check ran and falsified the expected property.
- **BLOCKED:** execution or acceptance was prevented by a known prerequisite or integration blocker.
- **NOT_RUN:** the check did not execute.
- **SKIPPED:** test runner explicitly skipped it; never silently counted as PASS.
- **CANDIDATE:** implementation or patch exists but has not been accepted at the required integration scope.
- **MODEL_ONLY:** simulated/model test, not OS/runtime evidence.
- **OWNER_ACCEPTED:** explicit owner acceptance at a stated scope.

Never collapse these states into a generic GREEN label.

## 5. Known security findings to preserve

- RT2-02: sibling-cgroup migration exposed false termination/cleanup success.
- RT-75: process-group escape reproduced a live descendant while the cleanup oracle reported success (valid reproduction run 44999220852).
- RT-74: process-group oracle unsound in both directions.
- RT-90: TCB post-StopUnit InvocationID verification failed; fail-closed behavior must remain.
- TCB PR prototype: unit tests passed, but live probes reported 5 PASS, 2 FAIL, 1 BLOCKED; not accepted.
- RT-76/77/79 and RT-80/81: kill blast radius, kill(0), OSError evidence laundering, and bounded generic-backend concerns remain part of the adversarial record.

Withdrawn/false findings must remain marked withdrawn in the research record; do not relabel them as active vulnerabilities.

## 6. Release gate

No production/security acceptance until the exact integrated commit passes independent adversarial review and a strict Linux end-to-end run covering identity, isolation, resource enforcement, worker containment, full process termination, workspace preservation, recovery, and authenticated evidence.